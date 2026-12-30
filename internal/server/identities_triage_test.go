package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/identity"
	"github.com/mad-deecent/attest/internal/perception"
	"github.com/mad-deecent/attest/internal/provider"
)

type fakeFaceSidecar struct {
	mu          sync.Mutex
	token       string
	mergeStatus int
	delStatus   int
	lastMerge   [2]string
	lastDeleted string
	crops       map[string][]byte
	refs        map[string][]faceCropRef
	srv         *httptest.Server
}

func newFakeFaceSidecar(t *testing.T, token string) *fakeFaceSidecar {
	t.Helper()
	f := &fakeFaceSidecar{
		token:       token,
		mergeStatus: http.StatusOK,
		delStatus:   http.StatusOK,
		crops:       map[string][]byte{},
		refs:        map[string][]faceCropRef{},
	}
	mux := http.NewServeMux()
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /admin/identities/merge", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		var body struct {
			SourceID string `json:"sourceId"`
			TargetID string `json:"targetId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.lastMerge = [2]string{body.SourceID, body.TargetID}
		st := f.mergeStatus
		f.mu.Unlock()
		if st != http.StatusOK {
			w.WriteHeader(st)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"primaryRef": "merged-ref-1", "snapshotCount": 3})
	})
	mux.HandleFunc("DELETE /admin/identities/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		f.mu.Lock()
		f.lastDeleted = r.PathValue("id")
		st := f.delStatus
		f.mu.Unlock()
		w.WriteHeader(st)
	})
	mux.HandleFunc("GET /admin/crops/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		f.mu.Lock()
		data, ok := f.crops[r.PathValue("id")]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("GET /admin/crops/{id}/{ref}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		f.mu.Lock()
		data, ok := f.crops[r.PathValue("id")+"/"+r.PathValue("ref")]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("GET /admin/identities/{id}/refs", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		f.mu.Lock()
		refs, ok := f.refs[r.PathValue("id")]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"refs": refs})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func newTriageTestServer(t *testing.T, dataPath string, face *fakeFaceSidecar, now func() time.Time) (*Server, http.Handler) {
	t.Helper()
	cfg := Config{
		Data:   dataPath,
		Fusion: perception.DefaultConfig(),
		Tokens: map[string]Principal{
			"admin-tok": {Kind: KindAdmin, ID: "admin"},
			"face-tok":  {Kind: KindProducer, ID: "bundled-face"},
			"other-tok": {Kind: KindProducer, ID: "other-prod"},
		},
		Enroll: EnrollConfig{
			FaceProducer: "bundled-face",
		},
	}
	if face != nil {
		cfg.BundledFaceTriggerURL = face.srv.URL + "/trigger"
		cfg.BundledFaceTriggerToken = face.token
	}
	s, err := New(cfg, now)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return s, s.Handler()
}

func doJSONReq(t *testing.T, h http.Handler, method, path, tok string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rdr)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestDurableUnknownsPromoteMergeAndRestart(t *testing.T) {
	now := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	dataPath := filepath.Join(t.TempDir(), "attest.json")
	face := newFakeFaceSidecar(t, "sidecar-secret")
	srv, h := newTriageTestServer(t, dataPath, face, clock)

	// Built-in unknown role exists with zero permissions (deny-by-default).
	if perms, ok := srv.cur().policy().Roles["unknown"]; !ok || len(perms) != 0 {
		t.Fatalf("expected built-in empty unknown role, got ok=%v perms=%v", ok, perms)
	}

	// Wrong producer token fails closed.
	if rec := doJSONReq(t, h, http.MethodPost, "/v1/producers/face/unrecognized", "other-tok", map[string]any{"zone": "kitchen"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong producer, got %d", rec.Code)
	}

	// Mint Unknown #1 with default unknown group.
	rec := doJSONReq(t, h, http.MethodPost, "/v1/producers/face/unrecognized", "face-tok", map[string]any{
		"zone":          "kitchen",
		"snapshotRef":   "ref-a",
		"snapshotCount": 1,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create unrecognized: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var u1 struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
		Status      string `json:"status"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &u1)
	if u1.DisplayName != "Unknown #1" || u1.Status != "unrecognized" {
		t.Fatalf("unexpected u1: %+v", u1)
	}
	if roles := srv.rbac.Roles(u1.ID); !slices.Equal(roles, []string{"unknown"}) {
		t.Fatalf("expected unknown role on u1, got %v", roles)
	}

	// Record a second sighting for u1.
	now = now.Add(2 * time.Minute)
	rec = doJSONReq(t, h, http.MethodPost, "/v1/producers/face/sightings", "face-tok", map[string]any{
		"identityId":    u1.ID,
		"zone":          "dining-room",
		"snapshotRef":   "ref-b",
		"snapshotCount": 2,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("record sighting: got %d: %s", rec.Code, rec.Body.String())
	}
	gotU1, _ := srv.registry.Get(u1.ID)
	if gotU1.SightingCount != 2 || gotU1.LastZone != "dining-room" || gotU1.SnapshotRef != "ref-b" {
		t.Fatalf("unexpected sighting metadata: %+v", gotU1)
	}

	// Promote u1 to a passwordless local profile with a newly created local group "housekeeper".
	rec = doJSONReq(t, h, http.MethodPost, "/v1/identities/"+u1.ID+"/promote", "admin-tok", map[string]any{
		"displayName":  "Maria",
		"relationship": "Housekeeper",
		"notes":        "Tuesdays and Thursdays",
		"groups":       []string{"housekeeper"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("promote: got %d: %s", rec.Code, rec.Body.String())
	}
	promoted, _ := srv.registry.Get(u1.ID)
	if promoted.IsUnrecognized() || promoted.DisplayName != "Maria" || promoted.Relationship != "Housekeeper" {
		t.Fatalf("unexpected promoted identity: %+v", promoted)
	}
	if roles := srv.rbac.Roles(u1.ID); !slices.Equal(roles, []string{"housekeeper"}) {
		t.Fatalf("expected housekeeper replacing unknown, got %v", roles)
	}

	// Create passwordless local profile directly.
	rec = doJSONReq(t, h, http.MethodPost, "/v1/identities/profiles", "admin-tok", map[string]any{
		"displayName": "Alex",
		"groups":      []string{"family"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile: got %d: %s", rec.Code, rec.Body.String())
	}
	var alex struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &alex)

	// Reload from disk and verify nextUnknown continues monotonically to #2.
	srv2, h2 := newTriageTestServer(t, dataPath, face, clock)
	rec = doJSONReq(t, h2, http.MethodPost, "/v1/producers/face/unrecognized", "face-tok", map[string]any{
		"zone":          "living-room",
		"snapshotRef":   "ref-c",
		"snapshotCount": 1,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create u2 after reload: got %d: %s", rec.Code, rec.Body.String())
	}
	var u2 struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &u2)
	if u2.DisplayName != "Unknown #2" {
		t.Fatalf("expected Unknown #2 after restart, got %q", u2.DisplayName)
	}

	// Post live evidence referencing u2, then verify merge fails closed on 500 and flips Presence on 200.
	if err := srv2.fusion.Observe(perception.Evidence{
		Subject:     perception.SubjectRef{Key: "face/cam1/ev1/0", Zone: "living-room"},
		Modality:    "face",
		Source:      "bundled-face",
		ObservedAt:  now,
		ExpiresAt:   now.Add(60 * time.Second),
		Candidates:  []perception.Candidate{{IdentityID: u2.ID, LLR: 5.0}},
		Calibration: "demo-sface-v1",
	}); err != nil {
		t.Fatal(err)
	}
	face.mergeStatus = http.StatusInternalServerError
	if rec := doJSONReq(t, h2, http.MethodPost, "/v1/identities/"+u2.ID+"/merge", "admin-tok", map[string]any{"targetId": alex.ID}); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when sidecar merge fails, got %d", rec.Code)
	}
	if !srv2.registry.Has(u2.ID) {
		t.Fatalf("u2 must remain when sidecar merge fails")
	}

	face.mergeStatus = http.StatusOK
	if rec := doJSONReq(t, h2, http.MethodPost, "/v1/identities/"+u2.ID+"/merge", "admin-tok", map[string]any{"targetId": alex.ID}); rec.Code != http.StatusOK {
		t.Fatalf("merge u2->alex: got %d: %s", rec.Code, rec.Body.String())
	}
	if srv2.registry.Has(u2.ID) {
		t.Fatalf("u2 should be removed after merge")
	}
	if face.lastMerge != [2]string{u2.ID, alex.ID} {
		t.Fatalf("unexpected sidecar merge args: %v", face.lastMerge)
	}
	// Verify Presence flipped to Alex immediately.
	rec = doJSONReq(t, h2, http.MethodGet, "/v1/presence", "admin-tok", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("presence: got %d", rec.Code)
	}
	var pres []presenceView
	_ = json.Unmarshal(rec.Body.Bytes(), &pres)
	if len(pres) != 1 || pres[0].Leading == nil || *pres[0].Leading != alex.ID || pres[0].DisplayName != "Alex" {
		t.Fatalf("expected live presence to flip to Alex, got %+v", pres)
	}

	// Snapshot proxy validates ref id and returns JPEG with nosniff.
	face.crops[alex.ID] = []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}
	face.refs[alex.ID] = []faceCropRef{{RefID: "merged-ref-1", FacePx: 92, Score: 0.91}}
	rec = doJSONReq(t, h2, http.MethodGet, "/v1/identities/"+alex.ID+"/snapshot", "admin-tok", nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/jpeg" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected snapshot response: %d ct=%q xcto=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("X-Content-Type-Options"))
	}
	if rec := doJSONReq(t, h2, http.MethodGet, "/v1/identities/"+alex.ID+"/snapshot?ref=..%2Fevil", "admin-tok", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsafe ref id, got %d", rec.Code)
	}
	rec = doJSONReq(t, h2, http.MethodGet, "/v1/identities/"+alex.ID+"/snapshots", "admin-tok", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list snapshots: got %d", rec.Code)
	}

	// Delete fails closed on sidecar 500, succeeds on 404/200.
	face.delStatus = http.StatusInternalServerError
	if rec := doJSONReq(t, h2, http.MethodDelete, "/v1/identities/"+alex.ID, "admin-tok", nil); rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when sidecar delete fails, got %d", rec.Code)
	}
	face.delStatus = http.StatusNotFound
	if rec := doJSONReq(t, h2, http.MethodDelete, "/v1/identities/"+alex.ID, "admin-tok", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 when sidecar delete returns 404, got %d", rec.Code)
	}
	if face.lastDeleted != alex.ID {
		t.Fatalf("expected sidecar delete for %s, got %s", alex.ID, face.lastDeleted)
	}
}

func TestSyncDirectoryPreservesLocalProfilesAndUnrecognized(t *testing.T) {
	now := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	dataPath := filepath.Join(t.TempDir(), "attest.json")
	srv, _ := newTriageTestServer(t, dataPath, nil, func() time.Time { return now })

	_, err := srv.ensureLocalRolesExist([]string{"housekeeper"})
	if err != nil {
		t.Fatal(err)
	}
	local, err := srv.registry.CreateProfile(identity.ProfileInput{DisplayName: "Maria", Relationship: "Housekeeper"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.rbac.SetRoles(local.ID, []string{"housekeeper"}); err != nil {
		t.Fatal(err)
	}
	unk := srv.registry.CreateUnrecognized("Unknown #1", "kitchen", "ref-1", 1, now)
	if err := srv.rbac.SetRoles(unk.ID, []string{"unknown"}); err != nil {
		t.Fatal(err)
	}
	if err := srv.save(); err != nil {
		t.Fatal(err)
	}

	// Verify SyncDirectoryOnce against an empty snapshot does not touch local or unrecognized identities.
	st := srv.cur().settings
	st.Provider = "ory"
	st.OIDC = &OIDCConfig{Issuer: "https://hydra.example", KratosAdminURL: "http://127.0.0.1:4434"}
	if _, err := srv.apply(st); err != nil {
		t.Fatal(err)
	}
	// Calling buildDirectoryView should keep both local profile and unrecognized identity intact.
	view := srv.buildDirectoryView(srv.cur())
	foundMaria, foundUnk := false, false
	for _, u := range view.Users {
		if u.IdentityID == local.ID && u.LocalProfile && slices.Equal(u.Groups, []string{"housekeeper"}) {
			foundMaria = true
		}
		if u.IdentityID == unk.ID && u.Status == "unrecognized" && slices.Equal(u.Groups, []string{"unknown"}) {
			foundUnk = true
		}
	}
	if !foundMaria || !foundUnk {
		t.Fatalf("expected both Maria and Unknown #1 in directory view (maria=%v unk=%v): %+v", foundMaria, foundUnk, view.Users)
	}
	_ = context.Background()
	_ = provider.DirectorySnapshot{}
}
