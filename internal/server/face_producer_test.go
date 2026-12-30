package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

type fakeSnapshotConnector struct{}

func (fakeSnapshotConnector) Kind() string { return "fake-snap" }
func (fakeSnapshotConnector) Test(context.Context, integration.ConnectionConfig) (integration.ProbeResult, error) {
	return integration.ProbeResult{Controller: "fake"}, nil
}
func (fakeSnapshotConnector) Discover(context.Context, integration.ConnectionConfig) (integration.DiscoverySnapshot, error) {
	return integration.DiscoverySnapshot{ProbedAt: time.Now()}, nil
}
func (fakeSnapshotConnector) ResolveSnapshot(_ context.Context, cfg integration.ConnectionConfig, deviceID string) (integration.SnapshotInfo, error) {
	return integration.SnapshotInfo{
		URL:                cfg.Host + "/snap/" + deviceID,
		APIKey:             cfg.APIKey,
		APIKeyHeader:       "X-API-KEY",
		AllowSelfSignedTLS: cfg.AllowSelfSignedTLS,
	}, nil
}

func TestFaceCamerasAuthAndShadowMode(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	now := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	srv, err := New(Config{
		Data:       filepath.Join(t.TempDir(), "attest.json"),
		SecretsKey: key,
		Enroll: EnrollConfig{
			FaceURL:      "/face-enroll",
			FaceProducer: "bundled-face",
		},
		Tokens: map[string]Principal{
			"face-tok":  {Kind: KindProducer, ID: "bundled-face"},
			"voice-tok": {Kind: KindProducer, ID: "bundled-voice"},
			"agent-tok": {Kind: KindAgent, ID: "agent-1"},
		},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	srv.connectors.Register(fakeSnapshotConnector{})
	h := srv.Handler()

	for _, tc := range []struct {
		name string
		tok  string
		want int
	}{
		{"none", "", http.StatusUnauthorized},
		{"agent", "agent-tok", http.StatusForbidden},
		{"wrong producer", "voice-tok", http.StatusForbidden},
		{"face producer", "face-tok", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/producers/face/cameras", nil)
		if tc.tok != "" {
			req.Header.Set("Authorization", "Bearer "+tc.tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: got %d, want %d (%s)", tc.name, rec.Code, tc.want, rec.Body.String())
		}
		if tc.want == http.StatusOK && rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected Cache-Control: no-store")
		}
	}

	sealed, err := srv.sealAPIKey("nvr", "cam-secret")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	ig := integration.Integration{
		ID:                 "nvr",
		Name:               "NVR",
		Kind:               "fake-snap",
		Host:               "https://192.0.2.10",
		AllowSelfSignedTLS: true,
		APIKeyEncrypted:    sealed,
		Mode:               integration.ModeShadow,
		Cameras: []integration.Camera{
			{ID: "cam-living", Name: "Living", Zone: "living-room", FaceRec: true},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if _, err := srv.apply(Settings{Integrations: []integration.Integration{ig}, Policy: srv.cur().settings.Policy, SetupComplete: true}); err != nil {
		t.Fatalf("apply shadow: %v", err)
	}
	if got := fetchFaceCameras(t, h, "face-tok"); len(got) != 0 {
		t.Fatalf("shadow mode must not expose face cameras, got %+v", got)
	}

	ig.Mode = integration.ModeActive
	if _, err := srv.apply(Settings{Integrations: []integration.Integration{ig}, Policy: srv.cur().settings.Policy, SetupComplete: true}); err != nil {
		t.Fatalf("apply active: %v", err)
	}
	got := fetchFaceCameras(t, h, "face-tok")
	if len(got) != 1 || got[0].CameraID != "cam-living" || got[0].APIKey != "cam-secret" {
		t.Fatalf("unexpected face cameras: %+v", got)
	}

	// Unset faceProducer must fail closed (403), never exposing decrypted API keys.
	unsetSrv, err := New(Config{
		Data:       filepath.Join(t.TempDir(), "attest.json"),
		SecretsKey: key,
		Tokens:     map[string]Principal{"any-prod": {Kind: KindProducer, ID: "any"}},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("new unset server: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/producers/face/cameras", nil)
	req.Header.Set("Authorization", "Bearer any-prod")
	rec := httptest.NewRecorder()
	unsetSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unset faceProducer: got %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
}

func fetchFaceCameras(t *testing.T, h http.Handler, tok string) []faceCameraTarget {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/producers/face/cameras", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/producers/face/cameras: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Cameras []faceCameraTarget `json:"cameras"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out.Cameras
}

func TestFaceTicketsPurposeIsolationAndLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	srv, err := New(Config{
		Data: filepath.Join(t.TempDir(), "attest.json"),
		Enroll: EnrollConfig{
			VoiceURL:      "/voice-enroll",
			VoiceProducer: "bundled-voice",
			FaceURL:       "/face-enroll",
			FaceProducer:  "bundled-face",
		},
		Tokens: map[string]Principal{
			"voice-tok": {Kind: KindProducer, ID: "bundled-voice"},
			"face-tok":  {Kind: KindProducer, ID: "bundled-face"},
		},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ident, _ := srv.registry.Put("id-1", "Alice", now)
	h := srv.Handler()

	// Face enrollment ticket cannot be redeemed on voice route or by voice producer.
	ft := srv.enroll.issueTicket(ident.ID, purposeEnrollFace, now)
	for _, tc := range []struct {
		path string
		tok  string
		want int
	}{
		{"/v1/enrollment-tickets/redeem", "voice-tok", http.StatusNotFound},
		{"/v1/face-enrollment-tickets/redeem", "voice-tok", http.StatusForbidden},
		{"/v1/face-deletion-tickets/redeem", "face-tok", http.StatusNotFound},
		{"/v1/face-enrollment-tickets/redeem", "face-tok", http.StatusOK},
		{"/v1/face-enrollment-tickets/redeem", "face-tok", http.StatusNotFound}, // single-use
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{"ticket":"`+ft+`"}`))
		req.Header.Set("Authorization", "Bearer "+tc.tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s (%s): got %d, want %d (%s)", tc.path, tc.tok, rec.Code, tc.want, rec.Body.String())
		}
	}
	got, _ := srv.registry.Get(ident.ID)
	if got.FaceEnrolledAt == nil {
		t.Fatalf("expected FaceEnrolledAt to be set")
	}

	dt := srv.enroll.issueTicket(ident.ID, purposeDeleteFace, now)
	req := httptest.NewRequest(http.MethodPost, "/v1/face-deletion-tickets/redeem", strings.NewReader(`{"ticket":"`+dt+`"}`))
	req.Header.Set("Authorization", "Bearer face-tok")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete redeem: got %d (%s)", rec.Code, rec.Body.String())
	}
	got, _ = srv.registry.Get(ident.ID)
	if got.FaceEnrolledAt != nil {
		t.Fatalf("expected FaceEnrolledAt cleared after delete redeem")
	}
}

func TestFaceTriggerClientCooldownAndShutdown(t *testing.T) {
	var mu sync.Mutex
	var hits []faceTriggerJob
	var auths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var job faceTriggerJob
		_ = json.NewDecoder(r.Body).Decode(&job)
		mu.Lock()
		hits = append(hits, job)
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	cur := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	c := newFaceTriggerClient(ts.URL, "trig-tok", func() time.Time { return cur })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.run(ctx)
	}()

	// Second enqueue within 3s cooldown is suppressed.
	c.enqueue("nvr", "cam-1", "living", "ev-1")
	c.enqueue("nvr", "cam-1", "living", "ev-2")
	cur = cur.Add(4 * time.Second)
	c.enqueue("nvr", "cam-1", "living", "ev-3")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(hits)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 2 || hits[0].IntegrationID != "nvr" || hits[0].EventID != "ev-1" || hits[1].EventID != "ev-3" {
		t.Fatalf("unexpected trigger hits: %+v", hits)
	}
	if auths[0] != "Bearer trig-tok" {
		t.Fatalf("unexpected auth header: %q", auths[0])
	}
	// Non-loopback trigger URL must be rejected.
	if newFaceTriggerClient("http://evil.example.com:8432/trigger", "tok", time.Now) != nil {
		t.Fatalf("expected non-loopback trigger URL to be rejected")
	}
}
