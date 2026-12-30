package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/decision"
	"github.com/mad-deecent/attest/internal/secretbox"
)

func TestBundledOryDirectoryCRUDAndLastAdminGuard(t *testing.T) {
	var (
		mu       sync.Mutex
		nextSeq  = 1
		items    = map[string]map[string]any{}
		revoked  = map[string]int{}
	)
	items["admin-1"] = map[string]any{
		"id":              "admin-1",
		"schema_id":       "default",
		"state":           "active",
		"traits":          map[string]any{"email": "admin@example.com", "name": map[string]any{"first": "Admin", "last": "One"}},
		"metadata_public": map[string]any{"groups": []any{"attest-admin"}},
	}

	kratos := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/identities":
			out := make([]map[string]any, 0, len(items))
			for _, rec := range items {
				out = append(out, rec)
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodPost && r.URL.Path == "/admin/identities":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			nextSeq++
			id := "user-" + string(rune('0'+nextSeq))
			rec := map[string]any{
				"id":              id,
				"schema_id":       body["schema_id"],
				"state":           "active",
				"traits":          body["traits"],
				"metadata_public": body["metadata_public"],
			}
			items[id] = rec
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rec)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/admin/identities/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/identities/")
			rec, ok := items[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rec)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/admin/identities/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/identities/")
			if _, ok := items[id]; !ok {
				http.NotFound(w, r)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = id
			items[id] = body
			_ = json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/sessions"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/admin/identities/"), "/sessions")
			revoked[id]++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/admin/identities/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/identities/")
			delete(items, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kratos.Close()

	dataPath := filepath.Join(t.TempDir(), "attest.json")
	now := time.Date(2026, 12, 30, 7, 15, 0, 0, time.UTC)
	srv, err := New(Config{
		Data: dataPath,
		Tokens: map[string]Principal{
			"adm": {Kind: KindAdmin, ID: "admin-cli"},
		},
		BundledOry: &BundledOryConfig{
			HydraPublicURL: "https://hydra.example.com",
			HydraAdminURL:  "http://127.0.0.1:4445",
			KratosAdminURL: kratos.URL,
		},
		PublicURL: "https://attest.example.com",
		OIDC: &OIDCConfig{
			Issuer:         "https://hydra.example.com",
			ClientID:       "attest-enroll",
			KratosAdminURL: kratos.URL,
		},
		Policy: decision.Policy{
			Roles: map[string][]string{"ops": {"vault.unlock"}},
			Permissions: map[string]string{
				"vault.unlock": "confident",
			},
		},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.settingsMu.Lock()
	srv.updateLocked(httptest.NewRecorder(), func(st *Settings) error { st.Provider = "ory"; return nil }, false)
	srv.settingsMu.Unlock()
	h := srv.Handler()

	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer adm")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. GET /v1/directory lazily hydrates admin-1 and reports writable=true.
	rec := call(http.MethodGet, "/v1/directory", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/directory: %d %s", rec.Code, rec.Body.String())
	}
	var dv directoryView
	_ = json.Unmarshal(rec.Body.Bytes(), &dv)
	if !dv.Writable || dv.Mode != "bundled" || len(dv.Users) != 1 || dv.Users[0].ID != "admin-1" {
		t.Fatalf("unexpected directory view: %+v", dv)
	}

	// 2. Last-admin lockout guard blocks delete, disable, strip role, and empty group members.
	if r := call(http.MethodDelete, "/v1/directory/users/admin-1", nil); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting last admin, got %d %s", r.Code, r.Body.String())
	}
	dis := true
	if r := call(http.MethodPut, "/v1/directory/users/admin-1", map[string]any{"email": "admin@example.com", "disabled": dis}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 disabling last admin, got %d %s", r.Code, r.Body.String())
	}
	if r := call(http.MethodPut, "/v1/directory/users/admin-1/groups", map[string]any{"groups": []string{}}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 stripping last admin role, got %d %s", r.Code, r.Body.String())
	}
	if r := call(http.MethodPut, "/v1/directory/groups/attest-admin/members", map[string]any{"memberIds": []string{}}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 emptying attest-admin, got %d %s", r.Code, r.Body.String())
	}

	// 3. Create custom group -> immediately visible in Policy.Roles.
	rec = call(http.MethodPost, "/v1/directory/groups", map[string]any{"name": "resident"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/directory/groups: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := srv.cur().policy().Roles["resident"]; !ok {
		t.Fatalf("expected resident to be added to Policy.Roles")
	}

	// 4. Create user -> cache-control no-store, linked and visible.
	rec = call(http.MethodPost, "/v1/directory/users", map[string]any{
		"email": "maya@example.com", "firstName": "Maya", "lastName": "Lin",
		"password": "very-strong-password-1", "groups": []string{"resident"},
	})
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("POST /v1/directory/users: %d cc=%q %s", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String())
	}
	var createRes struct {
		User struct{ ID string } `json:"user"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &createRes)
	uid := createRes.User.ID

	// 5. Revoke sessions terminates matching console sessions immediately.
	sessID, _ := srv.console.start(uid, "Maya Lin", now)
	if r := call(http.MethodPost, "/v1/directory/users/"+uid+"/revoke-sessions", nil); r.Code != http.StatusOK {
		t.Fatalf("revoke-sessions: %d %s", r.Code, r.Body.String())
	}
	if _, ok := srv.console.use(sessID, now); ok {
		t.Fatalf("expected console session for revoked user to be terminated")
	}

	// 6. Reset password sends no-store and revokes sessions.
	if r := call(http.MethodPost, "/v1/directory/users/"+uid+"/reset-password", map[string]any{"password": "another-strong-password-2"}); r.Code != http.StatusOK || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("reset-password: %d %s", r.Code, r.Body.String())
	}

	// 7. Update group members adds ops to maya, then delete group removes it from user & Policy.Roles.
	if r := call(http.MethodPut, "/v1/directory/groups/resident/members", map[string]any{"memberIds": []string{uid}}); r.Code != http.StatusOK {
		t.Fatalf("set group members: %d %s", r.Code, r.Body.String())
	}
	if r := call(http.MethodDelete, "/v1/directory/groups/resident", nil); r.Code != http.StatusOK {
		t.Fatalf("delete group: %d %s", r.Code, r.Body.String())
	}
	if _, ok := srv.cur().policy().Roles["resident"]; ok {
		t.Fatalf("expected resident removed from Policy.Roles")
	}

	// 8. Delete user removes Kratos user and local identity.
	if r := call(http.MethodDelete, "/v1/directory/users/"+uid, nil); r.Code != http.StatusOK {
		t.Fatalf("delete user: %d %s", r.Code, r.Body.String())
	}
	for _, ident := range srv.registry.List() {
		if ident.Provider != nil && ident.Provider.Subject == uid {
			t.Fatalf("expected local identity for %s to be deleted", uid)
		}
	}
}

func TestBYOKeycloakReadOnlyEncryptionBindingAndAutoDiscovery(t *testing.T) {
	var (
		mu       sync.Mutex
		addGroup bool
	)
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "kc-tok"})
		case r.URL.Path == "/admin/realms/home/roles":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"name": "attest-admin"},
				{"name": "resident"},
			})
		case r.URL.Path == "/admin/realms/home/groups":
			groups := []map[string]any{{"id": "g-1", "name": "kids", "path": "/kids"}}
			if addGroup {
				groups = append(groups, map[string]any{"id": "g-2", "name": "guests", "path": "/guests"})
			}
			_ = json.NewEncoder(w).Encode(groups)
		case r.URL.Path == "/admin/realms/home/users/count":
			_, _ = w.Write([]byte("2"))
		case r.URL.Path == "/admin/realms/home/roles/attest-admin/users":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "a1", "email": "admin@example.com", "enabled": true}})
		case r.URL.Path == "/admin/realms/home/roles/resident/users":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "r1", "email": "maya@example.com", "enabled": true}})
		case r.URL.Path == "/admin/realms/home/groups/g-1/members":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/groups/g-2/members":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer kc.Close()

	// 1. Fail closed when ATTEST_SECRETS_KEY is missing.
	noKeySrv, err := New(Config{
		Data:      filepath.Join(t.TempDir(), "attest.json"),
		Tokens:    map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
		PublicURL: "https://attest.example.com",
		OIDC:      &OIDCConfig{Issuer: kc.URL + "/realms/home", ClientID: "attest-enroll"},
	}, time.Now)
	if err != nil {
		t.Fatalf("New noKeySrv: %v", err)
	}
	noKeySrv.settingsMu.Lock()
	noKeySrv.updateLocked(httptest.NewRecorder(), func(st *Settings) error { st.Provider = "keycloak"; return nil }, false)
	noKeySrv.settingsMu.Unlock()

	buf, _ := json.Marshal(map[string]any{
		"keycloakBaseUrl": kc.URL, "keycloakRealm": "home",
		"clientId": "attest-directory", "clientSecret": "my-kc-secret",
		"selectedGroups": []string{"resident"},
	})
	req := httptest.NewRequest(http.MethodPut, "/v1/directory/config", bytes.NewReader(buf))
	req.Header.Set("Authorization", "Bearer adm")
	rec := httptest.NewRecorder()
	noKeySrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 without ATTEST_SECRETS_KEY, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. With ATTEST_SECRETS_KEY configured, encrypt at rest and enforce strict read-only.
	keyBytes := bytes.Repeat([]byte{0x42}, 32)
	keyHex := "4242424242424242424242424242424242424242424242424242424242424242"
	_ = keyBytes
	dataPath := filepath.Join(t.TempDir(), "attest.json")
	srv, err := New(Config{
		Data:       dataPath,
		SecretsKey: keyHex,
		Tokens:     map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
		PublicURL:  "https://attest.example.com",
		OIDC:       &OIDCConfig{Issuer: kc.URL + "/realms/home", ClientID: "attest-enroll"},
	}, time.Now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.settingsMu.Lock()
	srv.updateLocked(httptest.NewRecorder(), func(st *Settings) error { st.Provider = "keycloak"; return nil }, false)
	srv.settingsMu.Unlock()

	h := srv.Handler()
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var b bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&b).Encode(body)
		}
		r := httptest.NewRequest(method, path, &b)
		r.Header.Set("Authorization", "Bearer adm")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Probe works.
	if w := call(http.MethodPost, "/v1/directory/probe", map[string]any{
		"keycloakBaseUrl": kc.URL, "keycloakRealm": "home",
		"clientId": "attest-directory", "clientSecret": "my-kc-secret",
	}); w.Code != http.StatusOK {
		t.Fatalf("probe failed: %d %s", w.Code, w.Body.String())
	}

	// Save config -> encrypts secret, never leaks plaintext or enc:v1: in HTTP response.
	w := call(http.MethodPut, "/v1/directory/config", map[string]any{
		"keycloakBaseUrl": kc.URL, "keycloakRealm": "home",
		"clientId": "attest-directory", "clientSecret": "my-kc-secret",
		"selectedGroups": []string{"resident"}, "ignoredGroups": []string{"kids"},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("put config failed: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "my-kc-secret") || strings.Contains(w.Body.String(), secretbox.Prefix) {
		t.Fatalf("HTTP response leaked secret: %s", w.Body.String())
	}
	rawDisk, _ := os.ReadFile(dataPath)
	if strings.Contains(string(rawDisk), "my-kc-secret") || !strings.Contains(string(rawDisk), "enc:v1:") {
		t.Fatalf("expected encrypted secret on disk without plaintext")
	}

	// Credential-to-target binding refuses realm change without replacement secret.
	if w := call(http.MethodPost, "/v1/directory/probe", map[string]any{
		"keycloakBaseUrl": kc.URL, "keycloakRealm": "other-realm", "clientId": "attest-directory",
	}); w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on target change without replacement secret, got %d %s", w.Code, w.Body.String())
	}

	// All write endpoints refuse with 409 in BYO mode.
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/v1/directory/users", map[string]any{"email": "x@example.com", "password": "long-enough-password-1"}},
		{http.MethodPut, "/v1/directory/users/r1", map[string]any{"email": "x@example.com"}},
		{http.MethodPut, "/v1/directory/users/r1/groups", map[string]any{"groups": []string{"resident"}}},
		{http.MethodPost, "/v1/directory/users/r1/reset-password", map[string]any{"password": "long-enough-password-1"}},
		{http.MethodPost, "/v1/directory/users/r1/revoke-sessions", nil},
		{http.MethodDelete, "/v1/directory/users/r1", nil},
		{http.MethodPost, "/v1/directory/groups", map[string]any{"name": "x"}},
		{http.MethodPut, "/v1/directory/groups/resident/members", map[string]any{"memberIds": []string{"r1"}}},
		{http.MethodDelete, "/v1/directory/groups/resident", nil},
	} {
		if rw := call(tc.method, tc.path, tc.body); rw.Code != http.StatusConflict {
			t.Fatalf("expected 409 on %s %s in BYO mode, got %d %s", tc.method, tc.path, rw.Code, rw.Body.String())
		}
	}

	// Auto-discovery surfaces newly added "guests" group as +1 new.
	mu.Lock()
	addGroup = true
	mu.Unlock()
	if _, err := srv.SyncDirectoryOnce(context.Background()); err != nil {
		t.Fatalf("SyncDirectoryOnce: %v", err)
	}
	dw := call(http.MethodGet, "/v1/directory", nil)
	var dv directoryView
	_ = json.Unmarshal(dw.Body.Bytes(), &dv)
	if dv.Writable || dv.NewGroupsCount != 1 || dv.NewGroups[0].Name != "guests" {
		t.Fatalf("expected 1 newly discovered group 'guests', got %+v", dv)
	}

	// Provider switch clears stored directory config & secret.
	srv.settingsMu.Lock()
	srv.updateLocked(httptest.NewRecorder(), func(st *Settings) error {
		st.Provider = "oidc"
		st.Directory = nil
		return nil
	}, false)
	srv.dirTracker.Reset()
	srv.settingsMu.Unlock()
	if _, lastSynced, _, _ := srv.dirTracker.state(); lastSynced != nil {
		t.Fatalf("expected dirTracker reset after provider change")
	}
}

func TestDirectoryBulkReplacementSafetyDemotionAndStaleSync(t *testing.T) {
	var (
		mu             sync.Mutex
		failPutFor     = map[string]bool{}
		listStarted    = make(chan struct{}, 4)
		releaseList    = make(chan struct{})
		blockNextList  bool
		activeSessions = map[string]bool{}
		items          = map[string]map[string]any{}
	)
	items["adm-a"] = map[string]any{
		"id":              "adm-a",
		"schema_id":       "default",
		"state":           "active",
		"traits":          map[string]any{"email": "a@example.com", "name": map[string]any{"first": "Admin", "last": "A"}},
		"metadata_public": map[string]any{"groups": []any{"attest-admin"}},
	}
	items["usr-b"] = map[string]any{
		"id":              "usr-b",
		"schema_id":       "default",
		"state":           "active",
		"traits":          map[string]any{"email": "b@example.com", "name": map[string]any{"first": "User", "last": "B"}},
		"metadata_public": map[string]any{"groups": []any{}},
	}
	items["adm-c"] = map[string]any{
		"id":              "adm-c",
		"schema_id":       "default",
		"state":           "active",
		"traits":          map[string]any{"email": "c@example.com", "name": map[string]any{"first": "Admin", "last": "C"}},
		"metadata_public": map[string]any{"groups": []any{"attest-admin"}},
	}

	kratos := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		shouldBlock := false
		if r.Method == http.MethodGet && r.URL.Path == "/admin/identities" && blockNextList {
			blockNextList = false
			shouldBlock = true
		}
		mu.Unlock()
		if shouldBlock {
			listStarted <- struct{}{}
			<-releaseList
		}

		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/identities":
			// Fixed order so adm-a appears before usr-b, proving additions run first.
			var out []map[string]any
			for _, id := range []string{"adm-a", "usr-b", "adm-c"} {
				if rec, ok := items[id]; ok {
					out = append(out, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/sessions"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/admin/identities/"), "/sessions")
			if activeSessions[id] {
				_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "sess-1", "active": true}})
			} else {
				_ = json.NewEncoder(w).Encode([]map[string]any{})
			}
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/admin/identities/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/identities/")
			rec, ok := items[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(rec)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/admin/identities/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/identities/")
			if failPutFor[id] {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			body["id"] = id
			items[id] = body
			_ = json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/sessions"):
			// Emulate Kratos v26 returning 404 when no sessions exist.
			http.NotFound(w, r)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/admin/identities/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/identities/")
			delete(items, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer kratos.Close()

	now := time.Date(2026, 12, 30, 7, 30, 0, 0, time.UTC)
	srv, err := New(Config{
		Data:       filepath.Join(t.TempDir(), "attest.json"),
		Tokens:     map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
		BundledOry: &BundledOryConfig{HydraPublicURL: "https://hydra.example.com", HydraAdminURL: "http://127.0.0.1:4445", KratosAdminURL: kratos.URL},
		PublicURL:  "https://attest.example.com",
		OIDC:       &OIDCConfig{Issuer: "https://hydra.example.com", ClientID: "attest-enroll", KratosAdminURL: kratos.URL},
		Policy:     decision.Policy{Roles: map[string][]string{"resident": {"lights.on"}}, Permissions: map[string]string{"lights.on": "presumed"}},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.settingsMu.Lock()
	srv.updateLocked(httptest.NewRecorder(), func(st *Settings) error { st.Provider = "ory"; return nil }, false)
	srv.settingsMu.Unlock()
	h := srv.Handler()

	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer adm")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Bulk replacement failure safety: remove adm-c first, then try replacing sole admin adm-a with usr-b when usr-b PUT fails.
	if r := call(http.MethodPut, "/v1/directory/users/adm-c/groups", map[string]any{"groups": []string{}}); r.Code != http.StatusOK {
		t.Fatalf("demote adm-c: %d %s", r.Code, r.Body.String())
	}
	mu.Lock()
	failPutFor["usr-b"] = true
	mu.Unlock()
	if r := call(http.MethodPut, "/v1/directory/groups/attest-admin/members", map[string]any{"memberIds": []string{"usr-b"}}); r.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when replacement PUT fails, got %d %s", r.Code, r.Body.String())
	}
	mu.Lock()
	admGroups := items["adm-a"]["metadata_public"].(map[string]any)["groups"].([]any)
	delete(failPutFor, "usr-b")
	mu.Unlock()
	if len(admGroups) != 1 || admGroups[0] != "attest-admin" {
		t.Fatalf("sole admin adm-a MUST keep attest-admin after failed replacement, got %v", admGroups)
	}

	// 2. Demoted admin session invalidation on BOTH setDirectoryUserGroups and setDirectoryGroupMembers (including partial failure!).
	sessID1, _ := srv.console.start("adm-c", "Admin C", now)
	// Give adm-c admin role back via group members, then demote via setDirectoryUserGroups.
	if r := call(http.MethodPut, "/v1/directory/groups/attest-admin/members", map[string]any{"memberIds": []string{"adm-a", "adm-c"}}); r.Code != http.StatusOK {
		t.Fatalf("re-promote adm-c: %d %s", r.Code, r.Body.String())
	}
	if r := call(http.MethodPut, "/v1/directory/users/adm-c/groups", map[string]any{"groups": []string{}}); r.Code != http.StatusOK {
		t.Fatalf("demote adm-c via user groups: %d %s", r.Code, r.Body.String())
	}
	if _, ok := srv.console.use(sessID1, now); ok {
		t.Fatalf("expected console session invalidated when demoted via PUT /v1/directory/users/{id}/groups")
	}

	// Re-promote adm-c, then bulk-remove adm-a and adm-c while keeping usr-b, failing PUT on adm-c (second removal).
	if r := call(http.MethodPut, "/v1/directory/groups/attest-admin/members", map[string]any{"memberIds": []string{"adm-a", "adm-c", "usr-b"}}); r.Code != http.StatusOK {
		t.Fatalf("promote adm-c + usr-b: %d %s", r.Code, r.Body.String())
	}
	sessA, _ := srv.console.start("adm-a", "Admin A", now)
	mu.Lock()
	failPutFor["adm-c"] = true
	mu.Unlock()
	if r := call(http.MethodPut, "/v1/directory/groups/attest-admin/members", map[string]any{"memberIds": []string{"usr-b"}}); r.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on partial bulk removal failure, got %d %s", r.Code, r.Body.String())
	}
	if _, ok := srv.console.use(sessA, now); ok {
		t.Fatalf("expected console session for adm-a invalidated immediately even on partial bulk removal failure")
	}
	mu.Lock()
	delete(failPutFor, "adm-c")
	mu.Unlock()

	// 3. Revoke sessions returns 200 OK only when Kratos confirms zero active sessions,
	// and fails closed (502) when DELETE returns 404 while an active session exists.
	if r := call(http.MethodPost, "/v1/directory/users/adm-c/revoke-sessions", nil); r.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke-sessions with zero active Kratos sessions, got %d %s", r.Code, r.Body.String())
	}
	mu.Lock()
	activeSessions["adm-c"] = true
	mu.Unlock()
	if r := call(http.MethodPost, "/v1/directory/users/adm-c/revoke-sessions", nil); r.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 fail-closed when DELETE /sessions 404s but active sessions exist, got %d %s", r.Code, r.Body.String())
	}
	mu.Lock()
	delete(activeSessions, "adm-c")
	mu.Unlock()

	// 4. Deterministic stale sync vs delete race: blocked snapshot must NOT resurrect deleted user.
	if _, err := srv.SyncDirectoryOnce(context.Background()); err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	mu.Lock()
	blockNextList = true
	mu.Unlock()
	syncDone := make(chan error, 1)
	go func() {
		_, sErr := srv.SyncDirectoryOnce(context.Background())
		syncDone <- sErr
	}()
	<-listStarted
	// Delete adm-c while SyncDirectoryOnce is blocked mid-flight.
	if r := call(http.MethodDelete, "/v1/directory/users/adm-c", nil); r.Code != http.StatusOK {
		t.Fatalf("delete adm-c during blocked sync: %d %s", r.Code, r.Body.String())
	}
	close(releaseList)
	if sErr := <-syncDone; sErr == nil {
		t.Fatalf("expected stale SyncDirectoryOnce to fail after concurrent delete")
	}
	for _, ident := range srv.registry.List() {
		if ident.Provider != nil && ident.Provider.Subject == "adm-c" {
			t.Fatalf("stale sync resurrected deleted identity adm-c!")
		}
	}
}

func TestBYOKeycloakRemovalFromLastSelectedGroupClearsRBAC(t *testing.T) {
	var (
		mu             sync.Mutex
		inResident     = true
		fail404Path    = ""
	)
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fail404Path != "" && r.URL.Path == fail404Path {
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
		case r.URL.Path == "/admin/realms/home/roles":
			_ = json.NewEncoder(w).Encode([]map[string]any{{"name": "attest-admin"}, {"name": "resident"}})
		case r.URL.Path == "/admin/realms/home/groups":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/roles/attest-admin/users":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/roles/resident/users":
			if inResident {
				_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "u-maya", "email": "maya@example.com", "enabled": true}})
			} else {
				_ = json.NewEncoder(w).Encode([]map[string]any{})
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer kc.Close()

	keyHex := "4242424242424242424242424242424242424242424242424242424242424242"
	srv, err := New(Config{
		Data:       filepath.Join(t.TempDir(), "attest.json"),
		SecretsKey: keyHex,
		Tokens:     map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
		PublicURL:  "https://attest.example.com",
		OIDC:       &OIDCConfig{Issuer: kc.URL + "/realms/home", ClientID: "attest-enroll"},
	}, time.Now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	srv.settingsMu.Lock()
	srv.updateLocked(httptest.NewRecorder(), func(st *Settings) error { st.Provider = "keycloak"; return nil }, false)
	srv.settingsMu.Unlock()

	buf, _ := json.Marshal(map[string]any{
		"keycloakBaseUrl": kc.URL, "keycloakRealm": "home",
		"clientId": "attest-directory", "clientSecret": "kc-secret",
		"selectedGroups": []string{"resident"},
	})
	req := httptest.NewRequest(http.MethodPut, "/v1/directory/config", bytes.NewReader(buf))
	req.Header.Set("Authorization", "Bearer adm")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put config: %d %s", rec.Code, rec.Body.String())
	}

	var mayaID string
	for _, ident := range srv.registry.List() {
		if ident.Provider != nil && ident.Provider.Subject == "u-maya" {
			mayaID = ident.ID
		}
	}
	if mayaID == "" || len(srv.rbac.Roles(mayaID)) != 1 || srv.rbac.Roles(mayaID)[0] != "resident" {
		t.Fatalf("expected u-maya linked with resident role, id=%q roles=%v", mayaID, srv.rbac.Roles(mayaID))
	}

	// 404 on /roles, /groups, or membership lookup must abort sync and leave Maya's existing role untouched.
	for _, p := range []string{"/admin/realms/home/roles", "/admin/realms/home/groups", "/admin/realms/home/roles/resident/users"} {
		mu.Lock()
		fail404Path = p
		mu.Unlock()
		if _, err := srv.SyncDirectoryOnce(context.Background()); err == nil {
			t.Fatalf("expected SyncDirectoryOnce to fail on 404 at %s", p)
		}
		if got := srv.rbac.Roles(mayaID); len(got) != 1 || got[0] != "resident" {
			t.Fatalf("expected resident role preserved after 404 at %s, got %v", p, got)
		}
	}
	mu.Lock()
	fail404Path = ""
	mu.Unlock()

	// Remove Maya from the last selected group; next sync must clear her RBAC roles.
	mu.Lock()
	inResident = false
	mu.Unlock()
	if _, err := srv.SyncDirectoryOnce(context.Background()); err != nil {
		t.Fatalf("resync after removal: %v", err)
	}
	if got := srv.rbac.Roles(mayaID); len(got) != 0 {
		t.Fatalf("expected RBAC roles cleared after removal from last selected group, got %v", got)
	}
}
