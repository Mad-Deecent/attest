package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestKratosDirectoryCRUDAndCredentialsPreservation(t *testing.T) {
	var (
		mu       sync.Mutex
		putBody  map[string]any
		lastDel  string
		revoked  string
		items    = map[string]map[string]any{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/admin/identities":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			id := "k-new-1"
			rec := map[string]any{
				"id":              id,
				"schema_id":       body["schema_id"],
				"state":           "active",
				"traits":          body["traits"],
				"metadata_public": map[string]any{"groups": []any{"resident"}, "keep_me": "yes"},
				"metadata_admin":  map[string]any{"note": "internal"},
			}
			items[id] = rec
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rec)

		case r.Method == http.MethodGet && r.URL.Path == "/admin/identities":
			var out []map[string]any
			for _, rec := range items {
				out = append(out, rec)
			}
			if out == nil {
				out = []map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(out)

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
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			putBody = body
			body["id"] = id
			items[id] = body
			_ = json.NewEncoder(w).Encode(body)

		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/sessions"):
			revoked = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/admin/identities/"), "/sessions")
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/admin/identities/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/identities/")
			if _, ok := items[id]; !ok {
				http.NotFound(w, r)
				return
			}
			lastDel = id
			delete(items, id)
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	kd := KratosDirectory{
		Admin:       KratosAdmin{BaseURL: srv.URL, Client: srv.Client()},
		Source:      "bundled-ory",
		SystemRoles: []string{"attest-admin"},
		Now:         func() time.Time { return time.Date(2026, 12, 30, 7, 0, 0, 0, time.UTC) },
	}
	ctx := context.Background()

	// Create
	u, err := kd.CreateUser(ctx, CreateDirectoryUser{
		Email: "maya@example.com", Password: "super-secret-password-1",
		FirstName: "Maya", LastName: "Lin", Groups: []string{"resident"},
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.ID != "k-new-1" || u.DisplayName != "Maya Lin" {
		t.Fatalf("unexpected created user: %+v", u)
	}

	// Update profile + disable: MUST omit "credentials" and preserve metadata_public/admin.
	dis := true
	updated, err := kd.UpdateUser(ctx, u.ID, UpdateDirectoryUser{
		Email: "maya.lin@example.com", FirstName: "Maya", LastName: "Chen", Disabled: &dis,
	})
	if err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	if _, hasCred := putBody["credentials"]; hasCred {
		t.Fatalf("UpdateUser MUST omit credentials so password is preserved, got %+v", putBody)
	}
	if !updated.Disabled || updated.Email != "maya.lin@example.com" || updated.DisplayName != "Maya Chen" {
		t.Fatalf("unexpected updated user: %+v", updated)
	}
	if mp, _ := putBody["metadata_public"].(map[string]any); mp["keep_me"] != "yes" {
		t.Fatalf("UpdateUser dropped metadata_public key: %+v", putBody["metadata_public"])
	}
	if ma, _ := putBody["metadata_admin"].(map[string]any); ma["note"] != "internal" {
		t.Fatalf("UpdateUser dropped metadata_admin key: %+v", putBody["metadata_admin"])
	}

	// Set groups: MUST omit "credentials" and preserve unrelated metadata_public keys.
	updated, err = kd.SetUserGroups(ctx, u.ID, []string{"ops-engineer", "resident", "resident"})
	if err != nil {
		t.Fatalf("SetUserGroups: %v", err)
	}
	if _, hasCred := putBody["credentials"]; hasCred {
		t.Fatalf("SetUserGroups MUST omit credentials, got %+v", putBody)
	}
	if !slices.Equal(updated.Groups, []string{"ops-engineer", "resident"}) {
		t.Fatalf("unexpected groups: %+v", updated.Groups)
	}
	if mp, _ := putBody["metadata_public"].(map[string]any); mp["keep_me"] != "yes" {
		t.Fatalf("SetUserGroups dropped metadata_public key: %+v", putBody["metadata_public"])
	}

	// ResetPassword: rejects short password without leaking secret, accepts valid password with credentials.
	if err := kd.ResetPassword(ctx, u.ID, "short-pw"); !errors.Is(err, ErrInput) || strings.Contains(err.Error(), "short-pw") {
		t.Fatalf("expected sanitized ErrInput on short password, got %v", err)
	}
	if err := kd.ResetPassword(ctx, u.ID, "brand-new-secure-password-2"); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, hasCred := putBody["credentials"]; !hasCred {
		t.Fatalf("ResetPassword must include credentials")
	}

	// Snapshot classifies system role + hydrated groups with counts.
	snap, err := kd.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap.Users) != 1 || len(snap.Groups) != 3 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Revoke + Delete
	if err := kd.RevokeSessions(ctx, u.ID); err != nil || revoked != u.ID {
		t.Fatalf("RevokeSessions: err=%v revoked=%q", err, revoked)
	}
	if err := kd.DeleteUser(ctx, u.ID); err != nil || lastDel != u.ID {
		t.Fatalf("DeleteUser: err=%v lastDel=%q", err, lastDel)
	}
	if err := kd.DeleteUser(ctx, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second delete, got %v", err)
	}
}

func TestKeycloakDirectoryProbeAndSnapshot(t *testing.T) {
	var (
		mu        sync.Mutex
		loggedOut bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/realms/home/protocol/openid-connect/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "tok-123",
				"refresh_token": "ref-123",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/realms/home/protocol/openid-connect/logout":
			loggedOut = true
			w.WriteHeader(http.StatusNoContent)
		case r.Header.Get("Authorization") != "Bearer tok-123":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case r.URL.Path == "/admin/realms/home/roles":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"name": "attest-admin", "description": "Console admin"},
				{"name": "default-roles-home"},
				{"name": "offline_access"},
				{"name": "uma_authorization"},
				{"name": "ops-engineer", "description": "Operations"},
			})
		case r.URL.Path == "/admin/realms/home/groups":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id": "g-home", "name": "household", "path": "/household",
					"subGroups": []map[string]any{
						{"id": "g-kids", "name": "kids", "path": "/household/kids"},
					},
				},
			})
		case r.URL.Path == "/admin/realms/home/users/count":
			_, _ = w.Write([]byte("3"))
		case r.URL.Path == "/admin/realms/home/roles/attest-admin/users":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "u-1", "username": "alex", "email": "alex@example.com", "firstName": "Alex", "lastName": "Admin", "enabled": true},
			})
		case r.URL.Path == "/admin/realms/home/roles/ops-engineer/users":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "u-2", "username": "devon", "email": "devon@example.com", "firstName": "Devon", "lastName": "Ops", "enabled": true},
			})
		case r.URL.Path == "/admin/realms/home/groups/g-kids/members":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "u-3", "username": "sam", "email": "sam@example.com", "firstName": "Sam", "lastName": "Kid", "enabled": false},
			})
		case r.URL.Path == "/admin/realms/home/users":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "u-1", "email": "alex@example.com", "firstName": "Alex", "lastName": "Admin", "enabled": true},
				{"id": "u-2", "email": "devon@example.com", "firstName": "Devon", "lastName": "Ops", "enabled": true},
				{"id": "u-3", "email": "sam@example.com", "firstName": "Sam", "lastName": "Kid", "enabled": false},
			})
		case r.URL.Path == "/admin/realms/home/groups/g-home/members":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	kd := KeycloakDirectory{
		BaseURL:        srv.URL,
		Realm:          "home",
		ClientID:       "attest-directory",
		ClientSecret:   "super-secret",
		SystemRoles:    []string{"attest-admin"},
		SelectedGroups: []string{"kids"},
		Client:         srv.Client(),
		Now:            func() time.Time { return time.Date(2026, 12, 30, 7, 5, 0, 0, time.UTC) },
	}
	// Ensure KeycloakDirectory is strictly read-only.
	var _ DirectoryReader = kd
	if _, ok := any(kd).(DirectoryWriter); ok {
		t.Fatalf("KeycloakDirectory must NEVER implement DirectoryWriter")
	}

	probe, err := kd.ProbeGroups(context.Background())
	if err != nil {
		t.Fatalf("ProbeGroups: %v", err)
	}
	if probe.UserCount != 3 {
		t.Fatalf("expected userCount=3, got %d", probe.UserCount)
	}
	var names []string
	for _, g := range probe.Groups {
		names = append(names, g.Name)
	}
	if !slices.Equal(names, []string{"attest-admin", "ops-engineer", "household", "kids"}) {
		t.Fatalf("unexpected filtered catalog: %v", names)
	}
	if !loggedOut {
		t.Fatalf("expected ProbeGroups to log out refresh token")
	}

	snap, err := kd.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot (selected): %v", err)
	}
	if len(snap.Users) != 2 {
		t.Fatalf("expected 2 users across attest-admin + selected kids, got %+v", snap.Users)
	}
	var samFound bool
	for _, u := range snap.Users {
		if u.ID == "u-3" {
			samFound = true
			if !u.Disabled || !slices.Equal(u.Groups, []string{"kids"}) {
				t.Fatalf("unexpected sam user: %+v", u)
			}
		}
	}
	if !samFound {
		t.Fatalf("expected u-3 in snapshot")
	}
}

func TestKeycloakDirectoryRejectsIncompleteTargetsAndPages(t *testing.T) {
	// 1. 101 targets with SyncAllGroups=true must fail closed.
	srv101 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
		case r.URL.Path == "/admin/realms/home/roles":
			var roles []map[string]any
			if r.URL.Query().Get("first") == "0" {
				for i := 0; i < 100; i++ {
					roles = append(roles, map[string]any{"name": "role-" + strings.Repeat("0", 3-len(string(rune('0'+i%10)))) + "x" + string(rune('a'+i/26)) + string(rune('a'+i%26))})
				}
			} else {
				roles = append(roles, map[string]any{"name": "role-extra-101"})
			}
			_ = json.NewEncoder(w).Encode(roles)
		case r.URL.Path == "/admin/realms/home/groups":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/users":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv101.Close()

	kd101 := KeycloakDirectory{
		BaseURL: srv101.URL, Realm: "home", ClientID: "c", ClientSecret: "s",
		SyncAllGroups: true, Client: srv101.Client(),
	}
	if _, err := kd101.Snapshot(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeds limit of 100") {
		t.Fatalf("expected incomplete target limit error for 101 targets, got %v", err)
	}

	// 2. 2,001 users (20 full pages + 1 user on page 21) must fail closed.
	srv2001 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
		case r.URL.Path == "/admin/realms/home/roles":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/groups":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/users":
			first := r.URL.Query().Get("first")
			if first == "2000" {
				_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "u-2001", "email": "u2001@example.com"}})
				return
			}
			var batch []map[string]any
			for i := 0; i < 100; i++ {
				batch = append(batch, map[string]any{"id": first + "-" + string(rune('a'+i/26)) + string(rune('a'+i%26)), "email": "u@example.com"})
			}
			_ = json.NewEncoder(w).Encode(batch)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv2001.Close()

	kd2001 := KeycloakDirectory{
		BaseURL: srv2001.URL, Realm: "home", ClientID: "c", ClientSecret: "s",
		SyncAllGroups: true, Client: srv2001.Client(),
	}
	if _, err := kd2001.Snapshot(context.Background()); err == nil || !strings.Contains(err.Error(), "exceeded 20 pages") {
		t.Fatalf("expected incomplete pagination error for 2001 users, got %v", err)
	}

	// 3. Explicit 2,000-user success control (20 full pages + empty page 21).
	srv2000 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/token"):
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
		case r.URL.Path == "/admin/realms/home/roles":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/groups":
			_ = json.NewEncoder(w).Encode([]map[string]any{})
		case r.URL.Path == "/admin/realms/home/users":
			first := r.URL.Query().Get("first")
			if first == "2000" {
				_ = json.NewEncoder(w).Encode([]map[string]any{})
				return
			}
			var batch []map[string]any
			for i := 0; i < 100; i++ {
				batch = append(batch, map[string]any{"id": first + "-" + string(rune('a'+i/26)) + string(rune('a'+i%26)), "email": "u@example.com"})
			}
			_ = json.NewEncoder(w).Encode(batch)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv2000.Close()

	kd2000 := KeycloakDirectory{
		BaseURL: srv2000.URL, Realm: "home", ClientID: "c", ClientSecret: "s",
		SyncAllGroups: true, Client: srv2000.Client(),
	}
	snap2000, err := kd2000.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("expected 2000 users to succeed, got %v", err)
	}
	if len(snap2000.Users) != 2000 {
		t.Fatalf("expected 2000 users, got %d", len(snap2000.Users))
	}
}

func TestKeycloakDirectoryList404AndNullFailClosed(t *testing.T) {
	endpoints := []struct {
		name           string
		failPath       string
		syncAll        bool
		selectedGroups []string
		isGroupMember  bool
		returnNull     bool
	}{
		{name: "roles 404 page 1", failPath: "/admin/realms/home/roles", selectedGroups: []string{"resident"}},
		{name: "roles null body", failPath: "/admin/realms/home/roles", selectedGroups: []string{"resident"}, returnNull: true},
		{name: "groups 404 page 1", failPath: "/admin/realms/home/groups", selectedGroups: []string{"resident"}},
		{name: "users 404 page 1", failPath: "/admin/realms/home/users", syncAll: true},
		{name: "role users 404 page 1", failPath: "/admin/realms/home/roles/resident/users", selectedGroups: []string{"resident"}},
		{name: "group members 404 page 1", failPath: "/admin/realms/home/groups/g-kids/members", selectedGroups: []string{"kids"}, isGroupMember: true},
	}

	makeBatch := func(prefix string) []map[string]any {
		out := make([]map[string]any, 100)
		for i := 0; i < 100; i++ {
			id := prefix + "-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
			out[i] = map[string]any{"id": id, "name": id, "path": "/" + id}
		}
		return out
	}

	for _, ep := range endpoints {
		for _, secondPage := range []bool{false, true} {
			if ep.returnNull && secondPage {
				continue
			}
			label := ep.name
			if secondPage {
				label += " (page 2)"
			}
			t.Run(label, func(t *testing.T) {
				hitFailPath := false
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/token") {
						_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok"})
						return
					}
					if r.URL.Path == ep.failPath {
						if secondPage && r.URL.Query().Get("first") == "0" {
							_ = json.NewEncoder(w).Encode(makeBatch("p1"))
							return
						}
						hitFailPath = true
						if ep.returnNull {
							_, _ = w.Write([]byte("null"))
							return
						}
						http.NotFound(w, r)
						return
					}
					switch r.URL.Path {
					case "/admin/realms/home/roles":
						_ = json.NewEncoder(w).Encode([]map[string]any{{"name": "resident"}})
					case "/admin/realms/home/groups":
						if ep.isGroupMember {
							_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "g-kids", "name": "kids", "path": "/kids"}})
						} else {
							_ = json.NewEncoder(w).Encode([]map[string]any{})
						}
					case "/admin/realms/home/roles/resident/users":
						_ = json.NewEncoder(w).Encode([]map[string]any{})
					case "/admin/realms/home/users":
						_ = json.NewEncoder(w).Encode([]map[string]any{})
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				kd := KeycloakDirectory{
					BaseURL: srv.URL, Realm: "home", ClientID: "c", ClientSecret: "s",
					SyncAllGroups: ep.syncAll, SelectedGroups: ep.selectedGroups, Client: srv.Client(),
				}
				_, err := kd.Snapshot(context.Background())
				if !hitFailPath {
					t.Fatalf("expected Snapshot to hit failing endpoint %s on %s", ep.failPath, label)
				}
				if err == nil {
					t.Fatalf("expected Snapshot to fail closed on %s", label)
				}
				want := "404"
				if ep.returnNull {
					want = "null"
				}
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("expected error containing %q on %s, got %v", want, label, err)
				}
			})
		}
	}
}
