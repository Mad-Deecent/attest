package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestOryGuidedOIDCMode(t *testing.T) {
	var seen []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	res, err := Ory{Client: Client}.Connect(t.Context(), Request{
		Kind:      "ory",
		URL:       srv.URL,
		PublicURL: "https://attest.example.com",
		Roles:     []string{"attest-admin", "attest-producer", "attest-agent"},
	})
	if err != nil {
		t.Fatalf("guided connect failed: %v", err)
	}
	if res.Issuer != srv.URL || res.ClientID != "attest-enroll" || res.RolesClaim != "groups" || res.KratosAdminURL != "" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(res.Changes) != 0 {
		t.Fatalf("guided mode should make no provisioning changes, got %+v", res.Changes)
	}
	if !slices.Equal(seen, []string{"GET /.well-known/openid-configuration"}) {
		t.Fatalf("unexpected requests: %v", seen)
	}
}

func TestOryHydraAdminProvisioningAndTokenScoping(t *testing.T) {
	const adminToken = "ory-admin-SEKRIT-token"
	var mu sync.Mutex
	clients := map[string]map[string]any{}
	var discAuth, kratosAuth, adminAuth string
	var failPut bool

	var pubSrv *httptest.Server
	pubSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		discAuth = r.Header.Get("Authorization")
		mu.Unlock()
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": pubSrv.URL})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer pubSrv.Close()

	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		adminAuth = r.Header.Get("Authorization")
		if adminAuth != "Bearer "+adminToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token","error_description":"bad token"}`))
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/admin/clients/"):
			id := strings.TrimPrefix(r.URL.Path, "/admin/clients/")
			c, ok := clients[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(c)
		case r.Method == http.MethodPost && r.URL.Path == "/admin/clients":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			clients[body["client_id"].(string)] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/admin/clients/"):
			if failPut {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"server_error","error_hint":"db unavailable"}`))
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/admin/clients/")
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			clients[id] = body
			_ = json.NewEncoder(w).Encode(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer adminSrv.Close()

	kratosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		kratosAuth = r.Header.Get("Authorization")
		mu.Unlock()
		if r.URL.Path == "/admin/identities" {
			_, _ = w.Write([]byte(`[]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer kratosSrv.Close()

	req := Request{
		Kind:           "ory",
		URL:            pubSrv.URL,
		AdminURL:       adminSrv.URL,
		KratosAdminURL: kratosSrv.URL,
		Credential:     Credential{Token: adminToken},
		PublicURL:      "https://attest.example.com",
		Roles:          []string{"attest-admin", "attest-producer", "attest-agent"},
	}

	// 1. First connect creates the public client and verifies Kratos Admin.
	res, err := Ory{Client: Client}.Connect(t.Context(), req)
	if err != nil {
		t.Fatalf("first connect failed: %v", err)
	}
	if res.KratosAdminURL != kratosSrv.URL || res.RolesClaim != "groups" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(res.Changes) != 2 || res.Changes[0].Object != "client" || res.Changes[0].Action != "created" ||
		res.Changes[1].Object != "directory" || res.Changes[1].Action != "found" {
		t.Fatalf("expected only client + directory changes when Kratos Admin is wired, got %+v", res.Changes)
	}
	if skip, _ := clients["attest-enroll"]["skip_consent"].(bool); !skip {
		t.Fatalf("expected newly created client to set skip_consent=true, got %+v", clients["attest-enroll"])
	}
	// When Hydra Admin is used WITHOUT Kratos Admin, warn that the admin role must be granted manually.
	reqNoKratos := req
	reqNoKratos.KratosAdminURL = ""
	resNoKratos, err := Ory{Client: Client}.Connect(t.Context(), reqNoKratos)
	if err != nil {
		t.Fatalf("connect without kratos failed: %v", err)
	}
	if len(resNoKratos.Changes) != 2 || resNoKratos.Changes[1].Object != "role grant" || resNoKratos.Changes[1].Action != "skipped" {
		t.Fatalf("expected manual role grant warning without Kratos Admin, got %+v", resNoKratos.Changes)
	}
	if discAuth != "" {
		t.Fatalf("admin token leaked to discovery endpoint: %q", discAuth)
	}
	if kratosAuth != "" {
		t.Fatalf("hydra admin token leaked to kratos endpoint: %q", kratosAuth)
	}
	if adminAuth != "Bearer "+adminToken {
		t.Fatalf("hydra admin did not receive bearer token: %q", adminAuth)
	}

	// 2. Second connect is idempotent.
	res2, err := Ory{Client: Client}.Connect(t.Context(), req)
	if err != nil {
		t.Fatalf("second connect failed: %v", err)
	}
	if res2.Changes[0].Action != "found" {
		t.Fatalf("expected second connect action=found, got %+v", res2.Changes[0])
	}

	// 3. Existing public client is updated additively, preserving existing fields.
	clients["mine"] = map[string]any{
		"client_id":                  "mine",
		"token_endpoint_auth_method": "none",
		"redirect_uris":              []any{"https://other.example.com/cb"},
		"allowed_cors_origins":       []any{"https://other.example.com"},
		"grant_types":                []any{},
		"response_types":             []any{},
		"scope":                      "email",
		"custom_keep":                "yes",
	}
	reqMine := req
	reqMine.ClientID = "mine"
	res3, err := Ory{Client: Client}.Connect(t.Context(), reqMine)
	if err != nil {
		t.Fatalf("additive update failed: %v", err)
	}
	if res3.Changes[0].Action != "updated" {
		t.Fatalf("expected updated, got %+v", res3.Changes[0])
	}
	got := clients["mine"]
	if got["custom_keep"] != "yes" {
		t.Fatalf("additive update dropped existing field: %+v", got)
	}
	if !strings.Contains(got["scope"].(string), "openid") || !strings.Contains(got["scope"].(string), "profile") || !strings.Contains(got["scope"].(string), "email") {
		t.Fatalf("unexpected scopes: %v", got["scope"])
	}
	if skip, _ := got["skip_consent"].(bool); skip {
		t.Fatalf("must NOT elevate existing client with foreign redirect/unowned metadata to skip_consent=true: %+v", got)
	}

	// Owned client with exact attest redirect, origin, and standard scopes IS upgraded to skip_consent=true.
	clients["owned"] = map[string]any{
		"client_id":                  "owned",
		"token_endpoint_auth_method": "none",
		"redirect_uris":              []any{"https://attest.example.com/enroll/callback"},
		"allowed_cors_origins":       []any{"https://attest.example.com"},
		"grant_types":                []any{"authorization_code"},
		"response_types":             []any{"code"},
		"scope":                      "openid profile email",
		"skip_consent":               false,
		"metadata":                   map[string]any{"managed_by": "attest"},
	}
	reqOwned := req
	reqOwned.ClientID = "owned"
	resOwned, err := Ory{Client: Client}.Connect(t.Context(), reqOwned)
	if err != nil {
		t.Fatalf("owned client upgrade failed: %v", err)
	}
	if resOwned.Changes[0].Action != "updated" {
		t.Fatalf("expected owned client to be updated with skip_consent, got %+v", resOwned.Changes[0])
	}
	if skip, _ := clients["owned"]["skip_consent"].(bool); !skip {
		t.Fatalf("expected owned client skip_consent=true, got %+v", clients["owned"])
	}

	// 4. Existing confidential client is rejected.
	clients["secretive"] = map[string]any{
		"client_id":                  "secretive",
		"token_endpoint_auth_method": "client_secret_basic",
	}
	reqSec := req
	reqSec.ClientID = "secretive"
	if _, err := (Ory{Client: Client}).Connect(t.Context(), reqSec); !errors.Is(err, ErrInput) {
		t.Fatalf("expected ErrInput for confidential client, got %v", err)
	}

	// 5. Bad bearer token never leaks in error text.
	reqBadTok := req
	reqBadTok.Credential = Credential{Token: "wrong-SEKRIT-value"}
	if _, err := (Ory{Client: Client}).Connect(t.Context(), reqBadTok); err == nil || strings.Contains(err.Error(), "SEKRIT") {
		t.Fatalf("expected sanitized auth error, got %v", err)
	}

	// 6. Prerequisite check runs before Hydra provisioning: unreachable Kratos leaves zero Hydra changes.
	kratosSrv.Close()
	resPartial, err := Ory{Client: Client}.Connect(t.Context(), req)
	if err == nil {
		t.Fatal("expected error when kratos is unreachable")
	}
	if len(resPartial.Changes) != 0 {
		t.Fatalf("expected zero hydra changes when kratos prerequisite check fails, got %+v", resPartial.Changes)
	}

	// 7. PUT failure returns error hint without leaking token.
	failPut = true
	reqMine.KratosAdminURL = ""
	clients["mine"]["redirect_uris"] = []any{"https://other.example.com/cb"}
	if _, err := (Ory{Client: Client}).Connect(t.Context(), reqMine); err == nil || !strings.Contains(err.Error(), "db unavailable") || strings.Contains(err.Error(), "SEKRIT") {
		t.Fatalf("expected db unavailable error without secret, got %v", err)
	}
}

func TestOryAdminWrite404IsNotSuccess(t *testing.T) {
	var pub *httptest.Server
	pub = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": pub.URL})
	}))
	defer pub.Close()

	// Case A: GET 404 -> POST 404 must fail (must not report "created").
	post404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer post404.Close()
	if res, err := (Ory{Client: Client}).Connect(t.Context(), Request{
		URL: pub.URL, AdminURL: post404.URL, PublicURL: "https://attest.example.com",
	}); err == nil || len(res.Changes) != 0 {
		t.Fatalf("expected POST 404 to fail with no created change, got res=%+v err=%v", res, err)
	}

	// Case B: GET 200 (needs update) -> PUT 404 must fail (must not report "updated").
	put404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id":                  "attest-enroll",
				"token_endpoint_auth_method": "none",
				"redirect_uris":              []string{},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer put404.Close()
	if res, err := (Ory{Client: Client}).Connect(t.Context(), Request{
		URL: pub.URL, AdminURL: put404.URL, PublicURL: "https://attest.example.com",
	}); err == nil || len(res.Changes) != 0 {
		t.Fatalf("expected PUT 404 to fail with no updated change, got res=%+v err=%v", res, err)
	}
}

func TestOryRejectsUnsupportedCredentialsAndRedirects(t *testing.T) {
	cases := []struct {
		name string
		req  Request
	}{
		{"password", Request{URL: "https://hydra.example.com", PublicURL: "https://attest.example.com", Credential: Credential{Username: "u", Password: "p"}}},
		{"client_credentials", Request{URL: "https://hydra.example.com", PublicURL: "https://attest.example.com", Credential: Credential{ClientID: "c", ClientSecret: "s"}}},
		{"token_without_admin_url", Request{URL: "https://hydra.example.com", PublicURL: "https://attest.example.com", Credential: Credential{Token: "tok"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := (Ory{Client: Client}).Connect(t.Context(), tc.req); !errors.Is(err, ErrInput) {
				t.Fatalf("expected ErrInput, got %v", err)
			}
		})
	}

	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("redirect target must never be contacted")
		w.WriteHeader(http.StatusOK)
	}))
	defer elsewhere.Close()

	var pub *httptest.Server
	pub = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": pub.URL})
	}))
	defer pub.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	_, err := Ory{Client: Client}.Connect(t.Context(), Request{
		URL: pub.URL, AdminURL: redir.URL, Credential: Credential{Token: "SEKRIT"},
		PublicURL: "https://attest.example.com",
	})
	if err == nil || !strings.Contains(err.Error(), "redirect (307)") || strings.Contains(err.Error(), "SEKRIT") {
		t.Fatalf("expected safe redirect error, got %v", err)
	}
}

func TestKratosAdminGroupsAndPagination(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("cross-origin Link header must never be followed")
	}))
	defer other.Close()

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin/identities/id-1" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "id-1",
				"traits": map[string]any{
					"email":  "maya@example.com",
					"name":   map[string]any{"first": "Maya", "last": "Lin"},
					"groups": []string{"attest-admin", "spoofed"},
				},
				"metadata_public": map[string]any{
					"groups": []any{"resident", " resident ", 123, "operator"},
				},
			})
			return
		}
		if r.URL.Path == "/admin/identities/missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path == "/admin/identities" {
			page := r.URL.Query().Get("page")
			if page == "2" {
				// Cross-origin next link must stop pagination cleanly.
				w.Header().Set("Link", fmt.Sprintf(`<%s/admin/identities?page=3>; rel="next"`, other.URL))
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"id": "id-1", "traits": map[string]any{"email": "dup@example.com"}},
					{"id": "id-2", "traits": map[string]any{"name": "Sam"}, "metadata_public": map[string]any{"groups": []string{"attest-admin"}}},
				})
				return
			}
			w.Header().Set("Link", `</admin/identities?page=2>; rel="next"`)
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "id-1", "traits": map[string]any{"email": "maya@example.com", "groups": []string{"spoofed"}}, "metadata_public": map[string]any{"groups": []string{"resident"}}},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	ka := KratosAdmin{BaseURL: srv.URL, Client: Client}
	if err := ka.Verify(t.Context()); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	id1, err := ka.GetIdentity(t.Context(), "id-1")
	if err != nil {
		t.Fatalf("get identity failed: %v", err)
	}
	if id1.DisplayName != "Maya Lin" || id1.Email != "maya@example.com" {
		t.Fatalf("unexpected identity display/email: %+v", id1)
	}
	// traits.groups MUST be ignored; metadata_public.groups trimmed, deduped, sorted.
	if !slices.Equal(id1.Groups, []string{"operator", "resident"}) {
		t.Fatalf("unexpected groups (must read metadata_public.groups only): %v", id1.Groups)
	}
	if _, err := ka.GetIdentity(t.Context(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	all, err := ka.ListIdentities(t.Context(), 10)
	if err != nil {
		t.Fatalf("list identities failed: %v", err)
	}
	if len(all) != 2 || all[0].ID != "id-1" || all[1].ID != "id-2" || !slices.Equal(all[1].Groups, []string{"attest-admin"}) {
		t.Fatalf("unexpected paginated list: %+v", all)
	}
	// Exhausting maxPages with a rel="next" link remaining must return an error.
	if _, err := ka.ListIdentities(t.Context(), 1); err == nil || !strings.Contains(err.Error(), "exceeded 1 pages") {
		t.Fatalf("expected truncation error when maxPages=1 on 2-page directory, got %v", err)
	}
}

func TestKratosGetIdentityRejectsIDMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              "other-admin-id",
			"traits":          map[string]any{"email": "admin@example.com"},
			"metadata_public": map[string]any{"groups": []string{"attest-admin"}},
		})
	}))
	defer srv.Close()

	ka := KratosAdmin{BaseURL: srv.URL, Client: Client}
	got, err := ka.GetIdentity(t.Context(), "requested-user-id")
	if err == nil || !strings.Contains(err.Error(), "mismatch") || len(got.Groups) != 0 {
		t.Fatalf("expected mismatch error with no groups leaked, got ident=%+v err=%v", got, err)
	}
}

func TestKratosRejectsNullArrays(t *testing.T) {
	mode := "null"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "null":
			_, _ = w.Write([]byte(`null`))
		case "page2-null":
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`null`))
				return
			}
			w.Header().Set("Link", `</admin/identities?page=2>; rel="next"`)
			_, _ = w.Write([]byte(`[{"id":"id-1","traits":{"email":"a@example.com"}}]`))
		}
	}))
	defer srv.Close()

	ka := KratosAdmin{BaseURL: srv.URL, Client: Client}
	if err := ka.Verify(t.Context()); err == nil {
		t.Fatal("expected Verify to reject JSON null")
	}
	if got, err := ka.ListIdentities(t.Context(), 5); err == nil || len(got) != 0 {
		t.Fatalf("expected first-page null to error with no results, got %+v err=%v", got, err)
	}
	mode = "page2-null"
	if got, err := ka.ListIdentities(t.Context(), 5); err == nil || len(got) != 0 {
		t.Fatalf("expected second-page null to error with no partial results, got %+v err=%v", got, err)
	}
}

func TestOryConnectKratosPublicURLAndAuthClients(t *testing.T) {
	var pub *httptest.Server
	pub = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": pub.URL})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer pub.Close()

	var kpSrv *httptest.Server
	var kpMu sync.Mutex
	actionOverride := ""
	flowIDOverride := ""
	readyBody := `{"status":"ok"}`
	readyCT := "application/json"
	kpSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kpMu.Lock()
		rCT, rBody, aOvr, fOvr := readyCT, readyBody, actionOverride, flowIDOverride
		kpMu.Unlock()
		switch r.URL.Path {
		case "/health/ready":
			w.Header().Set("Content-Type", rCT)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(rBody))
		case "/sessions/whoami":
			if r.Header.Get("Cookie") == "ory_kratos_session=valid" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"active": true,
					"identity": map[string]any{
						"id":              "k-1",
						"traits":          map[string]any{"email": "a@example.com"},
						"metadata_public": map[string]any{"groups": []string{"resident"}},
					},
				})
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/self-service/login/flows":
			target := kpSrv.URL + "/self-service/login?flow=f1"
			if aOvr != "" {
				target = aOvr
			}
			fid := "f1"
			if fOvr != "" {
				fid = fOvr
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": fid,
				"ui": map[string]any{
					"action": target,
					"method": "POST",
					"nodes":  []map[string]any{{"type": "input", "attributes": map[string]any{"name": "csrf_token", "type": "hidden", "value": "c1"}}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer kpSrv.Close()

	// Reject kratosPublicUrl without adminUrl.
	if _, err := (Ory{Client: Client}).Connect(t.Context(), Request{
		Kind:            "ory",
		URL:             pub.URL,
		KratosPublicURL: kpSrv.URL,
		PublicURL:       "https://attest.example.com",
	}); !errors.Is(err, ErrInput) {
		t.Fatalf("expected ErrInput when kratosPublicUrl set without adminUrl, got %v", err)
	}

	var hydraWrites int
	hydraAdmin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/admin/clients/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hydraWrites++
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "attest-enroll"})
	}))
	defer hydraAdmin.Close()

	res, err := (Ory{Client: Client}).Connect(t.Context(), Request{
		Kind:            "ory",
		URL:             pub.URL,
		AdminURL:        hydraAdmin.URL,
		KratosPublicURL: kpSrv.URL,
		PublicURL:       "https://attest.example.com",
	})
	if err != nil {
		t.Fatalf("connect with kratosPublicUrl failed: %v", err)
	}
	if res.KratosPublicURL != kpSrv.URL || res.HydraAdminURL != hydraAdmin.URL || len(res.Changes) != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Negative control: unrelated HTML 200 on /health/ready fails Verify and produces zero Hydra writes.
	hydraWrites = 0
	kpMu.Lock()
	readyCT, readyBody = "text/html", "<html>ok</html>"
	kpMu.Unlock()
	if _, err := (Ory{Client: Client}).Connect(t.Context(), Request{
		Kind:            "ory",
		URL:             pub.URL,
		AdminURL:        hydraAdmin.URL,
		KratosPublicURL: kpSrv.URL,
		PublicURL:       "https://attest.example.com",
	}); err == nil || hydraWrites != 0 {
		t.Fatalf("expected HTML /health/ready rejected with 0 hydra mutations, got writes=%d err=%v", hydraWrites, err)
	}
	kpMu.Lock()
	readyCT, readyBody = "application/json", `{"status":"ok"}`
	kpMu.Unlock()

	kp := KratosPublicClient{BaseURL: kpSrv.URL, Client: Client}
	sess, active, err := kp.WhoAmI(t.Context(), "ory_kratos_session=valid")
	if err != nil || !active || sess.Identity.ID != "k-1" || !slices.Equal(sess.Identity.Groups, []string{"resident"}) {
		t.Fatalf("unexpected whoami: sess=%+v active=%v err=%v", sess, active, err)
	}
	if _, active, err := kp.WhoAmI(t.Context(), ""); err != nil || active {
		t.Fatalf("expected 401 -> active=false, err=nil; got active=%v err=%v", active, err)
	}
	flow, err := kp.GetLoginFlow(t.Context(), "f1", "")
	if err != nil || flow.Method != http.MethodPost || len(flow.Nodes) != 1 {
		t.Fatalf("unexpected login flow: %+v err=%v", flow, err)
	}
	for _, bad := range []struct {
		name   string
		action string
		flowID string
	}{
		{"foreign_origin", "https://evil.example.com/self-service/login?flow=f1", ""},
		{"userinfo", strings.Replace(kpSrv.URL, "http://", "http://user:pass@", 1) + "/self-service/login?flow=f1", ""},
		{"fragment", kpSrv.URL + "/self-service/login?flow=f1#frag", ""},
		{"wrong_path", kpSrv.URL + "/admin/other", ""},
		{"mismatched_flow_id", kpSrv.URL + "/self-service/login?flow=f2", "f2"},
	} {
		kpMu.Lock()
		actionOverride, flowIDOverride = bad.action, bad.flowID
		kpMu.Unlock()
		if _, err := kp.GetLoginFlow(t.Context(), "f1", ""); err == nil {
			t.Fatalf("%s: expected GetLoginFlow to reject", bad.name)
		}
	}

	// HydraFlowClient rejects invalid schemes, foreign hosts, HTTPS->HTTP downgrades, and unexpected ports.
	var redirMu sync.Mutex
	var redirTarget string
	badRedir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirMu.Lock()
		rt := redirTarget
		redirMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": rt})
	}))
	defer badRedir.Close()
	hf := HydraFlowClient{BaseURL: badRedir.URL, PublicURL: "https://hydra.example.com", Client: Client}
	for _, target := range []string{
		"javascript:alert(1)",
		"https://evil.example.com/oauth2/auth",
		"http://hydra.example.com/oauth2/auth",
		"https://hydra.example.com:8443/oauth2/auth",
		"https://user@hydra.example.com/oauth2/auth",
	} {
		redirMu.Lock()
		redirTarget = target
		redirMu.Unlock()
		if _, err := hf.AcceptLoginRequest(t.Context(), "c1", "u1", false, 0); err == nil {
			t.Fatalf("expected invalid redirect_to %q rejected", target)
		}
	}
	redirMu.Lock()
	redirTarget = "https://hydra.example.com:443/oauth2/auth?done=1"
	redirMu.Unlock()
	if _, err := hf.AcceptLoginRequest(t.Context(), "c1", "u1", false, 0); err != nil {
		t.Fatalf("expected default port 443 normalized redirect accepted, got %v", err)
	}
}

func TestKratosAdminCreateIdentity(t *testing.T) {
	var gotBody map[string]any
	var status = http.StatusCreated
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/admin/identities" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		st := status
		mu.Unlock()
		if st == http.StatusTemporaryRedirect {
			http.Redirect(w, r, "https://evil.example.com", http.StatusTemporaryRedirect)
			return
		}
		if st != http.StatusCreated && st != http.StatusOK {
			w.WriteHeader(st)
			_, _ = w.Write([]byte(`{"error":{"message":"duplicate"}}`))
			return
		}
		var in map[string]any
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("decode body: %v", err)
		}
		mu.Lock()
		gotBody = in
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":              "id-new",
			"traits":          in["traits"],
			"metadata_public": in["metadata_public"],
		})
	}))
	defer srv.Close()

	ka := KratosAdmin{BaseURL: srv.URL, Client: Client}

	// Input validation rejects bad emails and short passwords before hitting network.
	if _, err := ka.CreateIdentity(t.Context(), KratosCreateIdentity{Email: "not-an-email", Password: "longenoughpassword"}); !errors.Is(err, ErrInput) {
		t.Fatalf("expected ErrInput for invalid email, got %v", err)
	}
	if _, err := ka.CreateIdentity(t.Context(), KratosCreateIdentity{Email: "a@b.com", Password: "short"}); !errors.Is(err, ErrInput) {
		t.Fatalf("expected ErrInput for short password, got %v", err)
	}

	// Happy path writes groups exclusively to metadata_public.groups.
	created, err := ka.CreateIdentity(t.Context(), KratosCreateIdentity{
		Email: "  admin@example.com  ", Password: "a-very-strong-password",
		FirstName: "Ada", LastName: "Lovelace",
		Groups: []string{"attest-admin", "attest-admin", "operator"},
	})
	if err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	if created.ID != "id-new" || created.Email != "admin@example.com" || created.DisplayName != "Ada Lovelace" {
		t.Fatalf("unexpected identity: %+v", created)
	}
	if strings.Join(created.Groups, ",") != "attest-admin,operator" {
		t.Fatalf("unexpected groups: %v", created.Groups)
	}
	mu.Lock()
	traits, _ := gotBody["traits"].(map[string]any)
	meta, _ := gotBody["metadata_public"].(map[string]any)
	mu.Unlock()
	if _, spoofed := traits["groups"]; spoofed {
		t.Fatalf("groups must never be written to traits: %+v", traits)
	}
	if meta["groups"] == nil {
		t.Fatalf("expected metadata_public.groups, got %+v", meta)
	}

	// 409 maps to ErrConflict; 400 maps to ErrInput; 307 redirect is rejected.
	mu.Lock()
	status = http.StatusConflict
	mu.Unlock()
	if _, err := ka.CreateIdentity(t.Context(), KratosCreateIdentity{Email: "admin@example.com", Password: "a-very-strong-password"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict on 409, got %v", err)
	}
	mu.Lock()
	status = http.StatusBadRequest
	mu.Unlock()
	if _, err := ka.CreateIdentity(t.Context(), KratosCreateIdentity{Email: "admin@example.com", Password: "a-very-strong-password"}); !errors.Is(err, ErrInput) {
		t.Fatalf("expected ErrInput on 400, got %v", err)
	}
	mu.Lock()
	status = http.StatusTemporaryRedirect
	mu.Unlock()
	if _, err := ka.CreateIdentity(t.Context(), KratosCreateIdentity{Email: "admin@example.com", Password: "a-very-strong-password"}); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect error on 307, got %v", err)
	}
}
