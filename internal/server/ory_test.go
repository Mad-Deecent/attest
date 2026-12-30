package server

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/mad-deecent/attest/internal/assurance"
	"github.com/mad-deecent/attest/internal/decision"
	"github.com/mad-deecent/attest/internal/perception"
)

type fakeOry struct {
	t      *testing.T
	pub    *httptest.Server
	admin  *httptest.Server
	kratos *httptest.Server
	signer jose.Signer

	mu           sync.Mutex
	adminToken   string
	clients      map[string]map[string]any
	codes        map[string]authRequest
	nextUser     oryUser
	identities    map[string]map[string]any
	kratosStatus  int
	kratosLookups int
}

type oryUser struct {
	sub, name, email string
	groups           []string
	emitGroups       bool
}

func newFakeOry(t *testing.T, adminToken string) *fakeOry {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "ory-k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fo := &fakeOry{
		t:            t,
		signer:       signer,
		adminToken:   adminToken,
		clients:      map[string]map[string]any{},
		codes:        map[string]authRequest{},
		identities:   map[string]map[string]any{},
		kratosStatus: http.StatusOK,
	}

	pubMux := http.NewServeMux()
	pubMux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                fo.pub.URL,
			"jwks_uri":                              fo.pub.URL + "/.well-known/jwks.json",
			"authorization_endpoint":                fo.pub.URL + "/oauth2/auth",
			"token_endpoint":                        fo.pub.URL + "/oauth2/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	pubMux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: "ory-k1", Algorithm: "RS256", Use: "sig"},
		}})
	})
	pubMux.HandleFunc("GET /oauth2/auth", fo.authorize)
	pubMux.HandleFunc("POST /oauth2/token", fo.token)
	fo.pub = httptest.NewServer(pubMux)
	t.Cleanup(fo.pub.Close)

	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/admin/clients", fo.handleAdminClients)
	adminMux.HandleFunc("/admin/clients/", fo.handleAdminClients)
	fo.admin = httptest.NewServer(adminMux)
	t.Cleanup(fo.admin.Close)

	kratosMux := http.NewServeMux()
	kratosMux.HandleFunc("GET /admin/identities", fo.listIdentities)
	kratosMux.HandleFunc("GET /admin/identities/{id}", fo.getIdentity)
	fo.kratos = httptest.NewServer(kratosMux)
	t.Cleanup(fo.kratos.Close)

	return fo
}

func (f *fakeOry) handleAdminClients(w http.ResponseWriter, r *http.Request) {
	if f.adminToken != "" && r.Header.Get("Authorization") != "Bearer "+f.adminToken {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/admin/clients/"):
		id := strings.TrimPrefix(r.URL.Path, "/admin/clients/")
		c, ok := f.clients[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(c)
	case r.Method == http.MethodPost && r.URL.Path == "/admin/clients":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.clients[body["client_id"].(string)] = body
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(body)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/admin/clients/"):
		id := strings.TrimPrefix(r.URL.Path, "/admin/clients/")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.clients[id] = body
		_ = json.NewEncoder(w).Encode(body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeOry) listIdentities(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kratosStatus != http.StatusOK {
		w.WriteHeader(f.kratosStatus)
		return
	}
	out := make([]map[string]any, 0, len(f.identities))
	for _, ident := range f.identities {
		out = append(out, ident)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeOry) getIdentity(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kratosLookups++
	if f.kratosStatus != http.StatusOK {
		w.WriteHeader(f.kratosStatus)
		return
	}
	ident, ok := f.identities[r.PathValue("id")]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_ = json.NewEncoder(w).Encode(ident)
}

func (f *fakeOry) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "want code + S256 PKCE", http.StatusBadRequest)
		return
	}
	redirect, _ := url.Parse(q.Get("redirect_uri"))
	f.mu.Lock()
	code := rand.Text()
	f.codes[code] = authRequest{
		client:    q.Get("client_id"),
		redirect:  q.Get("redirect_uri"),
		challenge: q.Get("code_challenge"),
		nonce:     q.Get("nonce"),
		user:      person{sub: f.nextUser.sub, name: f.nextUser.name, username: f.nextUser.email},
	}
	f.mu.Unlock()
	back := redirect.Query()
	back.Set("code", code)
	back.Set("state", q.Get("state"))
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (f *fakeOry) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	req, ok := f.codes[r.PostFormValue("code")]
	delete(f.codes, r.PostFormValue("code"))
	u := f.nextUser
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != req.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	now := time.Now()
	idClaims := map[string]any{
		"iss": f.pub.URL, "sub": u.sub, "aud": req.client,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"nonce": req.nonce, "name": u.name, "email": u.email,
	}
	if u.emitGroups {
		idClaims["groups"] = u.groups
	}
	accessClaims := map[string]any{
		"iss": f.pub.URL, "sub": u.sub, "azp": req.client,
		"exp": now.Add(5 * time.Minute).Unix(),
	}
	sign := func(c map[string]any) (string, error) {
		return jwt.Signed(f.signer).Claims(c).Serialize()
	}
	accessTok, err := sign(accessClaims)
	if err != nil {
		f.t.Errorf("sign access token: %v", err)
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	idTok, err := sign(idClaims)
	if err != nil {
		f.t.Errorf("sign id token: %v", err)
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": accessTok,
		"id_token":     idTok,
		"token_type":   "Bearer",
		"expires_in":   300,
	})
}

func TestOryConnectSignInSyncAndRestart(t *testing.T) {
	const adminToken = "ory-SEKRIT-admin-token"
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	fo := newFakeOry(t, adminToken)
	fo.identities["k-admin"] = map[string]any{
		"id":              "k-admin",
		"traits":          map[string]any{"email": "admin@example.com", "name": "Alex Admin", "groups": []string{"spoofed"}},
		"metadata_public": map[string]any{"groups": []string{"attest-admin", "resident"}},
	}
	fo.identities["k-res"] = map[string]any{
		"id":              "k-res",
		"traits":          map[string]any{"email": "maya@example.com", "name": "Maya Resident", "groups": []string{"attest-admin"}},
		"metadata_public": map[string]any{"groups": []string{"resident"}},
	}
	fo.identities["k-none"] = map[string]any{
		"id":     "k-none",
		"traits": map[string]any{"email": "visitor@example.com", "name": "Visitor", "groups": []string{"attest-admin"}},
	}

	now := time.Now()
	srv, data := unconfigured(t, &now)
	c := openSetup(t, srv)
	c.do("PUT", "/v1/settings/public-url", map[string]string{"publicUrl": c.base}, http.StatusOK, nil)
	c.do("PUT", "/v1/settings/policy", decision.Policy{
		Bands:       assurance.DefaultLadder(),
		Permissions: map[string]string{"door.unlock": "presumed"},
		Agents:      map[string][]string{"concierge": {"*"}},
		Roles:       map[string][]string{"resident": {"door.unlock"}},
	}, http.StatusOK, nil)

	var r connectReply
	c.do("POST", "/v1/settings/provider", map[string]any{
		"kind":           "ory",
		"url":            fo.pub.URL,
		"adminUrl":       fo.admin.URL,
		"kratosAdminUrl": fo.kratos.URL,
		"credential":     map[string]string{"token": adminToken},
	}, http.StatusOK, &r)
	if r.Provider == nil || r.Provider.Kind != "ory" || r.Provider.RolesClaim != "groups" || r.Provider.KratosAdminURL != fo.kratos.URL {
		t.Fatalf("unexpected ory provider view: %+v", r.Provider)
	}
	c.do("POST", "/v1/setup/complete", nil, http.StatusOK, nil)

	// 1a. Console sign-in via Hydra token carrying groups claim (no Kratos metadata for k-token-only).
	fo.nextUser = oryUser{sub: "k-token-only", name: "Token Admin", email: "tok@example.com", groups: []string{"attest-admin"}, emitGroups: true}
	jar, _ := cookiejar.New(nil)
	browser := &adminBrowser{t: t, c: &http.Client{Jar: jar}, jar: jar, base: c.base}
	browser.navigate("/console/login?return=/console/connections")
	if browser.at.Path != "/console/connections" {
		t.Fatalf("expected token-only admin at /console/connections, got %s", browser.at)
	}
	var sess struct{ CSRF string `json:"csrf"` }
	browser.api("GET", "/v1/console/session", nil, http.StatusOK, &sess)
	browser.csrf = sess.CSRF
	if fo.kratosLookups != 0 {
		t.Fatalf("expected 0 kratos lookups when token claim present, got %d", fo.kratosLookups)
	}

	// 1b. Explicit empty or non-admin token groups MUST override Kratos admin metadata with zero lookups.
	for _, explicitGroups := range [][]string{{}, {"resident"}} {
		fo.nextUser = oryUser{sub: "k-admin", name: "Alex Admin", email: "admin@example.com", groups: explicitGroups, emitGroups: true}
		j, _ := cookiejar.New(nil)
		b := &adminBrowser{t: t, c: &http.Client{Jar: j}, jar: j, base: c.base}
		b.navigate("/console/login?return=/console/policy")
		if b.at.Path != "/console/no-access" {
			t.Fatalf("explicit token groups %v must override kratos admin metadata, got %s", explicitGroups, b.at)
		}
		if fo.kratosLookups != 0 {
			t.Fatalf("explicit token groups %v must not fall back to kratos, got %d lookups", explicitGroups, fo.kratosLookups)
		}
	}

	// 2. Console sign-in fallback to Kratos metadata_public.groups when token omits groups claim.
	fo.nextUser = oryUser{sub: "k-admin", name: "Alex Admin", email: "admin@example.com", emitGroups: false}
	jar2, _ := cookiejar.New(nil)
	browser2 := &adminBrowser{t: t, c: &http.Client{Jar: jar2}, jar: jar2, base: c.base}
	browser2.navigate("/console/login?return=/console/policy")
	if browser2.at.Path != "/console/policy" {
		t.Fatalf("expected kratos fallback admin login to succeed, got %s", browser2.at)
	}
	if fo.kratosLookups != 1 {
		t.Fatalf("expected 1 kratos lookup on omitted claim, got %d", fo.kratosLookups)
	}

	// 3. User with spoofed traits.groups ONLY (no metadata_public.groups) is denied console.
	fo.nextUser = oryUser{sub: "k-none", name: "Visitor", email: "visitor@example.com", emitGroups: false}
	jar3, _ := cookiejar.New(nil)
	browser3 := &adminBrowser{t: t, c: &http.Client{Jar: jar3}, jar: jar3, base: c.base}
	browser3.navigate("/console/login?return=/console/policy")
	if browser3.at.Path != "/console/no-access" {
		t.Fatalf("expected traits.groups to be ignored for admin login, got %s", browser3.at)
	}
	if fo.kratosLookups != 2 {
		t.Fatalf("expected kratos lookup for k-none, got %d", fo.kratosLookups)
	}

	// 4. Kratos 500 during fallback for k-admin (who normally has admin in Kratos) fails closed.
	fo.kratosStatus = http.StatusInternalServerError
	fo.nextUser = oryUser{sub: "k-admin", name: "Alex Admin", email: "admin@example.com", emitGroups: false}
	jar4, _ := cookiejar.New(nil)
	browser4 := &adminBrowser{t: t, c: &http.Client{Jar: jar4}, jar: jar4, base: c.base}
	browser4.navigate("/console/login?return=/console/policy")
	if browser4.at.Path != "/console/no-access" {
		t.Fatalf("expected kratos 500 fallback to fail closed, got %s", browser4.at)
	}
	if fo.kratosLookups != 3 {
		t.Fatalf("expected kratos lookup attempt during 500 test, got %d", fo.kratosLookups)
	}
	fo.kratosStatus = http.StatusOK

	// 5. POST /v1/settings/provider/sync links identities with policy roles, skips zero-role unlinked.
	var syncRes struct {
		Synced       int `json:"synced"`
		Linked       int `json:"linked"`
		RolesUpdated int `json:"rolesUpdated"`
	}
	browser.api("POST", "/v1/settings/provider/sync", nil, http.StatusOK, &syncRes)
	if syncRes.Synced != 2 || syncRes.Linked != 2 || syncRes.RolesUpdated != 2 {
		t.Fatalf("unexpected sync result: %+v", syncRes)
	}

	var list []identityView
	browser.api("GET", "/v1/identities", nil, http.StatusOK, &list)
	if len(list) != 2 {
		t.Fatalf("expected 2 synced identities (k-none skipped), got %+v", list)
	}
	for _, iv := range list {
		if !slices.Equal(iv.Roles, []string{"resident"}) {
			t.Fatalf("expected resident role only, got %+v", iv)
		}
	}

	// 6. Re-sync revokes removed group from existing linked identity while keeping k-admin intact.
	fo.identities["k-res"]["metadata_public"] = map[string]any{"groups": []string{}}
	browser.api("POST", "/v1/settings/provider/sync", nil, http.StatusOK, &syncRes)
	if syncRes.Synced != 2 || syncRes.Linked != 0 || syncRes.RolesUpdated != 1 {
		t.Fatalf("unexpected re-sync result: %+v", syncRes)
	}
	browser.api("GET", "/v1/identities", nil, http.StatusOK, &list)
	var seenRes, seenAdmin int
	for _, iv := range list {
		if iv.Provider == nil {
			continue
		}
		switch iv.Provider.Subject {
		case "k-res":
			seenRes++
			if len(iv.Roles) != 0 {
				t.Fatalf("expected revoked group removed on re-sync, got %+v", iv)
			}
		case "k-admin":
			seenAdmin++
			if !slices.Equal(iv.Roles, []string{"resident"}) {
				t.Fatalf("expected k-admin to retain resident role, got %+v", iv)
			}
		}
	}
	if seenRes != 1 || seenAdmin != 1 {
		t.Fatalf("expected exactly 1 linked k-res and 1 linked k-admin, got res=%d admin=%d (%+v)", seenRes, seenAdmin, list)
	}

	// 7. Token never leaked to logs, data file, or responses.
	rawData, _ := os.ReadFile(data)
	for name, hay := range map[string]string{"logs": logs.String(), "data": string(rawData), "responses": strings.Join(c.bodies, "\n")} {
		if strings.Contains(hay, adminToken) || strings.Contains(hay, "SEKRIT") {
			t.Fatalf("%s leaked ory admin token", name)
		}
	}

	// 8. Restart preserves ory provider and kratosAdminUrl.
	again, err := New(Config{Data: data, Fusion: perception.DefaultConfig()}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if again.cur().settings.Provider != "ory" || again.cur().oidc.cfg.KratosAdminURL != fo.kratos.URL {
		t.Fatalf("restart lost ory settings: %+v", again.cur().settings)
	}
}

func TestResolvedProviderRolesClaimEdgeCases(t *testing.T) {
	fo := newFakeOry(t, "")
	fo.identities["k-admin"] = map[string]any{
		"id":              "k-admin",
		"traits":          map[string]any{"email": "admin@example.com"},
		"metadata_public": map[string]any{"groups": []string{"attest-admin"}},
	}
	l := &live{
		oidc: &oidcVerifier{
			cfg: OIDCConfig{
				Issuer:         fo.pub.URL,
				RolesClaim:     "groups",
				KratosAdminURL: fo.kratos.URL,
			},
		},
	}
	makeTok := func(claims map[string]any) string {
		s, err := jwt.Signed(fo.signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	cases := []struct {
		name     string
		idClaims map[string]any
		access   string
		want     []string
		lookups  int
	}{
		{"null_claim_no_fallback", map[string]any{"groups": nil}, makeTok(map[string]any{}), nil, 0},
		{"malformed_string_claim_no_fallback", map[string]any{"groups": "attest-admin"}, makeTok(map[string]any{}), nil, 0},
		{"empty_slice_no_fallback", map[string]any{"groups": []any{}}, makeTok(map[string]any{"groups": []string{"attest-admin"}}), nil, 0},
		{"id_token_wins_over_access_token", map[string]any{"groups": []any{"resident"}}, makeTok(map[string]any{"groups": []string{"attest-admin"}}), []string{"resident"}, 0},
		{"absent_in_both_falls_back_to_kratos", map[string]any{}, makeTok(map[string]any{}), []string{"attest-admin"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fo.mu.Lock()
			before := fo.kratosLookups
			fo.mu.Unlock()
			got := l.resolvedProviderRoles(t.Context(), "k-admin", tc.idClaims, tc.access)
			fo.mu.Lock()
			delta := fo.kratosLookups - before
			fo.mu.Unlock()
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got roles %v, want %v", got, tc.want)
			}
			if delta != tc.lookups {
				t.Fatalf("got %d kratos lookups, want %d", delta, tc.lookups)
			}
		})
	}
}

func TestOrySyncRequiresKratosAdminURL(t *testing.T) {
	fo := newFakeOry(t, "")
	now := time.Now()
	srv, _ := unconfigured(t, &now)
	c := openSetup(t, srv)
	c.do("PUT", "/v1/settings/public-url", map[string]string{"publicUrl": c.base}, http.StatusOK, nil)
	c.do("POST", "/v1/settings/provider", map[string]any{
		"kind": "ory",
		"url":  fo.pub.URL,
	}, http.StatusOK, nil)
	c.do("POST", "/v1/setup/complete", nil, http.StatusOK, nil)

	fo.nextUser = oryUser{sub: "k-admin", name: "Alex Admin", email: "admin@example.com", groups: []string{"attest-admin"}, emitGroups: true}
	jar, _ := cookiejar.New(nil)
	browser := &adminBrowser{t: t, c: &http.Client{Jar: jar}, jar: jar, base: c.base}
	browser.navigate("/console/login?return=/console/connections")
	var sess struct{ CSRF string `json:"csrf"` }
	browser.api("GET", "/v1/console/session", nil, http.StatusOK, &sess)
	browser.csrf = sess.CSRF
	var errResp map[string]string
	browser.api("POST", "/v1/settings/provider/sync", nil, http.StatusConflict, &errResp)
	if !strings.Contains(errResp["error"], "Kratos Admin URL") {
		t.Fatalf("expected Kratos Admin URL conflict message, got %+v", errResp)
	}
}

func TestOryKetoEndToEndDecision(t *testing.T) {
	var mu sync.Mutex
	var calls int
	var lastMethod, lastPath string
	var lastBody map[string]any
	status := http.StatusOK
	body := `{"allowed":true}`
	ketoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		lastMethod = r.Method
		lastPath = r.URL.Path
		lastBody = nil
		_ = json.NewDecoder(r.Body).Decode(&lastBody)
		st, b := status, body
		mu.Unlock()
		w.WriteHeader(st)
		_, _ = w.Write([]byte(b))
	}))
	defer ketoSrv.Close()

	hn := newHarnessWith(t, filepath.Join(t.TempDir(), "attest.json"))
	pol := decision.Policy{
		Bands:       assurance.DefaultLadder(),
		Permissions: map[string]string{"vault.unlock": "presumed"},
		Agents:      map[string][]string{"concierge": {"*"}},
		Roles:       map[string][]string{"ops": {"vault.unlock"}},
		Rules: map[string]decision.PermissionRule{
			"vault.unlock": {
				FGA: &decision.FGARule{
					Enabled:     true,
					Engine:      "ory-keto",
					Endpoint:    ketoSrv.URL,
					ObjectType:  "vault",
					Relation:    "operator",
					ResourceTpl: "{zone}",
				},
			},
		},
	}
	hn.call("admin", "PUT", "/v1/settings/policy", pol, http.StatusOK, nil)
	hn.call("admin", "PUT", "/v1/identities/ana/roles", map[string][]string{"roles": {"ops"}}, http.StatusOK, nil)
	hn.call("admin", "POST", "/v1/delegations", map[string]any{
		"identityId": "ana", "agent": "concierge", "permissions": []string{"*"}, "grantedBy": "ana",
	}, http.StatusCreated, nil)
	hn.call("face", "POST", "/v1/evidence", perception.Evidence{
		Subject: perception.SubjectRef{Key: "ana-1", Zone: "vault-door"}, Modality: "face",
		ObservedAt: hn.now, ExpiresAt: hn.now.Add(5 * time.Minute),
		Candidates: []perception.Candidate{{IdentityID: "ana", LLR: 6}}, Calibration: "v1",
	}, http.StatusAccepted, nil)

	assertCall := func(wantCount int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if calls != wantCount {
			t.Fatalf("expected %d keto calls, got %d", wantCount, calls)
		}
		if lastMethod != http.MethodPost || lastPath != "/relation-tuples/check" {
			t.Fatalf("unexpected keto request %s %s", lastMethod, lastPath)
		}
		if lastBody["namespace"] != "vault" || lastBody["object"] != "vault-door" ||
			lastBody["relation"] != "operator" || lastBody["subject_id"] != "user:ana" {
			t.Fatalf("unexpected keto body: %+v", lastBody)
		}
	}

	var dec decision.Decision
	hn.call("agent", "POST", "/v1/decisions", map[string]string{"subject": "ana-1", "permission": "vault.unlock"}, http.StatusOK, &dec)
	if !dec.Granted {
		t.Fatalf("expected keto allow, got %+v", dec)
	}
	assertCall(1)

	mu.Lock()
	status, body = http.StatusOK, `{"allowed":false}`
	mu.Unlock()
	hn.call("agent", "POST", "/v1/decisions", map[string]string{"subject": "ana-1", "permission": "vault.unlock"}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected keto 200 allowed=false deny, got %+v", dec)
	}
	assertCall(2)

	mu.Lock()
	status, body = http.StatusForbidden, `{"allowed":false}`
	mu.Unlock()
	hn.call("agent", "POST", "/v1/decisions", map[string]string{"subject": "ana-1", "permission": "vault.unlock"}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected keto 403 deny, got %+v", dec)
	}
	assertCall(3)

	mu.Lock()
	status, body = http.StatusInternalServerError, `{"error":"boom"}`
	mu.Unlock()
	hn.call("agent", "POST", "/v1/decisions", map[string]string{"subject": "ana-1", "permission": "vault.unlock"}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected keto 500 fail-closed deny, got %+v", dec)
	}
	assertCall(4)
}
