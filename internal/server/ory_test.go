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
	identities   map[string]map[string]any
	kratosStatus int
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
	sign := func(c map[string]any) string {
		s, err := jwt.Signed(f.signer).Claims(c).Serialize()
		if err != nil {
			f.t.Fatal(err)
		}
		return s
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": sign(accessClaims),
		"id_token":     sign(idClaims),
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

	// 1. Console sign-in via Hydra token carrying groups claim.
	fo.nextUser = oryUser{sub: "k-admin", name: "Alex Admin", email: "admin@example.com", groups: []string{"attest-admin"}, emitGroups: true}
	jar, _ := cookiejar.New(nil)
	browser := &adminBrowser{t: t, c: &http.Client{Jar: jar}, jar: jar, base: c.base}
	browser.navigate("/console/login?return=/console/connections")
	if browser.at.Path != "/console/connections" {
		t.Fatalf("expected admin at /console/connections, got %s", browser.at)
	}
	var sess struct{ CSRF string `json:"csrf"` }
	browser.api("GET", "/v1/console/session", nil, http.StatusOK, &sess)
	browser.csrf = sess.CSRF

	// 2. Console sign-in fallback to Kratos metadata_public.groups when token omits groups.
	fo.nextUser = oryUser{sub: "k-admin", name: "Alex Admin", email: "admin@example.com", emitGroups: false}
	jar2, _ := cookiejar.New(nil)
	browser2 := &adminBrowser{t: t, c: &http.Client{Jar: jar2}, jar: jar2, base: c.base}
	browser2.navigate("/console/login?return=/console/policy")
	if browser2.at.Path != "/console/policy" {
		t.Fatalf("expected kratos fallback admin login to succeed, got %s", browser2.at)
	}

	// 3. User with spoofed traits.groups ONLY (no metadata_public.groups) is denied console.
	fo.nextUser = oryUser{sub: "k-res", name: "Maya Resident", email: "maya@example.com", emitGroups: false}
	jar3, _ := cookiejar.New(nil)
	browser3 := &adminBrowser{t: t, c: &http.Client{Jar: jar3}, jar: jar3, base: c.base}
	browser3.navigate("/console/login?return=/console/policy")
	if browser3.at.Path != "/console/no-access" {
		t.Fatalf("expected traits.groups to be ignored for admin login, got %s", browser3.at)
	}

	// 4. Kratos 500 during fallback fails closed.
	fo.kratosStatus = http.StatusInternalServerError
	jar4, _ := cookiejar.New(nil)
	browser4 := &adminBrowser{t: t, c: &http.Client{Jar: jar4}, jar: jar4, base: c.base}
	browser4.navigate("/console/login?return=/console/policy")
	if browser4.at.Path != "/console/no-access" {
		t.Fatalf("expected kratos 500 fallback to fail closed, got %s", browser4.at)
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

	// 6. Re-sync revokes removed group from existing linked identity.
	fo.identities["k-res"]["metadata_public"] = map[string]any{"groups": []string{}}
	browser.api("POST", "/v1/settings/provider/sync", nil, http.StatusOK, &syncRes)
	if syncRes.Synced != 2 || syncRes.Linked != 0 || syncRes.RolesUpdated != 1 {
		t.Fatalf("unexpected re-sync result: %+v", syncRes)
	}
	browser.api("GET", "/v1/identities", nil, http.StatusOK, &list)
	for _, iv := range list {
		if iv.Provider != nil && iv.Provider.Subject == "k-res" && len(iv.Roles) != 0 {
			t.Fatalf("expected revoked group removed on re-sync, got %+v", iv)
		}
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

func TestOrySyncRequiresKratosAdminURL(t *testing.T) {
	hn := newHarnessWith(t, filepath.Join(t.TempDir(), "attest.json"))
	hn.call("admin", "POST", "/v1/settings/provider/sync", nil, http.StatusConflict, nil)
}

func TestOryKetoEndToEndDecision(t *testing.T) {
	status := http.StatusOK
	body := `{"allowed":true}`
	ketoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/relation-tuples/check" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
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

	var dec decision.Decision
	hn.call("agent", "POST", "/v1/decisions", map[string]string{"subject": "ana-1", "permission": "vault.unlock"}, http.StatusOK, &dec)
	if !dec.Granted {
		t.Fatalf("expected keto allow, got %+v", dec)
	}

	status, body = http.StatusForbidden, `{"allowed":false}`
	hn.call("agent", "POST", "/v1/decisions", map[string]string{"subject": "ana-1", "permission": "vault.unlock"}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected keto 403 deny, got %+v", dec)
	}

	status, body = http.StatusInternalServerError, `{"error":"boom"}`
	hn.call("agent", "POST", "/v1/decisions", map[string]string{"subject": "ana-1", "permission": "vault.unlock"}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected keto 500 fail-closed deny, got %+v", dec)
	}
}
