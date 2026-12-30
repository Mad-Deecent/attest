package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/perception"
)

type fakeOryAuth struct {
	hydraAdmin   *httptest.Server
	kratosPub    *httptest.Server
	kratosAdmin  *httptest.Server
	mu           sync.Mutex
	loginSkip    bool
	loginSubject string
	whoamiActive bool
	whoamiCookie string
	actionOrigin string
	consentSkip  bool
	consentScope []string
	kratosErr    int
	redirectTo   string
	lastAccept   map[string]any
	lastScopes   []string
	lastReject   string
}

func newFakeOryAuth(t *testing.T) *fakeOryAuth {
	t.Helper()
	f := &fakeOryAuth{
		loginSubject: "k-user-1",
		consentScope: []string{"openid", "profile", "email"},
		redirectTo:   "https://hydra.example.com/oauth2/auth?done=1",
	}

	hMux := http.NewServeMux()
	hMux.HandleFunc("GET /admin/oauth2/auth/requests/login", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge": r.URL.Query().Get("login_challenge"),
			"skip":      f.loginSkip,
			"subject":   f.loginSubject,
			"client":    map[string]any{"client_id": "attest-enroll", "client_name": "attest"},
		})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/login/accept", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lastAccept = nil
		_ = json.NewDecoder(r.Body).Decode(&f.lastAccept)
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": f.redirectTo})
	})
	hMux.HandleFunc("GET /admin/oauth2/auth/requests/consent", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"challenge":                       r.URL.Query().Get("consent_challenge"),
			"skip":                            f.consentSkip,
			"subject":                         f.loginSubject,
			"requested_scope":                 f.consentScope,
			"requested_access_token_audience": []string{"attest"},
			"client":                          map[string]any{"client_id": "attest-enroll", "client_name": "attest"},
		})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/consent/accept", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var body struct {
			GrantScope []string       `json:"grant_scope"`
			Session    map[string]any `json:"session"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.lastScopes = body.GrantScope
		f.lastAccept = body.Session
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": f.redirectTo})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/consent/reject", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lastReject = "consent"
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": f.redirectTo})
	})
	hMux.HandleFunc("GET /admin/oauth2/auth/requests/logout", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"challenge": r.URL.Query().Get("logout_challenge"), "subject": f.loginSubject})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/logout/accept", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": f.redirectTo})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/logout/reject", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.lastReject = "logout"
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	f.hydraAdmin = httptest.NewServer(hMux)
	t.Cleanup(f.hydraAdmin.Close)

	kpMux := http.NewServeMux()
	kpMux.HandleFunc("GET /sessions/whoami", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.whoamiCookie = r.Header.Get("Cookie")
		if !f.whoamiActive {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":   true,
			"identity": map[string]any{"id": f.loginSubject},
		})
	})
	kpMux.HandleFunc("GET /self-service/login/flows", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		origin := f.actionOrigin
		f.mu.Unlock()
		if origin == "" {
			origin = f.kratosPub.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": r.URL.Query().Get("id"),
			"ui": map[string]any{
				"action": origin + "/self-service/login?flow=" + r.URL.Query().Get("id"),
				"method": "POST",
				"nodes": []map[string]any{
					{"type": "input", "attributes": map[string]any{"name": "csrf_token", "type": "hidden", "value": "k-csrf"}},
					{"type": "input", "attributes": map[string]any{"name": "identifier", "type": "text", "required": true}, "meta": map[string]any{"label": map[string]any{"text": "Email"}}},
					{"type": "input", "attributes": map[string]any{"name": "password", "type": "password", "required": true}, "meta": map[string]any{"label": map[string]any{"text": "Password"}}},
					{"type": "input", "attributes": map[string]any{"name": "method", "type": "submit", "value": "password"}, "meta": map[string]any{"label": map[string]any{"text": "Sign in"}}},
				},
			},
		})
	})
	f.kratosPub = httptest.NewServer(kpMux)
	t.Cleanup(f.kratosPub.Close)

	kaMux := http.NewServeMux()
	kaMux.HandleFunc("GET /admin/identities/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		st := f.kratosErr
		f.mu.Unlock()
		if st != 0 {
			w.WriteHeader(st)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": r.PathValue("id"),
			"traits": map[string]any{
				"email":  "maya@example.com",
				"name":   map[string]any{"first": "Maya", "last": "Lin"},
				"groups": []string{"spoofed-admin"},
			},
			"metadata_public": map[string]any{"groups": []string{"attest-admin", "resident"}},
		})
	})
	f.kratosAdmin = httptest.NewServer(kaMux)
	t.Cleanup(f.kratosAdmin.Close)
	return f
}

func newOryAuthServer(t *testing.T, f *fakeOryAuth) (*Server, *http.Client, string) {
	t.Helper()
	srv, err := New(Config{
		PublicURL: "http://127.0.0.1:8420",
		OIDC: &OIDCConfig{
			Issuer:          "https://hydra.example.com",
			ClientID:        "attest-enroll",
			RolesClaim:      "groups",
			HydraAdminURL:   f.hydraAdmin.URL,
			KratosAdminURL:  f.kratosAdmin.URL,
			KratosPublicURL: f.kratosPub.URL,
		},
		Fusion: perception.DefaultConfig(),
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	// Point canonical publicUrl at the test server host so cookies and redirects stay local.
	u, _ := url.Parse(ts.URL)
	st := srv.cur().settings
	st.PublicURL = ts.URL
	l, err := srv.build(st)
	if err != nil {
		t.Fatal(err)
	}
	l.public = u
	srv.live.Store(l)
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return srv, noRedir, ts.URL
}

func TestOryAuthUnconfiguredReturns404(t *testing.T) {
	srv, err := New(Config{Fusion: perception.DefaultConfig()}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/auth/login", "/auth/consent", "/auth/logout"} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s unconfigured: got %d, want 404", p, rec.Code)
		}
	}
}

func TestOryAuthLoginFlowAndCookieIsolation(t *testing.T) {
	f := newFakeOryAuth(t)
	_, client, base := newOryAuthServer(t, f)

	// 1. Unauthenticated login_challenge redirects to Kratos browser login with return_to.
	resp, err := client.Get(base + "/auth/login?login_challenge=lc-1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, f.kratosPub.URL+"/self-service/login/browser?return_to=") {
		t.Fatalf("expected redirect to Kratos browser login, got %d %q", resp.StatusCode, loc)
	}

	// 2. Active Kratos session forwards ONLY ory_*/csrf_token* cookies (never attest_*).
	f.mu.Lock()
	f.whoamiActive = true
	f.mu.Unlock()
	req, _ := http.NewRequest(http.MethodGet, base+"/auth/login?login_challenge=lc-2", nil)
	req.AddCookie(&http.Cookie{Name: "ory_kratos_session", Value: "ksess"})
	req.AddCookie(&http.Cookie{Name: "csrf_token_abc", Value: "kcsrf"})
	req.AddCookie(&http.Cookie{Name: "attest_console", Value: "SECRET-CONSOLE"})
	req.AddCookie(&http.Cookie{Name: "attest_session", Value: "SECRET-SESSION"})
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != f.redirectTo {
		t.Fatalf("expected accept redirect, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	f.mu.Lock()
	gotCookie := f.whoamiCookie
	f.mu.Unlock()
	if strings.Contains(gotCookie, "SECRET-") || !strings.Contains(gotCookie, "ory_kratos_session=ksess") || !strings.Contains(gotCookie, "csrf_token_abc=kcsrf") {
		t.Fatalf("cookie isolation violated: forwarded %q", gotCookie)
	}

	// 3. login?flow=... renders dark-first form posting directly to Kratos with strict form-action CSP.
	resp, err = client.Get(base + "/auth/login?flow=flow-1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if resp.StatusCode != http.StatusOK || !strings.Contains(csp, "form-action 'self' "+f.kratosPub.URL) ||
		!strings.Contains(string(body), f.kratosPub.URL+"/self-service/login?flow=flow-1") {
		t.Fatalf("login flow render mismatch: status=%d csp=%q body=%s", resp.StatusCode, csp, body)
	}

	// 4. Foreign ui.action origin fails closed (502).
	f.mu.Lock()
	f.actionOrigin = "https://attacker.example.com"
	f.mu.Unlock()
	resp, err = client.Get(base + "/auth/login?flow=flow-2")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on foreign ui.action origin, got %d", resp.StatusCode)
	}
	f.mu.Lock()
	f.actionOrigin = ""
	f.loginSkip = true
	f.mu.Unlock()

	// 5. Skipped login accepts immediately.
	resp, err = client.Get(base + "/auth/login?login_challenge=lc-skip")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != f.redirectTo {
		t.Fatalf("expected skipped login redirect, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 6. Invalid redirect_to from Hydra is rejected (502).
	f.mu.Lock()
	f.redirectTo = "/relative-not-allowed"
	f.mu.Unlock()
	resp, err = client.Get(base + "/auth/login?login_challenge=lc-bad")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on invalid hydra redirect_to, got %d", resp.StatusCode)
	}
}

func TestOryAuthConsentAndLogoutCSRFAndClaims(t *testing.T) {
	f := newFakeOryAuth(t)
	_, client, base := newOryAuthServer(t, f)

	// 1. GET /auth/consent renders screen and sets CSRF cookie.
	resp, err := client.Get(base + "/auth/consent?consent_challenge=cc-1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "maya@example.com") {
		t.Fatalf("consent render failed: %d %s", resp.StatusCode, body)
	}
	var csrfCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == authCSRFCookie {
			csrfCookie = c
		}
	}
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatal("missing attest_auth_csrf cookie")
	}

	// 2. POST without CSRF fails 403.
	req, _ := http.NewRequest(http.MethodPost, base+"/auth/consent", strings.NewReader(url.Values{"challenge": {"cc-1"}, "action": {"accept"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", resp.StatusCode)
	}

	// 2b. POST with CSRF token minted for cc-1 but targeting cc-other fails 403.
	rawCSRF, _, _ := strings.Cut(csrfCookie.Value, ".")
	wrongCh := url.Values{"csrf": {rawCSRF}, "challenge": {"cc-other"}, "action": {"accept"}}
	req, _ = http.NewRequest(http.MethodPost, base+"/auth/consent", strings.NewReader(wrongCh.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(csrfCookie)
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched challenge binding, got %d", resp.StatusCode)
	}

	// 3. Valid POST intersects scopes (ignores injected "admin") and emits metadata_public.groups only.
	form := url.Values{
		"csrf":        {rawCSRF},
		"challenge":   {"cc-1"},
		"action":      {"accept"},
		"grant_scope": {"profile", "injected-scope"},
	}
	req, _ = http.NewRequest(http.MethodPost, base+"/auth/consent", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(csrfCookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != f.redirectTo {
		t.Fatalf("consent accept failed: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	f.mu.Lock()
	scopes := slices.Clone(f.lastScopes)
	idTok := f.lastAccept["id_token"].(map[string]any)
	f.mu.Unlock()
	if !slices.Equal(scopes, []string{"openid", "profile"}) {
		t.Fatalf("expected intersected scopes [openid profile], got %v", scopes)
	}
	gotGroups := idTok["groups"].([]any)
	if len(gotGroups) != 2 || gotGroups[0] != "attest-admin" || gotGroups[1] != "resident" {
		t.Fatalf("expected metadata_public.groups only, got %v", gotGroups)
	}

	// 4. Kratos 500 during consent fails closed (502).
	f.mu.Lock()
	f.kratosErr = http.StatusInternalServerError
	f.mu.Unlock()
	resp, _ = client.Get(base + "/auth/consent?consent_challenge=cc-2")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on kratos 500 during consent, got %d", resp.StatusCode)
	}
	f.mu.Lock()
	f.kratosErr = 0
	f.mu.Unlock()

	// 5. Logout GET + POST reject.
	resp, err = client.Get(base + "/auth/logout?logout_challenge=lo-1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var loCSRF *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == authCSRFCookie {
			loCSRF = c
		}
	}
	loRawCSRF, _, _ := strings.Cut(loCSRF.Value, ".")
	loForm := url.Values{"csrf": {loRawCSRF}, "challenge": {"lo-1"}, "action": {"reject"}}
	req, _ = http.NewRequest(http.MethodPost, base+"/auth/logout", strings.NewReader(loForm.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(loCSRF)
	resp, _ = client.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || f.lastReject != "logout" {
		t.Fatalf("expected logout reject 303, got %d reject=%q", resp.StatusCode, f.lastReject)
	}
}
