package server

import (
	"encoding/json"
	"fmt"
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
	hydraAdmin     *httptest.Server
	kratosPub      *httptest.Server
	kratosAdmin    *httptest.Server
	mu             sync.Mutex
	loginSkip      bool
	loginSubject   string
	whoamiActive   bool
	whoamiCalls    int
	whoamiCookie   string
	actionOrigin      string
	consentSkip       bool
	consentScope      []string
	consentClientID   string
	consentRequestURL string
	consentAudiences  []string
	consentRedirects  []string
	consentMetadata   map[string]any
	kratosErr         int
	redirectTo     string
	hydraMutations int
	deleteCalls    int
	deleteStatus   int
	deletedSessID  string
	lastAccept     map[string]any
	lastScopes     []string
	lastReject     string
}

func newFakeOryAuth(t *testing.T) *fakeOryAuth {
	t.Helper()
	f := &fakeOryAuth{
		loginSubject:      "k-user-1",
		consentScope:      []string{"openid", "profile", "email"},
		consentClientID:   "third-party-app",
		consentRequestURL: "https://hydra.example.com/oauth2/auth?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback",
		consentAudiences:  []string{"attest"},
		consentRedirects:  []string{"https://app.example.com/callback"},
		redirectTo:        "https://hydra.example.com/oauth2/auth?done=1",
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
		f.hydraMutations++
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
			"request_url":                     f.consentRequestURL,
			"requested_scope":                 f.consentScope,
			"requested_access_token_audience": f.consentAudiences,
			"client": map[string]any{
				"client_id":     f.consentClientID,
				"client_name":   "attest",
				"redirect_uris": f.consentRedirects,
				"metadata":      f.consentMetadata,
			},
		})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/consent/accept", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hydraMutations++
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
		f.hydraMutations++
		f.lastReject = "consent"
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": f.redirectTo})
	})
	hMux.HandleFunc("GET /admin/oauth2/auth/requests/logout", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"challenge": r.URL.Query().Get("logout_challenge"), "subject": f.loginSubject})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/logout/accept", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hydraMutations++
		_ = json.NewEncoder(w).Encode(map[string]string{"redirect_to": f.redirectTo})
	})
	hMux.HandleFunc("PUT /admin/oauth2/auth/requests/logout/reject", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hydraMutations++
		f.lastReject = "logout"
		w.WriteHeader(http.StatusNoContent)
	})
	f.hydraAdmin = httptest.NewServer(hMux)
	t.Cleanup(f.hydraAdmin.Close)

	kpMux := http.NewServeMux()
	kpMux.HandleFunc("GET /sessions/whoami", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.whoamiCalls++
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
					{"type": "input", "attributes": map[string]any{"name": "csrf_token", "type": "hidden", "value": "k-csrf", "disabled": true}},
					{"type": "input", "attributes": map[string]any{"name": "identifier", "type": "text", "required": true}, "meta": map[string]any{"label": map[string]any{"text": "Email"}}},
					{"type": "input", "attributes": map[string]any{"name": "password", "type": "password", "required": true}, "meta": map[string]any{"label": map[string]any{"text": "Password"}}},
					{"type": "input", "attributes": map[string]any{"name": "totp_code", "type": "text", "required": false}, "meta": map[string]any{"label": map[string]any{"text": "Authenticator code"}}},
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
	kaMux.HandleFunc("DELETE /admin/identities/{id}/sessions", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.deleteCalls++
		st := f.deleteStatus
		if st == 0 {
			f.deletedSessID = r.PathValue("id")
			st = http.StatusNoContent
		}
		f.mu.Unlock()
		w.WriteHeader(st)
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

func mustCSRFCookie(t *testing.T, resp *http.Response, challenge string) (*http.Cookie, string) {
	t.Helper()
	wantName := authCSRFCookieName(challenge)
	for _, c := range resp.Cookies() {
		if c.Name == wantName && c.Value != "" {
			raw, _, ok := strings.Cut(c.Value, ".")
			if !ok || raw == "" {
				t.Fatalf("malformed csrf cookie value %q", c.Value)
			}
			return c, raw
		}
	}
	t.Fatalf("missing csrf cookie %q", wantName)
	return nil, ""
}

func postAuthForm(t *testing.T, client *http.Client, target string, form url.Values, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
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

	// 1. Unauthenticated login_challenge redirects to Kratos browser login with canonical return_to.
	resp, err := client.Get(base + "/auth/login?login_challenge=lc-1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	parsed, err := url.Parse(loc)
	if err != nil || resp.StatusCode != http.StatusFound || parsed.Path != "/self-service/login/browser" {
		t.Fatalf("expected redirect to Kratos browser login, got %d %q (err=%v)", resp.StatusCode, loc, err)
	}
	wantReturn := base + "/auth/login?login_challenge=lc-1"
	if got := parsed.Query().Get("return_to"); got != wantReturn {
		t.Fatalf("return_to = %q, want %q", got, wantReturn)
	}

	// 2. Active Kratos session forwards ONLY ory_*/csrf_token* cookies (never attest_*).
	f.mu.Lock()
	f.whoamiActive = true
	f.mu.Unlock()
	req, err := http.NewRequest(http.MethodGet, base+"/auth/login?login_challenge=lc-2", nil)
	if err != nil {
		t.Fatal(err)
	}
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

	// 3. login?flow=... renders dark-first form posting directly to Kratos with strict CSP & disabled/autocomplete fidelity.
	resp, err = client.Get(base + "/auth/login?flow=flow-1")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	htmlBody := string(body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(csp, "form-action 'self' "+f.kratosPub.URL+" https://hydra.example.com") ||
		!strings.Contains(htmlBody, f.kratosPub.URL+"/self-service/login?flow=flow-1") ||
		!strings.Contains(htmlBody, `name="csrf_token" value="k-csrf" disabled`) ||
		!strings.Contains(htmlBody, `name="totp_code" value="" autocomplete="one-time-code"`) {
		t.Fatalf("login flow render mismatch: status=%d csp=%q body=%s", resp.StatusCode, csp, htmlBody)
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

	// 5. Skipped login accepts immediately without calling Kratos WhoAmI.
	f.mu.Lock()
	f.actionOrigin = ""
	f.whoamiActive = false
	f.whoamiCalls = 0
	f.loginSkip = true
	f.lastAccept = nil
	f.mu.Unlock()
	resp, err = client.Get(base + "/auth/login?login_challenge=lc-skip")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f.mu.Lock()
	calls, subj := f.whoamiCalls, f.lastAccept["subject"]
	f.mu.Unlock()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != f.redirectTo || calls != 0 || subj != "k-user-1" {
		t.Fatalf("skipped login mismatch: status=%d whoamiCalls=%d subject=%v", resp.StatusCode, calls, subj)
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
	srv, client, base := newOryAuthServer(t, f)

	// 1. Open two concurrent consent tabs (cc-1 and cc-2) and confirm independent CSRF cookies.
	resp1, err := client.Get(base + "/auth/consent?consent_challenge=cc-1")
	if err != nil {
		t.Fatal(err)
	}
	body1, err := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if err != nil || resp1.StatusCode != http.StatusOK || !strings.Contains(string(body1), "maya@example.com") {
		t.Fatalf("consent render failed: %d err=%v %s", resp1.StatusCode, err, body1)
	}
	if csp := resp1.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://hydra.example.com https://app.example.com") {
		t.Fatalf("consent CSP missing hydra/redirect origins: %q", csp)
	}
	cookie1, rawCSRF1 := mustCSRFCookie(t, resp1, "cc-1")

	resp2, err := client.Get(base + "/auth/consent?consent_challenge=cc-2")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second consent render failed: %d", resp2.StatusCode)
	}
	cookie2, rawCSRF2 := mustCSRFCookie(t, resp2, "cc-2")

	// 2. CSRF negative matrix (absent, cookie-only, form-only, mismatched, cross-challenge) -> 403 and 0 mutations.
	for _, tc := range []struct {
		name    string
		form    url.Values
		cookies []*http.Cookie
	}{
		{"absent", url.Values{"challenge": {"cc-1"}, "action": {"accept"}}, nil},
		{"cookie_only", url.Values{"challenge": {"cc-1"}, "action": {"accept"}}, []*http.Cookie{cookie1}},
		{"form_only", url.Values{"csrf": {rawCSRF1}, "challenge": {"cc-1"}, "action": {"accept"}}, nil},
		{"mismatched", url.Values{"csrf": {"wrong"}, "challenge": {"cc-1"}, "action": {"accept"}}, []*http.Cookie{cookie1}},
		{"cross_challenge", url.Values{"csrf": {rawCSRF1}, "challenge": {"cc-2"}, "action": {"accept"}}, []*http.Cookie{cookie1, cookie2}},
	} {
		resp := postAuthForm(t, client, base+"/auth/consent", tc.form, tc.cookies...)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("consent CSRF %s: got %d, want 403", tc.name, resp.StatusCode)
		}
	}
	f.mu.Lock()
	muts := f.hydraMutations
	f.mu.Unlock()
	if muts != 0 {
		t.Fatalf("expected 0 hydra mutations on CSRF failures, got %d", muts)
	}

	// 3. Submit tab 1 with partial consent (openid+profile, email omitted, injected scope ignored).
	resp := postAuthForm(t, client, base+"/auth/consent", url.Values{
		"csrf":        {rawCSRF1},
		"challenge":   {"cc-1"},
		"action":      {"accept"},
		"grant_scope": {"profile", "injected-scope"},
	}, cookie1, cookie2)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != f.redirectTo {
		t.Fatalf("consent accept failed: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	f.mu.Lock()
	scopes := slices.Clone(f.lastScopes)
	idTok, okID := f.lastAccept["id_token"].(map[string]any)
	f.mu.Unlock()
	if !okID || !slices.Equal(scopes, []string{"openid", "profile"}) {
		t.Fatalf("expected intersected scopes [openid profile], got %v (id_token ok=%v)", scopes, okID)
	}
	if _, leakedEmail := idTok["email"]; leakedEmail {
		t.Fatalf("email claim must be omitted when email scope is not granted: %+v", idTok)
	}
	if idTok["name"] != "Maya Lin" {
		t.Fatalf("expected profile name claim, got %+v", idTok)
	}
	gotGroups, okG := idTok["groups"].([]any)
	if !okG || len(gotGroups) != 2 || gotGroups[0] != "attest-admin" || gotGroups[1] != "resident" {
		t.Fatalf("expected metadata_public.groups only, got %v", idTok["groups"])
	}

	// 4. Tab 2 (still live after tab 1 completed!) rejects consent cleanly.
	resp = postAuthForm(t, client, base+"/auth/consent", url.Values{
		"csrf":      {rawCSRF2},
		"challenge": {"cc-2"},
		"action":    {"reject"},
	}, cookie2)
	f.mu.Lock()
	rej := f.lastReject
	f.mu.Unlock()
	if resp.StatusCode != http.StatusFound || rej != "consent" {
		t.Fatalf("expected concurrent tab 2 consent reject, got %d reject=%q", resp.StatusCode, rej)
	}

	// 5. Skipped consent with no audience grants all requested scopes including email.
	// When an audience is requested, Hydra's scope-only req.Skip must NOT bypass consent.
	f.mu.Lock()
	f.consentSkip = true
	f.consentAudiences = []string{"new-api"}
	mutsBeforeSkipAud := f.hydraMutations
	f.mu.Unlock()
	respAud, err := client.Get(base + "/auth/consent?consent_challenge=cc-skip-aud")
	if err != nil {
		t.Fatal(err)
	}
	respAud.Body.Close()
	f.mu.Lock()
	mutsAfterSkipAud := f.hydraMutations
	f.consentAudiences = nil
	f.mu.Unlock()
	if respAud.StatusCode != http.StatusOK || mutsAfterSkipAud != mutsBeforeSkipAud {
		t.Fatalf("expected req.Skip with non-empty audience to require interactive consent (200, 0 accepts), got %d muts=%d->%d", respAud.StatusCode, mutsBeforeSkipAud, mutsAfterSkipAud)
	}
	f.mu.Lock()
	f.consentAudiences = nil
	f.consentRequestURL = "https://hydra.example.com/oauth2/auth?prompt=consent"
	mutsBeforeSkipPrompt := f.hydraMutations
	f.mu.Unlock()
	respPrompt, err := client.Get(base + "/auth/consent?consent_challenge=cc-skip-prompt")
	if err != nil {
		t.Fatal(err)
	}
	respPrompt.Body.Close()
	f.mu.Lock()
	mutsAfterSkipPrompt := f.hydraMutations
	f.consentRequestURL = "https://hydra.example.com/oauth2/auth?redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback"
	f.mu.Unlock()
	if respPrompt.StatusCode != http.StatusOK || mutsAfterSkipPrompt != mutsBeforeSkipPrompt {
		t.Fatalf("expected req.Skip with prompt=consent to require interactive consent (200, 0 accepts), got %d muts=%d->%d", respPrompt.StatusCode, mutsBeforeSkipPrompt, mutsAfterSkipPrompt)
	}
	resp, err = client.Get(base + "/auth/consent?consent_challenge=cc-skip")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f.mu.Lock()
	skipID, _ := f.lastAccept["id_token"].(map[string]any)
	f.consentAudiences = []string{"attest"}
	f.mu.Unlock()
	if resp.StatusCode != http.StatusFound || skipID["email"] != "maya@example.com" {
		t.Fatalf("expected skipped consent to include email claim, got %d %+v", resp.StatusCode, skipID)
	}
	f.mu.Lock()
	f.consentSkip = false
	f.kratosErr = http.StatusInternalServerError
	f.mu.Unlock()

	// 6. Kratos 500 during consent fails closed (502).
	resp, err = client.Get(base + "/auth/consent?consent_challenge=cc-err")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 on kratos 500 during consent, got %d", resp.StatusCode)
	}
	f.mu.Lock()
	f.kratosErr = 0
	f.mu.Unlock()

	// 7. Logout CSRF checks, reject, and accept (verifying Kratos sessions revoked).
	loResp, err := client.Get(base + "/auth/logout?logout_challenge=lo-1")
	if err != nil {
		t.Fatal(err)
	}
	loResp.Body.Close()
	if loResp.StatusCode != http.StatusOK {
		t.Fatalf("logout render failed: %d", loResp.StatusCode)
	}
	if csp := loResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' https://hydra.example.com") {
		t.Fatalf("logout CSP missing hydra origin: %q", csp)
	}
	loCookie, loRaw := mustCSRFCookie(t, loResp, "lo-1")
	loRespOther, err := client.Get(base + "/auth/logout?logout_challenge=lo-other")
	if err != nil {
		t.Fatal(err)
	}
	loRespOther.Body.Close()
	if loRespOther.StatusCode != http.StatusOK {
		t.Fatalf("second logout render failed: %d", loRespOther.StatusCode)
	}
	loCookieOther, _ := mustCSRFCookie(t, loRespOther, "lo-other")

	f.mu.Lock()
	mutBefore, delBefore := f.hydraMutations, f.deleteCalls
	f.mu.Unlock()
	for _, tc := range []struct {
		name    string
		form    url.Values
		cookies []*http.Cookie
	}{
		{"absent", url.Values{"challenge": {"lo-1"}, "action": {"accept"}}, nil},
		{"cookie_only", url.Values{"challenge": {"lo-1"}, "action": {"accept"}}, []*http.Cookie{loCookie}},
		{"form_only", url.Values{"csrf": {loRaw}, "challenge": {"lo-1"}, "action": {"accept"}}, nil},
		{"mismatched", url.Values{"csrf": {"wrong"}, "challenge": {"lo-1"}, "action": {"accept"}}, []*http.Cookie{loCookie}},
		{"cross_challenge", url.Values{"csrf": {loRaw}, "challenge": {"lo-other"}, "action": {"accept"}}, []*http.Cookie{loCookie, loCookieOther}},
	} {
		resp := postAuthForm(t, client, base+"/auth/logout", tc.form, tc.cookies...)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("logout CSRF %s: got %d, want 403", tc.name, resp.StatusCode)
		}
	}
	f.mu.Lock()
	mutAfter, delAfter := f.hydraMutations, f.deleteCalls
	f.mu.Unlock()
	if mutAfter != mutBefore || delAfter != delBefore {
		t.Fatalf("logout CSRF failures triggered side effects: hydraMutations=%d->%d deleteCalls=%d->%d", mutBefore, mutAfter, delBefore, delAfter)
	}

	resp = postAuthForm(t, client, base+"/auth/logout", url.Values{"csrf": {loRaw}, "challenge": {"lo-1"}, "action": {"reject"}}, loCookie)
	f.mu.Lock()
	rej = f.lastReject
	f.mu.Unlock()
	if resp.StatusCode != http.StatusSeeOther || rej != "logout" {
		t.Fatalf("expected logout reject 303, got %d reject=%q", resp.StatusCode, rej)
	}

	// Kratos session deletion 500 and 404 fail closed (502) with 1 delete attempt and zero Hydra accepts.
	for _, st := range []int{http.StatusInternalServerError, http.StatusNotFound} {
		loFailResp, err := client.Get(base + "/auth/logout?logout_challenge=lo-fail")
		if err != nil {
			t.Fatal(err)
		}
		loFailResp.Body.Close()
		loFailCookie, loFailRaw := mustCSRFCookie(t, loFailResp, "lo-fail")
		f.mu.Lock()
		f.deleteStatus = st
		mutBefore, delBefore = f.hydraMutations, f.deleteCalls
		f.mu.Unlock()
		resp = postAuthForm(t, client, base+"/auth/logout", url.Values{"csrf": {loFailRaw}, "challenge": {"lo-fail"}, "action": {"accept"}}, loFailCookie)
		f.mu.Lock()
		mutAfter, delAfter = f.hydraMutations, f.deleteCalls
		f.deleteStatus = 0
		f.mu.Unlock()
		if resp.StatusCode != http.StatusBadGateway || delAfter-delBefore != 1 || mutAfter != mutBefore {
			t.Fatalf("expected Kratos delete %d -> 502 with 1 delete and 0 hydra accepts, got %d dels=%d muts=%d->%d", st, resp.StatusCode, delAfter-delBefore, mutBefore, mutAfter)
		}
	}

	// Empty logout subject fails closed (502) with zero delete attempts and zero Hydra accepts.
	loEmptyResp, err := client.Get(base + "/auth/logout?logout_challenge=lo-empty")
	if err != nil {
		t.Fatal(err)
	}
	loEmptyResp.Body.Close()
	loEmptyCookie, loEmptyRaw := mustCSRFCookie(t, loEmptyResp, "lo-empty")
	f.mu.Lock()
	savedSubj := f.loginSubject
	f.loginSubject = ""
	mutBefore, delBefore = f.hydraMutations, f.deleteCalls
	f.mu.Unlock()
	resp = postAuthForm(t, client, base+"/auth/logout", url.Values{"csrf": {loEmptyRaw}, "challenge": {"lo-empty"}, "action": {"accept"}}, loEmptyCookie)
	f.mu.Lock()
	f.loginSubject = savedSubj
	mutAfter, delAfter = f.hydraMutations, f.deleteCalls
	f.mu.Unlock()
	if resp.StatusCode != http.StatusBadGateway || delAfter != delBefore || mutAfter != mutBefore {
		t.Fatalf("expected empty logout subject -> 502 with 0 side effects, got %d dels=%d->%d muts=%d->%d", resp.StatusCode, delBefore, delAfter, mutBefore, mutAfter)
	}

	// Missing KratosAdminURL fails closed (502) on logout accept with zero Hydra accepts.
	loNoAdminResp, err := client.Get(base + "/auth/logout?logout_challenge=lo-noadmin")
	if err != nil {
		t.Fatal(err)
	}
	loNoAdminResp.Body.Close()
	loNoAdminCookie, loNoAdminRaw := mustCSRFCookie(t, loNoAdminResp, "lo-noadmin")
	origLive := srv.cur()
	noAdminSt := origLive.settings
	noAdminOIDC := *noAdminSt.OIDC
	noAdminOIDC.KratosAdminURL = ""
	noAdminSt.OIDC = &noAdminOIDC
	noAdminLive, err := srv.build(noAdminSt)
	if err != nil {
		t.Fatal(err)
	}
	noAdminLive.public = origLive.public
	srv.live.Store(noAdminLive)
	f.mu.Lock()
	mutBefore, delBefore = f.hydraMutations, f.deleteCalls
	f.mu.Unlock()
	resp = postAuthForm(t, client, base+"/auth/logout", url.Values{"csrf": {loNoAdminRaw}, "challenge": {"lo-noadmin"}, "action": {"accept"}}, loNoAdminCookie)
	srv.live.Store(origLive)
	f.mu.Lock()
	mutAfter, delAfter = f.hydraMutations, f.deleteCalls
	f.mu.Unlock()
	if resp.StatusCode != http.StatusBadGateway || delAfter != delBefore || mutAfter != mutBefore {
		t.Fatalf("expected missing kratosAdminUrl -> 502 with 0 side effects, got %d dels=%d->%d muts=%d->%d", resp.StatusCode, delBefore, delAfter, mutBefore, mutAfter)
	}

	loResp2, err := client.Get(base + "/auth/logout?logout_challenge=lo-2")
	if err != nil {
		t.Fatal(err)
	}
	loResp2.Body.Close()
	loCookie2, loRaw2 := mustCSRFCookie(t, loResp2, "lo-2")
	resp = postAuthForm(t, client, base+"/auth/logout", url.Values{"csrf": {loRaw2}, "challenge": {"lo-2"}, "action": {"accept"}}, loCookie2)
	f.mu.Lock()
	delSubj := f.deletedSessID
	f.mu.Unlock()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != f.redirectTo || delSubj != "k-user-1" {
		t.Fatalf("expected logout accept + Kratos session revocation, got %d loc=%q delSubj=%q", resp.StatusCode, resp.Header.Get("Location"), delSubj)
	}
}

func TestOryAuthFirstPartyConsentAutoSkipped(t *testing.T) {
	f := newFakeOryAuth(t)
	_, client, base := newOryAuthServer(t, f)
	f.consentClientID = "attest-enroll"
	f.consentSkip = false
	f.consentAudiences = nil
	f.consentRedirects = []string{base + "/enroll/callback"}
	f.consentMetadata = map[string]any{"managed_by": "attest"}

	resp, err := client.Get(base + "/auth/consent?consent_challenge=cc-first-party")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	f.mu.Lock()
	scopes := slices.Clone(f.lastScopes)
	idTok, okID := f.lastAccept["id_token"].(map[string]any)
	f.mu.Unlock()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != f.redirectTo {
		t.Fatalf("expected first-party consent to redirect without prompt, got %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !okID || !slices.Equal(scopes, []string{"openid", "profile", "email"}) {
		t.Fatalf("expected all requested scopes granted, got %v (id_token ok=%v)", scopes, okID)
	}
	gotGroups, okG := idTok["groups"].([]any)
	if !okG || len(gotGroups) != 2 || gotGroups[0] != "attest-admin" || gotGroups[1] != "resident" {
		t.Fatalf("expected metadata_public.groups in id_token, got %v", idTok["groups"])
	}

	// Unowned client with same ID, foreign callback, extra scope, or audience MUST render consent (never auto-skip).
	for _, tc := range []struct {
		name      string
		metadata  map[string]any
		redirects []string
		scopes    []string
		audiences []string
		reqURL    string
	}{
		{"unowned", nil, []string{base + "/enroll/callback"}, []string{"openid", "profile"}, nil, ""},
		{"foreign_callback", map[string]any{"managed_by": "attest"}, []string{"https://evil.example.com/cb"}, []string{"openid", "profile"}, nil, ""},
		{"extra_scope", map[string]any{"managed_by": "attest"}, []string{base + "/enroll/callback"}, []string{"openid", "admin:all"}, nil, ""},
		{"unexpected_audience", map[string]any{"managed_by": "attest"}, []string{base + "/enroll/callback"}, []string{"openid", "profile"}, []string{"other-api"}, ""},
		{"prompt_consent", map[string]any{"managed_by": "attest"}, []string{base + "/enroll/callback"}, []string{"openid", "profile"}, nil, "https://hydra.example.com/oauth2/auth?prompt=consent"},
		{"prompt_login_consent", map[string]any{"managed_by": "attest"}, []string{base + "/enroll/callback"}, []string{"openid", "profile"}, nil, "https://hydra.example.com/oauth2/auth?prompt=login+consent"},
	} {
		f.mu.Lock()
		f.consentMetadata = tc.metadata
		f.consentRedirects = tc.redirects
		f.consentScope = tc.scopes
		f.consentAudiences = tc.audiences
		f.consentRequestURL = tc.reqURL
		mutsBefore := f.hydraMutations
		f.mu.Unlock()
		r, err := client.Get(base + "/auth/consent?consent_challenge=cc-no-skip-" + tc.name)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		f.mu.Lock()
		mutsAfter := f.hydraMutations
		f.mu.Unlock()
		if r.StatusCode != http.StatusOK || mutsAfter != mutsBefore {
			t.Fatalf("case %s: expected interactive consent 200 with 0 accepts, got %d muts=%d->%d", tc.name, r.StatusCode, mutsBefore, mutsAfter)
		}
	}

	// Fails closed with 502 if Kratos Admin returns 500 during first-party auto-accept.
	f.mu.Lock()
	f.consentMetadata = map[string]any{"managed_by": "attest"}
	f.consentRedirects = []string{base + "/enroll/callback"}
	f.consentScope = []string{"openid", "profile", "email"}
	f.consentAudiences = nil
	f.consentRequestURL = ""
	f.kratosErr = http.StatusInternalServerError
	mutsBefore := f.hydraMutations
	f.mu.Unlock()
	respErr, err := client.Get(base + "/auth/consent?consent_challenge=cc-first-party-err")
	if err != nil {
		t.Fatal(err)
	}
	respErr.Body.Close()
	f.mu.Lock()
	mutsAfter := f.hydraMutations
	f.mu.Unlock()
	if respErr.StatusCode != http.StatusBadGateway || mutsAfter != mutsBefore {
		t.Fatalf("expected 502 with 0 hydra accepts on kratos 500, got %d muts=%d->%d", respErr.StatusCode, mutsBefore, mutsAfter)
	}
}

func TestOryCSPOriginAndRedirectValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"javascript:alert(1)",
		"https://*.example.com/cb",
		"https://*/cb",
		"https://user:pass@app.example.com/cb",
		"https://app.example.com:99999/cb",
		"https://app.example.com;script-src 'unsafe-inline'/cb",
		"https:///cb",
	} {
		if got := originOfURL(bad); got != "" {
			t.Fatalf("originOfURL(%q) = %q, want empty", bad, got)
		}
	}
	if got := originOfURL("HTTPS://App.Example.COM:8443/path"); got != "https://app.example.com:8443" {
		t.Fatalf("unexpected normalized origin: %q", got)
	}
	if got := consentRedirectURI("https://hydra.example.com/oauth2/auth?redirect_uri=https%3A%2F%2Fa.example.com%2Fcb&redirect_uri=https%3A%2F%2Fb.example.com%2Fcb", []string{"https://a.example.com/cb"}); got != "" {
		t.Fatalf("duplicate redirect_uri must be rejected, got %q", got)
	}
	if got := consentRedirectURI("https://hydra.example.com/oauth2/auth?redirect_uri=https%3A%2F%2Fevil.example.com%2Fcb", []string{"https://a.example.com/cb"}); got != "" {
		t.Fatalf("unregistered redirect_uri must be rejected, got %q", got)
	}
	if got := consentRedirectURI("https://hydra.example.com/oauth2/auth?redirect_uri=https%3A%2F%2Fa.example.com%2Fcb", []string{"https://a.example.com/cb"}); got != "https://a.example.com/cb" {
		t.Fatalf("expected registered redirect_uri, got %q", got)
	}
}

func TestBundledOryConfigAndBootstrapAdmin(t *testing.T) {
	// Invalid bundledOry config is rejected at startup.
	if _, err := New(Config{
		Fusion:     perception.DefaultConfig(),
		BundledOry: &BundledOryConfig{HydraPublicURL: "https://hydra.example.com"},
	}, time.Now); err == nil {
		t.Fatal("expected bundledOry missing hydraAdminUrl to fail")
	}

	var mu sync.Mutex
	identities := []map[string]any{}
	kratosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/admin/identities":
			mu.Lock()
			out := make([]map[string]any, len(identities))
			copy(out, identities)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == http.MethodPost && r.URL.Path == "/admin/identities":
			var in map[string]any
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Errorf("decode: %v", err)
			}
			mu.Lock()
			rec := map[string]any{
				"id":              fmt.Sprintf("id-%d", len(identities)+1),
				"traits":          in["traits"],
				"metadata_public": in["metadata_public"],
			}
			identities = append(identities, rec)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rec)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer kratosSrv.Close()

	srv, err := New(Config{
		Tokens: map[string]Principal{"admin-tok": {Kind: KindAdmin, ID: "admin"}},
		OIDC: &OIDCConfig{
			Issuer:         "https://hydra.example.com",
			ClientID:       "attest-enroll",
			KratosAdminURL: kratosSrv.URL,
		},
		PublicURL: "https://attest.example.com",
		BundledOry: &BundledOryConfig{
			HydraPublicURL:  "https://hydra.example.com/",
			HydraAdminURL:   "http://127.0.0.1:4445/",
			KratosPublicURL: "https://attest.example.com/kratos/",
			KratosAdminURL:  "http://127.0.0.1:4434/",
		},
		Fusion: perception.DefaultConfig(),
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer admin-tok")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Put server in active first-run setup mode to exercise the real setup-session gate.
	origLive := srv.cur()
	setupSt := origLive.settings
	setupSt.SetupComplete = false
	setupLive, err := srv.build(setupSt)
	if err != nil {
		t.Fatal(err)
	}
	srv.live.Store(setupLive)

	// Unauthenticated requests are rejected (zero anonymous bootstrap).
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodPost, "/v1/settings/ory/bootstrap-admin", strings.NewReader(`{"email":"x@y.com","password":"very-strong-password"}`)))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauthRec.Code)
	}

	// GET /v1/settings surfaces normalized bundledOry URLs.
	setRec := do(http.MethodGet, "/v1/settings", "")
	if setRec.Code != http.StatusOK || !strings.Contains(setRec.Body.String(), `"hydraAdminUrl":"http://127.0.0.1:4445"`) {
		t.Fatalf("unexpected settings response: %d %s", setRec.Code, setRec.Body.String())
	}

	// Initial admin-status reports 0 admins.
	stRec := do(http.MethodGet, "/v1/settings/ory/admin-status", "")
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"adminCount":0`) || !strings.Contains(stRec.Body.String(), `"supported":true`) {
		t.Fatalf("unexpected admin-status: %d %s", stRec.Code, stRec.Body.String())
	}

	// Short password rejected with 400.
	badRec := do(http.MethodPost, "/v1/settings/ory/bootstrap-admin", `{"email":"a@b.com","password":"short"}`)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short password, got %d %s", badRec.Code, badRec.Body.String())
	}

	// Concurrent bootstrap calls serialize under settingsMu: exactly one 201 and one 409.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := do(http.MethodPost, "/v1/settings/ory/bootstrap-admin", fmt.Sprintf(`{"email":"ops%d@example.com","password":"very-strong-password","firstName":"Ops"}`, idx))
			codes[idx] = r.Code
			if r.Code == http.StatusCreated && r.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("missing Cache-Control: no-store on 201")
			}
		}(i)
	}
	wg.Wait()
	if !((codes[0] == http.StatusCreated && codes[1] == http.StatusConflict) || (codes[1] == http.StatusCreated && codes[0] == http.StatusConflict)) {
		t.Fatalf("expected one 201 and one 409 from concurrent bootstrap, got %v", codes)
	}

	// admin-status now reports 1 admin.
	stRec2 := do(http.MethodGet, "/v1/settings/ory/admin-status", "")
	if stRec2.Code != http.StatusOK || !strings.Contains(stRec2.Body.String(), `"adminCount":1`) {
		t.Fatalf("expected adminCount=1, got %d %s", stRec2.Code, stRec2.Body.String())
	}

	// Once setup completes, bootstrap-admin returns 410 Gone.
	curLive := srv.cur()
	doneSt := curLive.settings
	doneSt.SetupComplete = true
	doneLive, err := srv.build(doneSt)
	if err != nil {
		t.Fatal(err)
	}
	srv.live.Store(doneLive)
	goneRec := do(http.MethodPost, "/v1/settings/ory/bootstrap-admin", `{"email":"late@example.com","password":"another-strong-password"}`)
	if goneRec.Code != http.StatusGone {
		t.Fatalf("expected 410 once setup complete, got %d %s", goneRec.Code, goneRec.Body.String())
	}
	srv.live.Store(curLive)

	// Fail-closed discovery: Kratos error returns 502; admin on page 2 returns 409.
	var pagePosts int
	var pMu sync.Mutex
	pagedKratos := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			pMu.Lock()
			pagePosts++
			pMu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "should-not-happen"})
			return
		}
		if r.URL.Query().Get("page") == "2" {
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "id-page2", "metadata_public": map[string]any{"groups": []string{"attest-admin"}}},
			})
			return
		}
		w.Header().Set("Link", `</admin/identities?page=2>; rel="next"`)
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"id": "id-page1", "metadata_public": map[string]any{"groups": []string{"resident"}}},
		})
	}))
	defer pagedKratos.Close()
	pagedSt := curLive.settings
	pagedOIDC := *pagedSt.OIDC
	pagedOIDC.KratosAdminURL = pagedKratos.URL
	pagedSt.OIDC = &pagedOIDC
	pagedLive, err := srv.build(pagedSt)
	if err != nil {
		t.Fatal(err)
	}
	srv.live.Store(pagedLive)
	p2Rec := do(http.MethodPost, "/v1/settings/ory/bootstrap-admin", `{"email":"sneak@example.com","password":"another-strong-password"}`)
	pMu.Lock()
	gotPosts := pagePosts
	pMu.Unlock()
	if p2Rec.Code != http.StatusConflict || gotPosts != 0 {
		t.Fatalf("expected 409 with 0 POSTs when admin is on page 2, got %d posts=%d", p2Rec.Code, gotPosts)
	}

	errKratos := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errKratos.Close()
	errSt := curLive.settings
	errOIDC := *errSt.OIDC
	errOIDC.KratosAdminURL = errKratos.URL
	errSt.OIDC = &errOIDC
	errLive, err := srv.build(errSt)
	if err != nil {
		t.Fatal(err)
	}
	srv.live.Store(errLive)
	errRec := do(http.MethodPost, "/v1/settings/ory/bootstrap-admin", `{"email":"err@example.com","password":"another-strong-password"}`)
	if errRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on Kratos error, got %d %s", errRec.Code, errRec.Body.String())
	}
	srv.live.Store(curLive)

	// Static provider-form.js preserves CD probe invariants and puts Ory first.
	jsRec := httptest.NewRecorder()
	h.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "/console/static/screens/provider-form.js", nil))
	js := jsRec.Body.String()
	if jsRec.Code != http.StatusOK || !strings.Contains(js, "Keycloak PKCE client walkthrough") || strings.Contains(js, "grant_type") {
		t.Fatalf("provider-form.js probe invariant violated (status=%d)", jsRec.Code)
	}
	if strings.Index(js, "option('ory'") > strings.Index(js, "option('keycloak'") {
		t.Fatal("expected Ory to appear before Keycloak in provider-form.js")
	}

	// Pre-connect bundledOry fallback allows GET /v1/settings/ory/admin-status during setup only.
	noOIDCSrv, err := New(Config{
		Tokens:    map[string]Principal{"admin-tok": {Kind: KindAdmin, ID: "admin"}},
		PublicURL: "https://attest.example.com",
		BundledOry: &BundledOryConfig{
			HydraPublicURL: "https://hydra.example.com",
			HydraAdminURL:  "http://127.0.0.1:4445",
			KratosAdminURL: kratosSrv.URL,
		},
		Fusion: perception.DefaultConfig(),
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	noOIDCLive := noOIDCSrv.cur()
	preSt := noOIDCLive.settings
	preSt.SetupComplete = false
	preLive, err := noOIDCSrv.build(preSt)
	if err != nil {
		t.Fatal(err)
	}
	noOIDCSrv.live.Store(preLive)
	preRec := httptest.NewRecorder()
	preReq := httptest.NewRequest(http.MethodGet, "/v1/settings/ory/admin-status", nil)
	preReq.Header.Set("Authorization", "Bearer admin-tok")
	noOIDCSrv.Handler().ServeHTTP(preRec, preReq)
	if preRec.Code != http.StatusOK || !strings.Contains(preRec.Body.String(), `"supported":true`) {
		t.Fatalf("expected pre-connect bundled admin-status supported=true, got %d %s", preRec.Code, preRec.Body.String())
	}
	doneNoOIDC := noOIDCSrv.cur().settings
	doneNoOIDC.SetupComplete = true
	doneNoOIDCLive, err := noOIDCSrv.build(doneNoOIDC)
	if err != nil {
		t.Fatal(err)
	}
	noOIDCSrv.live.Store(doneNoOIDCLive)
	postRec := httptest.NewRecorder()
	postReq := httptest.NewRequest(http.MethodGet, "/v1/settings/ory/admin-status", nil)
	postReq.Header.Set("Authorization", "Bearer admin-tok")
	noOIDCSrv.Handler().ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK || !strings.Contains(postRec.Body.String(), `"supported":false`) {
		t.Fatalf("expected post-setup without OIDC admin-status supported=false, got %d %s", postRec.Code, postRec.Body.String())
	}

	// ?source=bundled always queries bundled Kratos (never a previously connected external Ory provider).
	emptyBundled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{})
	}))
	defer emptyBundled.Close()
	mixedSrv, err := New(Config{
		Tokens:    map[string]Principal{"admin-tok": {Kind: KindAdmin, ID: "admin"}},
		PublicURL: "https://attest.example.com",
		OIDC: &OIDCConfig{
			Issuer:         "https://external-hydra.example.com",
			ClientID:       "attest-enroll",
			KratosAdminURL: kratosSrv.URL, // already has 1 admin
		},
		BundledOry: &BundledOryConfig{
			HydraPublicURL: "https://hydra.example.com",
			HydraAdminURL:  "http://127.0.0.1:4445",
			KratosAdminURL: emptyBundled.URL, // 0 admins
		},
		Fusion: perception.DefaultConfig(),
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	mixSt := mixedSrv.cur().settings
	mixSt.SetupComplete = false
	mixLive, err := mixedSrv.build(mixSt)
	if err != nil {
		t.Fatal(err)
	}
	mixedSrv.live.Store(mixLive)
	mixRec := httptest.NewRecorder()
	mixReq := httptest.NewRequest(http.MethodGet, "/v1/settings/ory/admin-status?source=bundled", nil)
	mixReq.Header.Set("Authorization", "Bearer admin-tok")
	mixedSrv.Handler().ServeHTTP(mixRec, mixReq)
	if mixRec.Code != http.StatusOK || !strings.Contains(mixRec.Body.String(), `"adminCount":0`) {
		t.Fatalf("expected ?source=bundled to report 0 admins from bundled Kratos, got %d %s", mixRec.Code, mixRec.Body.String())
	}
}
