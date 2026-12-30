package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mad-deecent/attest/internal/provider"
)

//go:embed auth
var authFiles embed.FS

var (
	authStatic, _ = fs.Sub(authFiles, "auth/static")
	authTemplate  = template.Must(template.ParseFS(authFiles, "auth/auth.html"))
)

const (
	oryLoginCookie = "attest_ory_login"
	authCSRFCookie = "attest_auth_csrf"
	authCookieTTL  = 10 * time.Minute
)

type authView struct {
	Screen      string
	Title       string
	Error       string
	Method      string
	Action      string
	Messages    []provider.KratosUIMessage
	Nodes       []provider.KratosUINode
	ClientLabel string
	Account     string
	Scopes      []string
	CSRF        string
	Challenge   string
}

func (s *Server) authRoutes(mux *http.ServeMux) {
	mux.Handle("GET /auth/static/", authStaticHeaders(http.StripPrefix("/auth/static/", noListing(http.FileServerFS(authStatic)))))
	mux.Handle("GET /auth/login", s.canonical(http.HandlerFunc(s.oryLogin)))
	mux.Handle("GET /auth/consent", s.canonical(http.HandlerFunc(s.oryConsentGet)))
	mux.Handle("POST /auth/consent", s.canonical(http.HandlerFunc(s.oryConsentPost)))
	mux.Handle("GET /auth/logout", s.canonical(http.HandlerFunc(s.oryLogoutGet)))
	mux.Handle("POST /auth/logout", s.canonical(http.HandlerFunc(s.oryLogoutPost)))
	mux.Handle("GET /auth/error", s.canonical(http.HandlerFunc(s.oryError)))
}

func authStaticHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-cache")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) writeAuthPage(w http.ResponseWriter, status int, formActionOrigins []string, v authView) {
	parts := []string{"'self'"}
	for _, raw := range formActionOrigins {
		origin := originOfURL(raw)
		if origin != "" && !slices.Contains(parts, origin) {
			parts = append(parts, origin)
		}
	}
	formAction := strings.Join(parts, " ")
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action "+formAction+"; frame-ancestors 'none'")
	w.WriteHeader(status)
	if err := authTemplate.Execute(w, v); err != nil {
		log.Printf("auth: render %s: %v", v.Screen, err)
	}
}

func (s *Server) renderAuthError(w http.ResponseWriter, status int, msg string) {
	s.writeAuthPage(w, status, nil, authView{
		Screen: "error",
		Title:  "Authentication error · attest",
		Error:  msg,
	})
}

func (l *live) oryAuthClients() (hydra provider.HydraFlowClient, kratosPub provider.KratosPublicClient, ok bool) {
	if l.oidc == nil || l.oidc.cfg.HydraAdminURL == "" || l.oidc.cfg.KratosPublicURL == "" {
		return hydra, kratosPub, false
	}
	logoutOrigins := []string{l.oidc.cfg.Issuer}
	if l.public != nil {
		logoutOrigins = append(logoutOrigins, l.public.String())
	}
	return provider.HydraFlowClient{
			BaseURL:       l.oidc.cfg.HydraAdminURL,
			PublicURL:     l.oidc.cfg.Issuer,
			LogoutOrigins: logoutOrigins,
			Client:        providerClient,
		},
		provider.KratosPublicClient{BaseURL: l.oidc.cfg.KratosPublicURL, Client: providerClient},
		true
}

// oryCookieHeader extracts only Kratos cookies (ory_* and csrf_token*) so
// attest's own session/CSRF cookies are never forwarded to Kratos.
func oryCookieHeader(r *http.Request) string {
	var parts []string
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, "ory_") || strings.HasPrefix(c.Name, "csrf_token") {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	return strings.Join(parts, "; ")
}

func setAuthCookie(w http.ResponseWriter, l *live, name, value string, sameSite http.SameSite, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/auth",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   l.secure(),
		SameSite: sameSite,
	})
}

func originOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || strings.ContainsAny(u.Host, "* \t\r\n;,") {
		return ""
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || strings.Contains(hostname, "*") {
		return ""
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
	}
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
	}
	scheme := strings.ToLower(u.Scheme)
	if port != "" {
		return scheme + "://" + hostname + ":" + port
	}
	return scheme + "://" + hostname
}

func consentRedirectURI(rawURL string, registered []string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	vals := u.Query()["redirect_uri"]
	if len(vals) != 1 || vals[0] == "" {
		return ""
	}
	got := vals[0]
	if len(registered) > 0 && !slices.Contains(registered, got) {
		return ""
	}
	return got
}

func hasPromptConsent(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	for _, rawPrompt := range u.Query()["prompt"] {
		if slices.Contains(strings.Fields(rawPrompt), "consent") {
			return true
		}
	}
	return false
}

var firstPartyScopes = []string{"openid", "profile", "email"}

func (l *live) isFirstPartyConsent(req provider.HydraConsentRequest) bool {
	if hasPromptConsent(req.RequestURL) {
		return false
	}
	if l.oidc == nil || l.oidc.cfg.ClientID == "" || l.public == nil {
		return false
	}
	if req.Client.ClientID != l.oidc.cfg.ClientID {
		return false
	}
	if owner, _ := req.Client.Metadata["managed_by"].(string); owner != "attest" {
		return false
	}
	wantRedirect := l.public.String() + "/enroll/callback"
	if len(req.Client.RedirectURIs) > 0 {
		for _, uri := range req.Client.RedirectURIs {
			if uri != wantRedirect {
				return false
			}
		}
	}
	for _, sc := range req.RequestedScope {
		if !slices.Contains(firstPartyScopes, sc) {
			return false
		}
	}
	if len(req.RequestedAccessTokenAudience) > 0 {
		return false
	}
	return true
}

func (s *Server) oryLogin(w http.ResponseWriter, r *http.Request) {
	l := s.cur()
	hydra, kratosPub, ok := l.oryAuthClients()
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	q := r.URL.Query()
	kratosCookies := oryCookieHeader(r)

	if challenge := q.Get("login_challenge"); challenge != "" {
		loginReq, err := hydra.GetLoginRequest(ctx, challenge)
		if err != nil {
			log.Printf("ory auth: get login request: %v", err)
			s.renderAuthError(w, http.StatusBadGateway, "Unable to read the sign-in request. Please try again.")
			return
		}
		if loginReq.Skip && loginReq.Subject != "" {
			redir, err := hydra.AcceptLoginRequest(ctx, challenge, loginReq.Subject, true, 3600)
			if err != nil {
				log.Printf("ory auth: accept skipped login: %v", err)
				s.renderAuthError(w, http.StatusBadGateway, "Unable to complete sign-in. Please try again.")
				return
			}
			setAuthCookie(w, l, oryLoginCookie, "", http.SameSiteLaxMode, -1)
			http.Redirect(w, r, redir, http.StatusFound)
			return
		}
		sess, active, err := kratosPub.WhoAmI(ctx, kratosCookies)
		if err != nil {
			log.Printf("ory auth: kratos whoami: %v", err)
			s.renderAuthError(w, http.StatusBadGateway, "Unable to verify your identity session right now.")
			return
		}
		if active {
			redir, err := hydra.AcceptLoginRequest(ctx, challenge, sess.Identity.ID, true, 3600)
			if err != nil {
				log.Printf("ory auth: accept login: %v", err)
				s.renderAuthError(w, http.StatusBadGateway, "Unable to complete sign-in. Please try again.")
				return
			}
			setAuthCookie(w, l, oryLoginCookie, "", http.SameSiteLaxMode, -1)
			http.Redirect(w, r, redir, http.StatusFound)
			return
		}
		if l.public == nil {
			s.renderAuthError(w, http.StatusConflict, "Public URL must be configured before Ory browser sign-in.")
			return
		}
		setAuthCookie(w, l, oryLoginCookie, challenge, http.SameSiteLaxMode, int(authCookieTTL.Seconds()))
		returnTo := l.public.String() + "/auth/login?login_challenge=" + url.QueryEscape(challenge)
		target := strings.TrimRight(l.oidc.cfg.KratosPublicURL, "/") + "/self-service/login/browser?return_to=" + url.QueryEscape(returnTo)
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	if flowID := q.Get("flow"); flowID != "" {
		flow, err := kratosPub.GetLoginFlow(ctx, flowID, kratosCookies)
		if errors.Is(err, provider.ErrNotFound) {
			s.renderAuthError(w, http.StatusGone, "That sign-in form has expired. Please start sign-in again.")
			return
		}
		if err != nil {
			log.Printf("ory auth: get login flow: %v", err)
			s.renderAuthError(w, http.StatusBadGateway, "Unable to load the sign-in form right now.")
			return
		}
		s.writeAuthPage(w, http.StatusOK, []string{l.oidc.cfg.KratosPublicURL, l.oidc.cfg.Issuer}, authView{
			Screen:   "login",
			Title:    "Sign in · attest",
			Method:   flow.Method,
			Action:   flow.Action,
			Messages: flow.Messages,
			Nodes:    flow.Nodes,
		})
		return
	}

	s.renderAuthError(w, http.StatusBadRequest, "Missing login challenge or flow.")
}

func (l *live) buildOryConsentSession(ctx context.Context, subject string, grantedScopes []string) (provider.HydraConsentSession, string, error) {
	if l.oidc == nil || l.oidc.cfg.KratosAdminURL == "" {
		return provider.HydraConsentSession{}, subject, nil
	}
	ident, err := (provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient}).GetIdentity(ctx, subject)
	if err != nil {
		return provider.HydraConsentSession{}, "", err
	}
	account := ident.Email
	if account == "" {
		account = ident.DisplayName
	}
	idClaims := map[string]any{}
	accessClaims := map[string]any{}
	if slices.Contains(grantedScopes, "openid") {
		groups := ident.Groups
		if groups == nil {
			groups = []string{}
		}
		idClaims["groups"] = groups
		accessClaims["groups"] = groups
	}
	if slices.Contains(grantedScopes, "profile") && ident.DisplayName != "" {
		idClaims["name"] = ident.DisplayName
	}
	if slices.Contains(grantedScopes, "email") && ident.Email != "" {
		idClaims["email"] = ident.Email
	}
	return provider.HydraConsentSession{
		IDToken:     idClaims,
		AccessToken: accessClaims,
	}, account, nil
}

func (s *Server) oryConsentGet(w http.ResponseWriter, r *http.Request) {
	l := s.cur()
	hydra, _, ok := l.oryAuthClients()
	if !ok {
		http.NotFound(w, r)
		return
	}
	challenge := r.URL.Query().Get("consent_challenge")
	if challenge == "" {
		s.renderAuthError(w, http.StatusBadRequest, "Missing consent challenge.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, err := hydra.GetConsentRequest(ctx, challenge)
	if err != nil {
		log.Printf("ory auth: get consent request: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to read the consent request. Please try again.")
		return
	}
	sessClaims, account, err := l.buildOryConsentSession(ctx, req.Subject, req.RequestedScope)
	if err != nil {
		log.Printf("ory auth: kratos identity lookup for consent failed: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to verify identity permissions right now.")
		return
	}
	firstParty := l.isFirstPartyConsent(req)
	// Hydra v26.2.0 computes req.Skip from scopes only, not audiences; require
	// interactive consent whenever a non-empty audience is requested.
	skipAllowed := req.Skip && len(req.RequestedAccessTokenAudience) == 0 && !hasPromptConsent(req.RequestURL)
	if skipAllowed || firstParty {
		grantScopes := req.RequestedScope
		var grantAud []string
		if firstParty {
			grantScopes = slices.DeleteFunc(slices.Clone(req.RequestedScope), func(sc string) bool {
				return !slices.Contains(firstPartyScopes, sc)
			})
		}
		redir, err := hydra.AcceptConsentRequest(ctx, challenge, provider.HydraConsentAccept{
			GrantScope:               grantScopes,
			GrantAccessTokenAudience: grantAud,
			Remember:                 true,
			RememberFor:              3600,
			Session:                  sessClaims,
		})
		if err != nil {
			log.Printf("ory auth: accept skipped consent: %v", err)
			s.renderAuthError(w, http.StatusBadGateway, "Unable to complete authorization. Please try again.")
			return
		}
		http.Redirect(w, r, redir, http.StatusFound)
		return
	}
	clientLabel := req.Client.ClientName
	if clientLabel == "" {
		clientLabel = req.Client.ClientID
	}
	csrf := mintAuthCSRF(w, l, challenge)
	s.writeAuthPage(w, http.StatusOK, []string{l.oidc.cfg.Issuer, consentRedirectURI(req.RequestURL, req.Client.RedirectURIs)}, authView{
		Screen:      "consent",
		Title:       "Authorize · attest",
		ClientLabel: clientLabel,
		Account:     account,
		Scopes:      req.RequestedScope,
		CSRF:        csrf,
		Challenge:   challenge,
	})
}

func challengeHash(challenge string) string {
	sum := sha256.Sum256([]byte(challenge))
	return hex.EncodeToString(sum[:])
}

func authCSRFCookieName(challenge string) string {
	return authCSRFCookie + "_" + challengeHash(challenge)[:16]
}

func mintAuthCSRF(w http.ResponseWriter, l *live, challenge string) string {
	tok := randomToken()
	setAuthCookie(w, l, authCSRFCookieName(challenge), tok+"."+challengeHash(challenge), http.SameSiteStrictMode, int(authCookieTTL.Seconds()))
	return tok
}

func clearAuthCSRF(w http.ResponseWriter, l *live, challenge string) {
	if challenge != "" {
		setAuthCookie(w, l, authCSRFCookieName(challenge), "", http.SameSiteStrictMode, -1)
	}
}

func checkAuthCSRF(r *http.Request, challenge string) bool {
	if challenge == "" {
		return false
	}
	c, err := r.Cookie(authCSRFCookieName(challenge))
	if err != nil || c.Value == "" {
		return false
	}
	wantTok, wantHash, ok := strings.Cut(c.Value, ".")
	if !ok || wantTok == "" || wantHash == "" {
		return false
	}
	gotTok := r.PostFormValue("csrf")
	gotHash := challengeHash(challenge)
	return gotTok != "" &&
		subtle.ConstantTimeCompare([]byte(wantTok), []byte(gotTok)) == 1 &&
		subtle.ConstantTimeCompare([]byte(wantHash), []byte(gotHash)) == 1
}

func (s *Server) oryConsentPost(w http.ResponseWriter, r *http.Request) {
	l := s.cur()
	hydra, _, ok := l.oryAuthClients()
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.renderAuthError(w, http.StatusBadRequest, "Invalid consent form submission.")
		return
	}
	challenge := r.PostFormValue("challenge")
	if challenge == "" {
		s.renderAuthError(w, http.StatusBadRequest, "Missing consent challenge.")
		return
	}
	if !checkAuthCSRF(r, challenge) {
		s.renderAuthError(w, http.StatusForbidden, "This authorization form has expired. Please try signing in again.")
		return
	}
	clearAuthCSRF(w, l, challenge)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, err := hydra.GetConsentRequest(ctx, challenge)
	if err != nil {
		log.Printf("ory auth: get consent request on submit: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to verify the consent request. Please try again.")
		return
	}
	if r.PostFormValue("action") != "accept" {
		redir, err := hydra.RejectConsentRequest(ctx, challenge, "access_denied", "user denied consent")
		if err != nil {
			log.Printf("ory auth: reject consent: %v", err)
			s.renderAuthError(w, http.StatusBadGateway, "Unable to cancel authorization.")
			return
		}
		http.Redirect(w, r, redir, http.StatusFound)
		return
	}
	// Intersect submitted scopes with Hydra's requested scopes; never trust client additions.
	submitted := r.PostForm["grant_scope"]
	var granted []string
	for _, sc := range req.RequestedScope {
		if sc == "openid" || slices.Contains(submitted, sc) {
			granted = append(granted, sc)
		}
	}
	sessClaims, _, err := l.buildOryConsentSession(ctx, req.Subject, granted)
	if err != nil {
		log.Printf("ory auth: kratos identity lookup on consent submit failed: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to verify identity permissions right now.")
		return
	}
	redir, err := hydra.AcceptConsentRequest(ctx, challenge, provider.HydraConsentAccept{
		GrantScope:               granted,
		GrantAccessTokenAudience: req.RequestedAccessTokenAudience,
		Remember:                 true,
		RememberFor:              3600,
		Session:                  sessClaims,
	})
	if err != nil {
		log.Printf("ory auth: accept consent: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to complete authorization. Please try again.")
		return
	}
	http.Redirect(w, r, redir, http.StatusFound)
}

func (s *Server) oryLogoutGet(w http.ResponseWriter, r *http.Request) {
	l := s.cur()
	hydra, _, ok := l.oryAuthClients()
	if !ok {
		http.NotFound(w, r)
		return
	}
	challenge := r.URL.Query().Get("logout_challenge")
	if challenge == "" {
		s.renderAuthError(w, http.StatusBadRequest, "Missing logout challenge.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if _, err := hydra.GetLogoutRequest(ctx, challenge); err != nil {
		log.Printf("ory auth: get logout request: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to read the sign-out request.")
		return
	}
	csrf := mintAuthCSRF(w, l, challenge)
	s.writeAuthPage(w, http.StatusOK, []string{l.oidc.cfg.Issuer}, authView{
		Screen:    "logout",
		Title:     "Sign out · attest",
		CSRF:      csrf,
		Challenge: challenge,
	})
}

func (s *Server) oryLogoutPost(w http.ResponseWriter, r *http.Request) {
	l := s.cur()
	hydra, _, ok := l.oryAuthClients()
	if !ok {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.renderAuthError(w, http.StatusBadRequest, "Invalid sign-out form submission.")
		return
	}
	challenge := r.PostFormValue("challenge")
	if challenge == "" {
		s.renderAuthError(w, http.StatusBadRequest, "Missing logout challenge.")
		return
	}
	if !checkAuthCSRF(r, challenge) {
		s.renderAuthError(w, http.StatusForbidden, "This sign-out form has expired. Please try again.")
		return
	}
	clearAuthCSRF(w, l, challenge)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if r.PostFormValue("action") != "accept" {
		if err := hydra.RejectLogoutRequest(ctx, challenge); err != nil {
			log.Printf("ory auth: reject logout: %v", err)
			s.renderAuthError(w, http.StatusBadGateway, "Unable to cancel sign-out.")
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	logoutReq, err := hydra.GetLogoutRequest(ctx, challenge)
	if err != nil {
		log.Printf("ory auth: get logout request on submit: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to verify the sign-out request.")
		return
	}
	if l.oidc.cfg.KratosAdminURL == "" || logoutReq.Subject == "" {
		log.Printf("ory auth: cannot revoke Kratos session on logout (kratosAdminUrl configured=%t, subject present=%t)", l.oidc.cfg.KratosAdminURL != "", logoutReq.Subject != "")
		s.renderAuthError(w, http.StatusBadGateway, "Unable to end your identity sessions: directory revocation is unavailable.")
		return
	}
	if err := (provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient}).DeleteSessions(ctx, logoutReq.Subject); err != nil {
		log.Printf("ory auth: kratos delete sessions: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to end your identity sessions.")
		return
	}
	redir, err := hydra.AcceptLogoutRequest(ctx, challenge)
	if err != nil {
		log.Printf("ory auth: accept logout: %v", err)
		s.renderAuthError(w, http.StatusBadGateway, "Unable to complete sign-out.")
		return
	}
	http.Redirect(w, r, redir, http.StatusFound)
}

func (s *Server) oryError(w http.ResponseWriter, _ *http.Request) {
	s.renderAuthError(w, http.StatusOK, "Sign-in could not be completed. Please try again.")
}
