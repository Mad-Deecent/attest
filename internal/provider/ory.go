package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Ory connects attest to Ory Hydra (OAuth2/OIDC) and optionally Ory Kratos
// (identity directory & metadata_public.groups RBAC). Without AdminURL it runs
// in guided OIDC mode (discovery check only). With AdminURL (and an optional
// one-time Bearer token) it idempotently ensures a public PKCE client via the
// Hydra Admin API. With KratosAdminURL it verifies Kratos Admin reachability
// without forwarding the Hydra token.
type Ory struct{ Client *http.Client }

func parseBaseURL(raw, field string) (*url.URL, string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, "", inputf("%s must be an absolute http(s) URL without query, fragment, or userinfo", field)
	}
	return u, trimmed, nil
}

func (o Ory) Connect(ctx context.Context, req Request) (Result, error) {
	_, hydraBase, err := parseBaseURL(req.URL, "url")
	if err != nil {
		return Result{}, err
	}
	cred := req.Credential
	if cred.user() {
		return Result{}, inputf("username/password grants are not supported; use guided OIDC setup or the Hydra Admin API")
	}
	if cred.service() {
		return Result{}, inputf("client_credentials are not used by Ory; leave credentials empty for guided OIDC or set adminUrl with an optional bearer token")
	}
	if cred.token() && strings.TrimSpace(req.AdminURL) == "" {
		return Result{}, inputf("adminUrl is required when an admin token is provided")
	}
	public, err := url.Parse(strings.TrimRight(req.PublicURL, "/"))
	if err != nil || (public.Scheme != "http" && public.Scheme != "https") || public.Host == "" {
		return Result{}, inputf("attest's public URL must be set first")
	}

	var adminBase string
	if strings.TrimSpace(req.AdminURL) != "" {
		_, adminBase, err = parseBaseURL(req.AdminURL, "adminUrl")
		if err != nil {
			return Result{}, err
		}
	}
	var kratosURL *url.URL
	var kratosBase string
	if strings.TrimSpace(req.KratosAdminURL) != "" {
		kratosURL, kratosBase, err = parseBaseURL(req.KratosAdminURL, "kratosAdminUrl")
		if err != nil {
			return Result{}, err
		}
	}
	var kratosPubURL *url.URL
	var kratosPubBase string
	if strings.TrimSpace(req.KratosPublicURL) != "" {
		if strings.TrimSpace(req.AdminURL) == "" {
			return Result{}, inputf("adminUrl is required when kratosPublicUrl is set to enable the built-in /auth UI")
		}
		kratosPubURL, kratosPubBase, err = parseBaseURL(req.KratosPublicURL, "kratosPublicUrl")
		if err != nil {
			return Result{}, err
		}
	}

	clientID := strings.TrimSpace(req.ClientID)
	if clientID == "" {
		clientID = defaultEnrollClient
	}

	httpClient := o.Client
	if httpClient == nil {
		httpClient = Client
	}

	issuer, err := Discover(ctx, httpClient, hydraBase)
	if err != nil {
		return Result{}, err
	}
	res := Result{
		Issuer:     issuer,
		ClientID:   clientID,
		RolesClaim: "groups",
		Changes:    []Change{},
	}

	// Run read-only prerequisite checks before mutating Hydra clients.
	var dirChanges []Change
	if kratosBase != "" {
		ka := KratosAdmin{BaseURL: kratosBase, Client: httpClient}
		if err := ka.Verify(ctx); err != nil {
			return res, err
		}
		res.KratosAdminURL = kratosBase
		dirChanges = append(dirChanges, Change{
			Object: "directory",
			Name:   kratosURL.Host,
			Action: "found",
			Note:   "verified Ory Kratos Admin API (groups read from metadata_public.groups)",
		})
	}

	if kratosPubBase != "" {
		kp := KratosPublicClient{BaseURL: kratosPubBase, Client: httpClient}
		if err := kp.Verify(ctx); err != nil {
			return res, err
		}
		res.KratosPublicURL = kratosPubBase
		dirChanges = append(dirChanges, Change{
			Object: "auth-ui",
			Name:   kratosPubURL.Host,
			Action: "found",
			Note:   "verified Ory Kratos Public API for native /auth login",
		})
	}

	if adminBase != "" {
		a := &oryAdmin{
			client: noRedirects(httpClient),
			base:   adminBase,
			token:  cred.Token,
		}
		change, err := a.ensureClient(ctx, clientID, public)
		if err != nil {
			return res, err
		}
		res.HydraAdminURL = adminBase
		res.Changes = append(res.Changes, change)
	}

	res.Changes = append(res.Changes, dirChanges...)

	if adminBase != "" && kratosBase == "" && len(req.Roles) > 0 {
		adminRole := req.Roles[0]
		res.Changes = append(res.Changes, Change{
			Object: "role grant",
			Name:   adminRole,
			Action: "skipped",
			Note:   "ory: assign " + adminRole + " in Kratos metadata_public.groups (or your Hydra consent groups claim)",
		})
	}
	return res, nil
}

type oryAdmin struct {
	client *http.Client
	base   string
	token  string
}

func (a *oryAdmin) send(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	target := a.base + path
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, err := a.client.Do(req)
	u, _ := url.Parse(target)
	if err != nil {
		return 0, fmt.Errorf("ory hydra admin at %s: unreachable", u.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return 0, fmt.Errorf("ory hydra admin at %s answered with a redirect (%d), which attest does not follow; check the URL", u.Host, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, fmt.Errorf("ory hydra admin at %s: read reply: %w", u.Host, err)
	}
	if resp.StatusCode == http.StatusNotFound && method == http.MethodGet {
		return resp.StatusCode, nil
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return resp.StatusCode, fmt.Errorf("ory hydra admin refused the request (%d%s)", resp.StatusCode, oryReason(raw))
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return resp.StatusCode, fmt.Errorf("ory hydra admin: %s %s: %d%s", method, path, resp.StatusCode, oryReason(raw))
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("ory hydra admin: %s %s: unexpected reply", method, path)
		}
	}
	return resp.StatusCode, nil
}

func oryReason(raw []byte) string {
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		Hint        string `json:"error_hint"`
	}
	_ = json.Unmarshal(raw, &e)
	for _, s := range []string{e.Description, e.Hint, e.Error} {
		if s != "" {
			return ": " + s
		}
	}
	return ""
}

// ensureClient ensures a public authorization-code OAuth2 client in Ory Hydra
// with token_endpoint_auth_method="none". An existing client is only ever
// added to: redirect URI, CORS origin, grant/response types, and scopes.
func (a *oryAdmin) ensureClient(ctx context.Context, clientID string, public *url.URL) (Change, error) {
	change := Change{Object: "client", Name: clientID, Action: "found"}
	redirect := public.String() + "/enroll/callback"
	origin := public.Scheme + "://" + public.Host
	clientPath := "/admin/clients/" + url.PathEscape(clientID)

	var existing map[string]any
	status, err := a.send(ctx, http.MethodGet, clientPath, nil, &existing)
	if err != nil {
		return change, err
	}
	if status == http.StatusNotFound {
		payload := map[string]any{
			"client_id":                  clientID,
			"client_name":                "attest enrollment",
			"token_endpoint_auth_method": "none",
			"grant_types":                []string{"authorization_code"},
			"response_types":             []string{"code"},
			"scope":                      "openid profile email",
			"redirect_uris":              []string{redirect},
			"allowed_cors_origins":       []string{origin},
			"skip_consent":               true,
			"metadata":                   map[string]any{"managed_by": "attest"},
		}
		if _, err := a.send(ctx, http.MethodPost, "/admin/clients", payload, nil); err != nil {
			return change, err
		}
		change.Action = "created"
		return change, nil
	}
	if existing == nil {
		return change, fmt.Errorf("ory hydra admin: GET %s: empty client reply", clientPath)
	}

	authMethod, _ := existing["token_endpoint_auth_method"].(string)
	if authMethod != "none" {
		return change, fmt.Errorf("%w: client %s already exists and is confidential; choose another client id", ErrInput, clientID)
	}
	var notes []string
	if add(existing, "redirect_uris", redirect) {
		notes = append(notes, "added redirect URI "+redirect)
	}
	if add(existing, "allowed_cors_origins", origin) {
		notes = append(notes, "added CORS origin "+origin)
	}
	if add(existing, "grant_types", "authorization_code") {
		notes = append(notes, "enabled authorization_code grant")
	}
	if add(existing, "response_types", "code") {
		notes = append(notes, "enabled code response type")
	}
	scopeStr, _ := existing["scope"].(string)
	scopes := strings.Fields(scopeStr)
	scopeChanged := false
	for _, want := range []string{"openid", "profile"} {
		if !slices.Contains(scopes, want) {
			scopes = append(scopes, want)
			scopeChanged = true
		}
	}
	if scopeChanged {
		existing["scope"] = strings.Join(scopes, " ")
		notes = append(notes, "added openid/profile scopes")
	}
	if skip, _ := existing["skip_consent"].(bool); !skip {
		if isAttestOwnedFirstPartyClient(existing, redirect, origin) {
			existing["skip_consent"] = true
			notes = append(notes, "enabled skip_consent for first-party sign-in")
		}
	}
	if len(notes) == 0 {
		return change, nil
	}
	if _, err := a.send(ctx, http.MethodPut, clientPath, existing, nil); err != nil {
		return change, err
	}
	change.Action = "updated"
	change.Note = strings.Join(notes, "; ")
	return change, nil
}

// isAttestOwnedFirstPartyClient verifies that an existing Hydra client is
// explicitly managed by attest, has no foreign redirect URIs or CORS origins,
// and only requests standard first-party identity scopes before enabling
// skip_consent.
func isAttestOwnedFirstPartyClient(existing map[string]any, wantRedirect, wantOrigin string) bool {
	meta, _ := existing["metadata"].(map[string]any)
	if owner, _ := meta["managed_by"].(string); owner != "attest" {
		return false
	}
	if !onlyString(existing["redirect_uris"], wantRedirect) {
		return false
	}
	if !onlyString(existing["allowed_cors_origins"], wantOrigin) {
		return false
	}
	scopeStr, _ := existing["scope"].(string)
	for _, sc := range strings.Fields(scopeStr) {
		if !slices.Contains([]string{"openid", "profile", "email"}, sc) {
			return false
		}
	}
	return true
}

func onlyString(raw any, want string) bool {
	list, ok := raw.([]any)
	if !ok || len(list) != 1 {
		return false
	}
	got, ok := list[0].(string)
	return ok && got == want
}
