package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// HydraLoginRequest is the subset of Ory Hydra's OAuth2 login request object.
type HydraLoginRequest struct {
	Challenge      string         `json:"challenge"`
	Skip           bool           `json:"skip"`
	Subject        string         `json:"subject"`
	RequestURL     string         `json:"request_url"`
	RequestedScope []string       `json:"requested_scope"`
	Client         HydraClientRef `json:"client"`
}

// HydraConsentRequest is the subset of Ory Hydra's OAuth2 consent request object.
type HydraConsentRequest struct {
	Challenge                    string         `json:"challenge"`
	Skip                         bool           `json:"skip"`
	Subject                      string         `json:"subject"`
	RequestURL                   string         `json:"request_url"`
	RequestedScope               []string       `json:"requested_scope"`
	RequestedAccessTokenAudience []string       `json:"requested_access_token_audience"`
	Client                       HydraClientRef `json:"client"`
}

// HydraLogoutRequest is the subset of Ory Hydra's OAuth2 logout request object.
type HydraLogoutRequest struct {
	Challenge   string `json:"challenge"`
	Subject     string `json:"subject"`
	RPInitiated bool   `json:"rp_initiated"`
}

// HydraClientRef describes the OAuth2 client initiating a flow.
type HydraClientRef struct {
	ClientID     string         `json:"client_id"`
	ClientName   string         `json:"client_name"`
	RedirectURIs []string       `json:"redirect_uris"`
	Metadata     map[string]any `json:"metadata"`
}

// HydraConsentAccept is the body sent to PUT /admin/oauth2/auth/requests/consent/accept.
type HydraConsentAccept struct {
	GrantScope               []string            `json:"grant_scope"`
	GrantAccessTokenAudience []string            `json:"grant_access_token_audience,omitempty"`
	Remember                 bool                `json:"remember"`
	RememberFor              int                 `json:"remember_for"`
	Session                  HydraConsentSession `json:"session"`
}

// HydraConsentSession carries claims minted into ID and access tokens.
type HydraConsentSession struct {
	IDToken     map[string]any `json:"id_token,omitempty"`
	AccessToken map[string]any `json:"access_token,omitempty"`
}

// HydraFlowClient calls Ory Hydra's Admin OAuth2 login/consent/logout endpoints.
// It never follows redirects, enforces strict JSON decoding, and validates all
// returned redirect_to URLs against trusted public origins.
type HydraFlowClient struct {
	BaseURL string
	// PublicURL is Hydra's trusted public origin (issuer) for login/consent redirects.
	PublicURL string
	// LogoutOrigins lists trusted origins allowed for post-logout redirect_to (defaults to PublicURL).
	LogoutOrigins []string
	Client        *http.Client
}

func (h HydraFlowClient) httpClient() (*url.URL, string, *http.Client, error) {
	u, base, err := parseBaseURL(h.BaseURL, "hydraAdminUrl")
	if err != nil {
		return nil, "", nil, err
	}
	c := h.Client
	if c == nil {
		c = Client
	}
	return u, base, noRedirects(c), nil
}

func normalizedOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func validateRedirectURL(raw string, allowedOrigins []string) (string, error) {
	s := strings.TrimSpace(raw)
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", errors.New("hydra returned invalid redirect_to URL")
	}
	if len(allowedOrigins) == 0 {
		return "", errors.New("no trusted redirect origins configured for hydra")
	}
	got := normalizedOrigin(u)
	for _, rawAllowed := range allowedOrigins {
		if strings.TrimSpace(rawAllowed) == "" {
			continue
		}
		au, err := url.Parse(strings.TrimSpace(rawAllowed))
		if err != nil || (au.Scheme != "http" && au.Scheme != "https") || au.Host == "" {
			continue
		}
		if got == normalizedOrigin(au) {
			return u.String(), nil
		}
	}
	return "", fmt.Errorf("hydra returned redirect_to origin %q outside trusted origins", got)
}

func (h HydraFlowClient) do(ctx context.Context, method, path, queryKey, challenge string, in, out any) error {
	if strings.TrimSpace(challenge) == "" {
		return inputf("%s is required", queryKey)
	}
	baseURL, base, client, err := h.httpClient()
	if err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	target := base + path + "?" + url.Values{queryKey: {challenge}}.Encode()
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ory hydra admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return fmt.Errorf("ory hydra admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("ory hydra admin: %s %s: %d%s", method, path, resp.StatusCode, oryReason(raw))
	}
	if out == nil {
		return nil
	}
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, out); err != nil {
		return fmt.Errorf("ory hydra admin at %s: unexpected reply", baseURL.Host)
	}
	return nil
}

func (h HydraFlowClient) doRedirect(ctx context.Context, path, queryKey, challenge string, in any, allowedOrigins []string) (string, error) {
	var out *struct {
		RedirectTo string `json:"redirect_to"`
	}
	if err := h.do(ctx, http.MethodPut, path, queryKey, challenge, in, &out); err != nil {
		return "", err
	}
	if out == nil {
		return "", errors.New("ory hydra admin returned empty redirect reply")
	}
	return validateRedirectURL(out.RedirectTo, allowedOrigins)
}

func (h HydraFlowClient) authOrigins() []string {
	if strings.TrimSpace(h.PublicURL) == "" {
		return nil
	}
	return []string{h.PublicURL}
}

func (h HydraFlowClient) logoutOrigins() []string {
	if len(h.LogoutOrigins) > 0 {
		return h.LogoutOrigins
	}
	return h.authOrigins()
}

func (h HydraFlowClient) GetLoginRequest(ctx context.Context, challenge string) (HydraLoginRequest, error) {
	var out *HydraLoginRequest
	if err := h.do(ctx, http.MethodGet, "/admin/oauth2/auth/requests/login", "login_challenge", challenge, nil, &out); err != nil {
		return HydraLoginRequest{}, err
	}
	if out == nil {
		return HydraLoginRequest{}, errors.New("ory hydra admin returned null login request")
	}
	return *out, nil
}

func (h HydraFlowClient) AcceptLoginRequest(ctx context.Context, challenge, subject string, remember bool, rememberFor int) (string, error) {
	if strings.TrimSpace(subject) == "" {
		return "", inputf("login subject is required")
	}
	return h.doRedirect(ctx, "/admin/oauth2/auth/requests/login/accept", "login_challenge", challenge, map[string]any{
		"subject":      subject,
		"remember":     remember,
		"remember_for": rememberFor,
	}, h.authOrigins())
}

func (h HydraFlowClient) RejectLoginRequest(ctx context.Context, challenge, errCode, errDesc string) (string, error) {
	return h.doRedirect(ctx, "/admin/oauth2/auth/requests/login/reject", "login_challenge", challenge, map[string]any{
		"error":             errCode,
		"error_description": errDesc,
	}, h.authOrigins())
}

func (h HydraFlowClient) GetConsentRequest(ctx context.Context, challenge string) (HydraConsentRequest, error) {
	var out *HydraConsentRequest
	if err := h.do(ctx, http.MethodGet, "/admin/oauth2/auth/requests/consent", "consent_challenge", challenge, nil, &out); err != nil {
		return HydraConsentRequest{}, err
	}
	if out == nil {
		return HydraConsentRequest{}, errors.New("ory hydra admin returned null consent request")
	}
	return *out, nil
}

func (h HydraFlowClient) AcceptConsentRequest(ctx context.Context, challenge string, req HydraConsentAccept) (string, error) {
	return h.doRedirect(ctx, "/admin/oauth2/auth/requests/consent/accept", "consent_challenge", challenge, req, h.authOrigins())
}

func (h HydraFlowClient) RejectConsentRequest(ctx context.Context, challenge, errCode, errDesc string) (string, error) {
	return h.doRedirect(ctx, "/admin/oauth2/auth/requests/consent/reject", "consent_challenge", challenge, map[string]any{
		"error":             errCode,
		"error_description": errDesc,
	}, h.authOrigins())
}

func (h HydraFlowClient) GetLogoutRequest(ctx context.Context, challenge string) (HydraLogoutRequest, error) {
	var out *HydraLogoutRequest
	if err := h.do(ctx, http.MethodGet, "/admin/oauth2/auth/requests/logout", "logout_challenge", challenge, nil, &out); err != nil {
		return HydraLogoutRequest{}, err
	}
	if out == nil {
		return HydraLogoutRequest{}, errors.New("ory hydra admin returned null logout request")
	}
	return *out, nil
}

func (h HydraFlowClient) AcceptLogoutRequest(ctx context.Context, challenge string) (string, error) {
	return h.doRedirect(ctx, "/admin/oauth2/auth/requests/logout/accept", "logout_challenge", challenge, map[string]any{}, h.logoutOrigins())
}

func (h HydraFlowClient) RejectLogoutRequest(ctx context.Context, challenge string) error {
	return h.do(ctx, http.MethodPut, "/admin/oauth2/auth/requests/logout/reject", "logout_challenge", challenge, map[string]any{}, nil)
}

// KratosSession is the active session metadata returned by GET /sessions/whoami.
type KratosSession struct {
	Active   bool
	Identity KratosIdentity
}

// KratosLoginFlow is the self-service login form returned by Kratos Public.
type KratosLoginFlow struct {
	ID       string
	Action   string
	Method   string
	Messages []KratosUIMessage
	Nodes    []KratosUINode
}

// KratosUIMessage is a localized alert/info message from Kratos UI JSON.
type KratosUIMessage struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// KratosUINode is a single form element from Kratos UI JSON.
type KratosUINode struct {
	Group    string
	Type     string
	Name     string
	InputTyp string
	Value    string
	Label    string
	Required bool
	Disabled bool
}

// KratosPublicClient calls Ory Kratos Public API endpoints strictly without
// forwarding redirects or accepting mismatched ui.action origins.
type KratosPublicClient struct {
	BaseURL string
	Client  *http.Client
}

func (k KratosPublicClient) httpClient() (*url.URL, string, *http.Client, error) {
	u, base, err := parseBaseURL(k.BaseURL, "kratosPublicUrl")
	if err != nil {
		return nil, "", nil, err
	}
	c := k.Client
	if c == nil {
		c = Client
	}
	return u, base, noRedirects(c), nil
}

// Verify checks GET /health/ready returns HTTP 200 with JSON {"status":"ok"}.
func (k KratosPublicClient) Verify(ctx context.Context) error {
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/health/ready", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ory kratos public at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return fmt.Errorf("ory kratos public at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ory kratos public at %s: status %d", baseURL.Host, resp.StatusCode)
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		return fmt.Errorf("ory kratos public at %s: /health/ready did not return JSON", baseURL.Host)
	}
	var body *struct {
		Status string `json:"status"`
	}
	if err := decodeStrictJSON(resp.Body, 4096, &body); err != nil || body == nil || body.Status != "ok" {
		return fmt.Errorf("ory kratos public at %s: unexpected /health/ready reply", baseURL.Host)
	}
	return nil
}

// WhoAmI calls GET /sessions/whoami forwarding only the caller-supplied
// Kratos cookie header. Returns (session, true, nil) when active,
// (zero, false, nil) on HTTP 401, and an error on unexpected responses.
func (k KratosPublicClient) WhoAmI(ctx context.Context, cookieHeader string) (KratosSession, bool, error) {
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return KratosSession{}, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/sessions/whoami", nil)
	if err != nil {
		return KratosSession{}, false, err
	}
	if cookieHeader != "" {
		req.Header.Set("Cookie", cookieHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return KratosSession{}, false, fmt.Errorf("ory kratos public at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return KratosSession{}, false, fmt.Errorf("ory kratos public at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return KratosSession{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return KratosSession{}, false, fmt.Errorf("ory kratos public at %s: status %d", baseURL.Host, resp.StatusCode)
	}
	var raw *struct {
		Active   bool               `json:"active"`
		Identity *rawKratosIdentity `json:"identity"`
	}
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, &raw); err != nil || raw == nil {
		return KratosSession{}, false, fmt.Errorf("ory kratos public at %s: unexpected whoami reply", baseURL.Host)
	}
	if !raw.Active || raw.Identity == nil || raw.Identity.ID == "" {
		return KratosSession{}, false, nil
	}
	return KratosSession{Active: true, Identity: parseKratosIdentity(*raw.Identity)}, true, nil
}

// GetLoginFlow fetches GET /self-service/login/flows?id=<flowID> forwarding
// only the caller-supplied Kratos cookie header, and verifies that ui.action
// targets the exact same scheme and host as BaseURL so credentials can never
// be posted to a foreign origin.
func (k KratosPublicClient) GetLoginFlow(ctx context.Context, flowID, cookieHeader string) (KratosLoginFlow, error) {
	if strings.TrimSpace(flowID) == "" {
		return KratosLoginFlow{}, inputf("login flow id is required")
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return KratosLoginFlow{}, err
	}
	target := base + "/self-service/login/flows?" + url.Values{"id": {flowID}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return KratosLoginFlow{}, err
	}
	if cookieHeader != "" {
		req.Header.Set("Cookie", cookieHeader)
	}
	resp, err := client.Do(req)
	if err != nil {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return KratosLoginFlow{}, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s: status %d", baseURL.Host, resp.StatusCode)
	}
	var raw *struct {
		ID string `json:"id"`
		UI *struct {
			Action   string            `json:"action"`
			Method   string            `json:"method"`
			Messages []KratosUIMessage `json:"messages"`
			Nodes    []struct {
				Group      string `json:"group"`
				Type       string `json:"type"`
				Attributes struct {
					Name     string `json:"name"`
					Type     string `json:"type"`
					Value    any    `json:"value"`
					Required bool   `json:"required"`
					Disabled bool   `json:"disabled"`
				} `json:"attributes"`
				Meta struct {
					Label struct {
						Text string `json:"text"`
					} `json:"label"`
				} `json:"meta"`
			} `json:"nodes"`
		} `json:"ui"`
	}
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, &raw); err != nil || raw == nil || raw.UI == nil {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s: unexpected login flow reply", baseURL.Host)
	}
	if raw.ID != flowID {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s: login flow id mismatch", baseURL.Host)
	}
	actionURL, err := url.Parse(strings.TrimSpace(raw.UI.Action))
	if err != nil || (actionURL.Scheme != "http" && actionURL.Scheme != "https") || actionURL.Host == "" ||
		actionURL.User != nil || actionURL.Fragment != "" ||
		normalizedOrigin(actionURL) != normalizedOrigin(baseURL) {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s: login flow action origin mismatch", baseURL.Host)
	}
	wantPath := strings.TrimRight(baseURL.Path, "/") + "/self-service/login"
	if strings.TrimRight(actionURL.Path, "/") != wantPath {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s: login flow action path mismatch", baseURL.Host)
	}
	method := strings.ToUpper(strings.TrimSpace(raw.UI.Method))
	if method != http.MethodPost {
		return KratosLoginFlow{}, fmt.Errorf("ory kratos public at %s: login flow method must be POST", baseURL.Host)
	}
	flow := KratosLoginFlow{
		ID:       raw.ID,
		Action:   actionURL.String(),
		Method:   method,
		Messages: raw.UI.Messages,
	}
	for _, n := range raw.UI.Nodes {
		if n.Type != "input" {
			continue
		}
		var val string
		if s, ok := n.Attributes.Value.(string); ok {
			val = s
		}
		flow.Nodes = append(flow.Nodes, KratosUINode{
			Group:    n.Group,
			Type:     n.Type,
			Name:     n.Attributes.Name,
			InputTyp: n.Attributes.Type,
			Value:    val,
			Label:    n.Meta.Label.Text,
			Required: n.Attributes.Required,
			Disabled: n.Attributes.Disabled,
		})
	}
	return flow, nil
}
