package decision

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxFGARespBytes = 1 << 20 // 1 MiB

// decodeFGADecision reads one complete JSON object containing exactly one
// boolean "allowed" field (matching case-insensitively to prevent Go's
// encoding/json duplicate/case-folded key ambiguity) within maxFGARespBytes.
func decodeFGADecision(r io.Reader) (bool, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxFGARespBytes+1))
	if err != nil {
		return false, err
	}
	if int64(len(raw)) > maxFGARespBytes {
		return false, fmt.Errorf("fga response exceeded %d bytes", maxFGARespBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return false, errors.New("fga response must be a JSON object")
	}
	var allowed bool
	seenAllowed := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return false, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return false, errors.New("fga response object key must be a string")
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return false, err
		}
		if strings.EqualFold(key, "allowed") {
			if seenAllowed {
				return false, errors.New("fga response contains duplicate allowed key")
			}
			var b *bool
			if err := json.Unmarshal(val, &b); err != nil || b == nil {
				return false, errors.New("fga response allowed field must be a boolean")
			}
			allowed = *b
			seenAllowed = true
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return false, errors.New("fga response missing closing brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return false, errors.New("fga response contained trailing data")
	}
	if !seenAllowed {
		return false, errors.New("fga response missing boolean allowed field")
	}
	return allowed, nil
}

func fgaHTTPClient(base *http.Client) *http.Client {
	var cp http.Client
	if base != nil {
		cp = *base
	} else {
		cp = http.Client{Timeout: 3 * time.Second}
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}

// ContextualChecker is an optional extension of Authorizer implemented by FGA
// engines that accept live assurance context (band, zone) during Check.
type ContextualChecker interface {
	CheckWithContext(identityID, permission, resource string, ctx map[string]any) (bool, error)
}

// OpenFGAClient calls an OpenFGA HTTP /stores/{store}/check endpoint behind
// the decision.Authorizer seam. Fails closed on any transport or HTTP error.
type OpenFGAClient struct {
	Endpoint string
	StoreID  string
	HTTP     *http.Client
}

func (c *OpenFGAClient) Check(identityID, permission, resource string, rule FGARule, ctx map[string]any) (bool, error) {
	endpoint := strings.TrimRight(c.Endpoint, "/")
	if endpoint == "" {
		endpoint = strings.TrimRight(rule.Endpoint, "/")
	}
	store := c.StoreID
	if store == "" {
		store = rule.Store
	}
	if endpoint == "" || store == "" {
		return false, errors.New("fga endpoint and store are required")
	}
	obj := rule.ResourceTpl
	if obj == "" {
		obj = resource
	}
	if zone, ok := ctx["zone"].(string); ok && zone != "" {
		obj = strings.ReplaceAll(obj, "{zone}", zone)
	}
	if obj == "" {
		obj = rule.ObjectType + ":default"
	}
	tuple := map[string]any{
		"user":     "user:" + identityID,
		"relation": rule.Relation,
		"object":   obj,
	}
	body := map[string]any{"tuple_key": tuple}
	if rule.Pushdown && len(ctx) > 0 {
		body["context"] = ctx
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return false, err
	}
	client := fgaHTTPClient(c.HTTP)
	req, err := http.NewRequest(http.MethodPost, endpoint+"/stores/"+store+"/check", bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("fga check returned status %d", resp.StatusCode)
	}
	return decodeFGADecision(resp.Body)
}

// OryKetoClient calls an Ory Keto HTTP POST /relation-tuples/check endpoint
// behind the decision.Authorizer seam. Fails closed on any transport, redirect,
// decode, or non-allow HTTP error.
type OryKetoClient struct {
	Endpoint  string
	Namespace string
	HTTP      *http.Client
}

func (c *OryKetoClient) Check(identityID, permission, resource string, rule FGARule, ctx map[string]any) (bool, error) {
	endpoint := strings.TrimRight(c.Endpoint, "/")
	if endpoint == "" {
		endpoint = strings.TrimRight(rule.Endpoint, "/")
	}
	ns := strings.TrimSpace(c.Namespace)
	if ns == "" {
		ns = strings.TrimSpace(rule.ObjectType)
	}
	if ns == "" {
		ns = strings.TrimSpace(rule.Store)
	}
	obj := rule.ResourceTpl
	if obj == "" {
		obj = resource
	}
	if zone, ok := ctx["zone"].(string); ok && zone != "" {
		obj = strings.ReplaceAll(obj, "{zone}", zone)
	}
	if ns != "" && strings.HasPrefix(obj, ns+":") {
		obj = strings.TrimPrefix(obj, ns+":")
	} else if ns == "" {
		if prefix, rest, ok := strings.Cut(obj, ":"); ok && prefix != "" {
			ns, obj = prefix, rest
		}
	}
	if obj == "" {
		obj = "default"
	}
	rel := strings.TrimSpace(rule.Relation)
	if endpoint == "" || ns == "" || rel == "" {
		return false, errors.New("ory-keto endpoint, namespace, and relation are required")
	}
	body := map[string]any{
		"namespace":  ns,
		"object":     obj,
		"relation":   rel,
		"subject_id": "user:" + identityID,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return false, err
	}
	client := fgaHTTPClient(c.HTTP)
	req, err := http.NewRequest(http.MethodPost, endpoint+"/relation-tuples/check", bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusForbidden {
		allowed, err := decodeFGADecision(resp.Body)
		if err != nil {
			return false, err
		}
		if resp.StatusCode == http.StatusForbidden {
			if allowed {
				return false, errors.New("ory-keto returned contradictory 403 with allowed=true")
			}
			return false, nil
		}
		return allowed, nil
	}
	return false, fmt.Errorf("ory-keto check returned status %d", resp.StatusCode)
}

// CompositeAuthorizer runs RBAC first and, when a permission enables an FGA
// rule, dispatches to the configured OpenFGA or Ory Keto client. Unsupported
// engines and missing configuration always fail closed.
type CompositeAuthorizer struct {
	Base   Authorizer
	Rules  map[string]PermissionRule
	Client *OpenFGAClient
	Keto   *OryKetoClient
}

func (c *CompositeAuthorizer) Check(identityID, permission, resource string) (bool, error) {
	return c.CheckWithContext(identityID, permission, resource, nil)
}

func (c *CompositeAuthorizer) CheckWithContext(identityID, permission, resource string, ctx map[string]any) (bool, error) {
	ok, err := c.Base.Check(identityID, permission, resource)
	if err != nil || !ok {
		return ok, err
	}
	rule, hasRule := c.Rules[permission]
	if !hasRule || rule.FGA == nil || !rule.FGA.Enabled {
		return true, nil
	}
	switch strings.ToLower(strings.TrimSpace(rule.FGA.Engine)) {
	case "", "openfga":
		client := c.Client
		if client == nil {
			client = &OpenFGAClient{}
		}
		return client.Check(identityID, permission, resource, *rule.FGA, ctx)
	case "ory-keto", "keto":
		client := c.Keto
		if client == nil {
			client = &OryKetoClient{}
		}
		return client.Check(identityID, permission, resource, *rule.FGA, ctx)
	default:
		return false, fmt.Errorf("unsupported FGA engine %q", rule.FGA.Engine)
	}
}

func (c *CompositeAuthorizer) Roles(identityID string) []string {
	return c.Base.Roles(identityID)
}
