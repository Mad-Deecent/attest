package decision

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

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
	if rule.Pushdown && len(ctx) > 0 {
		tuple["context"] = ctx
	}
	payload, err := json.Marshal(map[string]any{"tuple_key": tuple})
	if err != nil {
		return false, err
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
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
	var out struct {
		Allowed bool `json:"allowed"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return false, err
	}
	return out.Allowed, nil
}

// CompositeAuthorizer runs RBAC first and, when a permission enables an FGA
// rule with a configured endpoint and store, evaluates the OpenFGA check with
// optional live assurance context pushdown.
type CompositeAuthorizer struct {
	Base   Authorizer
	Rules  map[string]PermissionRule
	Client *OpenFGAClient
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
	// If no remote endpoint is configured yet, keep RBAC result so UI rules
	// can be authored before attaching a live OpenFGA instance.
	if rule.FGA.Endpoint == "" && (c.Client == nil || c.Client.Endpoint == "") {
		return true, nil
	}
	client := c.Client
	if client == nil {
		client = &OpenFGAClient{}
	}
	return client.Check(identityID, permission, resource, *rule.FGA, ctx)
}

func (c *CompositeAuthorizer) Roles(identityID string) []string {
	return c.Base.Roles(identityID)
}
