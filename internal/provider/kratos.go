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
	"slices"
	"strings"
	"time"
)

const (
	maxKratosSmallBody = 1 << 20 // 1 MiB
	maxKratosPageBody  = 4 << 20 // 4 MiB
)

func decodeStrictJSON(r io.Reader, limit int64, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return fmt.Errorf("response exceeded %d bytes", limit)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("trailing data after JSON document")
	}
	return nil
}

// ErrNotFound is returned by KratosAdmin.GetIdentity when the identity does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned by KratosAdmin.CreateIdentity when an identity with
// the same identifier already exists.
var ErrConflict = errors.New("conflict")

// KratosCreateIdentity describes a new password-backed identity to create via
// the Kratos Admin API. Groups are written strictly to metadata_public.groups.
type KratosCreateIdentity struct {
	Email     string
	Password  string
	FirstName string
	LastName  string
	Groups    []string
}

// KratosIdentity is the slice of an Ory Kratos identity attest consumes.
// Groups are read strictly from admin-managed metadata_public.groups, never
// from self-editable traits.
type KratosIdentity struct {
	ID          string
	SchemaID    string
	State       string
	DisplayName string
	FirstName   string
	LastName    string
	Email       string
	Groups      []string
	Disabled    bool
}

// KratosAdmin is a client for the Ory Kratos Admin API.
type KratosAdmin struct {
	BaseURL string
	Client  *http.Client
}

func (k KratosAdmin) httpClient() (*url.URL, string, *http.Client, error) {
	u, base, err := parseBaseURL(k.BaseURL, "kratosAdminUrl")
	if err != nil {
		return nil, "", nil, err
	}
	c := k.Client
	if c == nil {
		c = Client
	}
	return u, base, noRedirects(c), nil
}

// Verify checks that the Kratos Admin API answers GET /admin/identities?page_size=1
// with HTTP 200 and a JSON array.
func (k KratosAdmin) Verify(ctx context.Context) error {
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/admin/identities?page_size=1", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow; check the URL", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ory kratos admin at %s: status %d", baseURL.Host, resp.StatusCode)
	}
	var list []json.RawMessage
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, &list); err != nil || list == nil {
		return fmt.Errorf("ory kratos admin at %s: unexpected reply", baseURL.Host)
	}
	return nil
}

func (k KratosAdmin) getRawIdentity(ctx context.Context, id string) (rawKratosIdentity, error) {
	if strings.TrimSpace(id) == "" {
		return rawKratosIdentity{}, inputf("kratos identity id is required")
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return rawKratosIdentity{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/admin/identities/"+url.PathEscape(id), nil)
	if err != nil {
		return rawKratosIdentity{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return rawKratosIdentity{}, fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return rawKratosIdentity{}, fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return rawKratosIdentity{}, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return rawKratosIdentity{}, fmt.Errorf("ory kratos admin at %s: status %d", baseURL.Host, resp.StatusCode)
	}
	var raw rawKratosIdentity
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, &raw); err != nil {
		return rawKratosIdentity{}, fmt.Errorf("ory kratos admin at %s: unexpected reply", baseURL.Host)
	}
	if raw.ID == "" {
		return rawKratosIdentity{}, fmt.Errorf("ory kratos admin at %s: identity missing id", baseURL.Host)
	}
	if raw.ID != id {
		return rawKratosIdentity{}, fmt.Errorf("ory kratos admin at %s: identity id mismatch", baseURL.Host)
	}
	return raw, nil
}

// GetIdentity fetches a single identity from GET /admin/identities/{id}.
func (k KratosAdmin) GetIdentity(ctx context.Context, id string) (KratosIdentity, error) {
	raw, err := k.getRawIdentity(ctx, id)
	if err != nil {
		return KratosIdentity{}, err
	}
	return parseKratosIdentity(raw), nil
}

func (k KratosAdmin) putRawIdentity(ctx context.Context, id string, payload map[string]any, op string) (KratosIdentity, error) {
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return KratosIdentity{}, err
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return KratosIdentity{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/admin/identities/"+url.PathEscape(id), bytes.NewReader(rawBody))
	if err != nil {
		return KratosIdentity{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return KratosIdentity{}, ErrNotFound
	}
	if resp.StatusCode == http.StatusConflict {
		return KratosIdentity{}, ErrConflict
	}
	if resp.StatusCode == http.StatusBadRequest {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return KratosIdentity{}, inputf("ory kratos rejected %s%s", op, oryReason(errBody))
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: %s status %d", baseURL.Host, op, resp.StatusCode)
	}
	var updated rawKratosIdentity
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, &updated); err != nil {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: unexpected reply", baseURL.Host)
	}
	if updated.ID == "" {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: identity missing id", baseURL.Host)
	}
	return parseKratosIdentity(updated), nil
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func baseUpdatePayload(raw rawKratosIdentity) map[string]any {
	schemaID := strings.TrimSpace(raw.SchemaID)
	if schemaID == "" {
		schemaID = "default"
	}
	state := strings.TrimSpace(raw.State)
	if state == "" {
		state = "active"
	}
	payload := map[string]any{
		"schema_id": schemaID,
		"state":     state,
		"traits":    cloneMap(raw.Traits),
	}
	if raw.MetadataPublic != nil {
		payload["metadata_public"] = cloneMap(raw.MetadataPublic)
	}
	if raw.MetadataAdmin != nil {
		payload["metadata_admin"] = cloneMap(raw.MetadataAdmin)
	}
	return payload
}

// UpdateIdentity updates an identity's traits and optional active/inactive state
// via PUT /admin/identities/{id}. Credentials are intentionally omitted so
// existing password hashes are preserved.
func (k KratosAdmin) UpdateIdentity(ctx context.Context, id string, in UpdateDirectoryUser) (KratosIdentity, error) {
	email := strings.TrimSpace(in.Email)
	if !validEmail(email) {
		return KratosIdentity{}, inputf("a valid email address is required")
	}
	first := strings.TrimSpace(in.FirstName)
	last := strings.TrimSpace(in.LastName)
	if len(first) > 100 || len(last) > 100 {
		return KratosIdentity{}, inputf("first and last name must be 100 characters or fewer")
	}
	raw, err := k.getRawIdentity(ctx, id)
	if err != nil {
		return KratosIdentity{}, err
	}
	payload := baseUpdatePayload(raw)
	traits := payload["traits"].(map[string]any)
	traits["email"] = email
	if first == "" && last == "" {
		delete(traits, "name")
	} else {
		nameObj := map[string]string{}
		if first != "" {
			nameObj["first"] = first
		}
		if last != "" {
			nameObj["last"] = last
		}
		traits["name"] = nameObj
	}
	if in.Disabled != nil {
		if *in.Disabled {
			payload["state"] = "inactive"
		} else {
			payload["state"] = "active"
		}
	}
	// Never send "credentials" here; Kratos preserves existing credentials when omitted.
	return k.putRawIdentity(ctx, id, payload, "identity update")
}

// SetIdentityGroups replaces admin-managed metadata_public.groups while
// preserving all other metadata_public keys, traits, and credentials.
func (k KratosAdmin) SetIdentityGroups(ctx context.Context, id string, groups []string) (KratosIdentity, error) {
	raw, err := k.getRawIdentity(ctx, id)
	if err != nil {
		return KratosIdentity{}, err
	}
	payload := baseUpdatePayload(raw)
	meta := cloneMap(raw.MetadataPublic)
	clean := DedupeSorted(groups)
	if clean == nil {
		clean = []string{}
	}
	meta["groups"] = clean
	payload["metadata_public"] = meta
	// Never send "credentials" here; Kratos preserves existing credentials when omitted.
	return k.putRawIdentity(ctx, id, payload, "group update")
}

// ResetPassword replaces an identity's password credential while preserving
// schema_id, state, traits, metadata_public, and metadata_admin.
// Passwords are never logged or echoed in errors.
func (k KratosAdmin) ResetPassword(ctx context.Context, id, newPassword string) error {
	if len(newPassword) < 12 || len(newPassword) > 128 {
		return inputf("password must be between 12 and 128 characters")
	}
	raw, err := k.getRawIdentity(ctx, id)
	if err != nil {
		return err
	}
	payload := baseUpdatePayload(raw)
	payload["credentials"] = map[string]any{
		"password": map[string]any{
			"config": map[string]any{
				"password": newPassword,
			},
		},
	}
	_, err = k.putRawIdentity(ctx, id, payload, "password reset")
	return err
}

// DeleteIdentity removes an identity via DELETE /admin/identities/{id}.
func (k KratosAdmin) DeleteIdentity(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return inputf("kratos identity id is required")
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/admin/identities/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	return fmt.Errorf("ory kratos admin at %s: delete identity status %d", baseURL.Host, resp.StatusCode)
}

// CreateIdentity creates a new identity via POST /admin/identities with
// password credentials and admin-managed metadata_public.groups.
// Passwords are never logged or echoed in errors.
func (k KratosAdmin) CreateIdentity(ctx context.Context, in KratosCreateIdentity) (KratosIdentity, error) {
	email := strings.TrimSpace(in.Email)
	if !validEmail(email) {
		return KratosIdentity{}, inputf("a valid email address is required")
	}
	if len(in.Password) < 12 || len(in.Password) > 128 {
		return KratosIdentity{}, inputf("password must be between 12 and 128 characters")
	}
	first := strings.TrimSpace(in.FirstName)
	last := strings.TrimSpace(in.LastName)
	if len(first) > 100 || len(last) > 100 {
		return KratosIdentity{}, inputf("first and last name must be 100 characters or fewer")
	}
	traits := map[string]any{"email": email}
	if first != "" || last != "" {
		nameObj := map[string]string{}
		if first != "" {
			nameObj["first"] = first
		}
		if last != "" {
			nameObj["last"] = last
		}
		traits["name"] = nameObj
	}
	var groups []string
	for _, g := range in.Groups {
		g = strings.TrimSpace(g)
		if g != "" && !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	slices.Sort(groups)
	payload := map[string]any{
		"schema_id": "default",
		"traits":    traits,
		"credentials": map[string]any{
			"password": map[string]any{
				"config": map[string]any{
					"password": in.Password,
				},
			},
		},
	}
	if len(groups) > 0 {
		payload["metadata_public"] = map[string]any{"groups": groups}
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return KratosIdentity{}, err
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return KratosIdentity{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/admin/identities", bytes.NewReader(rawBody))
	if err != nil {
		return KratosIdentity{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusConflict {
		return KratosIdentity{}, ErrConflict
	}
	if resp.StatusCode == http.StatusBadRequest {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return KratosIdentity{}, inputf("ory kratos rejected identity%s", oryReason(errBody))
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: create identity status %d", baseURL.Host, resp.StatusCode)
	}
	var raw rawKratosIdentity
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, &raw); err != nil {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: unexpected reply", baseURL.Host)
	}
	if raw.ID == "" {
		return KratosIdentity{}, fmt.Errorf("ory kratos admin at %s: identity missing id", baseURL.Host)
	}
	return parseKratosIdentity(raw), nil
}

func validEmail(s string) bool {
	if s == "" || len(s) > 254 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return false
	}
	return true
}

// DeleteSessions revokes all active Kratos sessions for an identity via
// DELETE /admin/identities/{id}/sessions. Fails closed on 404 or any non-2xx
// so a misconfigured admin URL never reports silent logout success.
func (k KratosAdmin) DeleteSessions(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return inputf("kratos identity id is required")
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, base+"/admin/identities/"+url.PathEscape(id)+"/sessions", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
		return nil
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: ory kratos admin at %s: delete sessions status 404", ErrNotFound, baseURL.Host)
	}
	return fmt.Errorf("ory kratos admin at %s: delete sessions status %d", baseURL.Host, resp.StatusCode)
}

// HasActiveSessions checks GET /admin/identities/{id}/sessions?active=true&per_page=1
// to independently verify whether an identity currently holds any active session.
func (k KratosAdmin) HasActiveSessions(ctx context.Context, id string) (bool, error) {
	if strings.TrimSpace(id) == "" {
		return false, inputf("kratos identity id is required")
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/admin/identities/"+url.PathEscape(id)+"/sessions?active=true&per_page=1", nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
	}
	defer resp.Body.Close()
	if redirected(resp.StatusCode) {
		return false, fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return false, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("ory kratos admin at %s: list sessions status %d", baseURL.Host, resp.StatusCode)
	}
	var list []json.RawMessage
	if err := decodeStrictJSON(resp.Body, maxKratosSmallBody, &list); err != nil || list == nil {
		return false, fmt.Errorf("ory kratos admin at %s: unexpected sessions reply", baseURL.Host)
	}
	return len(list) > 0, nil
}

// ListIdentities pages through GET /admin/identities?page_size=100, following
// same-origin Link rel="next" headers up to maxPages (default 20).
func (k KratosAdmin) ListIdentities(ctx context.Context, maxPages int) ([]KratosIdentity, error) {
	if maxPages <= 0 {
		maxPages = 20
	}
	baseURL, base, client, err := k.httpClient()
	if err != nil {
		return nil, err
	}
	nextURL := base + "/admin/identities?page_size=100"
	seen := map[string]bool{}
	visitedPages := map[string]bool{}
	var out []KratosIdentity

	for page := 0; page < maxPages && nextURL != ""; page++ {
		if visitedPages[nextURL] {
			return nil, fmt.Errorf("ory kratos admin at %s: pagination cycle detected", baseURL.Host)
		}
		visitedPages[nextURL] = true
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("ory kratos admin at %s: unreachable", baseURL.Host)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxKratosPageBody+1))
		linkHeader := resp.Header.Get("Link")
		status := resp.StatusCode
		resp.Body.Close()

		if redirected(status) {
			return nil, fmt.Errorf("ory kratos admin at %s answered with a redirect (%d), which attest does not follow", baseURL.Host, status)
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("ory kratos admin at %s: status %d", baseURL.Host, status)
		}
		if readErr != nil {
			return nil, fmt.Errorf("ory kratos admin at %s: read reply: %w", baseURL.Host, readErr)
		}
		if int64(len(body)) > maxKratosPageBody {
			return nil, fmt.Errorf("ory kratos admin at %s: page response exceeded limit", baseURL.Host)
		}
		var raws []rawKratosIdentity
		dec := json.NewDecoder(bytes.NewReader(body))
		if err := dec.Decode(&raws); err != nil || raws == nil {
			return nil, fmt.Errorf("ory kratos admin at %s: unexpected reply", baseURL.Host)
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return nil, fmt.Errorf("ory kratos admin at %s: unexpected trailing data", baseURL.Host)
		}
		for _, raw := range raws {
			if raw.ID == "" || seen[raw.ID] {
				continue
			}
			seen[raw.ID] = true
			out = append(out, parseKratosIdentity(raw))
		}
		nextURL = nextKratosLink(baseURL, req.URL, linkHeader)
	}
	if nextURL != "" {
		return nil, fmt.Errorf("ory kratos admin at %s: directory exceeded %d pages; refusing partial sync", baseURL.Host, maxPages)
	}
	return out, nil
}

type rawKratosIdentity struct {
	ID             string         `json:"id"`
	SchemaID       string         `json:"schema_id"`
	State          string         `json:"state"`
	Traits         map[string]any `json:"traits"`
	MetadataPublic map[string]any `json:"metadata_public"`
	MetadataAdmin  map[string]any `json:"metadata_admin"`
}

func parseKratosIdentity(raw rawKratosIdentity) KratosIdentity {
	state := strings.TrimSpace(raw.State)
	if state == "" {
		state = "active"
	}
	out := KratosIdentity{
		ID:       raw.ID,
		SchemaID: strings.TrimSpace(raw.SchemaID),
		State:    state,
		Disabled: state == "inactive",
	}
	if email, ok := raw.Traits["email"].(string); ok {
		out.Email = strings.TrimSpace(email)
	}
	if nameObj, ok := raw.Traits["name"].(map[string]any); ok {
		if f, ok := nameObj["first"].(string); ok {
			out.FirstName = strings.TrimSpace(f)
		}
		if l, ok := nameObj["last"].(string); ok {
			out.LastName = strings.TrimSpace(l)
		}
	}
	out.DisplayName = kratosDisplayName(raw.ID, raw.Traits, out.Email)
	// RBAC groups come exclusively from admin-managed metadata_public.groups.
	// traits.groups is deliberately ignored so users can never self-assign roles.
	if list, ok := raw.MetadataPublic["groups"].([]any); ok {
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				continue
			}
			s = strings.TrimSpace(s)
			if s != "" && !slices.Contains(out.Groups, s) {
				out.Groups = append(out.Groups, s)
			}
		}
		slices.Sort(out.Groups)
	}
	return out
}

func kratosToDirectoryUser(ki KratosIdentity) DirectoryUser {
	groups := slices.Clone(ki.Groups)
	if groups == nil {
		groups = []string{}
	}
	return DirectoryUser{
		ID:          ki.ID,
		Email:       ki.Email,
		FirstName:   ki.FirstName,
		LastName:    ki.LastName,
		DisplayName: ki.DisplayName,
		Groups:      groups,
		Disabled:    ki.Disabled,
	}
}

// KratosDirectory adapts KratosAdmin to the DirectoryReader/DirectoryWriter seam.
// Server callers expose DirectoryWriter strictly when bundled Ory is active.
type KratosDirectory struct {
	Admin       KratosAdmin
	Source      string
	SystemRoles []string
	Now         func() time.Time
}

var _ DirectoryWriter = KratosDirectory{}

func (d KratosDirectory) Kind() string {
	if d.Source != "" {
		return d.Source
	}
	return "ory"
}

func (d KratosDirectory) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d KratosDirectory) Snapshot(ctx context.Context) (DirectorySnapshot, error) {
	list, err := d.Admin.ListIdentities(ctx, 20)
	if err != nil {
		return DirectorySnapshot{}, err
	}
	users := make([]DirectoryUser, len(list))
	counts := map[string]int{}
	for i, ki := range list {
		users[i] = kratosToDirectoryUser(ki)
		for _, g := range ki.Groups {
			counts[g]++
		}
	}
	sysSet := map[string]bool{}
	for _, r := range d.SystemRoles {
		if r = strings.TrimSpace(r); r != "" {
			sysSet[r] = true
			if _, exists := counts[r]; !exists {
				counts[r] = 0
			}
		}
	}
	groups := make([]DirectoryGroup, 0, len(counts))
	for name, cnt := range counts {
		kind := GroupKindGroup
		if sysSet[name] {
			kind = GroupKindSystem
		}
		groups = append(groups, DirectoryGroup{
			Name:        name,
			Kind:        kind,
			MemberCount: cnt,
		})
	}
	slices.SortFunc(groups, func(a, b DirectoryGroup) int {
		if a.Kind != b.Kind {
			if a.Kind == GroupKindSystem {
				return -1
			}
			if b.Kind == GroupKindSystem {
				return 1
			}
		}
		return strings.Compare(a.Name, b.Name)
	})
	return DirectorySnapshot{
		Source:    d.Kind(),
		Users:     users,
		Groups:    groups,
		CheckedAt: d.now(),
	}, nil
}

func (d KratosDirectory) CreateUser(ctx context.Context, in CreateDirectoryUser) (DirectoryUser, error) {
	ki, err := d.Admin.CreateIdentity(ctx, KratosCreateIdentity{
		Email:     in.Email,
		Password:  in.Password,
		FirstName: in.FirstName,
		LastName:  in.LastName,
		Groups:    in.Groups,
	})
	if err != nil {
		return DirectoryUser{}, err
	}
	return kratosToDirectoryUser(ki), nil
}

func (d KratosDirectory) UpdateUser(ctx context.Context, id string, in UpdateDirectoryUser) (DirectoryUser, error) {
	ki, err := d.Admin.UpdateIdentity(ctx, id, in)
	if err != nil {
		return DirectoryUser{}, err
	}
	return kratosToDirectoryUser(ki), nil
}

func (d KratosDirectory) SetUserGroups(ctx context.Context, id string, groups []string) (DirectoryUser, error) {
	ki, err := d.Admin.SetIdentityGroups(ctx, id, groups)
	if err != nil {
		return DirectoryUser{}, err
	}
	return kratosToDirectoryUser(ki), nil
}

func (d KratosDirectory) ResetPassword(ctx context.Context, id, newPassword string) error {
	return d.Admin.ResetPassword(ctx, id, newPassword)
}

func (d KratosDirectory) RevokeSessions(ctx context.Context, id string) error {
	return d.Admin.DeleteSessions(ctx, id)
}

func (d KratosDirectory) DeleteUser(ctx context.Context, id string) error {
	return d.Admin.DeleteIdentity(ctx, id)
}

func kratosDisplayName(id string, traits map[string]any, email string) string {
	if name, ok := traits["name"].(string); ok && strings.TrimSpace(name) != "" {
		return strings.TrimSpace(name)
	}
	if nameObj, ok := traits["name"].(map[string]any); ok {
		first, _ := nameObj["first"].(string)
		last, _ := nameObj["last"].(string)
		full := strings.TrimSpace(strings.TrimSpace(first) + " " + strings.TrimSpace(last))
		if full != "" {
			return full
		}
	}
	if username, ok := traits["username"].(string); ok && strings.TrimSpace(username) != "" {
		return strings.TrimSpace(username)
	}
	if email != "" {
		return email
	}
	return id
}

// nextKratosLink parses an RFC 8288 Link header and returns the rel="next" URL
// only if it resolves to the exact same scheme and host as baseURL.
func nextKratosLink(baseURL, currentURL *url.URL, header string) string {
	if header == "" {
		return ""
	}
	for _, part := range strings.Split(header, ",") {
		sections := strings.Split(strings.TrimSpace(part), ";")
		if len(sections) < 2 {
			continue
		}
		rawTarget := strings.TrimSpace(sections[0])
		if !strings.HasPrefix(rawTarget, "<") || !strings.HasSuffix(rawTarget, ">") {
			continue
		}
		isNext := false
		for _, param := range sections[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(k), "rel") {
				val := strings.Trim(strings.TrimSpace(v), `"`)
				if strings.EqualFold(val, "next") {
					isNext = true
					break
				}
			}
		}
		if !isNext {
			continue
		}
		target := strings.TrimSuffix(strings.TrimPrefix(rawTarget, "<"), ">")
		parsed, err := url.Parse(target)
		if err != nil {
			return ""
		}
		resolved := currentURL.ResolveReference(parsed)
		if !strings.EqualFold(resolved.Scheme, baseURL.Scheme) || !strings.EqualFold(resolved.Host, baseURL.Host) {
			return ""
		}
		return resolved.String()
	}
	return ""
}
