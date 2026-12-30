package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	kcPageSize    = 100
	kcMaxPages    = 20
	kcMaxTargets  = 100
	kcMaxGroupDep = 5
)

// KeycloakDirectory hydrates users, realm roles, and groups from a Keycloak
// realm using a dedicated read-only OAuth2 service client (client_credentials).
// It implements strictly DirectoryReader — never DirectoryWriter.
type KeycloakDirectory struct {
	BaseURL        string
	Realm          string
	AdminRealm     string
	ClientID       string
	ClientSecret   string
	SystemRoles    []string
	SelectedGroups []string
	SyncAllGroups  bool
	Client         *http.Client
	Now            func() time.Time
}

var _ DirectoryReader = KeycloakDirectory{}

func (d KeycloakDirectory) Kind() string { return "keycloak" }

func (d KeycloakDirectory) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// KeycloakProbeResult is returned by ProbeGroups for the categorized import picker.
type KeycloakProbeResult struct {
	Groups    []DirectoryGroup `json:"groups"`
	UserCount int              `json:"userCount"`
}

func validateKeycloakBaseURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", inputf("keycloakBaseUrl must be an absolute http(s) URL")
	}
	if u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return "", inputf("keycloakBaseUrl must have a valid hostname and port")
	}
	return trimmed, nil
}

func hardenedClient(base *http.Client) *http.Client {
	c := base
	if c == nil {
		c = Client
	}
	var tr *http.Transport
	if existing, ok := c.Transport.(*http.Transport); ok && existing != nil {
		tr = existing.Clone()
	} else if def, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = def.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (d KeycloakDirectory) connect(ctx context.Context) (*kcAdmin, func(), error) {
	base, err := validateKeycloakBaseURL(d.BaseURL)
	if err != nil {
		return nil, nil, err
	}
	realm := strings.TrimSpace(d.Realm)
	if realm == "" {
		return nil, nil, inputf("keycloakRealm is required")
	}
	adminRealm := strings.TrimSpace(d.AdminRealm)
	if adminRealm == "" {
		adminRealm = realm
	}
	if strings.TrimSpace(d.ClientID) == "" || d.ClientSecret == "" {
		return nil, nil, inputf("both clientId and clientSecret are required for read-only Keycloak directory sync")
	}
	a := &kcAdmin{
		client: hardenedClient(d.Client),
		base:   base,
		realm:  url.PathEscape(realm),
	}
	logout, err := a.login(ctx, url.PathEscape(adminRealm), Credential{
		ClientID:     strings.TrimSpace(d.ClientID),
		ClientSecret: d.ClientSecret,
	})
	if err != nil {
		return nil, nil, err
	}
	return a, logout, nil
}

type kcRoleRep struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type kcGroupRep struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Path      string       `json:"path"`
	SubGroups []kcGroupRep `json:"subGroups"`
}

type kcUserRep struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Enabled   *bool  `json:"enabled"`
}

func isNoiseKeycloakRole(name string, sysSet map[string]bool) bool {
	if sysSet[name] {
		return false
	}
	return name == "offline_access" || name == "uma_authorization" || strings.HasPrefix(name, "default-roles-")
}

func (d KeycloakDirectory) sysRoleSet() map[string]bool {
	out := map[string]bool{}
	for _, r := range d.SystemRoles {
		if r = strings.TrimSpace(r); r != "" {
			out[r] = true
		}
	}
	return out
}

func (a *kcAdmin) getRequiredList(ctx context.Context, path, label string, out any, isNil func() bool) error {
	status, err := a.admin(ctx, http.MethodGet, path, nil, out)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("keycloak: %s returned status %d; refusing incomplete sync", label, status)
	}
	if isNil() {
		return fmt.Errorf("keycloak: %s returned empty or null reply; refusing incomplete sync", label)
	}
	return nil
}

func (a *kcAdmin) listRealmRoles(ctx context.Context) ([]kcRoleRep, error) {
	var all []kcRoleRep
	for page := 0; page <= kcMaxPages; page++ {
		var batch []kcRoleRep
		path := fmt.Sprintf("/roles?first=%d&max=%d", page*kcPageSize, kcPageSize)
		if err := a.getRequiredList(ctx, path, "roles", &batch, func() bool { return batch == nil }); err != nil {
			return nil, err
		}
		if page == kcMaxPages {
			if len(batch) > 0 {
				return nil, fmt.Errorf("keycloak: roles exceeded %d pages; refusing incomplete sync", kcMaxPages)
			}
			break
		}
		all = append(all, batch...)
		if len(batch) < kcPageSize {
			break
		}
	}
	return all, nil
}

func (a *kcAdmin) listRealmGroups(ctx context.Context) ([]kcGroupRep, error) {
	var all []kcGroupRep
	for page := 0; page <= kcMaxPages; page++ {
		var batch []kcGroupRep
		path := fmt.Sprintf("/groups?first=%d&max=%d&briefRepresentation=true", page*kcPageSize, kcPageSize)
		if err := a.getRequiredList(ctx, path, "groups", &batch, func() bool { return batch == nil }); err != nil {
			return nil, err
		}
		if page == kcMaxPages {
			if len(batch) > 0 {
				return nil, fmt.Errorf("keycloak: groups exceeded %d pages; refusing incomplete sync", kcMaxPages)
			}
			break
		}
		flattenGroups(batch, 0, &all)
		if len(batch) < kcPageSize {
			break
		}
	}
	return all, nil
}

func flattenGroups(in []kcGroupRep, depth int, out *[]kcGroupRep) {
	if depth > kcMaxGroupDep {
		return
	}
	for _, g := range in {
		if g.ID == "" || strings.TrimSpace(g.Name) == "" {
			continue
		}
		cp := g
		cp.SubGroups = nil
		*out = append(*out, cp)
		if len(g.SubGroups) > 0 {
			flattenGroups(g.SubGroups, depth+1, out)
		}
	}
}

func (a *kcAdmin) listRoleUsers(ctx context.Context, roleName string) ([]kcUserRep, error) {
	var all []kcUserRep
	label := fmt.Sprintf("role %q users", roleName)
	for page := 0; page <= kcMaxPages; page++ {
		var batch []kcUserRep
		path := fmt.Sprintf("/roles/%s/users?first=%d&max=%d", url.PathEscape(roleName), page*kcPageSize, kcPageSize)
		if err := a.getRequiredList(ctx, path, label, &batch, func() bool { return batch == nil }); err != nil {
			return nil, err
		}
		if page == kcMaxPages {
			if len(batch) > 0 {
				return nil, fmt.Errorf("keycloak: %s exceeded %d pages; refusing incomplete sync", label, kcMaxPages)
			}
			break
		}
		all = append(all, batch...)
		if len(batch) < kcPageSize {
			break
		}
	}
	return all, nil
}

func (a *kcAdmin) listGroupMembers(ctx context.Context, groupID string) ([]kcUserRep, error) {
	var all []kcUserRep
	label := fmt.Sprintf("group %q members", groupID)
	for page := 0; page <= kcMaxPages; page++ {
		var batch []kcUserRep
		path := fmt.Sprintf("/groups/%s/members?first=%d&max=%d", url.PathEscape(groupID), page*kcPageSize, kcPageSize)
		if err := a.getRequiredList(ctx, path, label, &batch, func() bool { return batch == nil }); err != nil {
			return nil, err
		}
		if page == kcMaxPages {
			if len(batch) > 0 {
				return nil, fmt.Errorf("keycloak: %s exceeded %d pages; refusing incomplete sync", label, kcMaxPages)
			}
			break
		}
		all = append(all, batch...)
		if len(batch) < kcPageSize {
			break
		}
	}
	return all, nil
}

func (a *kcAdmin) listAllUsers(ctx context.Context) ([]kcUserRep, error) {
	var all []kcUserRep
	for page := 0; page <= kcMaxPages; page++ {
		var batch []kcUserRep
		path := fmt.Sprintf("/users?first=%d&max=%d", page*kcPageSize, kcPageSize)
		if err := a.getRequiredList(ctx, path, "users", &batch, func() bool { return batch == nil }); err != nil {
			return nil, err
		}
		if page == kcMaxPages {
			if len(batch) > 0 {
				return nil, fmt.Errorf("keycloak: users exceeded %d pages; refusing incomplete sync", kcMaxPages)
			}
			break
		}
		all = append(all, batch...)
		if len(batch) < kcPageSize {
			break
		}
	}
	return all, nil
}

func (a *kcAdmin) userCount(ctx context.Context) int {
	var n json.Number
	status, err := a.admin(ctx, http.MethodGet, "/users/count", nil, &n)
	if err != nil || status != http.StatusOK {
		return 0
	}
	v, err := n.Int64()
	if err != nil || v < 0 {
		return 0
	}
	return int(v)
}

func kcUserToDirUser(u kcUserRep) DirectoryUser {
	first := strings.TrimSpace(u.FirstName)
	last := strings.TrimSpace(u.LastName)
	email := strings.TrimSpace(u.Email)
	username := strings.TrimSpace(u.Username)
	display := strings.TrimSpace(first + " " + last)
	if display == "" {
		if email != "" {
			display = email
		} else if username != "" {
			display = username
		} else {
			display = u.ID
		}
	}
	disabled := u.Enabled != nil && !*u.Enabled
	return DirectoryUser{
		ID:          u.ID,
		Email:       email,
		Username:    username,
		FirstName:   first,
		LastName:    last,
		DisplayName: display,
		Groups:      []string{},
		Disabled:    disabled,
	}
}

func buildKeycloakCatalog(roles []kcRoleRep, groups []kcGroupRep, sysSet map[string]bool) ([]DirectoryGroup, map[string]string) {
	seen := map[string]bool{}
	groupIDs := map[string]string{}
	var out []DirectoryGroup

	for _, r := range roles {
		name := strings.TrimSpace(r.Name)
		if name == "" || seen[name] || isNoiseKeycloakRole(name, sysSet) {
			continue
		}
		seen[name] = true
		kind := GroupKindRealmRole
		if sysSet[name] {
			kind = GroupKindSystem
		}
		out = append(out, DirectoryGroup{
			Name:        name,
			Kind:        kind,
			Description: strings.TrimSpace(r.Description),
		})
	}
	for _, g := range groups {
		name := strings.TrimSpace(g.Name)
		if name == "" {
			continue
		}
		groupIDs[name] = g.ID
		if seen[name] {
			continue
		}
		seen[name] = true
		desc := ""
		if p := strings.TrimSpace(g.Path); p != "" && p != "/"+name {
			desc = p
		}
		out = append(out, DirectoryGroup{
			Name:        name,
			Kind:        GroupKindGroup,
			Description: desc,
		})
	}
	sortDirectoryGroups(out)
	return out, groupIDs
}

func sortDirectoryGroups(groups []DirectoryGroup) {
	rank := func(k DirectoryGroupKind) int {
		switch k {
		case GroupKindSystem:
			return 0
		case GroupKindRealmRole:
			return 1
		case GroupKindGroup:
			return 2
		default:
			return 3
		}
	}
	slices.SortFunc(groups, func(a, b DirectoryGroup) int {
		if rank(a.Kind) != rank(b.Kind) {
			return rank(a.Kind) - rank(b.Kind)
		}
		return strings.Compare(a.Name, b.Name)
	})
}

// ProbeGroups performs a lightweight discovery of realm roles, groups, and
// total user count for the categorized import picker modal.
func (d KeycloakDirectory) ProbeGroups(ctx context.Context) (KeycloakProbeResult, error) {
	a, logout, err := d.connect(ctx)
	if err != nil {
		return KeycloakProbeResult{}, err
	}
	defer logout()

	roles, err := a.listRealmRoles(ctx)
	if err != nil {
		return KeycloakProbeResult{}, err
	}
	groups, err := a.listRealmGroups(ctx)
	if err != nil {
		return KeycloakProbeResult{}, err
	}
	catalog, _ := buildKeycloakCatalog(roles, groups, d.sysRoleSet())
	return KeycloakProbeResult{
		Groups:    catalog,
		UserCount: a.userCount(ctx),
	}, nil
}

// Snapshot hydrates users and groups from Keycloak based on SyncAllGroups or
// SelectedGroups (always including SystemRoles when present in the realm).
func (d KeycloakDirectory) Snapshot(ctx context.Context) (DirectorySnapshot, error) {
	a, logout, err := d.connect(ctx)
	if err != nil {
		return DirectorySnapshot{}, err
	}
	defer logout()

	roles, err := a.listRealmRoles(ctx)
	if err != nil {
		return DirectorySnapshot{}, err
	}
	groups, err := a.listRealmGroups(ctx)
	if err != nil {
		return DirectorySnapshot{}, err
	}
	sysSet := d.sysRoleSet()
	catalog, groupIDs := buildKeycloakCatalog(roles, groups, sysSet)

	selectedSet := map[string]bool{}
	for _, name := range d.SelectedGroups {
		if name = strings.TrimSpace(name); name != "" {
			selectedSet[name] = true
		}
	}
	usersByID := map[string]*DirectoryUser{}
	addUser := func(u kcUserRep) *DirectoryUser {
		if u.ID == "" {
			return nil
		}
		if cur, ok := usersByID[u.ID]; ok {
			return cur
		}
		du := kcUserToDirUser(u)
		usersByID[u.ID] = &du
		return &du
	}
	if d.SyncAllGroups {
		allUsers, err := a.listAllUsers(ctx)
		if err != nil {
			return DirectorySnapshot{}, err
		}
		for _, u := range allUsers {
			addUser(u)
		}
	}

	var targets []DirectoryGroup
	for _, dg := range catalog {
		if sysSet[dg.Name] || d.SyncAllGroups || selectedSet[dg.Name] {
			targets = append(targets, dg)
		}
	}
	if len(targets) > kcMaxTargets {
		return DirectorySnapshot{}, fmt.Errorf("keycloak: %d synced roles/groups exceeds limit of %d; refusing incomplete sync", len(targets), kcMaxTargets)
	}

	memberCounts := map[string]int{}
	for _, dg := range targets {
		var members []kcUserRep
		if dg.Kind == GroupKindGroup {
			gid := groupIDs[dg.Name]
			if gid == "" {
				continue
			}
			members, err = a.listGroupMembers(ctx, gid)
		} else {
			members, err = a.listRoleUsers(ctx, dg.Name)
		}
		if err != nil {
			return DirectorySnapshot{}, err
		}
		seenInGroup := map[string]bool{}
		for _, u := range members {
			du := addUser(u)
			if du == nil || seenInGroup[du.ID] {
				continue
			}
			seenInGroup[du.ID] = true
			if !slices.Contains(du.Groups, dg.Name) {
				du.Groups = append(du.Groups, dg.Name)
			}
		}
		memberCounts[dg.Name] = len(seenInGroup)
	}

	for i := range catalog {
		catalog[i].MemberCount = memberCounts[catalog[i].Name]
	}
	users := make([]DirectoryUser, 0, len(usersByID))
	for _, du := range usersByID {
		slices.Sort(du.Groups)
		users = append(users, *du)
	}
	slices.SortFunc(users, func(a, b DirectoryUser) int {
		if a.DisplayName != b.DisplayName {
			return strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
		}
		return strings.Compare(a.ID, b.ID)
	})
	return DirectorySnapshot{
		Source:    d.Kind(),
		Users:     users,
		Groups:    catalog,
		CheckedAt: d.now(),
	}, nil
}
