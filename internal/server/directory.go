package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mad-deecent/attest/internal/identity"
	"github.com/mad-deecent/attest/internal/provider"
)

const directoryKeycloakSecretAAD = "directory:keycloak:clientSecret"

var errNoDirectory = errors.New("no directory reader is configured")

// DirectoryConfig stores non-secret directory sync settings plus an optional
// AES-256-GCM sealed read-only Keycloak service-client secret. It is never
// returned verbatim over HTTP.
type DirectoryConfig struct {
	KeycloakBaseURL       string   `json:"keycloakBaseUrl,omitempty"`
	KeycloakRealm         string   `json:"keycloakRealm,omitempty"`
	KeycloakAdminRealm    string   `json:"keycloakAdminRealm,omitempty"`
	ClientID              string   `json:"clientId,omitempty"`
	ClientSecretEncrypted string   `json:"clientSecretEncrypted,omitempty"`
	SyncAllGroups         bool     `json:"syncAllGroups,omitempty"`
	SelectedGroups        []string `json:"selectedGroups,omitempty"`
	IgnoredGroups         []string `json:"ignoredGroups,omitempty"`
	CustomGroups          []string `json:"customGroups,omitempty"`
}

type dirSyncStats struct {
	Synced       int       `json:"synced"`
	Linked       int       `json:"linked"`
	Updated      int       `json:"updated"`
	RolesUpdated int       `json:"rolesUpdated"`
	CheckedAt    time.Time `json:"checkedAt"`
}

type directoryTracker struct {
	mu           sync.RWMutex
	gen          uint64
	snapshot     *provider.DirectorySnapshot
	lastSyncedAt *time.Time
	lastError    string
	newGroups    []provider.DirectoryGroup
}

func newDirectoryTracker() *directoryTracker { return &directoryTracker{} }

func (t *directoryTracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gen++
	t.snapshot = nil
	t.lastSyncedAt = nil
	t.lastError = ""
	t.newGroups = nil
}

func (t *directoryTracker) generation() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.gen
}

// bumpGeneration invalidates any in-flight snapshot fetched before a write
// without blanking the currently cached snapshot while a refresh runs.
func (t *directoryTracker) bumpGeneration() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.gen++
}

func (t *directoryTracker) recordSuccess(gen uint64, snap provider.DirectorySnapshot, newGroups []provider.DirectoryGroup) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gen != gen {
		return false
	}
	cp := snap
	cp.Users = slices.Clone(snap.Users)
	cp.Groups = slices.Clone(snap.Groups)
	at := snap.CheckedAt
	t.snapshot = &cp
	t.lastSyncedAt = &at
	t.lastError = ""
	t.newGroups = slices.Clone(newGroups)
	return true
}

func (t *directoryTracker) recordError(gen uint64, errMsg string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gen != gen {
		return false
	}
	t.lastError = errMsg
	return true
}

func (t *directoryTracker) state() (snap *provider.DirectorySnapshot, lastSynced *time.Time, lastErr string, newGroups []provider.DirectoryGroup) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.snapshot != nil {
		cp := *t.snapshot
		cp.Users = slices.Clone(t.snapshot.Users)
		cp.Groups = slices.Clone(t.snapshot.Groups)
		snap = &cp
	}
	if t.lastSyncedAt != nil {
		at := *t.lastSyncedAt
		lastSynced = &at
	}
	return snap, lastSynced, t.lastError, slices.Clone(t.newGroups)
}

func (s *Server) directoryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/directory", s.asConsoleAdmin(s.getDirectory))
	mux.HandleFunc("POST /v1/directory/sync", s.asConsoleAdmin(s.syncDirectory))
	mux.HandleFunc("POST /v1/directory/probe", s.asConsoleAdmin(s.probeDirectory))
	mux.HandleFunc("PUT /v1/directory/config", s.asConsoleAdmin(s.putDirectoryConfig))

	// Bundled Ory write endpoints (fail closed with 409 for all BYO providers).
	mux.HandleFunc("POST /v1/directory/users", s.asConsoleAdmin(s.createDirectoryUser))
	mux.HandleFunc("PUT /v1/directory/users/{id}", s.asConsoleAdmin(s.updateDirectoryUser))
	mux.HandleFunc("PUT /v1/directory/users/{id}/groups", s.asConsoleAdmin(s.setDirectoryUserGroups))
	mux.HandleFunc("POST /v1/directory/users/{id}/reset-password", s.asConsoleAdmin(s.resetDirectoryUserPassword))
	mux.HandleFunc("POST /v1/directory/users/{id}/revoke-sessions", s.asConsoleAdmin(s.revokeDirectoryUserSessions))
	mux.HandleFunc("DELETE /v1/directory/users/{id}", s.asConsoleAdmin(s.deleteDirectoryUser))
	mux.HandleFunc("POST /v1/directory/groups", s.asConsoleAdmin(s.createDirectoryGroup))
	mux.HandleFunc("PUT /v1/directory/groups/{name}/members", s.asConsoleAdmin(s.setDirectoryGroupMembers))
	mux.HandleFunc("DELETE /v1/directory/groups/{name}", s.asConsoleAdmin(s.deleteDirectoryGroup))
}

func normURL(raw string) string { return strings.TrimRight(strings.TrimSpace(raw), "/") }

// isBundledOryActive derives directory write capability strictly server-side.
// Never accept a client flag to enable directory writes.
func (s *Server) isBundledOryActive(l *live) bool {
	return s.bundledOry != nil &&
		s.bundledOry.KratosAdminURL != "" &&
		l != nil &&
		l.oidc != nil &&
		l.settings.Provider == "ory" &&
		normURL(l.oidc.cfg.Issuer) == normURL(s.bundledOry.HydraPublicURL) &&
		normURL(l.oidc.cfg.KratosAdminURL) == normURL(s.bundledOry.KratosAdminURL)
}

func (l *live) systemRoleList() []string {
	if l == nil || l.oidc == nil {
		return []string{"attest-admin", "attest-producer", "attest-agent"}
	}
	r := l.oidc.cfg.withDefaults().Roles
	return provider.DedupeSorted([]string{r[KindAdmin], r[KindProducer], r[KindAgent]})
}

func (s *Server) sealDirectorySecret(plaintext string) (string, error) {
	if s.secrets == nil {
		return "", statusError{http.StatusConflict, "ATTEST_SECRETS_KEY must be configured on the server before storing directory credentials"}
	}
	sealed, err := s.secrets.Seal(plaintext, directoryKeycloakSecretAAD)
	if err != nil {
		return "", statusError{http.StatusInternalServerError, "could not encrypt directory secret"}
	}
	return sealed, nil
}

func (s *Server) openDirectorySecret(cfg *DirectoryConfig) (string, error) {
	if cfg == nil || cfg.ClientSecretEncrypted == "" {
		return "", statusError{http.StatusConflict, "no directory client secret is stored"}
	}
	if s.secrets == nil {
		return "", statusError{http.StatusConflict, "ATTEST_SECRETS_KEY is required to decrypt stored directory credentials"}
	}
	plain, err := s.secrets.Open(cfg.ClientSecretEncrypted, directoryKeycloakSecretAAD)
	if err != nil {
		return "", statusError{http.StatusInternalServerError, "could not decrypt stored directory secret"}
	}
	return plain, nil
}

func (s *Server) keycloakCoordsFromIssuer(issuer string) (baseURL, realm string) {
	base, r, ok := strings.Cut(normURL(issuer), "/realms/")
	if !ok || base == "" || r == "" {
		return "", ""
	}
	decoded, err := url.PathUnescape(r)
	if err != nil {
		decoded = r
	}
	return base, decoded
}

func (s *Server) directoryReader(l *live) (reader provider.DirectoryReader, mode string, err error) {
	if l == nil || l.oidc == nil {
		return nil, "oidc-only", nil
	}
	sysRoles := l.systemRoleList()
	if s.isBundledOryActive(l) {
		return provider.KratosDirectory{
			Admin:       provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient},
			Source:      "bundled-ory",
			SystemRoles: sysRoles,
			Now:         s.now,
		}, "bundled", nil
	}
	if l.oidc.cfg.KratosAdminURL != "" {
		return provider.KratosDirectory{
			Admin:       provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient},
			Source:      "ory",
			SystemRoles: sysRoles,
			Now:         s.now,
		}, "readonly", nil
	}
	if l.settings.Provider == "keycloak" && l.settings.Directory != nil &&
		l.settings.Directory.ClientID != "" && l.settings.Directory.ClientSecretEncrypted != "" {
		secret, openErr := s.openDirectorySecret(l.settings.Directory)
		if openErr != nil {
			return nil, "readonly", openErr
		}
		dc := l.settings.Directory
		base, realm := dc.KeycloakBaseURL, dc.KeycloakRealm
		if base == "" || realm == "" {
			ib, ir := s.keycloakCoordsFromIssuer(l.oidc.cfg.Issuer)
			if base == "" {
				base = ib
			}
			if realm == "" {
				realm = ir
			}
		}
		return provider.KeycloakDirectory{
			BaseURL:        base,
			Realm:          realm,
			AdminRealm:     dc.KeycloakAdminRealm,
			ClientID:       dc.ClientID,
			ClientSecret:   secret,
			SystemRoles:    sysRoles,
			SelectedGroups: dc.SelectedGroups,
			SyncAllGroups:  dc.SyncAllGroups,
			Client:         providerClient,
			Now:            s.now,
		}, "readonly", nil
	}
	return nil, "oidc-only", nil
}

func providerFingerprint(l *live) string {
	if l == nil {
		return ""
	}
	issuer, kratos := "", ""
	if l.oidc != nil {
		issuer = normURL(l.oidc.cfg.Issuer)
		kratos = normURL(l.oidc.cfg.KratosAdminURL)
	}
	return digest(struct {
		Provider string
		Issuer   string
		Kratos   string
		Dir      *DirectoryConfig
	}{
		Provider: l.settings.Provider,
		Issuer:   issuer,
		Kratos:   kratos,
		Dir:      l.settings.Directory,
	})
}

func (s *Server) StartDirectorySync(ctx context.Context) {
	if s.discoveryInterval <= 0 {
		return
	}
	// Hydrate promptly on startup when a directory reader is already configured.
	initCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	_, _ = s.SyncDirectoryOnce(initCtx)
	cancel()

	ticker := time.NewTicker(s.discoveryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			syncCtx, c := context.WithTimeout(ctx, 15*time.Second)
			_, _ = s.SyncDirectoryOnce(syncCtx)
			c()
		}
	}
}

func (s *Server) SyncDirectoryOnce(ctx context.Context) (dirSyncStats, error) {
	l := s.cur()
	fp := providerFingerprint(l)
	gen := s.dirTracker.generation()
	reader, mode, err := s.directoryReader(l)
	if err != nil {
		s.dirTracker.recordError(gen, err.Error())
		return dirSyncStats{}, err
	}
	if reader == nil {
		return dirSyncStats{}, errNoDirectory
	}
	snap, err := reader.Snapshot(ctx)
	if err != nil {
		s.dirTracker.recordError(gen, err.Error())
		return dirSyncStats{}, err
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	cur := s.cur()
	if providerFingerprint(cur) != fp || s.dirTracker.generation() != gen {
		return dirSyncStats{}, statusError{http.StatusConflict, "identity provider changed during sync"}
	}

	now := s.now()
	if snap.CheckedAt.IsZero() {
		snap.CheckedAt = now
	}
	issuer := cur.oidc.cfg.Issuer
	existingBySub := map[string]identity.Identity{}
	for _, ident := range s.registry.List() {
		if ident.Provider != nil && ident.Provider.Issuer == issuer {
			existingBySub[ident.Provider.Subject] = ident
		}
	}

	dc := cur.settings.Directory
	sysSet := toSet(cur.systemRoleList())
	selectedSet := map[string]bool{}
	ignoredSet := map[string]bool{}
	syncAll := mode == "bundled" || (dc != nil && dc.SyncAllGroups)
	if dc != nil {
		selectedSet = toSet(dc.SelectedGroups)
		ignoredSet = toSet(dc.IgnoredGroups)
	}

	hasImportedRole := func(groups []string) bool {
		for _, g := range groups {
			if sysSet[g] || selectedSet[g] {
				return true
			}
		}
		return false
	}

	var stats dirSyncStats
	stats.CheckedAt = snap.CheckedAt
	dirty := false
	seenSub := map[string]bool{}
	for _, u := range snap.Users {
		seenSub[u.ID] = true
		kept := cur.filterPolicyRoles(u.Groups)
		prevIdent, alreadyLinked := existingBySub[u.ID]
		shouldLink := alreadyLinked || syncAll || len(kept) > 0 || (mode == "readonly" && hasImportedRole(u.Groups))
		if !shouldLink {
			continue
		}
		ident, linkErr := s.registry.Link(identity.Provider{Issuer: issuer, Subject: u.ID}, u.DisplayName, now)
		if linkErr != nil {
			return stats, linkErr
		}
		stats.Synced++
		if !alreadyLinked {
			stats.Linked++
			dirty = true
		} else if prevIdent.DisplayName != u.DisplayName {
			stats.Updated++
			dirty = true
		}
		prevRoles := slices.Clone(s.rbac.Roles(ident.ID))
		slices.Sort(prevRoles)
		if !slices.Equal(prevRoles, kept) {
			if setErr := s.rbac.SetRoles(ident.ID, kept); setErr != nil {
				return stats, setErr
			}
			stats.RolesUpdated++
			dirty = true
		}
	}
	// Reconcile removed memberships: already-linked subjects absent from the
	// authoritative snapshot lose previously synced RBAC roles.
	for sub, prevIdent := range existingBySub {
		if seenSub[sub] {
			continue
		}
		if len(s.rbac.Roles(prevIdent.ID)) > 0 {
			if setErr := s.rbac.SetRoles(prevIdent.ID, nil); setErr != nil {
				return stats, setErr
			}
			stats.RolesUpdated++
			dirty = true
		}
	}
	if dirty && s.data != "" {
		if saveErr := s.save(); saveErr != nil {
			log.Printf("save state after directory sync: %v", saveErr)
			return stats, errNotSaved
		}
	}

	var newGroups []provider.DirectoryGroup
	if mode == "readonly" && dc != nil && !dc.SyncAllGroups && (dc.ClientSecretEncrypted != "" || len(dc.SelectedGroups) > 0 || len(dc.IgnoredGroups) > 0) {
		for _, g := range snap.Groups {
			if g.Kind == provider.GroupKindSystem || selectedSet[g.Name] || ignoredSet[g.Name] {
				continue
			}
			newGroups = append(newGroups, g)
		}
	}
	s.dirTracker.recordSuccess(gen, snap, newGroups)
	return stats, nil
}

type dirUserView struct {
	ID              string     `json:"id"`
	IdentityID      string     `json:"identityId,omitempty"`
	Status          string     `json:"status,omitempty"`
	LocalProfile    bool       `json:"localProfile,omitempty"`
	Email           string     `json:"email,omitempty"`
	Phone           string     `json:"phone,omitempty"`
	Relationship    string     `json:"relationship,omitempty"`
	Notes           string     `json:"notes,omitempty"`
	Username        string     `json:"username,omitempty"`
	FirstName       string     `json:"firstName,omitempty"`
	LastName        string     `json:"lastName,omitempty"`
	DisplayName     string     `json:"displayName"`
	Groups          []string   `json:"groups"`
	Disabled        bool       `json:"disabled,omitempty"`
	Enrolled        bool       `json:"enrolled"`
	VoiceEnrolledAt *time.Time `json:"voiceEnrolledAt,omitempty"`
	FaceEnrolledAt  *time.Time `json:"faceEnrolledAt,omitempty"`
	FirstSeenAt     *time.Time `json:"firstSeenAt,omitempty"`
	LastSeenAt      *time.Time `json:"lastSeenAt,omitempty"`
	LastZone        string     `json:"lastZone,omitempty"`
	SightingCount   int        `json:"sightingCount,omitempty"`
	SnapshotRef     string     `json:"snapshotRef,omitempty"`
	SnapshotCount   int        `json:"snapshotCount,omitempty"`
	CreatedAt       *time.Time `json:"createdAt,omitempty"`
	Issuer          string     `json:"issuer,omitempty"`
	DelegationCount int        `json:"delegationCount"`
	AliasCount      int        `json:"aliasCount"`
}

type dirGroupView struct {
	Name            string                      `json:"name"`
	Kind            provider.DirectoryGroupKind `json:"kind"`
	Description     string                      `json:"description,omitempty"`
	MemberCount     int                         `json:"memberCount"`
	Permissions     []string                    `json:"permissions"`
	PermissionCount int                         `json:"permissionCount"`
	Selected        bool                        `json:"selected"`
	Ignored         bool                        `json:"ignored"`
	IsNew           bool                        `json:"isNew"`
	IsSystem        bool                        `json:"isSystem"`
	IsCustom        bool                        `json:"isCustom"`
}

type directoryConfigView struct {
	KeycloakBaseURL        string   `json:"keycloakBaseUrl,omitempty"`
	KeycloakRealm          string   `json:"keycloakRealm,omitempty"`
	KeycloakAdminRealm     string   `json:"keycloakAdminRealm,omitempty"`
	ClientID               string   `json:"clientId,omitempty"`
	ClientSecretConfigured bool     `json:"clientSecretConfigured"`
	SecretsKeyReady        bool     `json:"secretsKeyReady"`
	SyncAllGroups          bool     `json:"syncAllGroups"`
	SelectedGroups         []string `json:"selectedGroups"`
	IgnoredGroups          []string `json:"ignoredGroups"`
}

type directoryView struct {
	Mode           string                  `json:"mode"`     // bundled | readonly | oidc-only
	Source         string                  `json:"source"`   // bundled-ory | ory | keycloak | oidc | none
	Writable       bool                    `json:"writable"` // server-derived only
	Configured     bool                    `json:"configured"`
	AdminRole      string                  `json:"adminRole"`
	LastSyncedAt   *time.Time              `json:"lastSyncedAt,omitempty"`
	LastError      string                  `json:"lastError,omitempty"`
	NewGroupsCount int                     `json:"newGroupsCount"`
	NewGroups      []provider.DirectoryGroup `json:"newGroups,omitempty"`
	Config         directoryConfigView     `json:"config"`
	Users          []dirUserView           `json:"users"`
	Groups         []dirGroupView          `json:"groups"`
}

func (s *Server) buildDirectoryView(l *live) directoryView {
	snap, lastSynced, lastErr, newGroups := s.dirTracker.state()
	writable := s.isBundledOryActive(l)
	source := "none"
	mode := "oidc-only"
	configured := false
	issuer := ""
	if l.oidc != nil {
		issuer = l.oidc.cfg.Issuer
		switch {
		case writable:
			source, mode, configured = "bundled-ory", "bundled", true
		case l.oidc.cfg.KratosAdminURL != "":
			source, mode, configured = "ory", "readonly", true
		case l.settings.Provider == "keycloak":
			source, mode = "keycloak", "readonly"
			configured = l.settings.Directory != nil && l.settings.Directory.ClientID != "" && l.settings.Directory.ClientSecretEncrypted != ""
		default:
			source, mode = "oidc", "oidc-only"
		}
	}

	dc := l.settings.Directory
	cfgView := directoryConfigView{
		SecretsKeyReady: s.secrets != nil,
		SelectedGroups:  []string{},
		IgnoredGroups:   []string{},
	}
	if dc != nil {
		cfgView.KeycloakBaseURL = dc.KeycloakBaseURL
		cfgView.KeycloakRealm = dc.KeycloakRealm
		cfgView.KeycloakAdminRealm = dc.KeycloakAdminRealm
		cfgView.ClientID = dc.ClientID
		cfgView.ClientSecretConfigured = dc.ClientSecretEncrypted != ""
		cfgView.SyncAllGroups = dc.SyncAllGroups
		if len(dc.SelectedGroups) > 0 {
			cfgView.SelectedGroups = slices.Clone(dc.SelectedGroups)
		}
		if len(dc.IgnoredGroups) > 0 {
			cfgView.IgnoredGroups = slices.Clone(dc.IgnoredGroups)
		}
	} else if l.settings.Provider == "keycloak" && l.oidc != nil {
		base, realm := s.keycloakCoordsFromIssuer(l.oidc.cfg.Issuer)
		cfgView.KeycloakBaseURL = base
		cfgView.KeycloakRealm = realm
	}

	now := s.now()
	delegCounts := map[string]int{}
	for _, d := range s.delegations.List() {
		if d.RevokedAt != nil {
			continue
		}
		if d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
			continue
		}
		delegCounts[d.IdentityID]++
	}
	aliasCounts := map[string]int{}
	for _, ig := range l.settings.Integrations {
		for _, a := range ig.Aliases {
			if a.IdentityID != "" {
				aliasCounts[a.IdentityID]++
			}
		}
	}

	identBySub := map[string]identity.Identity{}
	allIdents := s.registry.List()
	for _, ident := range allIdents {
		if ident.Provider != nil && ident.Provider.Issuer == issuer {
			identBySub[ident.Provider.Subject] = ident
		}
	}

	usedIdentIDs := map[string]bool{}
	var users []dirUserView
	if snap != nil {
		for _, u := range snap.Users {
			uv := dirUserView{
				ID:          u.ID,
				Email:       u.Email,
				Username:    u.Username,
				FirstName:   u.FirstName,
				LastName:    u.LastName,
				DisplayName: u.DisplayName,
				Groups:      slices.Clone(u.Groups),
				Disabled:    u.Disabled,
				Issuer:      issuer,
			}
			if uv.Groups == nil {
				uv.Groups = []string{}
			}
			if ident, ok := identBySub[u.ID]; ok {
				usedIdentIDs[ident.ID] = true
				uv.IdentityID = ident.ID
				uv.Status = "known"
				if ident.IsUnrecognized() {
					uv.Status = "unrecognized"
				}
				if uv.Email == "" {
					uv.Email = ident.Email
				}
				uv.Phone = ident.Phone
				uv.Relationship = ident.Relationship
				uv.Notes = ident.Notes
				uv.Enrolled = ident.VoiceEnrolledAt != nil || ident.FaceEnrolledAt != nil
				uv.VoiceEnrolledAt = ident.VoiceEnrolledAt
				uv.FaceEnrolledAt = ident.FaceEnrolledAt
				uv.FirstSeenAt = ident.FirstSeenAt
				uv.LastSeenAt = ident.LastSeenAt
				uv.LastZone = ident.LastZone
				uv.SightingCount = ident.SightingCount
				uv.SnapshotRef = ident.SnapshotRef
				uv.SnapshotCount = ident.SnapshotCount
				created := ident.CreatedAt
				uv.CreatedAt = &created
				uv.DelegationCount = delegCounts[ident.ID]
				uv.AliasCount = aliasCounts[ident.ID]
			}
			users = append(users, uv)
		}
	}
	for _, ident := range allIdents {
		if usedIdentIDs[ident.ID] {
			continue
		}
		id := ident.ID
		subIssuer := ""
		if ident.Provider != nil {
			id = ident.Provider.Subject
			subIssuer = ident.Provider.Issuer
		}
		roles := s.rbac.Roles(ident.ID)
		if roles == nil {
			roles = []string{}
		}
		created := ident.CreatedAt
		status := "known"
		if ident.IsUnrecognized() {
			status = "unrecognized"
		}
		users = append(users, dirUserView{
			ID:              id,
			IdentityID:      ident.ID,
			Status:          status,
			LocalProfile:    ident.Provider == nil && !ident.IsUnrecognized(),
			Email:           ident.Email,
			Phone:           ident.Phone,
			Relationship:    ident.Relationship,
			Notes:           ident.Notes,
			DisplayName:     ident.DisplayName,
			Groups:          roles,
			Enrolled:        ident.VoiceEnrolledAt != nil || ident.FaceEnrolledAt != nil,
			VoiceEnrolledAt: ident.VoiceEnrolledAt,
			FaceEnrolledAt:  ident.FaceEnrolledAt,
			FirstSeenAt:     ident.FirstSeenAt,
			LastSeenAt:      ident.LastSeenAt,
			LastZone:        ident.LastZone,
			SightingCount:   ident.SightingCount,
			SnapshotRef:     ident.SnapshotRef,
			SnapshotCount:   ident.SnapshotCount,
			CreatedAt:       &created,
			Issuer:          subIssuer,
			DelegationCount: delegCounts[ident.ID],
			AliasCount:      aliasCounts[ident.ID],
		})
	}
	if users == nil {
		users = []dirUserView{}
	}

	adminRole := l.oryAdminRole()
	sysRoles := l.systemRoleList()
	sysSet := toSet(sysRoles)
	selectedSet := toSet(cfgView.SelectedGroups)
	ignoredSet := toSet(cfgView.IgnoredGroups)
	newSet := map[string]bool{}
	for _, ng := range newGroups {
		newSet[ng.Name] = true
	}
	customSet := map[string]bool{}
	if dc != nil {
		customSet = toSet(dc.CustomGroups)
	}
	policyRoles := l.policy().Roles

	sysDesc := map[string]string{
		adminRole: "Full console access to manage policy, integrations, and users.",
		"unknown": "Automatically assigned to unrecognized people; deny-by-default unless bound in Policy.",
	}
	if l.oidc != nil {
		r := l.oidc.cfg.withDefaults().Roles
		sysDesc[r[KindProducer]] = "Allows sensor and perception services to submit evidence."
		sysDesc[r[KindAgent]] = "Allows assistants to ask attest for permission decisions."
	}

	groupsByName := map[string]dirGroupView{}
	ensureGroup := func(name string, kind provider.DirectoryGroupKind, desc string, count int) {
		g, ok := groupsByName[name]
		if !ok {
			perms := slices.Clone(policyRoles[name])
			if perms == nil {
				perms = []string{}
			}
			slices.Sort(perms)
			g = dirGroupView{
				Name:            name,
				Kind:            kind,
				Description:     desc,
				MemberCount:     count,
				Permissions:     perms,
				PermissionCount: len(perms),
				Selected:        cfgView.SyncAllGroups || selectedSet[name] || sysSet[name],
				Ignored:         ignoredSet[name],
				IsNew:           newSet[name],
				IsSystem:        sysSet[name],
				IsCustom:        customSet[name] && !sysSet[name],
			}
		} else {
			if desc != "" && g.Description == "" {
				g.Description = desc
			}
			if count > g.MemberCount {
				g.MemberCount = count
			}
		}
		groupsByName[name] = g
	}
	for _, sr := range sysRoles {
		ensureGroup(sr, provider.GroupKindSystem, sysDesc[sr], 0)
	}
	if snap != nil {
		for _, dg := range snap.Groups {
			ensureGroup(dg.Name, dg.Kind, dg.Description, dg.MemberCount)
		}
	}
	for name := range policyRoles {
		kind := provider.GroupKindCustom
		if sysSet[name] {
			kind = provider.GroupKindSystem
		}
		ensureGroup(name, kind, sysDesc[name], 0)
	}
	if dc != nil {
		for _, name := range dc.CustomGroups {
			ensureGroup(name, provider.GroupKindCustom, "", 0)
		}
	}

	memberCounts := map[string]int{}
	for _, u := range users {
		seen := map[string]bool{}
		for _, gn := range u.Groups {
			if !seen[gn] {
				seen[gn] = true
				memberCounts[gn]++
			}
		}
	}
	groups := make([]dirGroupView, 0, len(groupsByName))
	for _, g := range groupsByName {
		if snap == nil || g.MemberCount == 0 {
			if c := memberCounts[g.Name]; c > g.MemberCount {
				g.MemberCount = c
			}
		}
		if writable {
			g.MemberCount = memberCounts[g.Name]
			g.Selected = true
		}
		groups = append(groups, g)
	}
	slices.SortFunc(groups, func(a, b dirGroupView) int {
		if a.IsSystem != b.IsSystem {
			if a.IsSystem {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})

	if newGroups == nil {
		newGroups = []provider.DirectoryGroup{}
	}
	return directoryView{
		Mode:           mode,
		Source:         source,
		Writable:       writable,
		Configured:     configured,
		AdminRole:      adminRole,
		LastSyncedAt:   lastSynced,
		LastError:      lastErr,
		NewGroupsCount: len(newGroups),
		NewGroups:      newGroups,
		Config:         cfgView,
		Users:          users,
		Groups:         groups,
	}
}

func (s *Server) getDirectory(w http.ResponseWriter, r *http.Request, _ Principal) {
	l := s.cur()
	_, lastSynced, lastErr, _ := s.dirTracker.state()
	if lastSynced == nil && lastErr == "" {
		if reader, _, err := s.directoryReader(l); err == nil && reader != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			_, _ = s.SyncDirectoryOnce(ctx)
			cancel()
		}
	}
	reply(w, http.StatusOK, s.buildDirectoryView(s.cur()))
}

func (s *Server) syncDirectory(w http.ResponseWriter, r *http.Request, _ Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	stats, err := s.SyncDirectoryOnce(ctx)
	if err != nil {
		switch {
		case errors.Is(err, errNoDirectory):
			fail(w, http.StatusConflict, "no directory reader is configured for this identity provider")
		default:
			var refusal statusError
			if errors.As(err, &refusal) {
				fail(w, refusal.status, refusal.msg)
			} else {
				fail(w, http.StatusBadGateway, err.Error())
			}
		}
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"directory": s.buildDirectoryView(s.cur()),
		"stats":     stats,
	})
}

func (s *Server) probeDirectory(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		KeycloakBaseURL    string `json:"keycloakBaseUrl"`
		KeycloakRealm      string `json:"keycloakRealm"`
		KeycloakAdminRealm string `json:"keycloakAdminRealm"`
		ClientID           string `json:"clientId"`
		ClientSecret       string `json:"clientSecret"`
	}
	if !decode(w, r, &body) {
		return
	}
	l := s.cur()
	if s.isBundledOryActive(l) {
		fail(w, http.StatusConflict, "bundled Ory is managed directly inside attest")
		return
	}
	if l.oidc != nil && l.oidc.cfg.KratosAdminURL != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		kd := provider.KratosDirectory{
			Admin:       provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient},
			Source:      "ory",
			SystemRoles: l.systemRoleList(),
			Now:         s.now,
		}
		snap, err := kd.Snapshot(ctx)
		if err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		dc := l.settings.Directory
		sel, ign, all := []string{}, []string{}, false
		if dc != nil {
			sel, ign, all = dc.SelectedGroups, dc.IgnoredGroups, dc.SyncAllGroups
		}
		reply(w, http.StatusOK, map[string]any{
			"source":         "ory",
			"groups":         snap.Groups,
			"userCount":      len(snap.Users),
			"selectedGroups": sel,
			"ignoredGroups":  ign,
			"syncAllGroups":  all,
		})
		return
	}

	dc := l.settings.Directory
	base := normURL(body.KeycloakBaseURL)
	realm := strings.TrimSpace(body.KeycloakRealm)
	adminRealm := strings.TrimSpace(body.KeycloakAdminRealm)
	clientID := strings.TrimSpace(body.ClientID)
	secret := body.ClientSecret

	if base == "" || realm == "" {
		if l.oidc != nil && l.settings.Provider == "keycloak" {
			ib, ir := s.keycloakCoordsFromIssuer(l.oidc.cfg.Issuer)
			if base == "" {
				base = ib
			}
			if realm == "" {
				realm = ir
			}
		}
	}
	if clientID == "" && dc != nil {
		clientID = dc.ClientID
	}
	if secret == "" {
		if dc == nil || dc.ClientSecretEncrypted == "" {
			fail(w, http.StatusBadRequest, "clientSecret is required to test the directory connection")
			return
		}
		// Bind stored encrypted credential to the original target.
		if !sameKeycloakTarget(dc, base, realm, adminRealm, clientID) {
			fail(w, http.StatusConflict, "changing the Keycloak URL, realm, or client ID requires entering a replacement client secret")
			return
		}
		var err error
		secret, err = s.openDirectorySecret(dc)
		if err != nil {
			var refusal statusError
			if errors.As(err, &refusal) {
				fail(w, refusal.status, refusal.msg)
			} else {
				fail(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
	}
	kd := provider.KeycloakDirectory{
		BaseURL:      base,
		Realm:        realm,
		AdminRealm:   adminRealm,
		ClientID:     clientID,
		ClientSecret: secret,
		SystemRoles:  l.systemRoleList(),
		Client:       providerClient,
		Now:          s.now,
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	res, err := kd.ProbeGroups(ctx)
	if err != nil {
		if errors.Is(err, provider.ErrInput) {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	sel, ign, all := []string{}, []string{}, false
	if dc != nil && sameKeycloakTarget(dc, base, realm, adminRealm, clientID) {
		sel, ign, all = dc.SelectedGroups, dc.IgnoredGroups, dc.SyncAllGroups
	}
	reply(w, http.StatusOK, map[string]any{
		"source":         "keycloak",
		"groups":         res.Groups,
		"userCount":      res.UserCount,
		"selectedGroups": sel,
		"ignoredGroups":  ign,
		"syncAllGroups":  all,
	})
}

func sameKeycloakTarget(dc *DirectoryConfig, base, realm, adminRealm, clientID string) bool {
	if dc == nil {
		return false
	}
	return normURL(dc.KeycloakBaseURL) == normURL(base) &&
		strings.TrimSpace(dc.KeycloakRealm) == strings.TrimSpace(realm) &&
		strings.TrimSpace(dc.KeycloakAdminRealm) == strings.TrimSpace(adminRealm) &&
		strings.TrimSpace(dc.ClientID) == strings.TrimSpace(clientID)
}

func (s *Server) putDirectoryConfig(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		KeycloakBaseURL    *string  `json:"keycloakBaseUrl"`
		KeycloakRealm      *string  `json:"keycloakRealm"`
		KeycloakAdminRealm *string  `json:"keycloakAdminRealm"`
		ClientID           *string  `json:"clientId"`
		ClientSecret       string   `json:"clientSecret"`
		SyncAllGroups      bool     `json:"syncAllGroups"`
		SelectedGroups     []string `json:"selectedGroups"`
		IgnoredGroups      []string `json:"ignoredGroups"`
	}
	if !decode(w, r, &body) {
		return
	}
	s.settingsMu.Lock()
	l := s.cur()
	if s.isBundledOryActive(l) {
		s.settingsMu.Unlock()
		fail(w, http.StatusConflict, "bundled Ory does not use external directory credentials")
		return
	}
	var sealed string
	if body.ClientSecret != "" {
		var err error
		sealed, err = s.sealDirectorySecret(body.ClientSecret)
		if err != nil {
			s.settingsMu.Unlock()
			var refusal statusError
			if errors.As(err, &refusal) {
				fail(w, refusal.status, refusal.msg)
			} else {
				fail(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
	}

	_, ok := s.updateLocked(w, func(st *Settings) error {
		next := DirectoryConfig{}
		if st.Directory != nil {
			next = *st.Directory
		}
		orig := next
		if body.KeycloakBaseURL != nil {
			next.KeycloakBaseURL = normURL(*body.KeycloakBaseURL)
		}
		if body.KeycloakRealm != nil {
			next.KeycloakRealm = strings.TrimSpace(*body.KeycloakRealm)
		}
		if body.KeycloakAdminRealm != nil {
			next.KeycloakAdminRealm = strings.TrimSpace(*body.KeycloakAdminRealm)
		}
		if body.ClientID != nil {
			next.ClientID = strings.TrimSpace(*body.ClientID)
		}
		if sealed != "" {
			if st.Provider != "keycloak" {
				return statusError{http.StatusConflict, "Keycloak directory credentials are only valid when Keycloak is connected"}
			}
			next.ClientSecretEncrypted = sealed
		} else if orig.ClientSecretEncrypted != "" && !sameKeycloakTarget(&orig, next.KeycloakBaseURL, next.KeycloakRealm, next.KeycloakAdminRealm, next.ClientID) {
			return statusError{http.StatusConflict, "changing the Keycloak URL, realm, or client ID requires entering a replacement client secret"}
		}
		next.SyncAllGroups = body.SyncAllGroups
		next.SelectedGroups = dedupeStrings(body.SelectedGroups)
		next.IgnoredGroups = dedupeStrings(body.IgnoredGroups)
		st.Directory = &next

		sysSet := toSet(l.systemRoleList())
		if st.Policy.Roles == nil {
			st.Policy.Roles = map[string][]string{}
		}
		for _, g := range next.SelectedGroups {
			if sysSet[g] {
				continue
			}
			if _, exists := st.Policy.Roles[g]; !exists {
				st.Policy.Roles[g] = []string{}
			}
		}
		return nil
	}, true)
	s.settingsMu.Unlock()
	if !ok {
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	_, syncErr := s.SyncDirectoryOnce(ctx)
	cancel()
	resp := map[string]any{"directory": s.buildDirectoryView(s.cur())}
	if syncErr != nil && !errors.Is(syncErr, errNoDirectory) {
		resp["syncError"] = syncErr.Error()
	}
	reply(w, http.StatusOK, resp)
}

/* ---------- Bundled Ory write handlers ---------- */

func (s *Server) requireBundledOryWriter(w http.ResponseWriter) (provider.KratosDirectory, *live, bool) {
	l := s.cur()
	if !s.isBundledOryActive(l) {
		fail(w, http.StatusConflict, "directory changes are read-only for external identity providers")
		return provider.KratosDirectory{}, nil, false
	}
	return provider.KratosDirectory{
		Admin:       provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient},
		Source:      "bundled-ory",
		SystemRoles: l.systemRoleList(),
		Now:         s.now,
	}, l, true
}

func activeAdminCount(list []provider.KratosIdentity, adminRole string) int {
	n := 0
	for _, ki := range list {
		if !ki.Disabled && slices.Contains(ki.Groups, adminRole) {
			n++
		}
	}
	return n
}

func (s *Server) refreshAfterWrite(ctx context.Context) {
	syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = s.SyncDirectoryOnce(syncCtx)
}

func (s *Server) writeKratosErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, provider.ErrInput):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, provider.ErrNotFound):
		fail(w, http.StatusNotFound, "no such user in directory")
	case errors.Is(err, provider.ErrConflict):
		fail(w, http.StatusConflict, "a user with that email already exists")
	default:
		fail(w, http.StatusBadGateway, err.Error())
	}
}

func (s *Server) createDirectoryUser(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Email     string   `json:"email"`
		Password  string   `json:"password"`
		FirstName string   `json:"firstName"`
		LastName  string   `json:"lastName"`
		Groups    []string `json:"groups"`
	}
	if !decode(w, r, &body) {
		return
	}
	s.settingsMu.Lock()
	kd, _, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	var cleanGroups []string
	for _, g := range body.Groups {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		ng, err := provider.NormalizeGroupName(g)
		if err != nil {
			s.settingsMu.Unlock()
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		cleanGroups = append(cleanGroups, ng)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	created, err := kd.CreateUser(ctx, provider.CreateDirectoryUser{
		Email:     body.Email,
		Password:  body.Password,
		FirstName: body.FirstName,
		LastName:  body.LastName,
		Groups:    cleanGroups,
	})
	cancel()
	if err == nil {
		s.dirTracker.bumpGeneration()
	}
	s.settingsMu.Unlock()
	if err != nil {
		s.writeKratosErr(w, err)
		return
	}
	s.refreshAfterWrite(r.Context())
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusCreated, map[string]any{
		"user":      created,
		"directory": s.buildDirectoryView(s.cur()),
	})
}

func (s *Server) updateDirectoryUser(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Email     string `json:"email"`
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
		Disabled  *bool  `json:"disabled"`
	}
	if !decode(w, r, &body) {
		return
	}
	s.settingsMu.Lock()
	kd, l, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	if body.Disabled != nil && *body.Disabled {
		list, err := kd.Admin.ListIdentities(ctx, 20)
		if err != nil {
			s.settingsMu.Unlock()
			s.writeKratosErr(w, err)
			return
		}
		adminRole := l.oryAdminRole()
		for _, ki := range list {
			if ki.ID == id && !ki.Disabled && slices.Contains(ki.Groups, adminRole) && activeAdminCount(list, adminRole) <= 1 {
				s.settingsMu.Unlock()
				fail(w, http.StatusConflict, fmt.Sprintf("cannot disable the last active %s", adminRole))
				return
			}
		}
	}
	updated, err := kd.UpdateUser(ctx, id, provider.UpdateDirectoryUser{
		Email:     body.Email,
		FirstName: body.FirstName,
		LastName:  body.LastName,
		Disabled:  body.Disabled,
	})
	if err == nil {
		if body.Disabled != nil && *body.Disabled {
			_ = kd.RevokeSessions(ctx, id)
			s.console.endBySubject(id)
		}
		s.dirTracker.bumpGeneration()
	}
	s.settingsMu.Unlock()
	if err != nil {
		s.writeKratosErr(w, err)
		return
	}
	s.refreshAfterWrite(r.Context())
	reply(w, http.StatusOK, map[string]any{
		"user":      updated,
		"directory": s.buildDirectoryView(s.cur()),
	})
}

func (s *Server) setDirectoryUserGroups(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Groups []string `json:"groups"`
	}
	if !decode(w, r, &body) {
		return
	}
	var clean []string
	for _, g := range body.Groups {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		ng, err := provider.NormalizeGroupName(g)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if !slices.Contains(clean, ng) {
			clean = append(clean, ng)
		}
	}
	slices.Sort(clean)

	s.settingsMu.Lock()
	kd, l, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	adminRole := l.oryAdminRole()
	if !slices.Contains(clean, adminRole) {
		list, err := kd.Admin.ListIdentities(ctx, 20)
		if err != nil {
			s.settingsMu.Unlock()
			s.writeKratosErr(w, err)
			return
		}
		for _, ki := range list {
			if ki.ID == id && !ki.Disabled && slices.Contains(ki.Groups, adminRole) && activeAdminCount(list, adminRole) <= 1 {
				s.settingsMu.Unlock()
				fail(w, http.StatusConflict, fmt.Sprintf("cannot remove %s from the last active administrator", adminRole))
				return
			}
		}
	}
	updated, err := kd.SetUserGroups(ctx, id, clean)
	if err == nil {
		if !slices.Contains(clean, adminRole) {
			s.console.endBySubject(id)
		}
		s.dirTracker.bumpGeneration()
	}
	s.settingsMu.Unlock()
	if err != nil {
		s.writeKratosErr(w, err)
		return
	}
	s.refreshAfterWrite(r.Context())
	reply(w, http.StatusOK, map[string]any{
		"user":      updated,
		"directory": s.buildDirectoryView(s.cur()),
	})
}

func (s *Server) resetDirectoryUserPassword(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Password       string `json:"password"`
		RevokeSessions *bool  `json:"revokeSessions"`
	}
	if !decode(w, r, &body) {
		return
	}
	revoke := body.RevokeSessions == nil || *body.RevokeSessions
	s.settingsMu.Lock()
	kd, _, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := kd.ResetPassword(ctx, id, body.Password)
	if err == nil && revoke {
		_ = kd.RevokeSessions(ctx, id)
		s.console.endBySubject(id)
	}
	s.settingsMu.Unlock()
	if err != nil {
		s.writeKratosErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{"reset": true, "sessionsRevoked": revoke})
}

func (s *Server) revokeDirectoryUserSessions(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := strings.TrimSpace(r.PathValue("id"))
	s.settingsMu.Lock()
	kd, _, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	err := kd.RevokeSessions(ctx, id)
	if errors.Is(err, provider.ErrNotFound) {
		// Ory Kratos v26 returns 404 when an existing identity has zero active
		// sessions. Only accept 404 if both the identity exists and Kratos
		// independently confirms zero active sessions.
		if _, gErr := kd.Admin.GetIdentity(ctx, id); gErr == nil {
			if hasActive, sErr := kd.Admin.HasActiveSessions(ctx, id); sErr == nil && !hasActive {
				err = nil
			} else {
				err = errors.New("could not confirm session revocation: active sessions remain or session lookup failed")
			}
		} else {
			err = gErr
		}
	}
	if err == nil {
		s.console.endBySubject(id)
	}
	s.settingsMu.Unlock()
	if err != nil {
		s.writeKratosErr(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *Server) deleteDirectoryUser(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := strings.TrimSpace(r.PathValue("id"))
	s.settingsMu.Lock()
	kd, l, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	list, err := kd.Admin.ListIdentities(ctx, 20)
	if err != nil {
		s.settingsMu.Unlock()
		s.writeKratosErr(w, err)
		return
	}
	adminRole := l.oryAdminRole()
	for _, ki := range list {
		if ki.ID == id && !ki.Disabled && slices.Contains(ki.Groups, adminRole) && activeAdminCount(list, adminRole) <= 1 {
			s.settingsMu.Unlock()
			fail(w, http.StatusConflict, fmt.Sprintf("cannot delete the last active %s", adminRole))
			return
		}
	}
	if err := kd.DeleteUser(ctx, id); err != nil {
		s.settingsMu.Unlock()
		s.writeKratosErr(w, err)
		return
	}
	s.dirTracker.bumpGeneration()
	s.console.endBySubject(id)
	issuer := l.oidc.cfg.Issuer
	localChanged := false
	for _, ident := range s.registry.List() {
		if ident.Provider != nil && ident.Provider.Issuer == issuer && ident.Provider.Subject == id {
			s.registry.Delete(ident.ID)
			s.fusion.RetireIdentity(ident.ID)
			_ = s.rbac.SetRoles(ident.ID, nil)
			s.delegations.RevokeIdentity(ident.ID, s.now())
			localChanged = true
		}
	}
	if localChanged && s.data != "" {
		if saveErr := s.save(); saveErr != nil {
			s.settingsMu.Unlock()
			log.Printf("save state after deleting directory user: %v", saveErr)
			fail(w, http.StatusInternalServerError, errNotSaved.Error())
			return
		}
	}
	s.settingsMu.Unlock()
	s.refreshAfterWrite(r.Context())
	reply(w, http.StatusOK, map[string]any{"deleted": true, "directory": s.buildDirectoryView(s.cur())})
}

func (s *Server) createDirectoryGroup(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Name      string   `json:"name"`
		MemberIDs []string `json:"memberIds"`
	}
	if !decode(w, r, &body) {
		return
	}
	name, err := provider.NormalizeGroupName(body.Name)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.settingsMu.Lock()
	kd, l, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	if slices.Contains(l.systemRoleList(), name) {
		s.settingsMu.Unlock()
		fail(w, http.StatusConflict, fmt.Sprintf("%s is a built-in system access role", name))
		return
	}
	_, ok = s.updateLocked(w, func(st *Settings) error {
		if st.Directory == nil {
			st.Directory = &DirectoryConfig{}
		}
		if !slices.Contains(st.Directory.CustomGroups, name) {
			st.Directory.CustomGroups = append(st.Directory.CustomGroups, name)
			slices.Sort(st.Directory.CustomGroups)
		}
		if st.Policy.Roles == nil {
			st.Policy.Roles = map[string][]string{}
		}
		if _, exists := st.Policy.Roles[name]; !exists {
			st.Policy.Roles[name] = []string{}
		}
		return nil
	}, true)
	if !ok {
		s.settingsMu.Unlock()
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	anyMemberChanged := false
	for _, mid := range dedupeStrings(body.MemberIDs) {
		ki, gErr := kd.Admin.GetIdentity(ctx, mid)
		if gErr != nil {
			if anyMemberChanged {
				s.dirTracker.bumpGeneration()
			}
			s.settingsMu.Unlock()
			s.writeKratosErr(w, gErr)
			return
		}
		if !slices.Contains(ki.Groups, name) {
			nextGroups := append(slices.Clone(ki.Groups), name)
			if _, sErr := kd.SetUserGroups(ctx, mid, nextGroups); sErr != nil {
				if anyMemberChanged {
					s.dirTracker.bumpGeneration()
				}
				s.settingsMu.Unlock()
				s.writeKratosErr(w, sErr)
				return
			}
			anyMemberChanged = true
		}
	}
	s.dirTracker.bumpGeneration()
	s.settingsMu.Unlock()
	s.refreshAfterWrite(r.Context())
	reply(w, http.StatusCreated, map[string]any{"name": name, "directory": s.buildDirectoryView(s.cur())})
}

func (s *Server) setDirectoryGroupMembers(w http.ResponseWriter, r *http.Request, _ Principal) {
	name, err := provider.NormalizeGroupName(r.PathValue("name"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	var body struct {
		MemberIDs []string `json:"memberIds"`
	}
	if !decode(w, r, &body) {
		return
	}
	want := toSet(dedupeStrings(body.MemberIDs))

	s.settingsMu.Lock()
	kd, l, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	list, err := kd.Admin.ListIdentities(ctx, 20)
	if err != nil {
		s.settingsMu.Unlock()
		s.writeKratosErr(w, err)
		return
	}
	adminRole := l.oryAdminRole()
	if name == adminRole {
		remaining := 0
		for _, ki := range list {
			if !ki.Disabled && want[ki.ID] {
				remaining++
			}
		}
		if remaining == 0 {
			s.settingsMu.Unlock()
			fail(w, http.StatusConflict, fmt.Sprintf("%s must keep at least one active administrator", adminRole))
			return
		}
	}

	// Two-phase update: apply additions first so a failed replacement write can
	// never leave the directory without an active administrator.
	var toAdd, toRemove []provider.KratosIdentity
	existingActiveKept := 0
	for _, ki := range list {
		has := slices.Contains(ki.Groups, name)
		should := want[ki.ID]
		if has && should && !ki.Disabled {
			existingActiveKept++
		}
		if !has && should {
			toAdd = append(toAdd, ki)
		} else if has && !should {
			toRemove = append(toRemove, ki)
		}
	}

	anyChanged := false
	addedActive := 0
	for _, ki := range toAdd {
		nextGroups := append(slices.Clone(ki.Groups), name)
		if _, sErr := kd.SetUserGroups(ctx, ki.ID, nextGroups); sErr != nil {
			if anyChanged {
				s.dirTracker.bumpGeneration()
			}
			s.settingsMu.Unlock()
			s.writeKratosErr(w, sErr)
			return
		}
		anyChanged = true
		if !ki.Disabled {
			addedActive++
		}
	}
	if name == adminRole && existingActiveKept+addedActive == 0 {
		if anyChanged {
			s.dirTracker.bumpGeneration()
		}
		s.settingsMu.Unlock()
		fail(w, http.StatusConflict, fmt.Sprintf("%s must keep at least one active administrator", adminRole))
		return
	}
	for _, ki := range toRemove {
		var nextGroups []string
		for _, g := range ki.Groups {
			if g != name {
				nextGroups = append(nextGroups, g)
			}
		}
		if _, sErr := kd.SetUserGroups(ctx, ki.ID, nextGroups); sErr != nil {
			if anyChanged {
				s.dirTracker.bumpGeneration()
			}
			s.settingsMu.Unlock()
			s.writeKratosErr(w, sErr)
			return
		}
		anyChanged = true
		if name == adminRole {
			s.console.endBySubject(ki.ID)
		}
	}
	if anyChanged {
		s.dirTracker.bumpGeneration()
	}
	s.settingsMu.Unlock()
	s.refreshAfterWrite(r.Context())
	reply(w, http.StatusOK, map[string]any{"name": name, "directory": s.buildDirectoryView(s.cur())})
}

func (s *Server) deleteDirectoryGroup(w http.ResponseWriter, r *http.Request, _ Principal) {
	name, err := provider.NormalizeGroupName(r.PathValue("name"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.settingsMu.Lock()
	kd, l, ok := s.requireBundledOryWriter(w)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	if slices.Contains(l.systemRoleList(), name) {
		s.settingsMu.Unlock()
		fail(w, http.StatusConflict, fmt.Sprintf("cannot delete built-in system access role %s", name))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	list, err := kd.Admin.ListIdentities(ctx, 20)
	if err != nil {
		s.settingsMu.Unlock()
		s.writeKratosErr(w, err)
		return
	}
	anyUserChanged := false
	for _, ki := range list {
		if !slices.Contains(ki.Groups, name) {
			continue
		}
		var nextGroups []string
		for _, g := range ki.Groups {
			if g != name {
				nextGroups = append(nextGroups, g)
			}
		}
		if _, sErr := kd.SetUserGroups(ctx, ki.ID, nextGroups); sErr != nil {
			if anyUserChanged {
				s.dirTracker.bumpGeneration()
			}
			s.settingsMu.Unlock()
			s.writeKratosErr(w, sErr)
			return
		}
		anyUserChanged = true
	}
	_, ok = s.updateLocked(w, func(st *Settings) error {
		if st.Directory != nil {
			st.Directory.CustomGroups = slices.DeleteFunc(slices.Clone(st.Directory.CustomGroups), func(g string) bool { return g == name })
		}
		if st.Policy.Roles != nil {
			delete(st.Policy.Roles, name)
		}
		return nil
	}, true)
	if ok || anyUserChanged {
		s.dirTracker.bumpGeneration()
	}
	s.settingsMu.Unlock()
	if !ok {
		return
	}
	s.refreshAfterWrite(r.Context())
	reply(w, http.StatusOK, map[string]any{"deleted": true, "directory": s.buildDirectoryView(s.cur())})
}

func toSet(in []string) map[string]bool {
	if len(in) == 0 {
		return map[string]bool{}
	}
	out := make(map[string]bool, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out[s] = true
		}
	}
	return out
}
