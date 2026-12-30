package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mad-deecent/attest/internal/assurance"
	"github.com/mad-deecent/attest/internal/decision"
	"github.com/mad-deecent/attest/internal/identity"
	"github.com/mad-deecent/attest/internal/integration"
	"github.com/mad-deecent/attest/internal/provider"
)

// Settings are what an operator changes while attest runs: how to reach the
// identity provider, where people reach attest, and policy. They live in the
// data file next to identities; a config file only seeds them.
type Settings struct {
	// SetupComplete ends first-run setup: the setup code stops working and
	// only admin credentials can change settings.
	SetupComplete bool   `json:"setupComplete"`
	PublicURL     string `json:"publicUrl,omitempty"`
	// Provider says how the connection was made: keycloak, ory, oidc, or config.
	Provider     string                    `json:"provider,omitempty"`
	OIDC         *OIDCConfig               `json:"oidc,omitempty"`
	Policy       decision.Policy           `json:"policy"`
	Integrations []integration.Integration `json:"integrations,omitempty"`
	// Seeds are digests of the config-file values last applied, per field.
	// A config file value is applied again only when it changes, so editing
	// the file still works and a restart does not undo changes made since.
	Seeds map[string]string `json:"seeds,omitempty"`
}

// live is the settings in force and everything derived from them. It is
// replaced whole, never changed: a request loads it once and sees one
// consistent connection and policy throughout.
type live struct {
	settings  Settings
	oidc      *oidcVerifier
	public    *url.URL
	evaluator *decision.Evaluator
}

func (l *live) enrolling() bool {
	return l.oidc != nil && l.oidc.cfg.ClientID != "" && l.public != nil
}

func (l *live) policy() decision.Policy { return l.settings.Policy }

func (s *Server) cur() *live { return s.live.Load() }

// build derives a live configuration from settings without applying it.
func (s *Server) build(st Settings) (*live, error) {
	l := &live{settings: st}
	if st.OIDC != nil {
		if st.OIDC.Issuer == "" {
			return nil, errors.New("oidc.issuer is required")
		}
		cfg := st.OIDC.withDefaults()
		if cfg.HydraAdminURL != "" {
			u, err := parsePublicURL(cfg.HydraAdminURL)
			if err != nil {
				return nil, errors.New("oidc.hydraAdminUrl must be an absolute http(s) URL")
			}
			cfg.HydraAdminURL = u.String()
		}
		if cfg.KratosAdminURL != "" {
			u, err := parsePublicURL(cfg.KratosAdminURL)
			if err != nil {
				return nil, errors.New("oidc.kratosAdminUrl must be an absolute http(s) URL")
			}
			cfg.KratosAdminURL = u.String()
		}
		if cfg.KratosPublicURL != "" {
			u, err := parsePublicURL(cfg.KratosPublicURL)
			if err != nil {
				return nil, errors.New("oidc.kratosPublicUrl must be an absolute http(s) URL")
			}
			cfg.KratosPublicURL = u.String()
		}
		l.oidc = &oidcVerifier{cfg: cfg}
	}
	if st.PublicURL != "" {
		u, err := parsePublicURL(st.PublicURL)
		if err != nil {
			return nil, err
		}
		l.public = u
	}
	// Startup and runtime share this check: whatever apply accepts, New
	// must accept after a restart.
	if l.oidc != nil && l.oidc.cfg.ClientID != "" && l.public == nil {
		return nil, errors.New("publicUrl must be an absolute http(s) URL when oidc.clientId is set")
	}
	authz := decision.Authorizer(s.rbac)
	if len(st.Policy.Rules) > 0 {
		authz = &decision.CompositeAuthorizer{
			Base:  s.rbac,
			Rules: st.Policy.Rules,
		}
	}
	l.evaluator = &decision.Evaluator{
		Policy:      st.Policy,
		Fusion:      s.fusion,
		Authz:       authz,
		Delegations: s.delegations,
		Bands:       assurance.Static{},
	}
	return l, nil
}

var errNotSaved = errors.New("could not save state")

// statusError is a refusal with its own HTTP status.
type statusError struct {
	status int
	msg    string
}

func (e statusError) Error() string { return e.msg }

var errNoData = statusError{http.StatusConflict,
	"settings need a data file to survive a restart: start attest with -data, or set data in the config file"}

// apply saves settings and then puts them in force. If they cannot be saved,
// nothing changes. Callers hold settingsMu.
func (s *Server) apply(st Settings) (*live, error) {
	return s.applyRoles(st, false)
}

// applyRoles is apply, also redefining roles from st.Policy when asked. The
// role change is written in the same save and made in memory only after it
// succeeds, under saveMu: a failed save changes nothing, so there is nothing
// to undo that a concurrent role assignment could be lost in.
func (s *Server) applyRoles(st Settings, roles bool) (*live, error) {
	if s.data == "" {
		return nil, errNoData
	}
	l, err := s.build(st)
	if err != nil {
		return nil, err
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	assignments := s.rbac.Assignments()
	if roles {
		assignments = decision.Prune(assignments, st.Policy.Roles)
	}
	if err := s.writeLocked(st, assignments); err != nil {
		log.Printf("save state: %v", err)
		return nil, errNotSaved
	}
	if roles {
		s.rbac.Redefine(st.Policy.Roles)
	}
	s.live.Store(l)
	return l, nil
}

// preparePolicy fills in the default ladder and validates, the same at
// startup and at runtime.
func preparePolicy(p decision.Policy) (decision.Policy, error) {
	if len(p.Bands) == 0 {
		p.Bands = assurance.DefaultLadder()
	}
	if p.Permissions == nil {
		p.Permissions = map[string]string{}
	}
	if p.Agents == nil {
		p.Agents = map[string][]string{}
	}
	return p, p.Validate()
}

func parsePublicURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("publicUrl must be an absolute http(s) URL")
	}
	return u, nil
}

func digest(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// seed applies the config file's settings that changed in the file since
// they were last applied, and reports whether anything did. A changed value
// replaces the stored one whole; when that overrides a change made at
// runtime, it says so in the log. Role assignments are not seeded here: they
// are role state, seeded once by New.
func seed(st *Settings, cfg Config) (bool, error) {
	changed := false
	take := func(field string, value, stored any, set func()) {
		d := digest(value)
		old := st.Seeds[field]
		if old == d {
			return
		}
		if now := digest(stored); !reflect.ValueOf(stored).IsZero() && now != old && now != d {
			log.Printf("config file: %s changed in the file and replaces the value set at runtime", field)
		}
		if st.Seeds == nil {
			st.Seeds = map[string]string{}
		}
		st.Seeds[field] = d
		set()
		changed = true
	}
	if cfg.OIDC != nil {
		take("oidc", cfg.OIDC, st.OIDC, func() {
			o := *cfg.OIDC
			st.OIDC, st.Provider = &o, "config"
		})
	}
	if cfg.PublicURL != "" {
		public := strings.TrimRight(cfg.PublicURL, "/")
		take("publicUrl", public, st.PublicURL, func() { st.PublicURL = public })
	}
	policy := cfg.Policy
	policy.Assignments = nil
	if !reflect.ValueOf(policy).IsZero() {
		prepared, err := preparePolicy(policy)
		if err != nil {
			return false, err
		}
		take("policy", prepared, st.Policy, func() { st.Policy = prepared })
	}
	// A config file that brings its own provider or admin token has done
	// setup's job.
	done := cfg.OIDC != nil || slices.ContainsFunc(mapValues(cfg.Tokens), func(p Principal) bool { return p.Kind == KindAdmin })
	if cfg.ResetSetup {
		done = false
	}
	if st.SetupComplete != done && (done || cfg.ResetSetup) {
		st.SetupComplete = done
		changed = true
	}
	return changed, nil
}

func mapValues[K comparable, V any](m map[K]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// providerView is the connection as the API shows it, defaults filled in.
type providerView struct {
	Kind          string `json:"kind"`
	AuthUIEnabled bool   `json:"authUiEnabled,omitempty"`
	OIDCConfig
}

type settingsView struct {
	SetupComplete bool              `json:"setupComplete"`
	PublicURL     string            `json:"publicUrl"`
	Provider      *providerView     `json:"provider"`
	BundledOry    *BundledOryConfig `json:"bundledOry,omitempty"`
	Policy        decision.Policy   `json:"policy"`
}

func (l *live) providerView() *providerView {
	if l.oidc == nil {
		return nil
	}
	return &providerView{
		Kind:          l.settings.Provider,
		AuthUIEnabled: l.oidc.cfg.HydraAdminURL != "" && l.oidc.cfg.KratosPublicURL != "",
		OIDCConfig:    l.oidc.cfg,
	}
}

func (s *Server) settingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/settings", s.asAdmin(s.getSettings))
	mux.HandleFunc("POST /v1/settings/provider", s.asAdmin(s.connectProvider))
	mux.HandleFunc("POST /v1/settings/provider/sync", s.asConsoleAdmin(s.syncProviderGroups))
	mux.HandleFunc("GET /v1/settings/ory/admin-status", s.asAdmin(s.oryAdminStatus))
	mux.HandleFunc("POST /v1/settings/ory/bootstrap-admin", s.asAdmin(s.oryBootstrapAdmin))
	mux.HandleFunc("GET /v1/settings/public-url", s.asAdmin(s.getPublicURL))
	mux.HandleFunc("PUT /v1/settings/public-url", s.asAdmin(s.putPublicURL))
	mux.HandleFunc("GET /v1/settings/policy", s.asAdmin(s.getPolicy))
	mux.HandleFunc("PUT /v1/settings/policy", s.asAdmin(s.putPolicy))
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request, _ Principal) {
	l := s.cur()
	reply(w, http.StatusOK, settingsView{
		SetupComplete: l.settings.SetupComplete,
		PublicURL:     l.settings.PublicURL,
		Provider:      l.providerView(),
		BundledOry:    s.bundledOry,
		Policy:        l.policy(),
	})
}

func (l *live) oryAdminRole() string {
	if l.oidc != nil {
		if r := strings.TrimSpace(l.oidc.cfg.Roles[KindAdmin]); r != "" {
			return r
		}
	}
	return "attest-admin"
}

// oryAdminStatus reports whether Kratos Admin is configured and how many
// identities already carry the administrator role in metadata_public.groups.
// Returns counts only — never personal data.
func (s *Server) oryAdminStatus(w http.ResponseWriter, r *http.Request, _ Principal) {
	l := s.cur()
	kratosURL := ""
	if r.URL.Query().Get("source") == "bundled" {
		if l.settings.SetupComplete || s.bundledOry == nil || s.bundledOry.KratosAdminURL == "" {
			reply(w, http.StatusOK, map[string]any{"supported": false})
			return
		}
		kratosURL = s.bundledOry.KratosAdminURL
	} else if l.oidc != nil && l.oidc.cfg.KratosAdminURL != "" {
		kratosURL = l.oidc.cfg.KratosAdminURL
	} else if !l.settings.SetupComplete && s.bundledOry != nil && s.bundledOry.KratosAdminURL != "" {
		kratosURL = s.bundledOry.KratosAdminURL
	}
	if kratosURL == "" {
		reply(w, http.StatusOK, map[string]any{"supported": false})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	list, err := (provider.KratosAdmin{BaseURL: kratosURL, Client: providerClient}).ListIdentities(ctx, 20)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	adminRole := l.oryAdminRole()
	adminCount := 0
	for _, ident := range list {
		if slices.Contains(ident.Groups, adminRole) {
			adminCount++
		}
	}
	reply(w, http.StatusOK, map[string]any{
		"supported":       true,
		"adminRole":       adminRole,
		"adminCount":      adminCount,
		"totalIdentities": len(list),
	})
}

// oryBootstrapAdmin creates the very first administrator identity in Ory Kratos
// during first-run setup when no identity currently carries the admin role in
// metadata_public.groups. Requires admin/setup authorization (never anonymous),
// fails closed once setup is complete (410) or any administrator exists (409),
// and serializes concurrent calls under settingsMu (single-replica deployment).
func (s *Server) oryBootstrapAdmin(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Email     string `json:"email"`
		Password  string `json:"password"`
		FirstName string `json:"firstName,omitempty"`
		LastName  string `json:"lastName,omitempty"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Password) < 12 || len(body.Password) > 128 {
		fail(w, http.StatusBadRequest, "password must be between 12 and 128 characters")
		return
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	l := s.cur()
	if l.settings.SetupComplete {
		fail(w, http.StatusGone, "setup is complete")
		return
	}
	if l.oidc == nil || l.oidc.cfg.KratosAdminURL == "" {
		fail(w, http.StatusConflict, "no Ory Kratos Admin URL is configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	ka := provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient}
	existing, err := ka.ListIdentities(ctx, 20)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	adminRole := l.oryAdminRole()
	for _, ident := range existing {
		if slices.Contains(ident.Groups, adminRole) {
			fail(w, http.StatusConflict, "an Ory administrator already exists")
			return
		}
	}
	created, err := ka.CreateIdentity(ctx, provider.KratosCreateIdentity{
		Email:     body.Email,
		Password:  body.Password,
		FirstName: body.FirstName,
		LastName:  body.LastName,
		Groups:    []string{adminRole},
	})
	if err != nil {
		switch {
		case errors.Is(err, provider.ErrInput):
			fail(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, provider.ErrConflict):
			fail(w, http.StatusConflict, "an identity with that email already exists")
		default:
			fail(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	log.Printf("bootstrapped first Ory administrator identity (%s) with role %s", created.ID, adminRole)
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusCreated, map[string]any{
		"id":     created.ID,
		"email":  created.Email,
		"groups": created.Groups,
	})
}

// update changes settings under settingsMu, so concurrent changes to
// different settings cannot undo each other.
func (s *Server) update(w http.ResponseWriter, change func(*Settings) error) (*live, bool) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	return s.updateLocked(w, change, false)
}

func (s *Server) updateLocked(w http.ResponseWriter, change func(*Settings) error, roles bool) (*live, bool) {
	st := s.cur().settings
	err := change(&st)
	var l *live
	if err == nil {
		l, err = s.applyRoles(st, roles)
	}
	var refusal statusError
	switch {
	case err == nil:
		return l, true
	case errors.As(err, &refusal):
		fail(w, refusal.status, refusal.msg)
	case errors.Is(err, errNotSaved):
		fail(w, http.StatusInternalServerError, err.Error())
	default:
		fail(w, http.StatusBadRequest, err.Error())
	}
	return nil, false
}

func (s *Server) getPublicURL(w http.ResponseWriter, _ *http.Request, _ Principal) {
	reply(w, http.StatusOK, map[string]string{"publicUrl": s.cur().settings.PublicURL})
}

func (s *Server) putPublicURL(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		PublicURL string `json:"publicUrl"`
	}
	if !decode(w, r, &body) {
		return
	}
	l, ok := s.update(w, func(st *Settings) error {
		u, err := parsePublicURL(body.PublicURL)
		if err != nil {
			return err
		}
		st.PublicURL = u.String()
		return nil
	})
	if !ok {
		return
	}
	reply(w, http.StatusOK, map[string]string{"publicUrl": l.settings.PublicURL})
}

func (s *Server) getPolicy(w http.ResponseWriter, _ *http.Request, _ Principal) {
	reply(w, http.StatusOK, s.cur().policy())
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request, _ Principal) {
	var p decision.Policy
	if !decode(w, r, &p) {
		return
	}
	if len(p.Assignments) > 0 {
		fail(w, http.StatusBadRequest, "assignments are not policy: set roles at /v1/identities/{id}/roles")
		return
	}
	p, err := preparePolicy(p)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	// Role definitions change with policy, and assignments of roles that are
	// gone go with them.
	if _, ok := s.updateLocked(w, func(st *Settings) error {
		st.Policy = p
		return nil
	}, true); !ok {
		return
	}
	reply(w, http.StatusOK, p)
}

// connectProvider connects an identity provider in one step. The admin
// credential in the request is used for this call only: it is not stored,
// logged, or returned.
func (s *Server) connectProvider(w http.ResponseWriter, r *http.Request, p Principal) {
	if s.data == "" {
		fail(w, errNoData.status, errNoData.msg)
		return
	}
	var body struct {
		provider.Request
		Audience   string            `json:"audience,omitempty"`
		RolesClaim string            `json:"rolesClaim,omitempty"`
		Roles      map[string]string `json:"roles,omitempty"`
	}
	if !decode(w, r, &body) {
		return
	}
	for kind, role := range body.Roles {
		if (kind != KindAdmin && kind != KindProducer && kind != KindAgent) || role == "" {
			fail(w, http.StatusBadRequest, "roles maps admin, producer, and agent to provider role names")
			return
		}
	}
	adapter, err := provider.For(body.Kind)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	names := OIDCConfig{Roles: body.Roles}.withDefaults().Roles
	req := body.Request
	req.PublicURL = s.cur().settings.PublicURL
	req.Roles = []string{names[KindAdmin], names[KindProducer], names[KindAgent]}

	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	res, err := adapter.Connect(ctx, req)
	if res.Changes == nil {
		res.Changes = []provider.Change{}
	}
	if err != nil {
		status := http.StatusBadGateway
		switch {
		case errors.Is(err, provider.ErrInput):
			status = http.StatusBadRequest
		case errors.Is(err, provider.ErrNotSupported):
			status = http.StatusNotImplemented
		}
		// Nothing is stored: attest keeps whatever connection it had.
		reply(w, status, map[string]any{"error": err.Error(), "changes": res.Changes})
		return
	}
	l, ok := s.update(w, func(st *Settings) error {
		// The provider call took a while. A setup session's change must not
		// land after setup completed without it.
		if p.viaSetup && st.SetupComplete {
			return statusError{http.StatusConflict, "setup completed while connecting; nothing was stored"}
		}
		rolesClaim := body.RolesClaim
		if rolesClaim == "" {
			rolesClaim = res.RolesClaim
		}
		st.Provider = body.Kind
		st.OIDC = &OIDCConfig{
			Issuer: res.Issuer, ClientID: res.ClientID,
			Audience: body.Audience, RolesClaim: rolesClaim, Roles: body.Roles,
			HydraAdminURL: res.HydraAdminURL, KratosAdminURL: res.KratosAdminURL,
			KratosPublicURL: res.KratosPublicURL,
		}
		return nil
	})
	if !ok {
		return
	}
	log.Printf("identity provider connected: %s at %s", body.Kind, res.Issuer)
	reply(w, http.StatusOK, map[string]any{"provider": l.providerView(), "changes": res.Changes})
}

// syncProviderGroups pulls identities and admin-managed metadata_public.groups
// from Ory Kratos Admin and reconciles linked attest identities and RBAC roles.
func (s *Server) syncProviderGroups(w http.ResponseWriter, r *http.Request, _ Principal) {
	if s.data == "" {
		fail(w, errNoData.status, errNoData.msg)
		return
	}
	l := s.cur()
	if l.oidc == nil || l.oidc.cfg.KratosAdminURL == "" {
		fail(w, http.StatusConflict, "no Ory Kratos Admin URL is configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	identities, err := (provider.KratosAdmin{BaseURL: l.oidc.cfg.KratosAdminURL, Client: providerClient}).ListIdentities(ctx, 20)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	l = s.cur()
	if l.oidc == nil || l.oidc.cfg.KratosAdminURL == "" {
		fail(w, http.StatusConflict, "no Ory Kratos Admin URL is configured")
		return
	}
	now := s.now()
	issuer := l.oidc.cfg.Issuer
	existingBySub := map[string]identity.Identity{}
	for _, ident := range s.registry.List() {
		if ident.Provider != nil && ident.Provider.Issuer == issuer {
			existingBySub[ident.Provider.Subject] = ident
		}
	}

	var synced, linked, updated, rolesUpdated int
	for _, ki := range identities {
		kept := l.filterPolicyRoles(ki.Groups)
		prevIdent, alreadyLinked := existingBySub[ki.ID]
		if !alreadyLinked && len(kept) == 0 {
			continue
		}
		ident, err := s.registry.Link(identity.Provider{Issuer: issuer, Subject: ki.ID}, ki.DisplayName, now)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		synced++
		if !alreadyLinked {
			linked++
		} else if prevIdent.DisplayName != ki.DisplayName {
			updated++
		}
		prevRoles := slices.Clone(s.rbac.Roles(ident.ID))
		slices.Sort(prevRoles)
		if !slices.Equal(prevRoles, kept) {
			if err := s.rbac.SetRoles(ident.ID, kept); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			rolesUpdated++
		}
	}
	if err := s.save(); err != nil {
		log.Printf("save state: %v", err)
		fail(w, http.StatusInternalServerError, errNotSaved.Error())
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"synced":       synced,
		"linked":       linked,
		"updated":      updated,
		"rolesUpdated": rolesUpdated,
		"checkedAt":    now,
	})
}
