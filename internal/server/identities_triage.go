package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/mad-deecent/attest/internal/identity"
)

var safeRefIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func (s *Server) triageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/identities/profiles", s.asConsoleAdmin(s.createLocalProfile))
	mux.HandleFunc("PUT /v1/identities/{id}/profile", s.asConsoleAdmin(s.updateIdentityProfile))
	mux.HandleFunc("POST /v1/identities/{id}/promote", s.asConsoleAdmin(s.promoteUnrecognized))
	mux.HandleFunc("POST /v1/identities/{id}/merge", s.asConsoleAdmin(s.mergeIdentity))
	mux.HandleFunc("POST /v1/identities/local-groups", s.asConsoleAdmin(s.createLocalGroup))
	mux.HandleFunc("GET /v1/identities/{id}/snapshot", s.asConsoleAdmin(s.getIdentitySnapshot))
	mux.HandleFunc("GET /v1/identities/{id}/snapshots", s.asConsoleAdmin(s.listIdentitySnapshots))
}

func (s *Server) ensureLocalRolesExist(groups []string) ([]string, error) {
	cleaned := make([]string, 0, len(groups))
	seen := map[string]bool{}
	for _, raw := range groups {
		g := strings.TrimSpace(raw)
		if g == "" || seen[g] {
			continue
		}
		seen[g] = true
		cleaned = append(cleaned, g)
	}
	slices.Sort(cleaned)
	if len(cleaned) == 0 {
		return cleaned, nil
	}
	s.settingsMu.Lock()
	st := s.cur().settings
	policyRoles := st.Policy.Roles
	added := false
	for _, g := range cleaned {
		if _, ok := policyRoles[g]; !ok {
			if policyRoles == nil {
				policyRoles = map[string][]string{}
			}
			policyRoles[g] = []string{}
			added = true
		}
		if st.Directory == nil {
			st.Directory = &DirectoryConfig{}
		}
		if g != "unknown" && !slices.Contains(st.Directory.CustomGroups, g) {
			st.Directory.CustomGroups = append(st.Directory.CustomGroups, g)
			slices.Sort(st.Directory.CustomGroups)
			added = true
		}
	}
	if added {
		st.Policy.Roles = policyRoles
		_, err := s.applyRoles(st, true)
		s.settingsMu.Unlock()
		if err != nil {
			return nil, err
		}
		return cleaned, nil
	}
	s.settingsMu.Unlock()
	return cleaned, nil
}

type profileRequest struct {
	DisplayName  string   `json:"displayName"`
	Email        string   `json:"email"`
	Phone        string   `json:"phone"`
	Relationship string   `json:"relationship"`
	Notes        string   `json:"notes"`
	Groups       []string `json:"groups"`
	HasGroups    bool     `json:"-"`
}

func (p profileRequest) toInput() identity.ProfileInput {
	return identity.ProfileInput{
		DisplayName:  strings.TrimSpace(p.DisplayName),
		Email:        strings.TrimSpace(p.Email),
		Phone:        strings.TrimSpace(p.Phone),
		Relationship: strings.TrimSpace(p.Relationship),
		Notes:        strings.TrimSpace(p.Notes),
	}
}

func (s *Server) createLocalProfile(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body profileRequest
	if !decode(w, r, &body) {
		return
	}
	in := body.toInput()
	if in.DisplayName == "" {
		fail(w, http.StatusBadRequest, "displayName is required")
		return
	}
	groups, err := s.ensureLocalRolesExist(body.Groups)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	ident, err := s.registry.CreateProfile(in, s.now())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(groups) > 0 {
		if err := s.rbac.SetRoles(ident.ID, groups); err != nil {
			s.registry.Delete(ident.ID)
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if !s.commit(w) {
		return
	}
	reply(w, http.StatusCreated, identityView{Identity: ident, Roles: groups})
}

func (s *Server) updateIdentityProfile(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	existing, ok := s.registry.Get(id)
	if !ok {
		fail(w, http.StatusNotFound, "no such identity")
		return
	}
	var body struct {
		DisplayName  *string   `json:"displayName"`
		Email        *string   `json:"email"`
		Phone        *string   `json:"phone"`
		Relationship *string   `json:"relationship"`
		Notes        *string   `json:"notes"`
		Groups       *[]string `json:"groups"`
	}
	if !decode(w, r, &body) {
		return
	}
	in := identity.ProfileInput{
		DisplayName:  existing.DisplayName,
		Email:        existing.Email,
		Phone:        existing.Phone,
		Relationship: existing.Relationship,
		Notes:        existing.Notes,
	}
	if body.DisplayName != nil {
		in.DisplayName = strings.TrimSpace(*body.DisplayName)
		if in.DisplayName == "" {
			fail(w, http.StatusBadRequest, "displayName cannot be empty")
			return
		}
	}
	if body.Email != nil {
		in.Email = strings.TrimSpace(*body.Email)
	}
	if body.Phone != nil {
		in.Phone = strings.TrimSpace(*body.Phone)
	}
	if body.Relationship != nil {
		in.Relationship = strings.TrimSpace(*body.Relationship)
	}
	if body.Notes != nil {
		in.Notes = strings.TrimSpace(*body.Notes)
	}

	// Only local profiles (no external IdP link) update RBAC groups directly here;
	// IdP-linked users keep their directory-managed groups untouched.
	if body.Groups != nil && existing.Provider == nil {
		groups, err := s.ensureLocalRolesExist(*body.Groups)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := s.rbac.SetRoles(id, groups); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	updated, err := s.registry.UpdateProfile(id, in, false, s.now())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.commit(w) {
		return
	}
	roles := s.rbac.Roles(id)
	if roles == nil {
		roles = []string{}
	}
	reply(w, http.StatusOK, identityView{Identity: updated, Roles: roles})
}

func (s *Server) promoteUnrecognized(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	if _, ok := s.registry.Get(id); !ok {
		fail(w, http.StatusNotFound, "no such identity")
		return
	}
	var body profileRequest
	if !decode(w, r, &body) {
		return
	}
	in := body.toInput()
	if in.DisplayName == "" {
		fail(w, http.StatusBadRequest, "displayName is required to promote an unrecognized person")
		return
	}
	groups, err := s.ensureLocalRolesExist(body.Groups)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Replace the default "unknown" group with the explicitly chosen groups.
	if err := s.rbac.SetRoles(id, groups); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.registry.UpdateProfile(id, in, true, s.now())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.commit(w) {
		return
	}
	reply(w, http.StatusOK, identityView{Identity: updated, Roles: groups})
}

func (s *Server) mergeIdentity(w http.ResponseWriter, r *http.Request, _ Principal) {
	sourceID := r.PathValue("id")
	var body struct {
		TargetID string `json:"targetId"`
	}
	if !decode(w, r, &body) {
		return
	}
	targetID := strings.TrimSpace(body.TargetID)
	if targetID == "" {
		fail(w, http.StatusBadRequest, "targetId is required")
		return
	}
	if targetID == sourceID {
		fail(w, http.StatusBadRequest, "cannot merge an identity into itself")
		return
	}
	source, ok := s.registry.Get(sourceID)
	if !ok {
		fail(w, http.StatusNotFound, "source identity not found")
		return
	}
	if !s.registry.Has(targetID) {
		fail(w, http.StatusNotFound, "target identity not found")
		return
	}

	var mergedRef string
	var mergedCount int
	if s.faceAdmin != nil && (source.FaceEnrolledAt != nil || source.SnapshotRef != "") {
		ref, cnt, status, err := s.faceAdmin.Merge(r.Context(), sourceID, targetID)
		if err != nil && status != http.StatusNotFound {
			fail(w, http.StatusBadGateway, "could not merge face data in attest-face: "+err.Error())
			return
		}
		mergedRef, mergedCount = ref, cnt
	}

	now := s.now()
	target, ok := s.registry.MergeStats(targetID, source, mergedRef, mergedCount, now)
	if !ok {
		fail(w, http.StatusNotFound, "target identity not found")
		return
	}
	s.fusion.RemapIdentity(sourceID, targetID)
	s.fusion.RetireIdentity(sourceID)
	_ = s.rbac.SetRoles(sourceID, nil)
	s.delegations.RevokeIdentity(sourceID, now)
	s.registry.Delete(sourceID)

	if !s.commit(w) {
		return
	}
	roles := s.rbac.Roles(targetID)
	if roles == nil {
		roles = []string{}
	}
	reply(w, http.StatusOK, identityView{Identity: target, Roles: roles})
}

func (s *Server) createLocalGroup(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &body) {
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		fail(w, http.StatusBadRequest, "group name is required")
		return
	}
	if name == "unknown" {
		fail(w, http.StatusConflict, "the built-in unknown group already exists")
		return
	}
	if !validGroupName(name) {
		fail(w, http.StatusBadRequest, "group name may contain letters, digits, hyphens, underscores, or dots")
		return
	}
	groups, err := s.ensureLocalRolesExist([]string{name})
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	reply(w, http.StatusCreated, map[string]any{"name": groups[0]})
}

var validGroupNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func validGroupName(name string) bool {
	return validGroupNameRe.MatchString(name)
}

func (s *Server) getIdentitySnapshot(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	if !safeRefIDRe.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid identity id")
		return
	}
	refID := strings.TrimSpace(r.URL.Query().Get("ref"))
	if refID != "" && !safeRefIDRe.MatchString(refID) {
		fail(w, http.StatusBadRequest, "invalid snapshot ref id")
		return
	}
	if !s.registry.Has(id) {
		fail(w, http.StatusNotFound, "no such identity")
		return
	}
	if s.faceAdmin == nil {
		fail(w, http.StatusNotFound, "no bundled face producer is configured")
		return
	}
	data, status, err := s.faceAdmin.GetCrop(r.Context(), id, refID)
	if err != nil {
		fail(w, http.StatusBadGateway, "could not load snapshot from attest-face")
		return
	}
	if status == http.StatusNotFound || len(data) == 0 {
		fail(w, http.StatusNotFound, "no snapshot available")
		return
	}
	if status != http.StatusOK {
		fail(w, http.StatusBadGateway, "unexpected response from attest-face")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "private, max-age=30")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) listIdentitySnapshots(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	if !safeRefIDRe.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid identity id")
		return
	}
	if !s.registry.Has(id) {
		fail(w, http.StatusNotFound, "no such identity")
		return
	}
	if s.faceAdmin == nil {
		reply(w, http.StatusOK, map[string]any{"refs": []faceCropRef{}})
		return
	}
	refs, status, err := s.faceAdmin.ListRefs(r.Context(), id)
	if err != nil {
		fail(w, http.StatusBadGateway, "could not load snapshot gallery from attest-face")
		return
	}
	if status == http.StatusNotFound {
		reply(w, http.StatusOK, map[string]any{"refs": []faceCropRef{}})
		return
	}
	if status != http.StatusOK {
		fail(w, http.StatusBadGateway, "unexpected response from attest-face")
		return
	}
	reply(w, http.StatusOK, map[string]any{"refs": refs})
}
