package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
	"github.com/mad-deecent/attest/internal/secretbox"
)

func (s *Server) integrationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/integrations", s.asConsoleAdmin(s.listIntegrations))
	mux.HandleFunc("POST /v1/integrations", s.asConsoleAdmin(s.createIntegration))
	mux.HandleFunc("POST /v1/integrations/probe", s.asConsoleAdmin(s.probeIntegration))
	mux.HandleFunc("GET /v1/integrations/coverage", s.asConsoleAdmin(s.integrationCoverage))
	mux.HandleFunc("PUT /v1/integrations/{id}", s.asConsoleAdmin(s.updateIntegration))
	mux.HandleFunc("DELETE /v1/integrations/{id}", s.asConsoleAdmin(s.deleteIntegration))
	mux.HandleFunc("POST /v1/integrations/{id}/discover", s.asConsoleAdmin(s.discoverIntegration))
	mux.HandleFunc("POST /v1/integrations/{id}/promote", s.asConsoleAdmin(s.promoteIntegration))
	mux.HandleFunc("POST /v1/integrations/{id}/shadow", s.asConsoleAdmin(s.shadowIntegration))
	mux.HandleFunc("PUT /v1/integrations/{id}/devices", s.asConsoleAdmin(s.setIntegrationDevices))
	mux.HandleFunc("PUT /v1/integrations/{id}/cameras", s.asConsoleAdmin(s.setIntegrationCameras))
	mux.HandleFunc("PUT /v1/integrations/{id}/aliases", s.asConsoleAdmin(s.setIntegrationAliases))
	mux.HandleFunc("GET /v1/integrations/{id}/shadow-events", s.asConsoleAdmin(s.listShadowEvents))

	// Signed inbound webhook endpoint for external integrations (UniFi Protect
	// Alarm Manager, Frigate forwarders, custom producers).
	mux.HandleFunc("POST /v1/ingest/webhooks/{id}", s.ingestWebhook)
}

func apiKeyAAD(id string) string        { return "integration:" + id + ":apiKey" }
func webhookSecretAAD(id string) string { return "integration:" + id + ":webhookSecret" }

// integrationView is the write-only HTTP projection of integration.Integration.
// It never exposes plaintext or encrypted credentials to the browser.
type integrationView struct {
	ID                      string                       `json:"id"`
	Name                    string                       `json:"name"`
	Kind                    string                       `json:"kind"`
	Host                    string                       `json:"host,omitempty"`
	Protocol                string                       `json:"protocol,omitempty"`
	Endpoint                string                       `json:"endpoint,omitempty"`
	AllowSelfSignedTLS      bool                         `json:"allowSelfSignedTls,omitempty"`
	APIKeyConfigured        bool                         `json:"apiKeyConfigured"`
	WebhookSecretConfigured bool                         `json:"webhookSecretConfigured"`
	SecretsKeyReady         bool                         `json:"secretsKeyReady"`
	Calibration             string                       `json:"calibration,omitempty"`
	Mode                    string                       `json:"mode"`
	Modality                string                       `json:"modality,omitempty"`
	EnrollURL               string                       `json:"enrollUrl,omitempty"`
	ErasureHook             string                       `json:"erasureHook,omitempty"`
	Devices                 []integration.Device         `json:"devices,omitempty"`
	IgnoredDeviceIDs        []string                     `json:"ignoredDeviceIds,omitempty"`
	Cameras                 []integration.Camera         `json:"cameras,omitempty"`
	Aliases                 []integration.SourceAlias    `json:"aliases,omitempty"`
	Discovery               *integration.DiscoveryStatus `json:"discovery,omitempty"`
	Stream                  *integration.StreamStatus    `json:"stream,omitempty"`
	StreamResolveSupported  bool                         `json:"streamResolveSupported,omitempty"`
	CreatedAt               time.Time                    `json:"createdAt"`
	UpdatedAt               time.Time                    `json:"updatedAt"`
}

func (s *Server) toIntegrationView(ig integration.Integration) integrationView {
	_, streamSupported := s.streamWatcherFor(ig.Kind)
	_, streamResolveSupported := s.streamResolverFor(ig.Kind)
	var streamStatus *integration.StreamStatus
	if s.streams != nil {
		streamStatus = s.streams.status(ig.ID, streamSupported)
	}
	return integrationView{
		ID:                      ig.ID,
		Name:                    ig.Name,
		Kind:                    ig.Kind,
		Host:                    ig.Host,
		Protocol:                ig.Protocol,
		Endpoint:                ig.Endpoint,
		AllowSelfSignedTLS:      ig.AllowSelfSignedTLS,
		APIKeyConfigured:        ig.APIKeyEncrypted != "",
		WebhookSecretConfigured: ig.WebhookSecret != "",
		SecretsKeyReady:         s.secrets != nil,
		Calibration:             ig.Calibration,
		Mode:                    ig.Mode,
		Modality:                ig.Modality,
		EnrollURL:               ig.EnrollURL,
		ErasureHook:             ig.ErasureHook,
		Devices:                 ig.Devices,
		IgnoredDeviceIDs:        ig.IgnoredDeviceIDs,
		Cameras:                 ig.Cameras,
		Aliases:                 ig.Aliases,
		Discovery:               s.discovery.Status(ig.ID),
		Stream:                  streamStatus,
		StreamResolveSupported:  streamResolveSupported,
		CreatedAt:               ig.CreatedAt,
		UpdatedAt:               ig.UpdatedAt,
	}
}

func (s *Server) listIntegrations(w http.ResponseWriter, _ *http.Request, _ Principal) {
	list := s.cur().settings.Integrations
	out := make([]integrationView, len(list))
	for i, ig := range list {
		out[i] = s.toIntegrationView(ig)
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) integrationCoverage(w http.ResponseWriter, _ *http.Request, _ Principal) {
	reply(w, http.StatusOK, integration.ComputeCoverage(s.cur().settings.Integrations))
}

func (s *Server) listShadowEvents(w http.ResponseWriter, r *http.Request, _ Principal) {
	reply(w, http.StatusOK, s.shadowLog.List(r.PathValue("id")))
}

type integrationInput struct {
	ID                 string                    `json:"id"`
	Name               string                    `json:"name"`
	Kind               string                    `json:"kind"`
	Host               string                    `json:"host"`
	Protocol           string                    `json:"protocol"`
	Endpoint           string                    `json:"endpoint"`
	AllowSelfSignedTLS *bool                     `json:"allowSelfSignedTls"`
	APIKey             string                    `json:"apiKey"`
	WebhookSecret      string                    `json:"webhookSecret"`
	Calibration        string                    `json:"calibration"`
	// Accepted for backward compatibility and ignored; integrations always start in shadow mode.
	Mode               string                    `json:"mode"`
	Modality           string                    `json:"modality"`
	EnrollURL          string                    `json:"enrollUrl"`
	ErasureHook        string                    `json:"erasureHook"`
	Devices            []integration.Device      `json:"devices"`
	IgnoredDeviceIDs   []string                  `json:"ignoredDeviceIds"`
	Cameras            []integration.Camera      `json:"cameras"`
	Aliases            []integration.SourceAlias `json:"aliases"`
}

func (s *Server) sealAPIKey(id, plaintext string) (string, error) {
	if s.secrets == nil {
		return "", statusError{http.StatusConflict, "ATTEST_SECRETS_KEY must be configured on the server before storing integration API keys"}
	}
	sealed, err := s.secrets.Seal(plaintext, apiKeyAAD(id))
	if err != nil {
		return "", statusError{http.StatusInternalServerError, "could not encrypt API key"}
	}
	return sealed, nil
}

func (s *Server) openAPIKey(ig integration.Integration) (string, error) {
	if ig.APIKeyEncrypted == "" {
		return "", statusError{http.StatusConflict, "no API key is stored for this integration"}
	}
	if s.secrets == nil {
		return "", statusError{http.StatusConflict, "ATTEST_SECRETS_KEY is required to decrypt stored integration credentials"}
	}
	plain, err := s.secrets.Open(ig.APIKeyEncrypted, apiKeyAAD(ig.ID))
	if err != nil {
		return "", statusError{http.StatusInternalServerError, "could not decrypt stored API key"}
	}
	return plain, nil
}

func (s *Server) sealWebhookSecret(id, plaintext string) (string, error) {
	if s.secrets == nil {
		return "", statusError{http.StatusConflict, "ATTEST_SECRETS_KEY must be configured on the server before storing webhook secrets"}
	}
	sealed, err := s.secrets.Seal(plaintext, webhookSecretAAD(id))
	if err != nil {
		return "", statusError{http.StatusInternalServerError, "could not encrypt webhook secret"}
	}
	return sealed, nil
}

func (s *Server) openWebhookSecret(ig integration.Integration) (string, error) {
	if !secretbox.IsSealed(ig.WebhookSecret) {
		return ig.WebhookSecret, nil
	}
	if s.secrets == nil {
		return "", errors.New("webhook secret is encrypted but ATTEST_SECRETS_KEY is not configured")
	}
	return s.secrets.Open(ig.WebhookSecret, webhookSecretAAD(ig.ID))
}

func (s *Server) createIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	var in integrationInput
	if !decode(w, r, &in) {
		return
	}
	in.ID = strings.TrimSpace(in.ID)
	in.Name = strings.TrimSpace(in.Name)
	if in.ID == "" || in.Name == "" {
		fail(w, http.StatusBadRequest, "id and name are required")
		return
	}
	if in.Kind == "" {
		in.Kind = integration.KindCustom
	}
	if err := validateDevicesAudioStreams(in.Devices); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateCamerasAudioStreams(in.Cameras); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	ig := integration.Integration{
		ID:               in.ID,
		Name:             in.Name,
		Kind:             in.Kind,
		Host:             strings.TrimSpace(in.Host),
		Protocol:         strings.TrimSpace(in.Protocol),
		Endpoint:         strings.TrimSpace(in.Endpoint),
		Calibration:      strings.TrimSpace(in.Calibration),
		Modality:         strings.TrimSpace(in.Modality),
		EnrollURL:        strings.TrimSpace(in.EnrollURL),
		ErasureHook:      strings.TrimSpace(in.ErasureHook),
		Devices:          in.Devices,
		IgnoredDeviceIDs: dedupeStrings(in.IgnoredDeviceIDs),
		Cameras:          in.Cameras,
		Aliases:          in.Aliases,
		// New integrations always start in shadow mode until explicitly promoted.
		Mode: integration.ModeShadow,
	}
	if in.AllowSelfSignedTLS != nil {
		ig.AllowSelfSignedTLS = *in.AllowSelfSignedTLS
	}
	if key := strings.TrimSpace(in.APIKey); key != "" {
		sealed, err := s.sealAPIKey(ig.ID, key)
		if err != nil {
			var se statusError
			if errors.As(err, &se) {
				fail(w, se.status, se.msg)
				return
			}
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		ig.APIKeyEncrypted = sealed
	}
	if ws := strings.TrimSpace(in.WebhookSecret); ws != "" {
		sealed, err := s.sealWebhookSecret(ig.ID, ws)
		if err != nil {
			var se statusError
			if errors.As(err, &se) {
				fail(w, se.status, se.msg)
				return
			}
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		ig.WebhookSecret = sealed
	}
	if len(ig.Devices) > 0 {
		integration.SyncCamerasFromDevices(&ig)
	} else if len(ig.Cameras) > 0 {
		integration.SyncDevicesFromCameras(&ig)
	}
	now := s.now()
	ig.CreatedAt, ig.UpdatedAt = now, now
	if _, ok := s.update(w, func(st *Settings) error {
		if slices.ContainsFunc(st.Integrations, func(x integration.Integration) bool { return x.ID == ig.ID }) {
			return statusError{http.StatusConflict, "integration id already exists"}
		}
		st.Integrations = append(slices.Clone(st.Integrations), ig)
		return nil
	}); !ok {
		return
	}
	s.reconcileStreams()
	reply(w, http.StatusCreated, s.toIntegrationView(ig))
}

func (s *Server) mutateIntegration(w http.ResponseWriter, id string, fn func(*integration.Integration) error) (integration.Integration, bool) {
	var updated integration.Integration
	_, ok := s.update(w, func(st *Settings) error {
		next := slices.Clone(st.Integrations)
		idx := slices.IndexFunc(next, func(x integration.Integration) bool { return x.ID == id })
		if idx < 0 {
			return statusError{http.StatusNotFound, "no such integration"}
		}
		ig := next[idx]
		ig.Cameras = slices.Clone(ig.Cameras)
		ig.Aliases = slices.Clone(ig.Aliases)
		ig.Devices = slices.Clone(ig.Devices)
		ig.IgnoredDeviceIDs = slices.Clone(ig.IgnoredDeviceIDs)
		if err := fn(&ig); err != nil {
			return err
		}
		ig.UpdatedAt = s.now()
		next[idx] = ig
		st.Integrations = next
		updated = ig
		return nil
	})
	return updated, ok
}

func (s *Server) updateIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body integrationInput
	if !decode(w, r, &body) {
		return
	}
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		newKey := strings.TrimSpace(body.APIKey)
		// Bind stored encrypted API keys to their original host and TLS policy.
		// Changing destination or TLS trust requires supplying a fresh key.
		if cur.APIKeyEncrypted != "" && newKey == "" {
			if body.Host != "" && strings.TrimSpace(body.Host) != cur.Host {
				return statusError{http.StatusConflict, "provide a new apiKey when changing host"}
			}
			if body.AllowSelfSignedTLS != nil && *body.AllowSelfSignedTLS != cur.AllowSelfSignedTLS {
				return statusError{http.StatusConflict, "provide a new apiKey when changing TLS verification settings"}
			}
		}
		if body.Name != "" {
			cur.Name = strings.TrimSpace(body.Name)
		}
		if body.Host != "" {
			cur.Host = strings.TrimSpace(body.Host)
		}
		if body.Endpoint != "" {
			cur.Endpoint = strings.TrimSpace(body.Endpoint)
		}
		if body.Protocol != "" {
			cur.Protocol = strings.TrimSpace(body.Protocol)
		}
		if body.Calibration != "" {
			cur.Calibration = strings.TrimSpace(body.Calibration)
		}
		if body.AllowSelfSignedTLS != nil {
			cur.AllowSelfSignedTLS = *body.AllowSelfSignedTLS
		}
		if newKey != "" {
			sealed, err := s.sealAPIKey(cur.ID, newKey)
			if err != nil {
				return err
			}
			cur.APIKeyEncrypted = sealed
		}
		if ws := strings.TrimSpace(body.WebhookSecret); ws != "" {
			sealed, err := s.sealWebhookSecret(cur.ID, ws)
			if err != nil {
				return err
			}
			cur.WebhookSecret = sealed
		}
		if body.Devices != nil {
			if err := validateDevicesAudioStreams(body.Devices); err != nil {
				return err
			}
			cur.Devices = body.Devices
			integration.SyncCamerasFromDevices(cur)
		}
		if body.IgnoredDeviceIDs != nil {
			cur.IgnoredDeviceIDs = dedupeStrings(body.IgnoredDeviceIDs)
		}
		cur.EnrollURL = body.EnrollURL
		cur.ErasureHook = body.ErasureHook
		return nil
	})
	if !ok {
		return
	}
	s.voiceCache.deleteIntegration(ig.ID)
	s.discovery.Reconcile(ig)
	s.reconcileStreams()
	reply(w, http.StatusOK, s.toIntegrationView(ig))
}

func (s *Server) deleteIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	s.settingsMu.Lock()
	_, ok := s.updateLocked(w, func(st *Settings) error {
		next := slices.Clone(st.Integrations)
		idx := slices.IndexFunc(next, func(x integration.Integration) bool { return x.ID == id })
		if idx < 0 {
			return statusError{http.StatusNotFound, "no such integration"}
		}
		st.Integrations = slices.Delete(next, idx, idx+1)
		return nil
	}, false)
	if ok {
		s.fusion.RetireSource(id)
	}
	s.settingsMu.Unlock()
	if !ok {
		return
	}
	s.voiceCache.deleteIntegration(id)
	s.discovery.Delete(id)
	s.reconcileStreams()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) promoteIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		cur.Mode = integration.ModeActive
		return nil
	})
	if !ok {
		return
	}
	reply(w, http.StatusOK, s.toIntegrationView(ig))
}

func (s *Server) shadowIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	var updated integration.Integration
	s.settingsMu.Lock()
	_, ok := s.updateLocked(w, func(st *Settings) error {
		next := slices.Clone(st.Integrations)
		idx := slices.IndexFunc(next, func(x integration.Integration) bool { return x.ID == id })
		if idx < 0 {
			return statusError{http.StatusNotFound, "no such integration"}
		}
		ig := next[idx]
		ig.Mode = integration.ModeShadow
		ig.UpdatedAt = s.now()
		next[idx] = ig
		st.Integrations = next
		updated = ig
		return nil
	}, false)
	if ok {
		s.fusion.RetireSource(id)
	}
	s.settingsMu.Unlock()
	if !ok {
		return
	}
	s.voiceCache.deleteIntegration(id)
	reply(w, http.StatusOK, s.toIntegrationView(updated))
}

func (s *Server) probeIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		IntegrationID      string `json:"integrationId"`
		Kind               string `json:"kind"`
		Host               string `json:"host"`
		APIKey             string `json:"apiKey"`
		AllowSelfSignedTLS *bool  `json:"allowSelfSignedTls"`
	}
	if !decode(w, r, &body) {
		return
	}
	var existing *integration.Integration
	if id := strings.TrimSpace(body.IntegrationID); id != "" {
		igs := s.cur().settings.Integrations
		idx := slices.IndexFunc(igs, func(x integration.Integration) bool { return x.ID == id })
		if idx < 0 {
			fail(w, http.StatusNotFound, "no such integration")
			return
		}
		cp := igs[idx]
		existing = &cp
	}

	kind := strings.TrimSpace(body.Kind)
	host := strings.TrimSpace(body.Host)
	apiKey := strings.TrimSpace(body.APIKey)
	var allowSelfSigned bool
	if apiKey == "" && existing != nil {
		// Never send a stored encrypted key to a caller-overridden kind, host, or TLS policy.
		if kind != "" && kind != existing.Kind {
			fail(w, http.StatusConflict, "provide a new apiKey when changing integration kind")
			return
		}
		if host != "" && host != existing.Host {
			fail(w, http.StatusConflict, "provide a new apiKey when changing host")
			return
		}
		if body.AllowSelfSignedTLS != nil && *body.AllowSelfSignedTLS != existing.AllowSelfSignedTLS {
			fail(w, http.StatusConflict, "provide a new apiKey when changing TLS verification settings")
			return
		}
		kind = existing.Kind
		host = existing.Host
		allowSelfSigned = existing.AllowSelfSignedTLS
		opened, err := s.openAPIKey(*existing)
		if err != nil {
			var se statusError
			if errors.As(err, &se) {
				fail(w, se.status, se.msg)
				return
			}
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		apiKey = opened
	} else {
		if existing != nil {
			if kind == "" {
				kind = existing.Kind
			}
			if host == "" {
				host = existing.Host
			}
			allowSelfSigned = existing.AllowSelfSignedTLS
		}
		if body.AllowSelfSignedTLS != nil {
			allowSelfSigned = *body.AllowSelfSignedTLS
		}
	}
	conn, ok := s.connectors.Get(kind)
	if !ok {
		fail(w, http.StatusBadRequest, "no connector available for integration kind: "+kind)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	snap, err := conn.Discover(ctx, integration.ConnectionConfig{
		Host:               host,
		APIKey:             apiKey,
		AllowSelfSignedTLS: allowSelfSigned,
	})
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	devices := snap.Devices
	if existing != nil {
		devices = integration.AnnotateDeviceStatus(*existing, snap.Devices)
	} else {
		for i := range devices {
			devices[i].SyncStatus = "new"
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{
		"probe":           snap.Probe,
		"probedAt":        snap.ProbedAt,
		"devices":         devices,
		"secretsKeyReady": s.secrets != nil,
	})
}

func (s *Server) discoverIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	igs := s.cur().settings.Integrations
	idx := slices.IndexFunc(igs, func(x integration.Integration) bool { return x.ID == id })
	if idx < 0 {
		fail(w, http.StatusNotFound, "no such integration")
		return
	}
	ig := igs[idx]
	conn, ok := s.connectors.Get(ig.Kind)
	if !ok {
		fail(w, http.StatusBadRequest, "no connector available for integration kind: "+ig.Kind)
		return
	}
	apiKey, err := s.openAPIKey(ig)
	if err != nil {
		var se statusError
		if errors.As(err, &se) {
			fail(w, se.status, se.msg)
			return
		}
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	snap, err := conn.Discover(ctx, integration.ConnectionConfig{
		Host:               ig.Host,
		APIKey:             apiKey,
		AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
	})
	if err != nil {
		s.publishDiscoveryError(ig, s.now(), err.Error())
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	status, ok := s.publishDiscoverySnapshot(ig, snap)
	if !ok {
		fail(w, http.StatusConflict, "integration changed or was removed during discovery; please retry")
		return
	}
	annotated := integration.AnnotateDeviceStatus(ig, snap.Devices)
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{
		"probe":           snap.Probe,
		"devices":         annotated,
		"newDevicesCount": status.NewDevicesCount,
		"newDevices":      status.NewDevices,
		"lastCheckedAt":   status.LastCheckedAt,
	})
}

func (s *Server) setIntegrationDevices(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Devices          []integration.Device `json:"devices"`
		IgnoredDeviceIDs []string             `json:"ignoredDeviceIds"`
	}
	if !decode(w, r, &body) {
		return
	}
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		if err := validateDevicesAudioStreams(body.Devices); err != nil {
			return err
		}
		cur.Devices = body.Devices
		if body.IgnoredDeviceIDs != nil {
			cur.IgnoredDeviceIDs = dedupeStrings(body.IgnoredDeviceIDs)
		}
		integration.SyncCamerasFromDevices(cur)
		return nil
	})
	if !ok {
		return
	}
	s.voiceCache.deleteIntegration(ig.ID)
	s.discovery.Reconcile(ig)
	s.reconcileStreams()
	reply(w, http.StatusOK, s.toIntegrationView(ig))
}

func (s *Server) setIntegrationCameras(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Cameras []integration.Camera `json:"cameras"`
	}
	if !decode(w, r, &body) {
		return
	}
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		if err := validateCamerasAudioStreams(body.Cameras); err != nil {
			return err
		}
		cur.Cameras = body.Cameras
		integration.SyncDevicesFromCameras(cur)
		return nil
	})
	if !ok {
		return
	}
	s.voiceCache.deleteIntegration(ig.ID)
	s.discovery.Reconcile(ig)
	s.reconcileStreams()
	reply(w, http.StatusOK, s.toIntegrationView(ig))
}

func (s *Server) setIntegrationAliases(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Aliases []integration.SourceAlias `json:"aliases"`
	}
	if !decode(w, r, &body) {
		return
	}
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		for _, a := range body.Aliases {
			if a.IdentityID != "" && !s.registry.Has(a.IdentityID) {
				return errors.New("aligned identityId does not exist: " + a.IdentityID)
			}
		}
		cur.Aliases = body.Aliases
		return nil
	})
	if !ok {
		return
	}
	reply(w, http.StatusOK, s.toIntegrationView(ig))
}

// StartDiscovery runs periodic background device discovery for all integrations
// that have a registered connector and an encrypted API key. Newly discovered
// devices are only surfaced via DiscoveryStatus — never auto-activated.
func (s *Server) StartDiscovery(ctx context.Context) {
	if s.discoveryInterval <= 0 {
		return
	}
	ticker := time.NewTicker(s.discoveryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.RunDiscoveryOnce(ctx)
		}
	}
}

func matchesDiscoveryIdentity(cur, orig integration.Integration) bool {
	return cur.CreatedAt.Equal(orig.CreatedAt) &&
		cur.Host == orig.Host &&
		cur.Kind == orig.Kind &&
		cur.AllowSelfSignedTLS == orig.AllowSelfSignedTLS &&
		cur.APIKeyEncrypted == orig.APIKeyEncrypted
}

func (s *Server) publishDiscoverySnapshot(orig integration.Integration, snap integration.DiscoverySnapshot) (integration.DiscoveryStatus, bool) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	curList := s.cur().settings.Integrations
	idx := slices.IndexFunc(curList, func(x integration.Integration) bool { return x.ID == orig.ID })
	if idx < 0 || !matchesDiscoveryIdentity(curList[idx], orig) {
		return integration.DiscoveryStatus{}, false
	}
	return s.discovery.UpdateSnapshot(curList[idx], snap), true
}

func (s *Server) publishDiscoveryError(orig integration.Integration, at time.Time, errMsg string) bool {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	curList := s.cur().settings.Integrations
	idx := slices.IndexFunc(curList, func(x integration.Integration) bool { return x.ID == orig.ID })
	if idx < 0 || !matchesDiscoveryIdentity(curList[idx], orig) {
		return false
	}
	s.discovery.RecordError(orig.ID, at, errMsg)
	return true
}

// RunDiscoveryOnce executes one discovery pass across all eligible integrations.
func (s *Server) RunDiscoveryOnce(ctx context.Context) {
	if s.secrets == nil {
		return
	}
	igs := slices.Clone(s.cur().settings.Integrations)
	for _, ig := range igs {
		if ctx.Err() != nil {
			return
		}
		if ig.APIKeyEncrypted == "" || ig.Host == "" {
			continue
		}
		conn, ok := s.connectors.Get(ig.Kind)
		if !ok {
			continue
		}
		apiKey, err := s.openAPIKey(ig)
		if err != nil {
			s.publishDiscoveryError(ig, s.now(), "stored API key could not be decrypted")
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		snap, err := conn.Discover(reqCtx, integration.ConnectionConfig{
			Host:               ig.Host,
			APIKey:             apiKey,
			AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
		})
		cancel()
		if err != nil {
			s.publishDiscoveryError(ig, s.now(), err.Error())
			continue
		}
		s.publishDiscoverySnapshot(ig, snap)
	}
}

func (s *Server) ingestWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	igs := s.cur().settings.Integrations
	idx := slices.IndexFunc(igs, func(x integration.Integration) bool { return x.ID == id })
	if idx < 0 {
		fail(w, http.StatusNotFound, "no such integration")
		return
	}
	ig := igs[idx]
	secret, err := s.openWebhookSecret(ig)
	if err != nil {
		log.Printf("webhook %s: open secret: %v", ig.ID, err)
		fail(w, http.StatusInternalServerError, "webhook verification unavailable")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		fail(w, http.StatusBadRequest, "could not read body")
		return
	}
	now := s.now()
	sigHeader := r.Header.Get("X-Attest-Signature")
	if sigHeader != "" {
		tsHeader := r.Header.Get("X-Attest-Timestamp")
		signedAt, macHex, err := integration.VerifyHMAC(secret, body, sigHeader, tsHeader, now)
		if err != nil {
			fail(w, http.StatusUnauthorized, err.Error())
			return
		}
		if s.webhookReplays.RecordUntil(ig.ID+":"+macHex, signedAt.Add(integration.MaxSignatureSkew()), now) {
			fail(w, http.StatusConflict, "duplicate webhook delivery")
			return
		}
	} else {
		// Static header auth for controllers like UniFi Protect Alarm Manager
		// that support custom headers (never query parameters) instead of HMAC.
		tok := strings.TrimSpace(r.Header.Get("X-Attest-Token"))
		if tok == "" {
			if bearer, ok := strings.CutPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer "); ok {
				tok = strings.TrimSpace(bearer)
			}
		}
		if secret == "" || tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(secret)) != 1 {
			fail(w, http.StatusUnauthorized, "missing or invalid webhook authentication")
			return
		}
	}

	pe, relevant, err := parseWebhookEvent(ig, body, now)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !relevant {
		reply(w, http.StatusAccepted, map[string]any{"status": "ignored"})
		return
	}
	if pe.SourceLabel != "" {
		s.recordObservedAlias(ig.ID, pe.SourceLabel, pe.RawScore, now)
	}
	if s.onBeforeIngestLock != nil {
		s.onBeforeIngestLock()
	}
	// Serialize final eligibility check, re-parse against live settings (so
	// concurrent alias removals/reassignments, zone edits, or calibration
	// changes are honored atomically), and Fusion observation against retirement.
	s.settingsMu.Lock()
	curIgs := s.cur().settings.Integrations
	curIdx := slices.IndexFunc(curIgs, func(x integration.Integration) bool { return x.ID == id })
	if curIdx < 0 {
		s.settingsMu.Unlock()
		fail(w, http.StatusNotFound, "no such integration")
		return
	}
	ig = curIgs[curIdx]
	pe, relevant, err = parseWebhookEvent(ig, body, now)
	if err != nil {
		s.settingsMu.Unlock()
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !relevant {
		s.settingsMu.Unlock()
		reply(w, http.StatusAccepted, map[string]any{"status": "ignored"})
		return
	}
	if ig.Mode != integration.ModeActive {
		s.shadowLog.Record(integration.ShadowRecord{
			IntegrationID: ig.ID,
			ReceivedAt:    now,
			CameraID:      pe.CameraID,
			Zone:          pe.Zone,
			EventKind:     pe.EventKind,
			Modality:      pe.Modality,
			Transport:     "webhook",
			SourceLabel:   pe.SourceLabel,
			IdentityID:    pe.IdentityID,
			RawScore:      pe.RawScore,
			LLR:           pe.LLR,
			Aligned:       pe.Aligned,
		})
		s.settingsMu.Unlock()
		reply(w, http.StatusAccepted, map[string]any{
			"status":  "shadow",
			"aligned": pe.Aligned,
			"zone":    pe.Zone,
			"llr":     pe.LLR,
		})
		return
	}
	obsErr := s.fusion.Observe(pe.Evidence)
	s.settingsMu.Unlock()
	if obsErr != nil {
		fail(w, http.StatusBadRequest, obsErr.Error())
		return
	}
	reply(w, http.StatusAccepted, map[string]any{
		"status":     "accepted",
		"aligned":    pe.Aligned,
		"identityId": pe.IdentityID,
		"zone":       pe.Zone,
		"llr":        pe.LLR,
	})
}

func parseWebhookEvent(ig integration.Integration, body []byte, now time.Time) (pe integration.ParsedEvent, relevant bool, err error) {
	switch ig.Kind {
	case integration.KindUniFiProtect:
		pe, relevant, err = integration.ParseProtectAlarmWebhook(ig, body, now)
		if err == nil && !relevant {
			pe, relevant, err = integration.ParseProtectEvent(ig, body, now)
		}
	case integration.KindFrigate:
		pe, relevant, err = integration.ParseFrigateEvent(ig, body, now)
	default:
		pe, relevant, err = integration.ParseGenericWebhook(ig, body, now)
	}
	return pe, relevant, err
}

func dedupeStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
