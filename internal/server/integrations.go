package server

import (
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/mad-deecent/attest/internal/integration"
)

func (s *Server) integrationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/integrations", s.asConsoleAdmin(s.listIntegrations))
	mux.HandleFunc("POST /v1/integrations", s.asConsoleAdmin(s.createIntegration))
	mux.HandleFunc("GET /v1/integrations/coverage", s.asConsoleAdmin(s.integrationCoverage))
	mux.HandleFunc("PUT /v1/integrations/{id}", s.asConsoleAdmin(s.updateIntegration))
	mux.HandleFunc("DELETE /v1/integrations/{id}", s.asConsoleAdmin(s.deleteIntegration))
	mux.HandleFunc("POST /v1/integrations/{id}/promote", s.asConsoleAdmin(s.promoteIntegration))
	mux.HandleFunc("POST /v1/integrations/{id}/shadow", s.asConsoleAdmin(s.shadowIntegration))
	mux.HandleFunc("PUT /v1/integrations/{id}/cameras", s.asConsoleAdmin(s.setIntegrationCameras))
	mux.HandleFunc("PUT /v1/integrations/{id}/aliases", s.asConsoleAdmin(s.setIntegrationAliases))
	mux.HandleFunc("GET /v1/integrations/{id}/shadow-events", s.asConsoleAdmin(s.listShadowEvents))

	// Signed inbound webhook endpoint for external integrations (UniFi Protect
	// Alarm Manager, Frigate forwarders, custom producers).
	mux.HandleFunc("POST /v1/ingest/webhooks/{id}", s.ingestWebhook)
}

func (s *Server) listIntegrations(w http.ResponseWriter, _ *http.Request, _ Principal) {
	list := s.cur().settings.Integrations
	if list == nil {
		list = []integration.Integration{}
	}
	reply(w, http.StatusOK, list)
}

func (s *Server) integrationCoverage(w http.ResponseWriter, _ *http.Request, _ Principal) {
	reply(w, http.StatusOK, integration.ComputeCoverage(s.cur().settings.Integrations))
}

func (s *Server) listShadowEvents(w http.ResponseWriter, r *http.Request, _ Principal) {
	reply(w, http.StatusOK, s.shadowLog.List(r.PathValue("id")))
}

func (s *Server) createIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	var ig integration.Integration
	if !decode(w, r, &ig) {
		return
	}
	if ig.ID == "" || ig.Name == "" {
		fail(w, http.StatusBadRequest, "id and name are required")
		return
	}
	if ig.Kind == "" {
		ig.Kind = integration.KindCustom
	}
	// New integrations always start in shadow mode until explicitly promoted.
	ig.Mode = integration.ModeShadow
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
	reply(w, http.StatusCreated, ig)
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
	var body integration.Integration
	if !decode(w, r, &body) {
		return
	}
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		if body.Name != "" {
			cur.Name = body.Name
		}
		if body.Host != "" {
			cur.Host = body.Host
		}
		if body.Endpoint != "" {
			cur.Endpoint = body.Endpoint
		}
		if body.Protocol != "" {
			cur.Protocol = body.Protocol
		}
		if body.Calibration != "" {
			cur.Calibration = body.Calibration
		}
		if body.WebhookSecret != "" {
			cur.WebhookSecret = body.WebhookSecret
		}
		cur.EnrollURL = body.EnrollURL
		cur.ErasureHook = body.ErasureHook
		return nil
	})
	if !ok {
		return
	}
	reply(w, http.StatusOK, ig)
}

func (s *Server) deleteIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	id := r.PathValue("id")
	if _, ok := s.update(w, func(st *Settings) error {
		next := slices.Clone(st.Integrations)
		idx := slices.IndexFunc(next, func(x integration.Integration) bool { return x.ID == id })
		if idx < 0 {
			return statusError{http.StatusNotFound, "no such integration"}
		}
		st.Integrations = slices.Delete(next, idx, idx+1)
		return nil
	}); !ok {
		return
	}
	s.fusion.RetireSource(id)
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
	reply(w, http.StatusOK, ig)
}

func (s *Server) shadowIntegration(w http.ResponseWriter, r *http.Request, _ Principal) {
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		cur.Mode = integration.ModeShadow
		return nil
	})
	if !ok {
		return
	}
	s.fusion.RetireSource(ig.ID)
	reply(w, http.StatusOK, ig)
}

func (s *Server) setIntegrationCameras(w http.ResponseWriter, r *http.Request, _ Principal) {
	var body struct {
		Cameras []integration.Camera `json:"cameras"`
	}
	if !decode(w, r, &body) {
		return
	}
	ig, ok := s.mutateIntegration(w, r.PathValue("id"), func(cur *integration.Integration) error {
		cur.Cameras = body.Cameras
		return nil
	})
	if !ok {
		return
	}
	reply(w, http.StatusOK, ig)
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
	reply(w, http.StatusOK, ig)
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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		fail(w, http.StatusBadRequest, "could not read body")
		return
	}
	now := s.now()
	sigHeader := r.Header.Get("X-Attest-Signature")
	tsHeader := r.Header.Get("X-Attest-Timestamp")
	signedAt, macHex, err := integration.VerifyHMAC(ig.WebhookSecret, body, sigHeader, tsHeader, now)
	if err != nil {
		fail(w, http.StatusUnauthorized, err.Error())
		return
	}
	if s.webhookReplays.RecordUntil(ig.ID+":"+macHex, signedAt.Add(integration.MaxSignatureSkew()), now) {
		fail(w, http.StatusConflict, "duplicate webhook delivery")
		return
	}

	var pe integration.ParsedEvent
	var relevant bool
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
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !relevant {
		reply(w, http.StatusAccepted, map[string]any{"status": "ignored"})
		return
	}
	if ig.Mode != integration.ModeActive {
		s.shadowLog.Record(integration.ShadowRecord{
			IntegrationID: ig.ID,
			ReceivedAt:    now,
			CameraID:      pe.CameraID,
			Zone:          pe.Zone,
			SourceLabel:   pe.SourceLabel,
			IdentityID:    pe.IdentityID,
			RawScore:      pe.RawScore,
			LLR:           pe.LLR,
			Aligned:       pe.Aligned,
		})
		reply(w, http.StatusAccepted, map[string]any{
			"status":  "shadow",
			"aligned": pe.Aligned,
			"zone":    pe.Zone,
			"llr":     pe.LLR,
		})
		return
	}
	if err := s.fusion.Observe(pe.Evidence); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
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
