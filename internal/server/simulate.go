package server

import (
	"net/http"

	"github.com/mad-deecent/attest/internal/decision"
)

// simulateRequest asks attest what it would decide right now for a given
// agent, subject, and permission without mutating state or recording an audit
// entry in the decision ledger.
type simulateRequest struct {
	Agent      string `json:"agent"`
	Subject    string `json:"subject,omitempty"`
	Permission string `json:"permission"`
	Resource   string `json:"resource,omitempty"`
	TargetZone string `json:"targetZone,omitempty"`
}

func (s *Server) simulateDecision(w http.ResponseWriter, r *http.Request, _ Principal) {
	var req simulateRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Agent == "" {
		fail(w, http.StatusBadRequest, "agent is required")
		return
	}
	if req.Permission == "" {
		fail(w, http.StatusBadRequest, "permission is required")
		return
	}
	d := s.cur().evaluator.Decide(decision.Request{
		Agent:      req.Agent,
		Subject:    req.Subject,
		Permission: req.Permission,
		Resource:   req.Resource,
		TargetZone: req.TargetZone,
	}, s.now())
	reply(w, http.StatusOK, d)
}
