package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/decision"
	"github.com/mad-deecent/attest/internal/perception"
)

func TestSimulateDecision(t *testing.T) {
	hn := newHarness(t)

	// Non-admin tokens are forbidden.
	hn.call("agent", "POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "permission": "emergency.call",
	}, http.StatusForbidden, nil)
	hn.call("face", "POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "permission": "emergency.call",
	}, http.StatusForbidden, nil)

	// Missing fields fail with 400.
	hn.call("admin", "POST", "/v1/decisions/simulate", map[string]string{
		"permission": "emergency.call",
	}, http.StatusBadRequest, nil)
	hn.call("admin", "POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge",
	}, http.StatusBadRequest, nil)

	// Floor permission allowed without any subject.
	var dec decision.Decision
	hn.call("admin", "POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "permission": "emergency.call",
	}, http.StatusOK, &dec)
	if !dec.Granted {
		t.Fatalf("expected floor permission granted, got %+v", dec)
	}

	// Grant delegation and post single-modality voice evidence for ana.
	hn.call("admin", "POST", "/v1/delegations", map[string]any{
		"identityId": "ana", "agent": "concierge", "permissions": []string{"*"}, "grantedBy": "ana",
	}, http.StatusCreated, nil)
	hn.call("voice", "POST", "/v1/evidence", perception.Evidence{
		Subject:     perception.SubjectRef{Key: "trk-1", Zone: "hall"},
		Modality:    "voice",
		ObservedAt:  hn.now,
		ExpiresAt:   hn.now.Add(5 * time.Minute),
		Candidates:  []perception.Candidate{{IdentityID: "ana", LLR: 6}},
		Calibration: "v1",
	}, http.StatusAccepted, nil)

	// Simulated allow for single-modality presumed permission.
	dec = decision.Decision{}
	hn.call("admin", "POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "subject": "trk-1", "permission": "music.control",
	}, http.StatusOK, &dec)
	if !dec.Granted || dec.IdentityID == nil || *dec.IdentityID != "ana" {
		t.Fatalf("expected music.control granted for ana, got %+v", dec)
	}

	// Simulated deny for corroborated permission with only one modality.
	dec = decision.Decision{}
	hn.call("admin", "POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "subject": "trk-1", "permission": "door.unlock",
	}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected door.unlock denied with 1 modality, got %+v", dec)
	}
}

func TestSimulateDecisionAllowsConsoleSessionWithCSRF(t *testing.T) {
	e := newEnrollEnv(t, "")
	b := e.consoleSignIn(admin, "/console/policy")
	saved := b.csrf
	b.csrf = ""
	b.api("POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "permission": "emergency.call",
	}, http.StatusForbidden, nil)
	b.csrf = saved
	b.api("POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "permission": "emergency.call",
	}, http.StatusOK, nil)
}
