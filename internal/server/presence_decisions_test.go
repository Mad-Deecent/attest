package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/decision"
	"github.com/mad-deecent/attest/internal/perception"
)

func TestPresenceAndDecisionLedger(t *testing.T) {
	hn := newHarness(t)

	// Grant delegation for ana and post high-confidence two-modality evidence.
	hn.call("admin", "POST", "/v1/delegations", map[string]any{
		"identityId": "ana", "agent": "concierge", "permissions": []string{"*"}, "grantedBy": "ana",
	}, http.StatusCreated, nil)
	hn.call("face", "POST", "/v1/evidence", perception.Evidence{
		Subject:     perception.SubjectRef{Key: "trk-ana", Zone: "vault-door"},
		Modality:    "face",
		ObservedAt:  hn.now,
		ExpiresAt:   hn.now.Add(5 * time.Minute),
		Candidates:  []perception.Candidate{{IdentityID: "ana", LLR: 7}},
		Calibration: "v1",
	}, http.StatusAccepted, nil)
	hn.call("voice", "POST", "/v1/evidence", perception.Evidence{
		Subject:     perception.SubjectRef{Key: "trk-ana", Zone: "vault-door"},
		Modality:    "voice",
		ObservedAt:  hn.now,
		ExpiresAt:   hn.now.Add(5 * time.Minute),
		Candidates:  []perception.Candidate{{IdentityID: "ana", LLR: 6}},
		Calibration: "v1",
	}, http.StatusAccepted, nil)

	// Post ambiguous evidence on another track.
	hn.call("voice", "POST", "/v1/evidence", perception.Evidence{
		Subject:     perception.SubjectRef{Key: "trk-amb", Zone: "ops-desk"},
		Modality:    "voice",
		ObservedAt:  hn.now,
		ExpiresAt:   hn.now.Add(5 * time.Minute),
		Candidates:  []perception.Candidate{{IdentityID: "ana", LLR: 4.1}, {IdentityID: "ben", LLR: 4.0}},
		Calibration: "v1",
	}, http.StatusAccepted, nil)

	var pres []presenceView
	hn.call("admin", "GET", "/v1/presence", nil, http.StatusOK, &pres)
	if len(pres) != 2 {
		t.Fatalf("expected 2 presence entries, got %+v", pres)
	}
	var sawAna, sawAmb bool
	for _, p := range pres {
		if p.Subject.Key == "trk-ana" {
			sawAna = true
			if p.Band != "corroborated" || p.LowConfidence {
				t.Fatalf("expected ana corroborated and confident, got %+v", p)
			}
		}
		if p.Subject.Key == "trk-amb" {
			sawAmb = true
			if p.State != perception.Ambiguous || !p.LowConfidence || p.Diagnostic == "" {
				t.Fatalf("expected trk-amb flagged lowConfidence with diagnostic, got %+v", p)
			}
		}
	}
	if !sawAna || !sawAmb {
		t.Fatalf("missing expected tracks: %+v", pres)
	}

	// Simulate must NOT enter the ledger.
	hn.call("admin", "POST", "/v1/decisions/simulate", map[string]string{
		"agent": "concierge", "subject": "trk-ana", "permission": "door.unlock",
	}, http.StatusOK, nil)
	var entries []decision.LedgerEntry
	hn.call("admin", "GET", "/v1/decisions", nil, http.StatusOK, &entries)
	if len(entries) != 0 {
		t.Fatalf("simulation leaked into ledger: %+v", entries)
	}

	// Real POST /v1/decisions MUST enter the ledger.
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "trk-ana", "permission": "door.unlock",
	}, http.StatusOK, nil)
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "trk-amb", "permission": "door.unlock",
	}, http.StatusOK, nil)

	hn.call("admin", "GET", "/v1/decisions", nil, http.StatusOK, &entries)
	if len(entries) != 2 {
		t.Fatalf("expected 2 ledger entries, got %+v", entries)
	}
	hn.call("admin", "GET", "/v1/decisions?outcome=deny", nil, http.StatusOK, &entries)
	if len(entries) != 1 || entries[0].Subject != "trk-amb" {
		t.Fatalf("expected 1 deny for trk-amb, got %+v", entries)
	}
}
