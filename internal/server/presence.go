package server

import (
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/mad-deecent/attest/internal/decision"
	"github.com/mad-deecent/attest/internal/perception"
)

// presenceView enriches a live perception.Belief with display metadata,
// highest satisfied band, per-band expiry horizons, and explicit warning flags
// for ambiguous, unknown, conflicted, or low-confidence beliefs.
type presenceView struct {
	Subject          perception.SubjectRef        `json:"subject"`
	State            perception.State             `json:"state"`
	Leading          *string                      `json:"leading"`
	IdentityID       string                       `json:"identityId,omitempty"`
	IdentityStatus   string                       `json:"identityStatus,omitempty"`
	DisplayName      string                       `json:"displayName,omitempty"`
	SightingCount    int                          `json:"sightingCount,omitempty"`
	SnapshotRef      string                       `json:"snapshotRef,omitempty"`
	LastSeenAt       *time.Time                   `json:"lastSeenAt,omitempty"`
	Confidence       float64                      `json:"confidence"`
	Unknown          float64                      `json:"unknown"`
	Modalities       []string                     `json:"modalities"`
	Candidates       []perception.BeliefCandidate `json:"candidates"`
	Band             string                       `json:"band"`
	ValidUntilByBand map[string]string            `json:"validUntilByBand,omitempty"`
	FreshestAt       time.Time                    `json:"freshestAt"`
	ExpiresAt        time.Time                    `json:"expiresAt"`
	LowConfidence    bool                         `json:"lowConfidence"`
	Diagnostic       string                       `json:"diagnostic,omitempty"`
}

func (s *Server) listPresence(w http.ResponseWriter, _ *http.Request, _ Principal) {
	now := s.now()
	l := s.cur()
	beliefs := l.evaluator.Fusion.Beliefs(now)
	out := make([]presenceView, 0, len(beliefs))
	for _, b := range beliefs {
		v := presenceView{
			Subject:          b.Subject,
			State:            b.State,
			Leading:          b.Leading,
			Confidence:       b.Confidence,
			Unknown:          b.Unknown,
			Modalities:       b.Modalities,
			Candidates:       b.Candidates,
			Band:             "floor",
			ValidUntilByBand: map[string]string{},
			FreshestAt:       b.FreshestAt,
			ExpiresAt:        b.ExpiresAt,
		}
		if b.Leading != nil {
			v.IdentityID = *b.Leading
			if ident, ok := s.registry.Get(*b.Leading); ok {
				if ident.DisplayName != "" {
					v.DisplayName = ident.DisplayName
				} else {
					v.DisplayName = *b.Leading
				}
				if ident.IsUnrecognized() {
					v.IdentityStatus = "unrecognized"
				} else {
					v.IdentityStatus = "known"
				}
				v.SightingCount = ident.SightingCount
				v.SnapshotRef = ident.SnapshotRef
				v.LastSeenAt = ident.LastSeenAt
			} else {
				v.DisplayName = *b.Leading
			}
			for _, band := range l.policy().Bands {
				res := l.evaluator.Bands.Holds(band, b, func(string) bool { return false }, now)
				if res.OK {
					v.Band = band.Name
					if !res.ValidUntil.IsZero() {
						v.ValidUntilByBand[band.Name] = res.ValidUntil.UTC().Format(time.RFC3339)
					}
				}
			}
		}
		switch {
		case v.IdentityStatus == "unrecognized":
			v.LowConfidence = true
			if v.SightingCount > 1 {
				v.Diagnostic = fmt.Sprintf("unrecognized person · seen %d×", v.SightingCount)
			} else {
				v.Diagnostic = "unrecognized person · awaiting triage"
			}
		case b.State == perception.Ambiguous:
			v.LowConfidence = true
			if len(b.Candidates) > 1 {
				margin := b.Candidates[0].Probability - b.Candidates[1].Probability
				v.Diagnostic = fmt.Sprintf("contested margin %.2f (too close to call)", margin)
			} else {
				v.Diagnostic = "contested identity"
			}
		case b.State == perception.Conflicted:
			v.LowConfidence = true
			v.Diagnostic = "sensors disagree on leading identity"
		case b.State == perception.Unknown:
			v.LowConfidence = true
			v.Diagnostic = fmt.Sprintf("unknown mass %.2f", b.Unknown)
		case v.Band == "floor" || v.Band == "presumed" || b.Confidence < 0.90:
			v.LowConfidence = true
			v.Diagnostic = fmt.Sprintf("low confidence (%s, %.1f%%)", v.Band, b.Confidence*100)
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Subject.Zone != out[j].Subject.Zone {
			return out[i].Subject.Zone < out[j].Subject.Zone
		}
		return out[i].Subject.Key < out[j].Subject.Key
	})
	reply(w, http.StatusOK, out)
}

func (s *Server) listDecisions(w http.ResponseWriter, r *http.Request, _ Principal) {
	q := r.URL.Query()
	entries := s.ledger.List(decision.LedgerFilter{
		Outcome:  q.Get("outcome"),
		Agent:    q.Get("agent"),
		Zone:     q.Get("zone"),
		Identity: q.Get("identity"),
		Query:    q.Get("q"),
	})
	reply(w, http.StatusOK, entries)
}
