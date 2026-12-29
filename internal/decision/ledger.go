package decision

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// LedgerEntry records one real authorization decision evaluated via POST /v1/decisions.
// Dry-run simulations never enter the ledger.
type LedgerEntry struct {
	ID          string    `json:"id"`
	RecordedAt  time.Time `json:"recordedAt"`
	Subject     string    `json:"subject,omitempty"`
	Zone        string    `json:"zone,omitempty"`
	BeliefState string    `json:"beliefState,omitempty"`
	Confidence  float64   `json:"confidence,omitempty"`
	Modalities  []string  `json:"modalities,omitempty"`
	Decision    Decision  `json:"decision"`
}

// LedgerFilter narrows entries returned by Ledger.List.
type LedgerFilter struct {
	Outcome  string // "allow" | "deny" | ""
	Agent    string
	Zone     string
	Identity string
	Query    string
}

// Ledger is a thread-safe bounded ring buffer of recent decisions, newest first.
type Ledger struct {
	mu      sync.RWMutex
	limit   int
	next    int
	entries []LedgerEntry
}

func NewLedger(limit int) *Ledger {
	if limit <= 0 {
		limit = 500
	}
	return &Ledger{limit: limit}
}

func (l *Ledger) Record(e LedgerEntry) LedgerEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.next++
	if e.ID == "" {
		e.ID = fmt.Sprintf("dec-%d", l.next)
	}
	if len(l.entries) >= l.limit {
		copy(l.entries, l.entries[1:])
		l.entries[len(l.entries)-1] = e
	} else {
		l.entries = append(l.entries, e)
	}
	return e
}

// List returns matching entries ordered newest first.
func (l *Ledger) List(f LedgerFilter) []LedgerEntry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(f.Query))
	out := make([]LedgerEntry, 0, len(l.entries))
	for i := len(l.entries) - 1; i >= 0; i-- {
		e := l.entries[i]
		if f.Outcome == "allow" && !e.Decision.Granted {
			continue
		}
		if f.Outcome == "deny" && e.Decision.Granted {
			continue
		}
		if f.Agent != "" && e.Decision.Agent != f.Agent {
			continue
		}
		if f.Zone != "" && e.Zone != f.Zone {
			continue
		}
		if f.Identity != "" {
			if e.Decision.IdentityID == nil || *e.Decision.IdentityID != f.Identity {
				continue
			}
		}
		if q != "" {
			hay := strings.ToLower(e.ID + " " + e.Subject + " " + e.Zone + " " + e.Decision.Agent + " " + e.Decision.Permission + " " + e.Decision.Resource)
			if e.Decision.IdentityID != nil {
				hay += " " + strings.ToLower(*e.Decision.IdentityID)
			}
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}
