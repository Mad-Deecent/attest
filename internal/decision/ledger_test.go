package decision

import (
	"testing"
	"time"
)

func TestLedgerBoundsAndFilters(t *testing.T) {
	l := NewLedger(3)
	now := time.Date(2026, 12, 29, 21, 0, 0, 0, time.UTC)
	ana := "ana"
	l.Record(LedgerEntry{RecordedAt: now, Subject: "t1", Zone: "kitchen", Decision: Decision{Granted: true, Agent: "home", Permission: "music.control", IdentityID: &ana}})
	l.Record(LedgerEntry{RecordedAt: now.Add(time.Second), Subject: "t2", Zone: "hall", Decision: Decision{Granted: false, Agent: "home", Permission: "vault.unlock"}})
	l.Record(LedgerEntry{RecordedAt: now.Add(2 * time.Second), Subject: "t3", Zone: "kitchen", Decision: Decision{Granted: true, Agent: "ops", Permission: "logs.tail", IdentityID: &ana}})
	l.Record(LedgerEntry{RecordedAt: now.Add(3 * time.Second), Subject: "t4", Zone: "vault-door", Decision: Decision{Granted: false, Agent: "ops", Permission: "vault.unlock"}})

	all := l.List(LedgerFilter{})
	if len(all) != 3 || all[0].ID != "dec-4" || all[2].ID != "dec-2" {
		t.Fatalf("expected ring buffer [dec-4, dec-3, dec-2], got %+v", all)
	}
	denies := l.List(LedgerFilter{Outcome: "deny"})
	if len(denies) != 2 {
		t.Fatalf("expected 2 denies, got %d", len(denies))
	}
	kitchen := l.List(LedgerFilter{Zone: "kitchen"})
	if len(kitchen) != 1 || kitchen[0].Subject != "t3" {
		t.Fatalf("expected kitchen [t3], got %+v", kitchen)
	}
	byQuery := l.List(LedgerFilter{Query: "logs.tail"})
	if len(byQuery) != 1 || byQuery[0].ID != "dec-3" {
		t.Fatalf("expected query logs.tail -> dec-3, got %+v", byQuery)
	}
}
