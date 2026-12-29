package decision

import (
	"strings"
	"testing"
)

func TestCheckAnchorPreventsVoiceBleed(t *testing.T) {
	rule := PermissionRule{RequiredAnchor: "face", AllowVoiceOnly: false}
	if ok, reason := checkAnchor(rule, []string{"voice"}); ok || !strings.Contains(reason, "acoustic bleed") {
		t.Fatalf("expected voice-only denied with bleed warning, got ok=%v reason=%q", ok, reason)
	}
	if ok, _ := checkAnchor(rule, []string{"face"}); !ok {
		t.Fatal("expected face anchor allowed")
	}
	rule.AllowVoiceOnly = true
	if ok, _ := checkAnchor(rule, []string{"voice"}); !ok {
		t.Fatal("expected allowVoiceOnly to permit voice")
	}
}

func TestCrossZoneDishwasherScenario(t *testing.T) {
	req := Request{Permission: "dishwasher.start", Resource: "kitchen/dishwasher"}

	// Default posture: kindly deny cross-zone (living-room -> kitchen/dishwasher).
	defaultRule := PermissionRule{OriginScope: OriginScopeSameZone}
	if ok, reason := checkOriginScope(defaultRule, "living-room", req, []string{"parent"}); ok || !strings.Contains(reason, "same-zone") {
		t.Fatalf("expected same-zone deny by default, got ok=%v reason=%q", ok, reason)
	}
	if ok, _ := checkOriginScope(defaultRule, "kitchen", req, []string{"parent"}); !ok {
		t.Fatal("expected same-zone request allowed")
	}

	// Device-granular override: parents may start kitchen/dishwasher from living-room; kids may not.
	overrideRule := PermissionRule{
		OriginScope: OriginScopeSameZone,
		DeviceOverrides: map[string]OriginOverride{
			"kitchen/dishwasher": {AllowedOrigins: []string{"living-room"}, Roles: []string{"parent"}},
		},
	}
	if ok, _ := checkOriginScope(overrideRule, "living-room", req, []string{"parent"}); !ok {
		t.Fatal("expected parent override allowed from living-room")
	}
	if ok, reason := checkOriginScope(overrideRule, "living-room", req, []string{"kid"}); ok || !strings.Contains(reason, "role lacks override") {
		t.Fatalf("expected kid denied by role override, got ok=%v reason=%q", ok, reason)
	}

	// Selected origin zones at permission level.
	selected := PermissionRule{OriginScope: OriginScopeSelected, AllowedOrigins: []string{"living-room"}}
	if ok, _ := checkOriginScope(selected, "living-room", req, []string{"kid"}); !ok {
		t.Fatal("expected selected origin zone allowed")
	}
	if ok, _ := checkOriginScope(selected, "hallway", req, []string{"parent"}); ok {
		t.Fatal("expected unlisted origin zone denied")
	}

	// Zero-value rule (permission without an explicit rule) still enforces same-zone default.
	if ok, reason := checkOriginScope(PermissionRule{}, "living-room", req, []string{"parent"}); ok || !strings.Contains(reason, "same-zone") {
		t.Fatalf("expected zero-value rule to deny cross-zone by default, got ok=%v reason=%q", ok, reason)
	}

	// Conflicting caller-supplied TargetZone vs Resource zone is denied.
	spoofed := Request{Permission: "dishwasher.start", Resource: "kitchen/dishwasher", TargetZone: "living-room"}
	if ok, reason := checkOriginScope(PermissionRule{}, "living-room", spoofed, []string{"parent"}); ok || !strings.Contains(reason, "conflicts") {
		t.Fatalf("expected conflicting targetZone denied, got ok=%v reason=%q", ok, reason)
	}
}
