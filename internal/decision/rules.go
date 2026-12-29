package decision

import (
	"fmt"
	"slices"
	"strings"
)

const (
	OriginScopeSameZone = "same-zone"
	OriginScopeSelected = "selected"
	OriginScopeAny      = "any"
)

// PermissionRule layers opinionated physical-security defaults onto a permission:
// spatial modality anchors (face anchors where, voice corroborates who),
// kindly-deny-by-default cross-zone origin scope, device-level overrides, and
// optional external FGA relationship checks.
type PermissionRule struct {
	// RequiredAnchor names a modality (typically "face") that must support the
	// belief unless AllowVoiceOnly is explicitly true.
	RequiredAnchor string `json:"requiredAnchor,omitempty"`
	// AllowVoiceOnly opts a permission out of the spatial anchor default.
	AllowVoiceOnly bool `json:"allowVoiceOnly,omitempty"`
	// OriginScope controls cross-zone requests: "same-zone" (default), "selected", or "any".
	OriginScope string `json:"originScope,omitempty"`
	// AllowedOrigins lists origin zones permitted when OriginScope is "selected".
	AllowedOrigins []string `json:"allowedOrigins,omitempty"`
	// DeviceOverrides allows device-granular cross-zone access (e.g. "kitchen/dishwasher").
	DeviceOverrides map[string]OriginOverride `json:"deviceOverrides,omitempty"`
	// FGA configures an optional relationship-based authorization check.
	FGA *FGARule `json:"fga,omitempty"`
}

// OriginOverride broadens which Origin Zones may trigger a specific target device,
// optionally restricted to holders of specific roles/groups.
type OriginOverride struct {
	AllowedOrigins []string `json:"allowedOrigins,omitempty"`
	Roles          []string `json:"roles,omitempty"`
}

// FGARule configures an OpenFGA / SpiceDB / Ory Keto check for a permission.
type FGARule struct {
	Enabled     bool   `json:"enabled"`
	Engine      string `json:"engine,omitempty"`      // openfga | spicedb | ory-keto
	Store       string `json:"store,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	ObjectType  string `json:"objectType,omitempty"`
	Relation    string `json:"relation,omitempty"`
	ResourceTpl string `json:"resourceTpl,omitempty"` // e.g. "vault:{zone}"
	Pushdown    bool   `json:"pushdown,omitempty"`
}

// resolveTargetZone extracts the target zone from req.TargetZone and/or a
// "<zone>/<device>" resource identifier, rejecting conflicting values.
func resolveTargetZone(req Request) (string, error) {
	resZone := ""
	if zone, _, ok := strings.Cut(req.Resource, "/"); ok && zone != "" {
		resZone = zone
	}
	if req.TargetZone != "" && resZone != "" && req.TargetZone != resZone {
		return "", fmt.Errorf("cross-zone denied: targetZone %q conflicts with resource zone %q", req.TargetZone, resZone)
	}
	if resZone != "" {
		return resZone, nil
	}
	return req.TargetZone, nil
}

// checkAnchor enforces a spatial-anchor modality when configured on the rule.
func checkAnchor(rule PermissionRule, modalities []string) (bool, string) {
	if rule.RequiredAnchor == "" || rule.AllowVoiceOnly {
		return true, ""
	}
	if slices.Contains(modalities, rule.RequiredAnchor) {
		return true, "modality anchor: " + rule.RequiredAnchor + " present"
	}
	return false, "modality anchor missing: requires " + rule.RequiredAnchor + " (voice alone risks cross-zone acoustic bleed)"
}

// checkOriginScope enforces same-zone-only deny-by-default unless an explicit
// cross-zone rule or device override admits the caller's origin zone and role.
func checkOriginScope(rule PermissionRule, originZone string, req Request, roles []string) (bool, string) {
	targetZone, err := resolveTargetZone(req)
	if err != nil {
		return false, err.Error()
	}
	if targetZone == "" {
		return true, ""
	}
	scope := rule.OriginScope
	if scope == "" {
		scope = OriginScopeSameZone
	}
	if scope == OriginScopeAny {
		return true, "origin scope: any zone allowed"
	}
	if originZone != "" && originZone == targetZone {
		return true, "origin zone matches target zone (" + targetZone + ")"
	}
	// Check device-granular override first (e.g. "kitchen/dishwasher").
	if req.Resource != "" {
		if ov, ok := rule.DeviceOverrides[req.Resource]; ok {
			if slices.Contains(ov.AllowedOrigins, originZone) {
				if len(ov.Roles) == 0 || hasAnyRole(roles, ov.Roles) {
					return true, "cross-zone override: " + originZone + " -> " + req.Resource
				}
				return false, "cross-zone denied: role lacks override for " + originZone + " -> " + req.Resource
			}
		}
	}
	if scope == OriginScopeSelected && slices.Contains(rule.AllowedOrigins, originZone) {
		return true, "origin zone " + originZone + " explicitly allowed for target " + targetZone
	}
	if originZone == "" {
		return false, "cross-zone denied: origin zone unknown for target " + targetZone + " (same-zone only by default)"
	}
	return false, "cross-zone denied: origin zone " + originZone + " cannot trigger target " + targetZone + " (same-zone only by default)"
}

func hasAnyRole(have, want []string) bool {
	for _, r := range have {
		if slices.Contains(want, r) {
			return true
		}
	}
	return false
}
