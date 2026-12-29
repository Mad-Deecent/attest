package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/assurance"
	"github.com/mad-deecent/attest/internal/decision"
	"github.com/mad-deecent/attest/internal/perception"
)

func TestSpatialAnchorCrossZoneAndFGAEndToEnd(t *testing.T) {
	fgaAllowed := true
	fgaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]bool{"allowed": fgaAllowed})
	}))
	defer fgaSrv.Close()

	data := filepath.Join(t.TempDir(), "attest.json")
	hn := newHarnessWith(t, data)

	pol := decision.Policy{
		Bands: assurance.DefaultLadder(),
		Permissions: map[string]string{
			"dishwasher.start": "presumed",
			"vault.unlock":     "presumed",
			"lights.toggle":    "presumed",
		},
		Agents: map[string][]string{"concierge": {"*"}},
		Roles: map[string][]string{
			"parent": {"dishwasher.start", "vault.unlock", "lights.toggle"},
			"kid":    {"dishwasher.start"},
		},
		Rules: map[string]decision.PermissionRule{
			"dishwasher.start": {
				RequiredAnchor: "face",
				OriginScope:    decision.OriginScopeSameZone,
				DeviceOverrides: map[string]decision.OriginOverride{
					"kitchen/dishwasher": {AllowedOrigins: []string{"living-room"}, Roles: []string{"parent"}},
				},
			},
			"vault.unlock": {
				FGA: &decision.FGARule{
					Enabled:     true,
					Engine:      "openfga",
					Store:       "s1",
					Endpoint:    fgaSrv.URL,
					ObjectType:  "vault",
					Relation:    "operator",
					ResourceTpl: "vault:{zone}",
					Pushdown:    true,
				},
			},
		},
	}
	hn.call("admin", "PUT", "/v1/settings/policy", pol, http.StatusOK, nil)
	hn.call("admin", "PUT", "/v1/identities/ana/roles", map[string][]string{"roles": {"parent"}}, http.StatusOK, nil)
	hn.call("admin", "PUT", "/v1/identities/ben/roles", map[string][]string{"roles": {"kid"}}, http.StatusOK, nil)
	hn.call("admin", "POST", "/v1/delegations", map[string]any{
		"identityId": "ana", "agent": "concierge", "permissions": []string{"*"}, "grantedBy": "ana",
	}, http.StatusCreated, nil)
	hn.call("admin", "POST", "/v1/delegations", map[string]any{
		"identityId": "ben", "agent": "concierge", "permissions": []string{"*"}, "grantedBy": "ben",
	}, http.StatusCreated, nil)

	// 1. Voice-only hallway bleed for ana -> DENIED because face anchor is required.
	hn.call("voice", "POST", "/v1/evidence", perception.Evidence{
		Subject: perception.SubjectRef{Key: "ana-voice", Zone: "living-room"}, Modality: "voice",
		ObservedAt: hn.now, ExpiresAt: hn.now.Add(5 * time.Minute),
		Candidates: []perception.Candidate{{IdentityID: "ana", LLR: 6}}, Calibration: "v1",
	}, http.StatusAccepted, nil)
	var dec decision.Decision
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "ana-voice", "permission": "dishwasher.start", "resource": "kitchen/dishwasher",
	}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected voice-only bleed denied, got %+v", dec)
	}

	// 2. Add face anchor in living-room -> parent override ALLOWED for kitchen/dishwasher.
	hn.call("face", "POST", "/v1/evidence", perception.Evidence{
		Subject: perception.SubjectRef{Key: "ana-voice", Zone: "living-room"}, Modality: "face",
		ObservedAt: hn.now, ExpiresAt: hn.now.Add(5 * time.Minute),
		Candidates: []perception.Candidate{{IdentityID: "ana", LLR: 6}}, Calibration: "v1",
	}, http.StatusAccepted, nil)
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "ana-voice", "permission": "dishwasher.start", "resource": "kitchen/dishwasher",
	}, http.StatusOK, &dec)
	if !dec.Granted {
		t.Fatalf("expected parent cross-zone override allowed, got %+v", dec)
	}

	// 3. Kid with face in living-room -> DENIED for kitchen/dishwasher.
	hn.call("face", "POST", "/v1/evidence", perception.Evidence{
		Subject: perception.SubjectRef{Key: "ben-lr", Zone: "living-room"}, Modality: "face",
		ObservedAt: hn.now, ExpiresAt: hn.now.Add(5 * time.Minute),
		Candidates: []perception.Candidate{{IdentityID: "ben", LLR: 6}}, Calibration: "v1",
	}, http.StatusAccepted, nil)
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "ben-lr", "permission": "dishwasher.start", "resource": "kitchen/dishwasher",
	}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected kid denied cross-zone kitchen/dishwasher, got %+v", dec)
	}

	// 4. OpenFGA allow -> granted; OpenFGA deny -> denied.
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "ana-voice", "permission": "vault.unlock",
	}, http.StatusOK, &dec)
	if !dec.Granted {
		t.Fatalf("expected OpenFGA allow, got %+v", dec)
	}
	fgaAllowed = false
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "ana-voice", "permission": "vault.unlock",
	}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected OpenFGA deny, got %+v", dec)
	}

	// 5. Permission with NO explicit rule still denies cross-zone device requests.
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "ana-voice", "permission": "lights.toggle", "resource": "kitchen/lamp",
	}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected ruleless cross-zone request denied by default, got %+v", dec)
	}

	// 6. Conflicting caller-supplied targetZone vs resource zone is denied.
	hn.call("agent", "POST", "/v1/decisions", map[string]string{
		"subject": "ana-voice", "permission": "lights.toggle", "resource": "kitchen/lamp", "targetZone": "living-room",
	}, http.StatusOK, &dec)
	if dec.Granted {
		t.Fatalf("expected conflicting targetZone denied, got %+v", dec)
	}

	// 7. Incomplete enabled FGA rule is rejected at policy save time.
	badPol := pol
	badPol.Rules = map[string]decision.PermissionRule{
		"vault.unlock": {FGA: &decision.FGARule{Enabled: true, Engine: "openfga"}},
	}
	hn.call("admin", "PUT", "/v1/settings/policy", badPol, http.StatusBadRequest, nil)
}
