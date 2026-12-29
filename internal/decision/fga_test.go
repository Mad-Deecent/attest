package decision

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOpenFGAClientContextPushdownAndFailClosed(t *testing.T) {
	var seen map[string]any
	allow := true
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stores/store-1/check" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&seen)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]bool{"allowed": allow})
	}))
	defer srv.Close()

	base := NewRBAC(Policy{
		Roles:       map[string][]string{"ops": {"vault.unlock"}},
		Assignments: map[string][]string{"maya": {"ops"}},
	})
	authz := &CompositeAuthorizer{
		Base: base,
		Rules: map[string]PermissionRule{
			"vault.unlock": {
				FGA: &FGARule{
					Enabled:     true,
					Engine:      "openfga",
					Store:       "store-1",
					Endpoint:    srv.URL,
					ObjectType:  "vault",
					Relation:    "operator",
					ResourceTpl: "vault:{zone}",
					Pushdown:    true,
				},
			},
		},
	}

	ok, err := authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"assurance_band": "corroborated", "zone": "vault-door"})
	if err != nil || !ok {
		t.Fatalf("expected allowed=true, got ok=%v err=%v", ok, err)
	}
	tk := seen["tuple_key"].(map[string]any)
	if tk["object"] != "vault:vault-door" || tk["relation"] != "operator" || tk["user"] != "user:maya" {
		t.Fatalf("unexpected tuple_key: %+v", tk)
	}
	ctx := tk["context"].(map[string]any)
	if ctx["assurance_band"] != "corroborated" || ctx["zone"] != "vault-door" {
		t.Fatalf("missing context pushdown: %+v", ctx)
	}

	allow = false
	ok, err = authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"})
	if err != nil || ok {
		t.Fatalf("expected denied when FGA returns false, got ok=%v err=%v", ok, err)
	}

	// Engine error fails closed.
	status = http.StatusInternalServerError
	ok, err = authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"})
	if err == nil || ok {
		t.Fatalf("expected error + deny on 500, got ok=%v err=%v", ok, err)
	}
}
