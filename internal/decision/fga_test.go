package decision

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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
	if _, nested := tk["context"]; nested {
		t.Fatalf("context must be top-level per OpenFGA CheckRequest schema, not inside tuple_key: %+v", tk)
	}
	ctx, okCtx := seen["context"].(map[string]any)
	if !okCtx || ctx["assurance_band"] != "corroborated" || ctx["zone"] != "vault-door" {
		t.Fatalf("missing top-level context pushdown: %+v", seen)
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

	// Enabled FGA rule without endpoint/store fails closed instead of falling back to RBAC.
	incomplete := &CompositeAuthorizer{
		Base: base,
		Rules: map[string]PermissionRule{
			"vault.unlock": {FGA: &FGARule{Enabled: true, Engine: "openfga"}},
		},
	}
	ok, err = incomplete.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"})
	if err == nil || ok {
		t.Fatalf("expected incomplete enabled FGA to fail closed, got ok=%v err=%v", ok, err)
	}
}

func TestOryKetoClientAllowDenyAndFailClosed(t *testing.T) {
	var seen map[string]any
	status := http.StatusOK
	body := `{"allowed":true}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/relation-tuples/check" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&seen)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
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
					Engine:      "ory-keto",
					Endpoint:    srv.URL,
					ObjectType:  "vault",
					Relation:    "operator",
					ResourceTpl: "vault:{zone}",
				},
			},
		},
	}

	// 200 allowed:true
	ok, err := authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"})
	if err != nil || !ok {
		t.Fatalf("expected allowed=true, got ok=%v err=%v", ok, err)
	}
	if seen["namespace"] != "vault" || seen["object"] != "vault-door" || seen["relation"] != "operator" || seen["subject_id"] != "user:maya" {
		t.Fatalf("unexpected keto payload: %+v", seen)
	}

	// 403 allowed:false (standard Keto deny)
	status = http.StatusForbidden
	body = `{"allowed":false}`
	ok, err = authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"})
	if err != nil || ok {
		t.Fatalf("expected clean deny on 403 allowed=false, got ok=%v err=%v", ok, err)
	}

	// 200 allowed:false
	status = http.StatusOK
	body = `{"allowed":false}`
	ok, err = authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"})
	if err != nil || ok {
		t.Fatalf("expected deny on 200 allowed=false, got ok=%v err=%v", ok, err)
	}

	// 403 allowed:true must fail closed with error
	status = http.StatusForbidden
	body = `{"allowed":true}`
	ok, err = authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"})
	if err == nil || ok {
		t.Fatalf("expected fail-closed error on contradictory 403 allowed=true, got ok=%v err=%v", ok, err)
	}

	// 500 and invalid JSON fail closed
	status = http.StatusInternalServerError
	body = `{"error":"boom"}`
	if ok, err = authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"}); err == nil || ok {
		t.Fatalf("expected fail-closed on 500, got ok=%v err=%v", ok, err)
	}
	status = http.StatusOK
	body = `not-json`
	if ok, err = authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"}); err == nil || ok {
		t.Fatalf("expected fail-closed on invalid JSON, got ok=%v err=%v", ok, err)
	}

	// Unsupported engine fails closed in both CompositeAuthorizer and Policy.Validate.
	bad := &CompositeAuthorizer{
		Base:  base,
		Rules: map[string]PermissionRule{"vault.unlock": {FGA: &FGARule{Enabled: true, Engine: "spicedb", Endpoint: srv.URL}}},
	}
	if ok, err = bad.CheckWithContext("maya", "vault.unlock", "", nil); err == nil || ok {
		t.Fatalf("expected unsupported engine to fail closed, got ok=%v err=%v", ok, err)
	}

	// Policy.Validate checks engine-specific fields.
	polValidKeto := Policy{
		Rules: map[string]PermissionRule{"vault.unlock": {FGA: &FGARule{Enabled: true, Engine: "ory-keto", Endpoint: srv.URL, ObjectType: "vault", Relation: "operator"}}},
	}
	if err := polValidKeto.Validate(); err != nil {
		t.Fatalf("expected valid keto rule, got %v", err)
	}
	polBadKeto := Policy{
		Rules: map[string]PermissionRule{"vault.unlock": {FGA: &FGARule{Enabled: true, Engine: "ory-keto", Endpoint: srv.URL, ObjectType: "vault"}}},
	}
	if err := polBadKeto.Validate(); err == nil {
		t.Fatal("expected keto rule missing relation to fail validation")
	}
	polBadEngine := Policy{
		Rules: map[string]PermissionRule{"vault.unlock": {FGA: &FGARule{Enabled: true, Engine: "spicedb", Endpoint: srv.URL}}},
	}
	if err := polBadEngine.Validate(); err == nil {
		t.Fatal("expected unsupported engine to fail validation")
	}

	// Trailing garbage, conflicting decisions, missing allowed field, and oversized bodies fail closed on both engines.
	openfgaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer openfgaSrv.Close()
	ofga := &CompositeAuthorizer{
		Base: base,
		Rules: map[string]PermissionRule{
			"vault.unlock": {FGA: &FGARule{Enabled: true, Engine: "openfga", Store: "s1", Endpoint: openfgaSrv.URL, Relation: "operator"}},
		},
	}
	status = http.StatusOK
	for _, tc := range []struct {
		name string
		body string
	}{
		{"trailing_garbage", `{"allowed":true} garbage`},
		{"conflicting_second_decision", `{"allowed":true}{"allowed":false}`},
		{"missing_allowed", `{}`},
		{"null_allowed", `{"allowed":null}`},
		{"non_boolean_allowed", `{"allowed":"true"}`},
		{"non_object_top_level", `[true]`},
		{"duplicate_allowed", `{"allowed":false,"allowed":true}`},
		{"case_folded_duplicate_allowed", `{"allowed":false,"Allowed":true}`},
		{"oversized_body", `{"allowed":true,"pad":"` + strings.Repeat("x", maxFGARespBytes+16) + `"}`},
	} {
		body = tc.body
		if ok, err := authz.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"}); err == nil || ok {
			t.Fatalf("keto %s: expected fail-closed error, got ok=%v err=%v", tc.name, ok, err)
		}
		if ok, err := ofga.CheckWithContext("maya", "vault.unlock", "", map[string]any{"zone": "vault-door"}); err == nil || ok {
			t.Fatalf("openfga %s: expected fail-closed error, got ok=%v err=%v", tc.name, ok, err)
		}
	}
}
