package protect

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

func TestNormalizeHost(t *testing.T) {
	for _, good := range []struct {
		in, want string
	}{
		{"nvr.local", "https://nvr.local"},
		{"192.0.2.10:8443/", "https://192.0.2.10:8443"},
		{"https://protect.example.com", "https://protect.example.com"},
	} {
		u, err := normalizeHost(good.in)
		if err != nil || u.String() != good.want {
			t.Fatalf("normalizeHost(%q) = %v, %v; want %q", good.in, u, err, good.want)
		}
	}
	for _, bad := range []string{
		"",
		"http://127.0.0.1:9000",
		"ftp://nvr.local",
		"https://:8443",
		"https://nvr.local:",
		"https://nvr.local:99999",
		"https://user:pass@nvr.local",
		"https://nvr.local/proxy",
		"https://nvr.local?a=1",
		"https://nvr.local#frag",
	} {
		if _, err := normalizeHost(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
	client, cleanup := newHTTPClient(false)
	defer cleanup()
	if tr, ok := client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatalf("expected transport Proxy=nil to ignore inherited HTTP(S)_PROXY env vars, got %+v", client.Transport)
	}
}

func TestProtectDiscoverAndSecurityBoundaries(t *testing.T) {
	const apiKey = "PROTECT-SECRET-KEY-98765"
	var sawRedirectAuth bool
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "" {
			sawRedirectAuth = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == apiPrefix+"/redirect" {
			http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
			return
		}
		if r.Header.Get("X-API-KEY") != apiKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case apiPrefix + "/meta/info":
			_ = json.NewEncoder(w).Encode(map[string]any{"applicationVersion": "7.4.119"})
		case apiPrefix + "/cameras":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id": "cam-1", "name": "Living Room", "type": "UVC G6 Instant", "state": "CONNECTED",
					"isMicEnabled":        true,
					"smartDetectSettings": map[string]any{"objectTypes": []string{"person", "face"}},
					"featureFlags":        map[string]any{"hasMic": true},
				},
				{
					"id": "cam-2", "name": "Doorbell", "type": "UVC G4 Doorbell Pro", "state": "DISCONNECTED",
					"isMicEnabled":        false,
					"smartDetectSettings": map[string]any{"objectTypes": []string{"person"}},
					"featureFlags":        map[string]any{"hasMic": true},
				},
			})
		case apiPrefix + "/sensors":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"id": "sen-m", "name": "Hallway", "type": "USL-Motion-US", "state": "CONNECTED",
					"featureFlags": map[string]any{"motion": map[string]any{"channelCount": 2}},
				},
				{
					"id": "sen-e", "name": "Doors - Backyard", "type": "USL-Entry-US", "state": "CONNECTED",
					"featureFlags": map[string]any{"open": map[string]any{"channelCount": 1}},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	conn := Connector{Now: func() time.Time { return time.Date(2026, 12, 30, 6, 0, 0, 0, time.UTC) }}

	// 1. Self-signed TLS MUST fail when AllowSelfSignedTLS is false.
	if _, err := conn.Test(t.Context(), integration.ConnectionConfig{
		Host: srv.URL, APIKey: apiKey, AllowSelfSignedTLS: false,
	}); err == nil {
		t.Fatal("expected self-signed TLS error when AllowSelfSignedTLS=false")
	}

	// 2. Bad API key fails without leaking the key string.
	if _, err := conn.Test(t.Context(), integration.ConnectionConfig{
		Host: srv.URL, APIKey: "WRONG-" + apiKey, AllowSelfSignedTLS: true,
	}); err == nil || strings.Contains(err.Error(), apiKey) {
		t.Fatalf("expected sanitized 401 error, got %v", err)
	}

	// 3. Test succeeds with opt-in self-signed TLS.
	probe, err := conn.Test(t.Context(), integration.ConnectionConfig{
		Host: srv.URL, APIKey: apiKey, AllowSelfSignedTLS: true,
	})
	if err != nil || probe.Version != "7.4.119" || probe.Controller != "UniFi Protect" {
		t.Fatalf("unexpected probe: %+v err=%v", probe, err)
	}

	// 4. Discover normalizes cameras, motion sensors, and entry sensors cleanly.
	snap, err := conn.Discover(t.Context(), integration.ConnectionConfig{
		Host: srv.URL, APIKey: apiKey, AllowSelfSignedTLS: true,
	})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if len(snap.Devices) != 4 {
		t.Fatalf("expected 4 devices, got %+v", snap.Devices)
	}
	byID := map[string]integration.Device{}
	for _, d := range snap.Devices {
		byID[d.ID] = d
	}
	if d := byID["cam-1"]; d.Category != integration.CategoryCamera || d.State != "online" || d.Zone != "living-room" || !d.Capabilities.FaceRec || !d.Capabilities.HasMic {
		t.Fatalf("unexpected cam-1: %+v", d)
	}
	if d := byID["cam-2"]; d.Category != integration.CategoryCamera || d.State != "offline" || d.Capabilities.FaceRec || d.Capabilities.HasMic {
		t.Fatalf("unexpected cam-2: %+v", d)
	}
	if d := byID["sen-m"]; d.Category != integration.CategoryMotionSensor || !d.Capabilities.Motion || d.Capabilities.Contact {
		t.Fatalf("unexpected sen-m: %+v", d)
	}
	if d := byID["sen-e"]; d.Category != integration.CategoryEntrySensor || !d.Capabilities.Contact || d.Capabilities.Motion || d.Zone != "doors-backyard" {
		t.Fatalf("unexpected sen-e: %+v", d)
	}

	// 5. Redirects are refused so X-API-KEY is never forwarded to foreign hosts.
	client, cleanup := newHTTPClient(true)
	defer cleanup()
	base, _ := normalizeHost(srv.URL)
	if _, err := getJSON(t.Context(), client, base, "/redirect", apiKey, &map[string]any{}); err == nil || sawRedirectAuth {
		t.Fatalf("expected redirect refused with no leaked X-API-KEY, err=%v sawRedirectAuth=%v", err, sawRedirectAuth)
	}
}
