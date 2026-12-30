package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
	"github.com/mad-deecent/attest/internal/perception"
	"github.com/mad-deecent/attest/internal/secretbox"
)

func signWebhook(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestIntegrationsLifecycleShadowPromoteAndIngest(t *testing.T) {
	data := filepath.Join(t.TempDir(), "attest.json")
	hn := newHarnessWith(t, data)

	// Create UniFi Protect integration — MUST start in shadow mode.
	var created integration.Integration
	hn.call("admin", "POST", "/v1/integrations", map[string]any{
		"id":            "unifi-protect",
		"name":          "UniFi Protect",
		"kind":          "unifi-protect",
		"host":          "unvr.lab.example",
		"protocol":      "ws+webhook",
		"webhookSecret": "topsecret",
		"calibration":   "protect-face-v1",
		"mode":          "active", // server enforces shadow on create
	}, http.StatusCreated, &created)
	if created.Mode != integration.ModeShadow {
		t.Fatalf("new integration must start in shadow mode, got %q", created.Mode)
	}

	// Map camera + align source alias "Natalie" -> ana.
	hn.call("admin", "PUT", "/v1/integrations/unifi-protect/cameras", map[string]any{
		"cameras": []integration.Camera{
			{ID: "cam-g4-ops", Name: "G4 Pro", Zone: "living-room", FaceRec: true, VoiceBolton: true},
		},
	}, http.StatusOK, nil)
	hn.call("admin", "PUT", "/v1/integrations/unifi-protect/aliases", map[string]any{
		"aliases": []integration.SourceAlias{
			{SourceLabel: "Natalie", IdentityID: "ana"},
		},
	}, http.StatusOK, nil)

	// While in shadow mode, coverage is empty.
	var cov []integration.ZoneCoverage
	hn.call("admin", "GET", "/v1/integrations/coverage", nil, http.StatusOK, &cov)
	if len(cov) != 0 {
		t.Fatalf("shadow integration should not contribute coverage, got %+v", cov)
	}

	// Send signed Protect Alarm webhook while in shadow mode.
	body, _ := json.Marshal(map[string]any{
		"alarm": map[string]any{
			"name": "Known Face",
			"triggers": []map[string]any{
				{"device": "cam-g4-ops", "key": "face", "label": "Natalie", "score": 0.94},
			},
		},
	})
	ts := strconv.FormatInt(hn.now.Unix(), 10)
	req := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	req.Header.Set("X-Attest-Timestamp", ts)
	req.Header.Set("X-Attest-Signature", signWebhook("topsecret", ts, body))
	rec := httptest.NewRecorder()
	hn.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("shadow webhook: %d %s", rec.Code, rec.Body)
	}

	// Shadow log has 1 record; live presence is still EMPTY!
	var shadows []integration.ShadowRecord
	hn.call("admin", "GET", "/v1/integrations/unifi-protect/shadow-events", nil, http.StatusOK, &shadows)
	if len(shadows) != 1 || shadows[0].IdentityID != "ana" {
		t.Fatalf("expected 1 shadow record for ana, got %+v", shadows)
	}
	var pres []presenceView
	hn.call("admin", "GET", "/v1/presence", nil, http.StatusOK, &pres)
	if len(pres) != 0 {
		t.Fatalf("shadow webhook leaked into live presence: %+v", pres)
	}

	// Promote to active -> coverage updates and signed webhook populates live presence.
	hn.call("admin", "POST", "/v1/integrations/unifi-protect/promote", nil, http.StatusOK, nil)
	hn.call("admin", "GET", "/v1/integrations/coverage", nil, http.StatusOK, &cov)
	if len(cov) != 1 || cov[0].Zone != "living-room" || cov[0].MaxBand != "corroborated" {
		t.Fatalf("expected corroborated living-room coverage, got %+v", cov)
	}

	// Replaying the exact shadow webhook signature (including uppercase hex) must be rejected.
	sigLower := signWebhook("topsecret", ts, body)
	sigUpper := "sha256=" + strings.ToUpper(strings.TrimPrefix(sigLower, "sha256="))
	for _, s := range []string{sigLower, sigUpper} {
		dupReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
		dupReq.Header.Set("X-Attest-Timestamp", ts)
		dupReq.Header.Set("X-Attest-Signature", s)
		dupRec := httptest.NewRecorder()
		hn.h.ServeHTTP(dupRec, dupReq)
		if dupRec.Code != http.StatusConflict {
			t.Fatalf("expected 409 for replayed webhook delivery (%s), got %d %s", s, dupRec.Code, dupRec.Body)
		}
	}

	// Future-dated delivery (+300s) remains deduplicated through signedAt + 300s inclusive.
	baseNow := hn.now
	futureTS := strconv.FormatInt(baseNow.Add(integration.MaxSignatureSkew()).Unix(), 10)
	futureSig := signWebhook("topsecret", futureTS, body)
	futReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	futReq.Header.Set("X-Attest-Timestamp", futureTS)
	futReq.Header.Set("X-Attest-Signature", futureSig)
	futRec := httptest.NewRecorder()
	hn.h.ServeHTTP(futRec, futReq)
	if futRec.Code != http.StatusAccepted {
		t.Fatalf("expected initial future-dated webhook accepted, got %d %s", futRec.Code, futRec.Body)
	}
	// Advance clock to signedAt + maxSkew (receipt + 600s): VerifyHMAC still accepts, replay cache MUST deny.
	hn.now = baseNow.Add(2 * integration.MaxSignatureSkew())
	futDupReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	futDupReq.Header.Set("X-Attest-Timestamp", futureTS)
	futDupReq.Header.Set("X-Attest-Signature", "sha256="+strings.ToUpper(strings.TrimPrefix(futureSig, "sha256=")))
	futDupRec := httptest.NewRecorder()
	hn.h.ServeHTTP(futDupRec, futDupReq)
	if futDupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for future-dated replay at signedAt+maxSkew boundary, got %d %s", futDupRec.Code, futDupRec.Body)
	}
	// Advance 1s past boundary: VerifyHMAC rejects as stale.
	hn.now = hn.now.Add(time.Second)
	futStaleReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	futStaleReq.Header.Set("X-Attest-Timestamp", futureTS)
	futStaleReq.Header.Set("X-Attest-Signature", futureSig)
	futStaleRec := httptest.NewRecorder()
	hn.h.ServeHTTP(futStaleRec, futStaleReq)
	if futStaleRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 past signedAt+maxSkew boundary, got %d %s", futStaleRec.Code, futStaleRec.Body)
	}
	hn.now = baseNow

	// Fresh signed delivery populates live presence.
	ts2 := strconv.FormatInt(hn.now.Unix()+1, 10)
	req = httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	req.Header.Set("X-Attest-Timestamp", ts2)
	req.Header.Set("X-Attest-Signature", signWebhook("topsecret", ts2, body))
	rec = httptest.NewRecorder()
	hn.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("active webhook: %d %s", rec.Code, rec.Body)
	}

	hn.call("admin", "GET", "/v1/presence", nil, http.StatusOK, &pres)
	if len(pres) != 1 || pres[0].Leading == nil || *pres[0].Leading != "ana" || pres[0].Subject.Zone != "living-room" {
		t.Fatalf("expected active webhook to populate ana in living-room, got %+v", pres)
	}

	// Missing timestamp rejected.
	noTSReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	noTSReq.Header.Set("X-Attest-Signature", signWebhook("topsecret", ts2, body))
	noTSRec := httptest.NewRecorder()
	hn.h.ServeHTTP(noTSRec, noTSReq)
	if noTSRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing timestamp, got %d", noTSRec.Code)
	}

	// Stale timestamp rejected.
	staleTS := strconv.FormatInt(hn.now.Unix()-600, 10)
	staleReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	staleReq.Header.Set("X-Attest-Timestamp", staleTS)
	staleReq.Header.Set("X-Attest-Signature", signWebhook("topsecret", staleTS, body))
	staleRec := httptest.NewRecorder()
	hn.h.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for stale timestamp, got %d", staleRec.Code)
	}

	// Bad HMAC rejected.
	badReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/unifi-protect", bytes.NewReader(body))
	badReq.Header.Set("X-Attest-Timestamp", ts2)
	badReq.Header.Set("X-Attest-Signature", "sha256=deadbeef")
	badRec := httptest.NewRecorder()
	hn.h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad signature, got %d", badRec.Code)
	}
}

type fakeConnector struct {
	mu      sync.Mutex
	kind    string
	devices []integration.Device
	wantKey string
	err     error
}

func (f *fakeConnector) Kind() string { return f.kind }
func (f *fakeConnector) Test(_ context.Context, cfg integration.ConnectionConfig) (integration.ProbeResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return integration.ProbeResult{}, f.err
	}
	if f.wantKey != "" && cfg.APIKey != f.wantKey {
		return integration.ProbeResult{}, statusError{http.StatusUnauthorized, "bad api key"}
	}
	return integration.ProbeResult{Controller: "Fake NVR", Version: "1.2.3"}, nil
}
func (f *fakeConnector) Discover(_ context.Context, cfg integration.ConnectionConfig) (integration.DiscoverySnapshot, error) {
	p, err := f.Test(context.Background(), cfg)
	if err != nil {
		return integration.DiscoverySnapshot{}, err
	}
	f.mu.Lock()
	devs := append([]integration.Device(nil), f.devices...)
	f.mu.Unlock()
	return integration.DiscoverySnapshot{
		ProbedAt: time.Date(2026, 12, 30, 6, 30, 0, 0, time.UTC),
		Probe:    p,
		Devices:  devs,
	}, nil
}

func TestIntegrationEncryptionProbeSyncAndAutoDiscovery(t *testing.T) {
	const masterKey = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	const apiKey = "PROTECT-PLAIN-API-KEY-NEVER-EXPOSE"
	const webhookSec = "WEBHOOK-PLAIN-SECRET-NEVER-EXPOSE"

	// 1. Without ATTEST_SECRETS_KEY, storing an API key fails closed (409).
	noKeySrv, err := New(Config{
		Tokens: map[string]Principal{"admin-tok": {Kind: KindAdmin, ID: "admin"}},
		Data:   filepath.Join(t.TempDir(), "nokey.json"),
		Fusion: perception.DefaultConfig(),
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	noKeyReq := httptest.NewRequest("POST", "/v1/integrations", strings.NewReader(`{"id":"p1","name":"Protect","kind":"unifi-protect","apiKey":"`+apiKey+`"}`))
	noKeyReq.Header.Set("Authorization", "Bearer admin-tok")
	noKeyReq.Header.Set("Content-Type", "application/json")
	noKeyRec := httptest.NewRecorder()
	noKeySrv.Handler().ServeHTTP(noKeyRec, noKeyReq)
	if noKeyRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when ATTEST_SECRETS_KEY missing for apiKey, got %d %s", noKeyRec.Code, noKeyRec.Body.String())
	}
	noKeyWHReq := httptest.NewRequest("POST", "/v1/integrations", strings.NewReader(`{"id":"p2","name":"Protect","kind":"unifi-protect","webhookSecret":"`+webhookSec+`"}`))
	noKeyWHReq.Header.Set("Authorization", "Bearer admin-tok")
	noKeyWHReq.Header.Set("Content-Type", "application/json")
	noKeyWHRec := httptest.NewRecorder()
	noKeySrv.Handler().ServeHTTP(noKeyWHRec, noKeyWHReq)
	if noKeyWHRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when ATTEST_SECRETS_KEY missing for webhookSecret, got %d %s", noKeyWHRec.Code, noKeyWHRec.Body.String())
	}

	// 2. With ATTEST_SECRETS_KEY, API key and webhook secret are encrypted at rest and write-only.
	dataPath := filepath.Join(t.TempDir(), "attest.json")
	srv, err := New(Config{
		Tokens:     map[string]Principal{"admin-tok": {Kind: KindAdmin, ID: "admin"}},
		Data:       dataPath,
		SecretsKey: masterKey,
		Fusion:     perception.DefaultConfig(),
	}, func() time.Time { return time.Date(2026, 12, 30, 6, 30, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeConnector{
		kind:    integration.KindUniFiProtect,
		wantKey: apiKey,
		devices: []integration.Device{
			{ID: "cam-1", Name: "Living Room", Category: integration.CategoryCamera, State: "online", Zone: "living-room", Capabilities: integration.DeviceCapabilities{FaceRec: true, HasMic: true}},
			{ID: "sen-1", Name: "Hallway", Category: integration.CategoryMotionSensor, State: "online", Zone: "hallway", Capabilities: integration.DeviceCapabilities{Motion: true}},
		},
	}
	srv.connectors.Register(fc)
	h := srv.Handler()

	do := func(method, path string, body any, want int, out any) []byte {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer admin-tok")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		if out != nil && rec.Body.Len() > 0 {
			if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
				t.Fatalf("decode %s %s: %v", method, path, err)
			}
		}
		return rec.Body.Bytes()
	}

	// Probe before saving.
	var probeRes struct {
		Probe           integration.ProbeResult `json:"probe"`
		Devices         []integration.Device    `json:"devices"`
		SecretsKeyReady bool                    `json:"secretsKeyReady"`
	}
	do("POST", "/v1/integrations/probe", map[string]any{
		"kind":               "unifi-protect",
		"host":               "nvr.example.local",
		"apiKey":             apiKey,
		"allowSelfSignedTls": true,
	}, http.StatusOK, &probeRes)
	if !probeRes.SecretsKeyReady || len(probeRes.Devices) != 2 || probeRes.Devices[0].SyncStatus != "new" {
		t.Fatalf("unexpected probe response: %+v", probeRes)
	}

	// Create integration with encrypted secrets and selected camera only.
	var created integrationView
	rawCreate := do("POST", "/v1/integrations", map[string]any{
		"id":                 "protect-home",
		"name":               "Home Protect",
		"kind":               "unifi-protect",
		"host":               "nvr.example.local",
		"allowSelfSignedTls": true,
		"apiKey":             apiKey,
		"webhookSecret":      webhookSec,
		"devices": []integration.Device{
			{ID: "cam-1", Name: "Living Room", Category: integration.CategoryCamera, State: "online", Zone: "living-room", Capabilities: integration.DeviceCapabilities{FaceRec: true, HasMic: true}, VoiceBolton: true},
		},
		"ignoredDeviceIds": []string{"sen-1"},
	}, http.StatusCreated, &created)
	if !created.APIKeyConfigured || !created.WebhookSecretConfigured || !created.SecretsKeyReady {
		t.Fatalf("expected configured secret flags, got %+v", created)
	}
	if strings.Contains(string(rawCreate), apiKey) || strings.Contains(string(rawCreate), webhookSec) || strings.Contains(string(rawCreate), secretbox.Prefix) {
		t.Fatalf("API response leaked secret material: %s", string(rawCreate))
	}

	// Verify attest.json on disk contains NO plaintext secrets (only enc:v1: envelopes).
	diskRaw, err := os.ReadFile(dataPath)
	if err != nil {
		t.Fatal(err)
	}
	diskStr := string(diskRaw)
	if strings.Contains(diskStr, apiKey) || strings.Contains(diskStr, webhookSec) || !strings.Contains(diskStr, secretbox.Prefix) {
		t.Fatalf("attest.json leaked plaintext secret or missed enc:v1: envelope")
	}

	// Encrypted webhook secret still verifies signed webhooks.
	whBody := []byte(`{"alarm":{"name":"Motion","triggers":[]}}`)
	ts := strconv.FormatInt(srv.now().Unix(), 10)
	whReq := httptest.NewRequest("POST", "/v1/ingest/webhooks/protect-home", bytes.NewReader(whBody))
	whReq.Header.Set("X-Attest-Timestamp", ts)
	whReq.Header.Set("X-Attest-Signature", signWebhook(webhookSec, ts, whBody))
	whRec := httptest.NewRecorder()
	h.ServeHTTP(whRec, whReq)
	if whRec.Code != http.StatusAccepted {
		t.Fatalf("expected encrypted webhook secret verification 202, got %d %s", whRec.Code, whRec.Body.String())
	}

	// Simulate adding 1 new camera and 1 new motion sensor on the controller.
	fc.mu.Lock()
	fc.devices = append(fc.devices,
		integration.Device{ID: "cam-2", Name: "Office", Category: integration.CategoryCamera, State: "online", Zone: "office", Capabilities: integration.DeviceCapabilities{FaceRec: true}},
		integration.Device{ID: "sen-2", Name: "Laundry", Category: integration.CategoryMotionSensor, State: "online", Zone: "laundry", Capabilities: integration.DeviceCapabilities{Motion: true}},
	)
	fc.mu.Unlock()

	srv.RunDiscoveryOnce(context.Background())

	var list []integrationView
	do("GET", "/v1/integrations", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].Discovery == nil || list[0].Discovery.NewDevicesCount != 2 {
		t.Fatalf("expected 2 newly discovered devices (with sen-1 ignored), got %+v", list)
	}
	// Coverage must remain empty (shadow mode + new devices never auto-activated).
	var cov []integration.ZoneCoverage
	do("GET", "/v1/integrations/coverage", nil, http.StatusOK, &cov)
	if len(cov) != 0 {
		t.Fatalf("expected 0 coverage, got %+v", cov)
	}

	// Accept cam-2 and ignore sen-2 via PUT /devices -> NEW badge clears and camera syncs.
	var synced integrationView
	do("PUT", "/v1/integrations/protect-home/devices", map[string]any{
		"devices": []integration.Device{
			{ID: "cam-1", Name: "Living Room", Category: integration.CategoryCamera, State: "online", Zone: "living-room", Capabilities: integration.DeviceCapabilities{FaceRec: true, HasMic: true}, VoiceBolton: true},
			{ID: "cam-2", Name: "Office", Category: integration.CategoryCamera, State: "online", Zone: "office", Capabilities: integration.DeviceCapabilities{FaceRec: true}},
		},
		"ignoredDeviceIds": []string{"sen-1", "sen-2"},
	}, http.StatusOK, &synced)
	if synced.Discovery == nil || synced.Discovery.NewDevicesCount != 0 || len(synced.Cameras) != 2 {
		t.Fatalf("expected 0 pending new devices and 2 synced cameras, got %+v", synced)
	}

	// Re-running discovery keeps ignored devices suppressed.
	srv.RunDiscoveryOnce(context.Background())
	do("GET", "/v1/integrations", nil, http.StatusOK, &list)
	if list[0].Discovery.NewDevicesCount != 0 {
		t.Fatalf("ignored devices must stay suppressed, got %+v", list[0].Discovery)
	}

	// Promote to active -> coverage reflects both cameras (never motion sensors).
	do("POST", "/v1/integrations/protect-home/promote", nil, http.StatusOK, nil)
	do("GET", "/v1/integrations/coverage", nil, http.StatusOK, &cov)
	if len(cov) != 2 || cov[0].Zone != "living-room" || cov[0].MaxBand != "corroborated" || cov[1].Zone != "office" || cov[1].MaxBand != "confident" {
		t.Fatalf("unexpected coverage after promote: %+v", cov)
	}

	// Stored encrypted API key MUST NOT be redirected to another host, kind, or TLS policy.
	do("POST", "/v1/integrations/probe", map[string]any{
		"integrationId": "protect-home",
		"host":          "evil.example.local",
	}, http.StatusConflict, nil)
	do("POST", "/v1/integrations/probe", map[string]any{
		"integrationId": "protect-home",
		"kind":          "custom",
	}, http.StatusConflict, nil)
	do("POST", "/v1/integrations/probe", map[string]any{
		"integrationId":      "protect-home",
		"allowSelfSignedTls": false,
	}, http.StatusConflict, nil)
	do("PUT", "/v1/integrations/protect-home", map[string]any{
		"host": "evil.example.local",
	}, http.StatusConflict, nil)
	do("PUT", "/v1/integrations/protect-home", map[string]any{
		"allowSelfSignedTls": false,
	}, http.StatusConflict, nil)
}

type blockingConnector struct {
	kind    string
	entered chan struct{}
	release chan struct{}
	err     error
	devices []integration.Device
}

func (b *blockingConnector) Kind() string { return b.kind }
func (b *blockingConnector) Test(context.Context, integration.ConnectionConfig) (integration.ProbeResult, error) {
	return integration.ProbeResult{Controller: "Blocking", Version: "1.0"}, b.err
}
func (b *blockingConnector) Discover(context.Context, integration.ConnectionConfig) (integration.DiscoverySnapshot, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	if b.err != nil {
		return integration.DiscoverySnapshot{}, b.err
	}
	return integration.DiscoverySnapshot{
		ProbedAt: time.Date(2026, 12, 30, 7, 0, 0, 0, time.UTC),
		Probe:    integration.ProbeResult{Controller: "Blocking", Version: "1.0"},
		Devices:  b.devices,
	}, nil
}

func TestStaleDiscoveryIgnoredAfterRecreate(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"stale_snapshot", nil},
		{"stale_error", statusError{http.StatusBadGateway, "stale upstream error"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 30, 6, 30, 0, 0, time.UTC)
			srv, err := New(Config{
				Tokens:     map[string]Principal{"admin-tok": {Kind: KindAdmin, ID: "admin"}},
				Data:       filepath.Join(t.TempDir(), "attest.json"),
				SecretsKey: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
				Fusion:     perception.DefaultConfig(),
			}, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			bc := &blockingConnector{
				kind:    integration.KindUniFiProtect,
				entered: make(chan struct{}, 1),
				release: make(chan struct{}),
				err:     tc.err,
				devices: []integration.Device{{ID: "stale-cam", Name: "Stale", Category: integration.CategoryCamera, State: "online", Zone: "stale"}},
			}
			srv.connectors.Register(bc)
			h := srv.Handler()
			do := func(method, path string, body any, want int) {
				t.Helper()
				var buf bytes.Buffer
				if body != nil {
					_ = json.NewEncoder(&buf).Encode(body)
				}
				req := httptest.NewRequest(method, path, &buf)
				req.Header.Set("Authorization", "Bearer admin-tok")
				if body != nil {
					req.Header.Set("Content-Type", "application/json")
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != want {
					t.Fatalf("%s %s: got %d want %d: %s", method, path, rec.Code, want, rec.Body.String())
				}
			}

			do("POST", "/v1/integrations", map[string]any{
				"id": "p", "name": "Old", "kind": "unifi-protect", "host": "nvr1.example.local", "apiKey": "k1",
			}, http.StatusCreated)

			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.RunDiscoveryOnce(context.Background())
			}()
			<-bc.entered

			// Delete and recreate with the same ID while discovery is in flight.
			do("DELETE", "/v1/integrations/p", nil, http.StatusNoContent)
			now = now.Add(time.Minute)
			do("POST", "/v1/integrations", map[string]any{
				"id": "p", "name": "New", "kind": "unifi-protect", "host": "nvr2.example.local", "apiKey": "k2",
			}, http.StatusCreated)

			close(bc.release)
			<-done

			if st := srv.discovery.Status("p"); st != nil {
				t.Fatalf("expected nil discovery status for replacement integration, got %+v", st)
			}
		})
	}

	// HTTP-path regression: POST /v1/integrations/p/discover returns 409 Conflict
	// if the integration is deleted/recreated while discovery is in flight.
	t.Run("http_discover_conflict", func(t *testing.T) {
		now := time.Date(2026, 12, 30, 6, 30, 0, 0, time.UTC)
		srv, err := New(Config{
			Tokens:     map[string]Principal{"admin-tok": {Kind: KindAdmin, ID: "admin"}},
			Data:       filepath.Join(t.TempDir(), "attest.json"),
			SecretsKey: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
			Fusion:     perception.DefaultConfig(),
		}, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		bc := &blockingConnector{
			kind:    integration.KindUniFiProtect,
			entered: make(chan struct{}, 1),
			release: make(chan struct{}),
			devices: []integration.Device{{ID: "stale-cam", Name: "Stale", Category: integration.CategoryCamera, State: "online", Zone: "stale"}},
		}
		srv.connectors.Register(bc)
		h := srv.Handler()
		do := func(method, path string, body any, want int) {
			t.Helper()
			var buf bytes.Buffer
			if body != nil {
				_ = json.NewEncoder(&buf).Encode(body)
			}
			req := httptest.NewRequest(method, path, &buf)
			req.Header.Set("Authorization", "Bearer admin-tok")
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Fatalf("%s %s: got %d want %d: %s", method, path, rec.Code, want, rec.Body.String())
			}
		}

		do("POST", "/v1/integrations", map[string]any{
			"id": "p", "name": "Old", "kind": "unifi-protect", "host": "nvr1.example.local", "apiKey": "k1",
		}, http.StatusCreated)

		codeCh := make(chan int, 1)
		go func() {
			req := httptest.NewRequest("POST", "/v1/integrations/p/discover", nil)
			req.Header.Set("Authorization", "Bearer admin-tok")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			codeCh <- rec.Code
		}()
		select {
		case <-bc.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for connector.Discover")
		}

		do("DELETE", "/v1/integrations/p", nil, http.StatusNoContent)
		now = now.Add(time.Minute)
		do("POST", "/v1/integrations", map[string]any{
			"id": "p", "name": "New", "kind": "unifi-protect", "host": "nvr2.example.local", "apiKey": "k2",
		}, http.StatusCreated)

		close(bc.release)
		select {
		case code := <-codeCh:
			if code != http.StatusConflict {
				t.Fatalf("expected 409 Conflict from stale HTTP discover, got %d", code)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for HTTP discover response")
		}
		if st := srv.discovery.Status("p"); st != nil {
			t.Fatalf("expected nil discovery status after stale HTTP discover, got %+v", st)
		}
	})
}
