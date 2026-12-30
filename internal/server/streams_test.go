package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/mad-deecent/attest/internal/integration"
)

func TestSupervisedProtectStreamShadowPromoteReconnectAndDelete(t *testing.T) {
	const apiKey = "protect-live-key-999"
	const secretsHex = "4242424242424242424242424242424242424242424242424242424242424242"

	var (
		mu       sync.Mutex
		conns    int
		emitCh   = make(chan string, 16)
		dropNext = make(chan struct{}, 1)
	)

	mock := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxy/protect/integration/v1/subscribe/events" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-API-KEY") != apiKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close(websocket.StatusNormalClosure, "")
		mu.Lock()
		conns++
		mu.Unlock()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-dropNext:
				_ = c.Close(websocket.StatusGoingAway, "drop")
				return
			case msg := <-emitCh:
				if err := c.Write(r.Context(), websocket.MessageText, []byte(msg)); err != nil {
					return
				}
			}
		}
	}))
	defer mock.Close()

	srv, err := New(Config{
		Data:          filepath.Join(t.TempDir(), "attest.json"),
		SecretsKey:    secretsHex,
		StreamBackoff: 20 * time.Millisecond,
		Tokens:        map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
	}, time.Now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.StartStreams(ctx)

	h := srv.Handler()
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer adm")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Create Protect integration (shadow mode) with 1 tracked camera and 1 ignored device.
	rec := call(http.MethodPost, "/v1/integrations", map[string]any{
		"id":                 "protect-1",
		"name":               "UniFi Protect",
		"kind":               "unifi-protect",
		"host":               mock.URL,
		"apiKey":             apiKey,
		"allowSelfSignedTls": true,
		"devices": []integration.Device{
			{ID: "cam-living", Name: "Living Room", Category: integration.CategoryCamera, Zone: "great-room", Capabilities: integration.DeviceCapabilities{FaceRec: true}},
		},
		"ignoredDeviceIds": []string{"sen-ignored"},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create integration: %d %s", rec.Code, rec.Body.String())
	}

	waitFor := func(cond func() bool, msg string) {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatal(msg)
	}

	waitFor(func() bool {
		st := srv.streams.status("protect-1", true)
		return st != nil && st.State == integration.StreamConnected
	}, "stream did not connect")

	// Send 1 event on ignored device (must be filtered) + 1 face event on tracked camera (shadow only!).
	emitCh <- `{"type":"add","item":{"id":"ign-1","modelKey":"event","type":"sensorMotion","device":"sen-ignored"}}`
	emitCh <- `{"type":"add","item":{"id":"f-1","modelKey":"event","type":"smartDetectZone","device":"cam-living","smartDetectTypes":["face"]}}`

	waitFor(func() bool {
		return len(srv.shadowLog.List("protect-1")) == 1
	}, "expected shadow event from live WSS stream")
	if got := srv.shadowLog.List("protect-1")[0]; got.Transport != "stream" || got.Zone != "great-room" || got.EventKind != "face" {
		t.Fatalf("unexpected shadow record: %+v", got)
	}
	var pres []presenceView
	_ = json.Unmarshal(call(http.MethodGet, "/v1/presence", nil).Body.Bytes(), &pres)
	if len(pres) != 0 {
		t.Fatalf("shadow stream event leaked into live fusion: %+v", pres)
	}

	// Simulate server disconnect -> worker reconnects automatically.
	dropNext <- struct{}{}
	waitFor(func() bool {
		mu.Lock()
		n := conns
		mu.Unlock()
		st := srv.streams.status("protect-1", true)
		return n >= 2 && st != nil && st.State == integration.StreamConnected && st.ReconnectCount >= 1
	}, "stream did not reconnect after drop")

	// Promote to active -> next WSS face event flows straight into live fusion / Presence.
	if r := call(http.MethodPost, "/v1/integrations/protect-1/promote", nil); r.Code != http.StatusOK {
		t.Fatalf("promote: %d %s", r.Code, r.Body.String())
	}
	emitCh <- `{"type":"add","item":{"id":"f-2","modelKey":"event","type":"smartDetectZone","device":"cam-living","smartDetectTypes":["face"]}}`
	waitFor(func() bool {
		var p []presenceView
		_ = json.Unmarshal(call(http.MethodGet, "/v1/presence", nil).Body.Bytes(), &p)
		return len(p) > 0
	}, "expected active WSS event to populate live presence")

	// Deleting integration cancels worker and clears status.
	if r := call(http.MethodDelete, "/v1/integrations/protect-1", nil); r.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", r.Code, r.Body.String())
	}
	waitFor(func() bool {
		st := srv.streams.status("protect-1", true)
		return st != nil && st.State == integration.StreamStopped
	}, "expected worker stopped after delete")

	// Stale generation callback fired after delete MUST NOT resurrect live evidence.
	srv.ingestStreamEvent("protect-1", 1, integration.StreamEvent{
		EventID:    "stale-after-delete",
		DeviceID:   "cam-living",
		Kind:       "face",
		ObservedAt: time.Now(),
	})
	var afterDeletePres []presenceView
	_ = json.Unmarshal(call(http.MethodGet, "/v1/presence", nil).Body.Bytes(), &afterDeletePres)
	if len(afterDeletePres) != 0 {
		t.Fatalf("stale stream event resurrected presence after delete: %+v", afterDeletePres)
	}
}

func TestWebhookStaticTokenAuthAndAliasAutoSurface(t *testing.T) {
	const secretsHex = "4242424242424242424242424242424242424242424242424242424242424242"
	srv, err := New(Config{
		Data:       filepath.Join(t.TempDir(), "attest.json"),
		SecretsKey: secretsHex,
		Tokens:     map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
	}, time.Now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()

	// Create Protect integration with encrypted webhook secret.
	body, _ := json.Marshal(map[string]any{
		"id":            "protect-wh",
		"name":          "Protect",
		"kind":          "unifi-protect",
		"webhookSecret": "alarm-token-123",
		"cameras":       []integration.Camera{{ID: "cam-front", Name: "Front Door", Zone: "porch", FaceRec: true}},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/integrations", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer adm")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}

	payload := []byte(`{"alarm":{"name":"Front Door","sources":[{"device":"cam-front"}],"triggers":[{"type":"face_recognized","value":"Natalie"}]}}`)

	// Missing auth -> 401.
	r1 := httptest.NewRequest(http.MethodPost, "/v1/ingest/webhooks/protect-wh", bytes.NewReader(payload))
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", w1.Code)
	}

	// Query-string token ignored -> 401.
	r2 := httptest.NewRequest(http.MethodPost, "/v1/ingest/webhooks/protect-wh?token=alarm-token-123", bytes.NewReader(payload))
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for query-string token, got %d", w2.Code)
	}

	// Valid Authorization: Bearer token -> 202 + auto-surfaces unseen alias "Natalie".
	r3 := httptest.NewRequest(http.MethodPost, "/v1/ingest/webhooks/protect-wh", bytes.NewReader(payload))
	r3.Header.Set("Authorization", "Bearer alarm-token-123")
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Code != http.StatusAccepted {
		t.Fatalf("expected 202 with Bearer token, got %d %s", w3.Code, w3.Body.String())
	}

	// Valid X-Attest-Token with generic "known" -> 202, does NOT add bogus alias "known".
	genericPayload := []byte(`{"alarm":{"name":"Front Door - Known Face","sources":[{"device":"cam-front"}],"triggers":[{"type":"face_recognized","value":"known"}]}}`)
	r4 := httptest.NewRequest(http.MethodPost, "/v1/ingest/webhooks/protect-wh", bytes.NewReader(genericPayload))
	r4.Header.Set("X-Attest-Token", "alarm-token-123")
	w4 := httptest.NewRecorder()
	h.ServeHTTP(w4, r4)
	if w4.Code != http.StatusAccepted {
		t.Fatalf("expected 202 with X-Attest-Token, got %d %s", w4.Code, w4.Body.String())
	}

	igs := srv.cur().settings.Integrations
	if len(igs) != 1 || len(igs[0].Aliases) != 1 || igs[0].Aliases[0].SourceLabel != "Natalie" || igs[0].Aliases[0].IdentityID != "" {
		t.Fatalf("expected exactly 1 unaligned alias 'Natalie', got %+v", igs[0].Aliases)
	}
	if !strings.EqualFold(srv.shadowLog.List("protect-wh")[0].Transport, "webhook") {
		t.Fatalf("expected shadow record transport=webhook")
	}
}

func TestStreamEventDemotionBarrierPreventsResurrection(t *testing.T) {
	const secretsHex = "4242424242424242424242424242424242424242424242424242424242424242"
	srv, err := New(Config{
		Data:       filepath.Join(t.TempDir(), "attest.json"),
		SecretsKey: secretsHex,
		Tokens:     map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
	}, time.Now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer adm")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if r := call(http.MethodPost, "/v1/integrations", map[string]any{
		"id": "protect-bar", "name": "Protect", "kind": "unifi-protect",
		"cameras": []integration.Camera{{ID: "cam-living", Name: "Living", Zone: "great-room", FaceRec: true}},
	}); r.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	if r := call(http.MethodPost, "/v1/integrations/protect-bar/promote", nil); r.Code != http.StatusOK {
		t.Fatalf("promote: %d %s", r.Code, r.Body.String())
	}

	// Register a synthetic current worker generation so ingestStreamEvent passes the entry guard.
	srv.streams.mu.Lock()
	srv.streams.workers["protect-bar"] = &streamWorker{gen: 7, cancel: func() {}}
	srv.streams.mu.Unlock()

	paused := make(chan struct{})
	release := make(chan struct{})
	srv.onBeforeIngestLock = func() {
		close(paused)
		<-release
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ingestStreamEvent("protect-bar", 7, integration.StreamEvent{
			EventID:    "inflight-demote",
			DeviceID:   "cam-living",
			Kind:       "face",
			ObservedAt: time.Now(),
		})
	}()

	select {
	case <-paused:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stream callback to reach barrier")
	}
	// Demote to shadow while the active stream callback is paused right before settingsMu.
	if r := call(http.MethodPost, "/v1/integrations/protect-bar/shadow", nil); r.Code != http.StatusOK {
		t.Fatalf("shadow: %d %s", r.Code, r.Body.String())
	}
	close(release)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stream callback to finish")
	}

	presRec := call(http.MethodGet, "/v1/presence", nil)
	if presRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/presence: %d %s", presRec.Code, presRec.Body.String())
	}
	var pres []presenceView
	if err := json.Unmarshal(presRec.Body.Bytes(), &pres); err != nil {
		t.Fatalf("decode presence: %v (%s)", err, presRec.Body.String())
	}
	if len(pres) != 0 {
		t.Fatalf("in-flight stream event resurrected live presence after demotion: %+v", pres)
	}
	if len(srv.shadowLog.List("protect-bar")) != 1 {
		t.Fatalf("expected demoted in-flight event routed to shadow log")
	}
}

func TestWebhookAliasRemovalBarrierPreventsStaleIdentity(t *testing.T) {
	const secretsHex = "4242424242424242424242424242424242424242424242424242424242424242"
	srv, err := New(Config{
		Data:       filepath.Join(t.TempDir(), "attest.json"),
		SecretsKey: secretsHex,
		Tokens:     map[string]Principal{"adm": {Kind: KindAdmin, ID: "admin-cli"}},
	}, time.Now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.Handler()
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer adm")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if r := call(http.MethodPut, "/v1/identities/ana", map[string]any{"displayName": "Ana"}); r.Code != http.StatusOK {
		t.Fatalf("put identity: %d %s", r.Code, r.Body.String())
	}
	if r := call(http.MethodPost, "/v1/integrations", map[string]any{
		"id": "protect-wh-bar", "name": "Protect", "kind": "unifi-protect",
		"webhookSecret": "tok-bar",
		"cameras":       []integration.Camera{{ID: "cam-front", Name: "Front", Zone: "porch", FaceRec: true}},
		"aliases":       []integration.SourceAlias{{SourceLabel: "Natalie", IdentityID: "ana"}},
	}); r.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", r.Code, r.Body.String())
	}
	if r := call(http.MethodPost, "/v1/integrations/protect-wh-bar/promote", nil); r.Code != http.StatusOK {
		t.Fatalf("promote: %d %s", r.Code, r.Body.String())
	}

	paused := make(chan struct{})
	release := make(chan struct{})
	srv.onBeforeIngestLock = func() {
		close(paused)
		<-release
	}

	payload := []byte(`{"alarm":{"name":"Front","sources":[{"device":"cam-front"}],"triggers":[{"type":"face_recognized","value":"Natalie","score":0.95}]}}`)
	recCh := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/ingest/webhooks/protect-wh-bar", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer tok-bar")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		recCh <- w
	}()

	select {
	case <-paused:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook handler to reach barrier")
	}
	// Remove alias alignment for "Natalie" while webhook is paused right before settingsMu.
	if r := call(http.MethodPut, "/v1/integrations/protect-wh-bar/aliases", map[string]any{
		"aliases": []integration.SourceAlias{{SourceLabel: "Natalie", IdentityID: ""}},
	}); r.Code != http.StatusOK {
		t.Fatalf("clear alias: %d %s", r.Code, r.Body.String())
	}
	close(release)
	var res *httptest.ResponseRecorder
	select {
	case res = <-recCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for webhook handler to finish")
	}
	if res.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d %s", res.Code, res.Body.String())
	}

	presRec := call(http.MethodGet, "/v1/presence", nil)
	if presRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/presence: %d %s", presRec.Code, presRec.Body.String())
	}
	var pres []presenceView
	if err := json.Unmarshal(presRec.Body.Bytes(), &pres); err != nil {
		t.Fatalf("decode presence: %v (%s)", err, presRec.Body.String())
	}
	if len(pres) != 1 || pres[0].Leading != nil || pres[0].State != "unknown" {
		t.Fatalf("stale webhook published removed alias identity: %+v", pres)
	}
}
