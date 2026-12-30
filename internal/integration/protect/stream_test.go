package protect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/mad-deecent/attest/internal/integration"
)

func TestWatchReceivesProtectEventsAndSanitizesSecret(t *testing.T) {
	const secret = "ultra-secret-protect-key-xyz"
	var (
		mu       sync.Mutex
		gotKey   string
		events   []integration.StreamEvent
		connSeen bool
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != eventsWSPath {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		gotKey = r.Header.Get("X-API-KEY")
		mu.Unlock()
		if r.Header.Get("X-API-KEY") != secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close(websocket.StatusNormalClosure, "")

		frames := []string{
			`{"type":"add","item":{"id":"e-1","modelKey":"event","type":"smartDetectZone","device":"cam-living","start":1735547400000,"smartDetectTypes":["person","face"]}}`,
			`{"type":"update","item":{"id":"e-2","modelKey":"event","type":"smartDetectZone","device":"cam-living","smartDetectTypes":["person"]}}`,
			`{"type":"add","item":{"id":"e-3","modelKey":"event","type":"sensorMotion","device":"sen-hall"}}`,
			`{"type":"add","item":{"id":"e-4","modelKey":"event","type":"sensorOpened","device":"sen-door"}}`,
			`{"type":"add","item":{"id":"e-5","modelKey":"event","type":"ring","device":"cam-door"}}`,
			`{"type":"remove","item":{"id":"e-6","modelKey":"event","type":"motion","device":"cam-living"}}`,
			`{"type":"add","item":{"id":"e-7","modelKey":"event","type":"smartDetectZone","device":"cam-living","smartDetectTypes":["vehicle"]}}`,
			`not-json-ignored`,
		}
		for _, f := range frames {
			if err := c.Write(r.Context(), websocket.MessageText, []byte(f)); err != nil {
				return
			}
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- (Connector{PingInterval: 50 * time.Millisecond}).Watch(ctx, integration.ConnectionConfig{
			Host:               srv.URL,
			APIKey:             secret,
			AllowSelfSignedTLS: true,
		}, integration.StreamCallbacks{
			OnConnected: func(time.Time) {
				mu.Lock()
				connSeen = true
				mu.Unlock()
			},
			OnEvent: func(ev integration.StreamEvent) {
				mu.Lock()
				events = append(events, ev)
				if len(events) == 5 {
					cancel()
				}
				mu.Unlock()
			},
		})
	}()

	<-done
	mu.Lock()
	defer mu.Unlock()
	if !connSeen || gotKey != secret {
		t.Fatalf("expected connected with API key header, connSeen=%v", connSeen)
	}
	wantKinds := []string{"face", "person", "motion", "entry", "ring"}
	if len(events) != len(wantKinds) {
		t.Fatalf("expected %d events, got %d: %+v", len(wantKinds), len(events), events)
	}
	for i, w := range wantKinds {
		if events[i].Kind != w {
			t.Fatalf("event[%d] want kind %q, got %q", i, w, events[i].Kind)
		}
	}

	// Self-signed rejected when AllowSelfSignedTLS=false, and error never leaks API key.
	err := (Connector{}).Watch(context.Background(), integration.ConnectionConfig{
		Host:               srv.URL,
		APIKey:             secret,
		AllowSelfSignedTLS: false,
	}, integration.StreamCallbacks{})
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("expected sanitized TLS error, got %v", err)
	}
}
