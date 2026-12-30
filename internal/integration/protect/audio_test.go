package protect

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mad-deecent/attest/internal/integration"
)

func TestResolveAudioStream(t *testing.T) {
	const testKey = "super-secret-protect-key"
	var lastKey string
	var replyStatus int
	var replyBody any

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastKey = r.Header.Get("X-API-KEY")
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/rtsps-stream") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(replyStatus)
		if replyBody != nil {
			_ = json.NewEncoder(w).Encode(replyBody)
		}
	}))
	defer srv.Close()

	conn := Connector{}
	cfg := integration.ConnectionConfig{
		Host:               srv.URL,
		APIKey:             testKey,
		AllowSelfSignedTLS: true,
	}

	t.Run("prefers low over medium and high", func(t *testing.T) {
		replyStatus = http.StatusOK
		replyBody = map[string]*string{
			"high":   ptrStr("rtsps://cam.local:7441/high-tok"),
			"medium": ptrStr("rtsps://cam.local:7441/med-tok"),
			"low":    ptrStr("rtsps://cam.local:7441/low-tok"),
		}
		got, err := conn.ResolveAudioStream(context.Background(), cfg, "cam-1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if lastKey != testKey {
			t.Fatalf("expected X-API-KEY header %q, got %q", testKey, lastKey)
		}
		if got.Quality != "low" || got.URL != "rtsps://cam.local:7441/low-tok" {
			t.Fatalf("unexpected stream: %+v", got)
		}
	})

	t.Run("falls back to medium then high", func(t *testing.T) {
		replyStatus = http.StatusOK
		replyBody = map[string]*string{
			"high":   ptrStr("rtsps://cam.local:7441/high-tok"),
			"medium": ptrStr("rtsps://cam.local:7441/med-tok"),
			"low":    nil,
		}
		got, err := conn.ResolveAudioStream(context.Background(), cfg, "cam-1")
		if err != nil || got.Quality != "medium" {
			t.Fatalf("expected medium fallback, got %+v err=%v", got, err)
		}

		replyBody = map[string]*string{
			"high":   ptrStr("rtsps://cam.local:7441/high-tok"),
			"medium": ptrStr("   "),
			"low":    nil,
		}
		got, err = conn.ResolveAudioStream(context.Background(), cfg, "cam-1")
		if err != nil || got.Quality != "high" {
			t.Fatalf("expected high fallback, got %+v err=%v", got, err)
		}
	})

	t.Run("rejects empty or invalid streams without leaking tokens or keys", func(t *testing.T) {
		replyStatus = http.StatusOK
		replyBody = map[string]*string{"low": nil, "medium": nil, "high": nil}
		_, err := conn.ResolveAudioStream(context.Background(), cfg, "cam-1")
		if err == nil || strings.Contains(err.Error(), testKey) {
			t.Fatalf("expected clean no-stream error, got %v", err)
		}

		replyBody = map[string]*string{"low": ptrStr("file:///etc/passwd-secret-token")}
		_, err = conn.ResolveAudioStream(context.Background(), cfg, "cam-1")
		if err == nil || strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), testKey) {
			t.Fatalf("expected sanitized invalid-URL error, got %v", err)
		}
	})

	t.Run("handles 401 and 404 cleanly", func(t *testing.T) {
		replyStatus = http.StatusUnauthorized
		replyBody = map[string]string{"error": "nope"}
		_, err := conn.ResolveAudioStream(context.Background(), cfg, "cam-1")
		if err == nil || strings.Contains(err.Error(), testKey) {
			t.Fatalf("expected sanitized 401 error, got %v", err)
		}

		replyStatus = http.StatusNotFound
		replyBody = nil
		_, err = conn.ResolveAudioStream(context.Background(), cfg, "cam-missing")
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("expected not found error, got %v", err)
		}
	})
}

func ptrStr(s string) *string { return &s }
