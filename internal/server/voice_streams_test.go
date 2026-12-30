package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

type fakeStreamConnector struct {
	calls atomic.Int32
	url   string
}

func (f *fakeStreamConnector) Kind() string { return "fake-resolve" }
func (f *fakeStreamConnector) Test(context.Context, integration.ConnectionConfig) (integration.ProbeResult, error) {
	return integration.ProbeResult{Controller: "fake"}, nil
}
func (f *fakeStreamConnector) Discover(context.Context, integration.ConnectionConfig) (integration.DiscoverySnapshot, error) {
	return integration.DiscoverySnapshot{ProbedAt: time.Now()}, nil
}
func (f *fakeStreamConnector) ResolveAudioStream(_ context.Context, _ integration.ConnectionConfig, deviceID string) (integration.AudioStreamInfo, error) {
	f.calls.Add(1)
	return integration.AudioStreamInfo{
		URL:     f.url + "/" + deviceID,
		Quality: "low",
	}, nil
}

func newVoiceStreamsTestServer(t *testing.T, voiceProducer string) (*Server, *fakeStreamConnector, func()) {
	t.Helper()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	dir := t.TempDir()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	srv, err := New(Config{
		Data:       filepath.Join(dir, "attest.json"),
		SecretsKey: key,
		Enroll:     EnrollConfig{VoiceProducer: voiceProducer},
		Tokens: map[string]Principal{
			"admin-tok":  {Kind: KindAdmin, ID: "admin"},
			"voice-tok":  {Kind: KindProducer, ID: "voice-1"},
			"other-prod": {Kind: KindProducer, ID: "cam-1"},
			"agent-tok":  {Kind: KindAgent, ID: "agent-1"},
		},
	}, func() time.Time { return now })
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	fc := &fakeStreamConnector{url: "rtsps://192.0.2.10:7441/secret-token"}
	srv.connectors.Register(fc)
	return srv, fc, func() {}
}

func TestVoiceStreamsAuthAndShadowModeAndCache(t *testing.T) {
	srv, fc, _ := newVoiceStreamsTestServer(t, "voice-1")
	h := srv.Handler()

	// Auth checks: unauthenticated, agent, wrong producer.
	for _, tc := range []struct {
		name string
		tok  string
		want int
	}{
		{"none", "", http.StatusUnauthorized},
		{"agent", "agent-tok", http.StatusForbidden},
		{"wrong producer", "other-prod", http.StatusForbidden},
		{"voice producer", "voice-tok", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/producers/voice/streams", nil)
		if tc.tok != "" {
			req.Header.Set("Authorization", "Bearer "+tc.tok)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s: expected %d, got %d (%s)", tc.name, tc.want, rec.Code, rec.Body.String())
		}
		if tc.want == http.StatusOK && rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
		}
	}

	// Create integration in shadow mode with one auto-resolved and one explicit camera.
	sealed, err := srv.sealAPIKey("nvr", "api-key-123")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	ig := integration.Integration{
		ID:                 "nvr",
		Name:               "NVR",
		Kind:               "fake-resolve",
		Host:               "https://192.0.2.10",
		AllowSelfSignedTLS: true,
		APIKeyEncrypted:    sealed,
		Mode:               integration.ModeShadow,
		Cameras: []integration.Camera{
			{ID: "cam-auto", Name: "Living", Zone: "living-room", FaceRec: true, VoiceBolton: true},
			{ID: "cam-explicit", Name: "Kitchen", Zone: "kitchen", FaceRec: true, VoiceBolton: true, AudioStream: "rtsp://go2rtc:8554/kitchen"},
			{ID: "cam-off", Name: "Garage", Zone: "garage", FaceRec: true, VoiceBolton: false},
		},
		CreatedAt: srv.now(),
		UpdatedAt: srv.now(),
	}
	if err := srv.fusion.Observe(integration.ParsedEvent{}.Evidence); err == nil {
		t.Fatalf("sanity check expected error on empty evidence")
	}
	if _, err := srv.apply(Settings{Integrations: []integration.Integration{ig}, Policy: srv.cur().settings.Policy, SetupComplete: true}); err != nil {
		t.Fatalf("apply: %v", err)
	}

	// Shadow mode: zero streams emitted and resolver not called.
	got := getVoiceStreams(t, h, "voice-tok")
	if len(got.Streams) != 0 || fc.calls.Load() != 0 {
		t.Fatalf("shadow mode must not expose streams: %+v calls=%d", got, fc.calls.Load())
	}

	// Promote to active -> both enabled cameras returned; explicit skips resolver.
	ig.Mode = integration.ModeActive
	if _, err := srv.apply(Settings{Integrations: []integration.Integration{ig}, Policy: srv.cur().settings.Policy, SetupComplete: true}); err != nil {
		t.Fatalf("apply active: %v", err)
	}
	got = getVoiceStreams(t, h, "voice-tok")
	if len(got.Streams) != 2 || fc.calls.Load() != 1 {
		t.Fatalf("expected 2 streams and 1 resolver call, got %+v calls=%d", got, fc.calls.Load())
	}
	if got.Streams[0].URL != "rtsps://192.0.2.10:7441/secret-token/cam-auto" || got.Streams[0].Quality != "low" {
		t.Fatalf("unexpected auto stream: %+v", got.Streams[0])
	}
	if got.Streams[1].URL != "rtsp://go2rtc:8554/kitchen" {
		t.Fatalf("unexpected explicit stream: %+v", got.Streams[1])
	}

	// Second call hits in-memory cache (resolver call count stays 1).
	_ = getVoiceStreams(t, h, "voice-tok")
	if fc.calls.Load() != 1 {
		t.Fatalf("expected cache hit (calls=1), got %d", fc.calls.Load())
	}

	// Browser admin view NEVER leaks resolved RTSPS stream token and sets streamResolveSupported.
	view := srv.toIntegrationView(ig)
	rawView, _ := json.Marshal(view)
	if strings.Contains(string(rawView), "secret-token") {
		t.Fatalf("integrationView leaked resolved RTSPS token: %s", rawView)
	}
	if !view.StreamResolveSupported {
		t.Fatalf("expected streamResolveSupported=true")
	}

	// Invalid audioStream URLs rejected via ValidateAudioStreamURL.
	for _, bad := range []string{
		"file:///etc/passwd",
		"http://example.com/stream",
		"rtsps://cam.local:7441/secret-token",
		"rtsp://user:pass@go2rtc:8554/cam",
		"rtsp://go2rtc:8554/cam?token=secret",
		"rtsp://go2rtc:8554/cam#frag",
		"rtsp://go2rtc:8554/cam with spaces",
	} {
		if err := integration.ValidateAudioStreamURL(bad); err == nil {
			t.Fatalf("expected ValidateAudioStreamURL to reject %q", bad)
		}
	}
	for _, good := range []string{"", "rtsp://go2rtc:8554/kitchen", "rtsp://192.0.2.10:8554/living-room"} {
		if err := integration.ValidateAudioStreamURL(good); err != nil {
			t.Fatalf("expected ValidateAudioStreamURL to accept %q: %v", good, err)
		}
	}
}

func getVoiceStreams(t *testing.T, h http.Handler, tok string) struct {
	Streams    []voiceStreamTarget `json:"streams"`
	Unresolved int                 `json:"unresolved"`
} {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/producers/voice/streams", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/producers/voice/streams: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Streams    []voiceStreamTarget `json:"streams"`
		Unresolved int                 `json:"unresolved"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}
