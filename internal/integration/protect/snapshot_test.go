package protect

import (
	"context"
	"testing"

	"github.com/mad-deecent/attest/internal/integration"
)

func TestResolveSnapshot(t *testing.T) {
	conn := Connector{}
	info, err := conn.ResolveSnapshot(context.Background(), integration.ConnectionConfig{
		Host:               "192.0.2.10",
		APIKey:             "secret-key",
		AllowSelfSignedTLS: true,
	}, "cam/1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantURL := "https://192.0.2.10/proxy/protect/integration/v1/cameras/cam%2F1/snapshot"
	if info.URL != wantURL {
		t.Fatalf("got URL %q, want %q", info.URL, wantURL)
	}
	if info.APIKey != "secret-key" || info.APIKeyHeader != "X-API-KEY" || !info.AllowSelfSignedTLS {
		t.Fatalf("unexpected info: %+v", info)
	}

	if _, err := conn.ResolveSnapshot(context.Background(), integration.ConnectionConfig{Host: "http://192.0.2.10", APIKey: "k"}, "c1"); err == nil {
		t.Fatalf("expected error for plaintext http host")
	}
	if _, err := conn.ResolveSnapshot(context.Background(), integration.ConnectionConfig{Host: "192.0.2.10"}, "c1"); err == nil {
		t.Fatalf("expected error for missing API key")
	}
	if _, err := conn.ResolveSnapshot(context.Background(), integration.ConnectionConfig{Host: "192.0.2.10", APIKey: "k"}, " "); err == nil {
		t.Fatalf("expected error for empty camera id")
	}
}
