package protect

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/mad-deecent/attest/internal/integration"
)

var _ integration.SnapshotResolver = Connector{}

// ResolveSnapshot returns the UniFi Protect Integration API v1 snapshot URL
// and X-API-KEY header details for one camera.
func (c Connector) ResolveSnapshot(_ context.Context, cfg integration.ConnectionConfig, deviceID string) (integration.SnapshotInfo, error) {
	base, err := normalizeHost(cfg.Host)
	if err != nil {
		return integration.SnapshotInfo{}, err
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return integration.SnapshotInfo{}, errors.New("protect API key is required")
	}
	id := strings.TrimSpace(deviceID)
	if id == "" {
		return integration.SnapshotInfo{}, errors.New("camera id is required")
	}
	return integration.SnapshotInfo{
		URL:                base.String() + apiPrefix + "/cameras/" + url.PathEscape(id) + "/snapshot",
		APIKey:             cfg.APIKey,
		APIKeyHeader:       "X-API-KEY",
		AllowSelfSignedTLS: cfg.AllowSelfSignedTLS,
	}, nil
}
