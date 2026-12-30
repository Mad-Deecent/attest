package protect

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mad-deecent/attest/internal/integration"
)

var _ integration.StreamResolver = Connector{}

// preferredRTSPSQualities orders Protect stream qualities from lowest to highest
// bandwidth since attest-voice only needs the audio track.
var preferredRTSPSQualities = []string{"low", "medium", "high"}

// ResolveAudioStream queries UniFi Protect Integration API v1 for a camera's
// live RTSPS stream URL. Returned URLs may carry stream tokens and are never
// included in error messages.
func (c Connector) ResolveAudioStream(ctx context.Context, cfg integration.ConnectionConfig, deviceID string) (integration.AudioStreamInfo, error) {
	base, err := normalizeHost(cfg.Host)
	if err != nil {
		return integration.AudioStreamInfo{}, err
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return integration.AudioStreamInfo{}, errors.New("protect API key is required")
	}
	id := strings.TrimSpace(deviceID)
	if id == "" {
		return integration.AudioStreamInfo{}, errors.New("camera id is required")
	}

	client, cleanup := newHTTPClient(cfg.AllowSelfSignedTLS)
	defer cleanup()

	path := "/cameras/" + url.PathEscape(id) + "/rtsps-stream"
	var streams map[string]*string
	status, err := getJSON(ctx, client, base, path, cfg.APIKey, &streams)
	if err != nil {
		return integration.AudioStreamInfo{}, err
	}
	if status == http.StatusNotFound {
		return integration.AudioStreamInfo{}, fmt.Errorf("protect at %s: camera stream endpoint not found for %s", base.Host, id)
	}

	for _, quality := range preferredRTSPSQualities {
		ptr := streams[quality]
		if ptr == nil {
			continue
		}
		raw := strings.TrimSpace(*ptr)
		if raw == "" {
			continue
		}
		u, parseErr := url.Parse(raw)
		if parseErr != nil || (u.Scheme != "rtsps" && u.Scheme != "rtsp") || strings.TrimSpace(u.Hostname()) == "" {
			return integration.AudioStreamInfo{}, fmt.Errorf("protect at %s: camera %s returned invalid %s stream URL", base.Host, id, quality)
		}
		return integration.AudioStreamInfo{URL: raw, Quality: quality}, nil
	}

	return integration.AudioStreamInfo{}, fmt.Errorf("protect at %s: camera %s has no enabled RTSPS stream", base.Host, id)
}
