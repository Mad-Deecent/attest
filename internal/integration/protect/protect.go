// Package protect adapts the UniFi Protect Integration API v1 behind
// integration.Connector so vendor-specific REST schemas stay isolated here.
package protect

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

const (
	apiPrefix      = "/proxy/protect/integration/v1"
	maxBodyBytes   = 4 << 20
	requestTimeout = 10 * time.Second
)

// Connector implements integration.Connector and integration.StreamWatcher for
// UniFi Protect Integration API v1.
type Connector struct {
	Now          func() time.Time
	PingInterval time.Duration
}

func (c Connector) Kind() string { return integration.KindUniFiProtect }

func (c Connector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// normalizeHost validates and normalizes a Protect controller address.
// Accepts host, host:port, or https://host[:port] (defaulting to https://).
// Rejects plaintext http://, userinfo, empty hostnames, invalid ports, query
// strings, fragments, and non-root paths.
func normalizeHost(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("protect host is required")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("protect host must be a valid https:// hostname or URL")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, errors.New("protect host must include a hostname")
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("protect host port must be between 1 and 65535")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("protect host port must be between 1 and 65535")
		}
	}
	if u.User != nil {
		return nil, errors.New("protect host must not contain credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("protect host must not contain query parameters or fragments")
	}
	if p := strings.TrimSuffix(u.Path, "/"); p != "" {
		return nil, errors.New("protect host must not include a path")
	}
	u.Path = ""
	return u, nil
}

func newHTTPClient(allowSelfSigned bool) (*http.Client, func()) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Never inherit HTTP(S)_PROXY env vars so X-API-KEY cannot be routed to a proxy.
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: allowSelfSigned,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   requestTimeout,
		// Never follow redirects (prevents forwarding X-API-KEY to foreign hosts).
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, tr.CloseIdleConnections
}

func sanitizeErr(err error, secret string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if secret != "" {
		msg = strings.ReplaceAll(msg, secret, "[redacted]")
	}
	return errors.New(msg)
}

func getJSON(ctx context.Context, client *http.Client, base *url.URL, path, apiKey string, out any) (int, error) {
	target := base.String() + apiPrefix + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, sanitizeErr(err, apiKey)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-KEY", apiKey)

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("protect at %s: %w", base.Host, sanitizeErr(err, apiKey))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, fmt.Errorf("protect at %s returned redirect (%d), which attest does not follow", base.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return resp.StatusCode, fmt.Errorf("protect at %s rejected the API key (%d)", base.Host, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("protect at %s returned HTTP %d for %s", base.Host, resp.StatusCode, path)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("protect at %s: read %s: %w", base.Host, path, sanitizeErr(err, apiKey))
	}
	if len(raw) > maxBodyBytes {
		return resp.StatusCode, fmt.Errorf("protect at %s: %s response exceeded size limit", base.Host, path)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return resp.StatusCode, fmt.Errorf("protect at %s: unexpected JSON for %s", base.Host, path)
	}
	return resp.StatusCode, nil
}

type metaInfo struct {
	ApplicationVersion string `json:"applicationVersion"`
}

type protectCamera struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Type                string `json:"type"`
	State               string `json:"state"`
	IsMicEnabled        bool   `json:"isMicEnabled"`
	SmartDetectSettings struct {
		ObjectTypes []string `json:"objectTypes"`
	} `json:"smartDetectSettings"`
	FeatureFlags struct {
		HasMic bool `json:"hasMic"`
	} `json:"featureFlags"`
}

type protectSensor struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Type         string `json:"type"`
	State        string `json:"state"`
	FeatureFlags struct {
		Open   json.RawMessage `json:"open"`
		Motion json.RawMessage `json:"motion"`
	} `json:"featureFlags"`
}

func (c Connector) Test(ctx context.Context, cfg integration.ConnectionConfig) (integration.ProbeResult, error) {
	base, err := normalizeHost(cfg.Host)
	if err != nil {
		return integration.ProbeResult{}, err
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return integration.ProbeResult{}, errors.New("protect API key is required")
	}
	client, cleanup := newHTTPClient(cfg.AllowSelfSignedTLS)
	defer cleanup()

	var info metaInfo
	status, err := getJSON(ctx, client, base, "/meta/info", cfg.APIKey, &info)
	if err != nil {
		return integration.ProbeResult{}, err
	}
	if status == http.StatusNotFound {
		return integration.ProbeResult{}, fmt.Errorf("protect at %s: Integration API v1 not found at %s/meta/info", base.Host, apiPrefix)
	}
	return integration.ProbeResult{
		Controller: "UniFi Protect",
		Version:    info.ApplicationVersion,
	}, nil
}

func (c Connector) Discover(ctx context.Context, cfg integration.ConnectionConfig) (integration.DiscoverySnapshot, error) {
	base, err := normalizeHost(cfg.Host)
	if err != nil {
		return integration.DiscoverySnapshot{}, err
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return integration.DiscoverySnapshot{}, errors.New("protect API key is required")
	}
	client, cleanup := newHTTPClient(cfg.AllowSelfSignedTLS)
	defer cleanup()

	var info metaInfo
	status, err := getJSON(ctx, client, base, "/meta/info", cfg.APIKey, &info)
	if err != nil {
		return integration.DiscoverySnapshot{}, err
	}
	if status == http.StatusNotFound {
		return integration.DiscoverySnapshot{}, fmt.Errorf("protect at %s: Integration API v1 not found at %s/meta/info", base.Host, apiPrefix)
	}

	var cams []protectCamera
	status, err = getJSON(ctx, client, base, "/cameras", cfg.APIKey, &cams)
	if err != nil {
		return integration.DiscoverySnapshot{}, err
	}
	if status == http.StatusNotFound {
		cams = nil
	}

	var sensors []protectSensor
	status, err = getJSON(ctx, client, base, "/sensors", cfg.APIKey, &sensors)
	if err != nil {
		return integration.DiscoverySnapshot{}, err
	}
	if status == http.StatusNotFound {
		sensors = nil
	}

	devices := make([]integration.Device, 0, len(cams)+len(sensors))
	counts := map[string]int{}

	for _, cam := range cams {
		if cam.ID == "" {
			continue
		}
		name := strings.TrimSpace(cam.Name)
		if name == "" {
			name = cam.ID
		}
		state := "offline"
		if strings.EqualFold(cam.State, "CONNECTED") {
			state = "online"
		}
		faceRec := slices.Contains(cam.SmartDetectSettings.ObjectTypes, "face")
		hasMic := cam.FeatureFlags.HasMic && cam.IsMicEnabled
		devices = append(devices, integration.Device{
			ID:       cam.ID,
			Name:     name,
			Category: integration.CategoryCamera,
			Model:    cam.Type,
			State:    state,
			Zone:     integration.SuggestZone(name),
			Capabilities: integration.DeviceCapabilities{
				FaceRec: faceRec,
				HasMic:  hasMic,
			},
		})
		counts[string(integration.CategoryCamera)]++
	}

	for _, sen := range sensors {
		if sen.ID == "" {
			continue
		}
		name := strings.TrimSpace(sen.Name)
		if name == "" {
			name = sen.ID
		}
		state := "offline"
		if strings.EqualFold(sen.State, "CONNECTED") {
			state = "online"
		}
		hasOpen := hasFlagObject(sen.FeatureFlags.Open)
		hasMotion := hasFlagObject(sen.FeatureFlags.Motion)
		cat := integration.CategoryMotionSensor
		if hasOpen && !hasMotion {
			cat = integration.CategoryEntrySensor
		}
		devices = append(devices, integration.Device{
			ID:       sen.ID,
			Name:     name,
			Category: cat,
			Model:    sen.Type,
			State:    state,
			Zone:     integration.SuggestZone(name),
			Capabilities: integration.DeviceCapabilities{
				Motion:  hasMotion,
				Contact: hasOpen,
			},
		})
		counts[string(cat)]++
	}

	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Category != devices[j].Category {
			return devices[i].Category < devices[j].Category
		}
		if strings.ToLower(devices[i].Name) != strings.ToLower(devices[j].Name) {
			return strings.ToLower(devices[i].Name) < strings.ToLower(devices[j].Name)
		}
		return devices[i].ID < devices[j].ID
	})

	return integration.DiscoverySnapshot{
		ProbedAt: c.now(),
		Probe: integration.ProbeResult{
			Controller:   "UniFi Protect",
			Version:      info.ApplicationVersion,
			DeviceCounts: counts,
		},
		Devices: devices,
	}, nil
}

func hasFlagObject(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "false"
}
