package protect

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/mad-deecent/attest/internal/integration"
)

const (
	eventsWSPath       = apiPrefix + "/subscribe/events"
	defaultPingEvery   = 30 * time.Second
	wsDialTimeout      = 15 * time.Second
	wsPingTimeout      = 10 * time.Second
	wsMaxMessageBytes  = 1 << 20 // 1 MiB
)

var _ integration.StreamWatcher = Connector{}

func newWSHTTPClient(allowSelfSigned bool) (*http.Client, func()) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Never inherit HTTP(S)_PROXY env vars so X-API-KEY cannot be routed to a proxy.
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: allowSelfSigned,
	}
	client := &http.Client{
		Transport: tr,
		// Timeout MUST remain 0 for long-lived WebSocket streams; dial timeout is
		// enforced separately via context on websocket.Dial.
		Timeout: 0,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, tr.CloseIdleConnections
}

func (c Connector) pingInterval() time.Duration {
	if c.PingInterval > 0 {
		return c.PingInterval
	}
	return defaultPingEvery
}

// Watch opens a long-lived WSS connection to UniFi Protect's Integration API v1
// event stream (/proxy/protect/integration/v1/subscribe/events) and forwards
// normalized StreamEvents to cb until ctx is cancelled or the server drops.
func (c Connector) Watch(ctx context.Context, cfg integration.ConnectionConfig, cb integration.StreamCallbacks) error {
	base, err := normalizeHost(cfg.Host)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return errors.New("protect API key is required")
	}

	wsURL := "wss://" + base.Host + eventsWSPath
	httpClient, cleanup := newWSHTTPClient(cfg.AllowSelfSignedTLS)
	defer cleanup()

	dialCtx, dialCancel := context.WithTimeout(ctx, wsDialTimeout)
	hdr := http.Header{}
	hdr.Set("Accept", "application/json")
	hdr.Set("X-API-KEY", cfg.APIKey)
	conn, resp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: hdr,
	})
	dialCancel()
	if err != nil {
		if resp != nil {
			switch {
			case resp.StatusCode >= 300 && resp.StatusCode < 400:
				return fmt.Errorf("protect stream at %s returned redirect (%d), which attest does not follow", base.Host, resp.StatusCode)
			case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
				return fmt.Errorf("protect stream at %s rejected the API key (%d)", base.Host, resp.StatusCode)
			default:
				return fmt.Errorf("protect stream at %s returned HTTP %d", base.Host, resp.StatusCode)
			}
		}
		return fmt.Errorf("protect stream at %s: %w", base.Host, sanitizeErr(err, cfg.APIKey))
	}
	defer conn.Close(websocket.StatusNormalClosure, "")
	conn.SetReadLimit(wsMaxMessageBytes)

	if cb.OnConnected != nil {
		cb.OnConnected(c.now())
	}

	readCtx, readCancel := context.WithCancel(ctx)
	defer readCancel()

	// Keepalive ping goroutine: cancels read loop on ping failure so supervisor reconnects.
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		ticker := time.NewTicker(c.pingInterval())
		defer ticker.Stop()
		for {
			select {
			case <-readCtx.Done():
				return
			case <-ticker.C:
				pCtx, pCancel := context.WithTimeout(readCtx, wsPingTimeout)
				pErr := conn.Ping(pCtx)
				pCancel()
				if pErr != nil {
					readCancel()
					return
				}
			}
		}
	}()
	defer func() {
		readCancel()
		<-pingDone
	}()

	for {
		msgType, raw, rErr := conn.Read(readCtx)
		if rErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("protect stream at %s: %w", base.Host, sanitizeErr(rErr, cfg.APIKey))
		}
		if msgType != websocket.MessageText {
			continue
		}
		ev, ok := ParseProtectStreamFrame(raw, c.now())
		if !ok {
			continue
		}
		if cb.OnEvent != nil {
			cb.OnEvent(ev)
		}
	}
}

// ParseProtectStreamFrame decodes one JSON frame from Protect Integration API v1
// /subscribe/events into a normalized integration.StreamEvent.
// Returns ok=false for irrelevant, malformed, or "remove" frames.
func ParseProtectStreamFrame(raw []byte, now time.Time) (integration.StreamEvent, bool) {
	var env struct {
		Type string `json:"type"`
		Item struct {
			ID               string         `json:"id"`
			ModelKey         string         `json:"modelKey"`
			Type             string         `json:"type"`
			Device           string         `json:"device"`
			Start            int64          `json:"start"`
			SmartDetectTypes []string       `json:"smartDetectTypes"`
			Metadata         map[string]any `json:"metadata"`
		} `json:"item"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return integration.StreamEvent{}, false
	}
	if strings.EqualFold(env.Type, "remove") {
		return integration.StreamEvent{}, false
	}
	if env.Item.ModelKey != "" && !strings.EqualFold(env.Item.ModelKey, "event") {
		return integration.StreamEvent{}, false
	}
	deviceID := strings.TrimSpace(env.Item.Device)
	if deviceID == "" {
		return integration.StreamEvent{}, false
	}

	kind := ""
	switch {
	case slices.ContainsFunc(env.Item.SmartDetectTypes, func(s string) bool { return strings.EqualFold(s, "face") }):
		kind = "face"
	case slices.ContainsFunc(env.Item.SmartDetectTypes, func(s string) bool { return strings.EqualFold(s, "person") }):
		kind = "person"
	default:
		switch strings.ToLower(strings.TrimSpace(env.Item.Type)) {
		case "ring":
			kind = "ring"
		case "motion", "sensormotion":
			kind = "motion"
		case "sensoropened", "sensorcontact":
			kind = "entry"
		default:
			return integration.StreamEvent{}, false
		}
	}

	observedAt := now
	if env.Item.Start > 0 {
		observedAt = time.UnixMilli(env.Item.Start)
	}
	label := extractProtectFaceLabel(env.Item.Metadata)
	return integration.StreamEvent{
		EventID:     strings.TrimSpace(env.Item.ID),
		DeviceID:    deviceID,
		Kind:        kind,
		SourceLabel: label,
		ObservedAt:  observedAt,
	}, true
}

func extractProtectFaceLabel(meta map[string]any) string {
	if len(meta) == 0 {
		return ""
	}
	for _, k := range []string{"faceName", "matchedName", "label", "name"} {
		if s, ok := meta[k].(string); ok {
			s = strings.TrimSpace(s)
			if !integration.IsGenericFaceLabel(s) {
				return s
			}
		}
	}
	return ""
}
