package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

const (
	faceTriggerQueueSize = 32
	faceTriggerCooldown  = 3 * time.Second
	faceTriggerTimeout   = 15 * time.Second
)

type faceCameraTarget struct {
	IntegrationID      string `json:"integrationId"`
	CameraID           string `json:"cameraId"`
	Zone               string `json:"zone"`
	SnapshotURL        string `json:"snapshotUrl"`
	APIKey             string `json:"apiKey,omitempty"`
	APIKeyHeader       string `json:"apiKeyHeader,omitempty"`
	AllowSelfSignedTLS bool   `json:"allowSelfSignedTls,omitempty"`
}

// listFaceCameras returns allowlisted snapshot sources for tracked cameras on
// ModeActive integrations only. Responses carry Cache-Control: no-store and are
// restricted to authenticated face producers.
func (s *Server) listFaceCameras(w http.ResponseWriter, r *http.Request, p Principal) {
	// Fail closed: never expose decrypted integration API keys unless an explicit
	// faceProducer principal is configured and matches the caller.
	if s.enroll.faceProducer == "" || p.ID != s.enroll.faceProducer {
		fail(w, http.StatusForbidden, "only the configured face producer may list face cameras")
		return
	}
	igs := slices.Clone(s.cur().settings.Integrations)
	out := make([]faceCameraTarget, 0)

	for _, ig := range igs {
		if ig.Mode != integration.ModeActive {
			continue
		}
		conn, ok := s.connectors.Get(ig.Kind)
		if !ok {
			continue
		}
		resolver, canResolve := conn.(integration.SnapshotResolver)
		if !canResolve || s.secrets == nil || ig.APIKeyEncrypted == "" || ig.Host == "" {
			continue
		}
		apiKey, err := s.openAPIKey(ig)
		if err != nil {
			log.Printf("face cameras: could not decrypt API key for %s", ig.ID)
			continue
		}
		cfg := integration.ConnectionConfig{
			Host:               ig.Host,
			APIKey:             apiKey,
			AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
		}
		for _, cam := range ig.Cameras {
			zone := strings.TrimSpace(cam.Zone)
			if zone == "" {
				continue
			}
			info, err := resolver.ResolveSnapshot(r.Context(), cfg, cam.ID)
			if err != nil {
				log.Printf("face cameras: resolve failed for %s/%s: %v", ig.ID, cam.ID, err)
				continue
			}
			out = append(out, faceCameraTarget{
				IntegrationID:      ig.ID,
				CameraID:           cam.ID,
				Zone:               zone,
				SnapshotURL:        info.URL,
				APIKey:             info.APIKey,
				APIKeyHeader:       info.APIKeyHeader,
				AllowSelfSignedTLS: info.AllowSelfSignedTLS,
			})
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{"cameras": out})
}

type faceTriggerJob struct {
	IntegrationID string `json:"integrationId,omitempty"`
	CameraID      string `json:"cameraId"`
	Zone          string `json:"zone"`
	EventID       string `json:"eventId,omitempty"`
}

// faceTriggerClient dispatches non-blocking POST /trigger requests to a
// co-located bundled attest-face sidecar with a bounded queue and per-camera
// cooldown so stream processing never stalls.
type faceTriggerClient struct {
	url      string
	token    string
	cooldown time.Duration
	now      func() time.Time
	client   *http.Client
	ch       chan faceTriggerJob

	mu       sync.Mutex
	lastSent map[string]time.Time
}

func isLoopbackTriggerURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func newFaceTriggerClient(triggerURL, token string, now func() time.Time) *faceTriggerClient {
	u := strings.TrimSpace(triggerURL)
	t := strings.TrimSpace(token)
	if u == "" || t == "" {
		return nil
	}
	if !isLoopbackTriggerURL(u) {
		log.Printf("face trigger disabled: URL must target pod loopback (127.0.0.1, ::1, or localhost)")
		return nil
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &faceTriggerClient{
		url:      u,
		token:    t,
		cooldown: faceTriggerCooldown,
		now:      now,
		client: &http.Client{
			Transport: tr,
			Timeout:   faceTriggerTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		ch:       make(chan faceTriggerJob, faceTriggerQueueSize),
		lastSent: map[string]time.Time{},
	}
}

func (c *faceTriggerClient) enqueue(integrationID, cameraID, zone, eventID string) {
	if c == nil || cameraID == "" || zone == "" {
		return
	}
	key := integrationID + "/" + cameraID
	now := c.now()
	c.mu.Lock()
	if prev, ok := c.lastSent[key]; ok && now.Sub(prev) < c.cooldown {
		c.mu.Unlock()
		return
	}
	c.lastSent[key] = now
	c.mu.Unlock()

	select {
	case c.ch <- faceTriggerJob{IntegrationID: integrationID, CameraID: cameraID, Zone: zone, EventID: eventID}:
	default:
		// Drop under burst load rather than blocking live WebSocket ingestion.
	}
}

func (c *faceTriggerClient) run(ctx context.Context) {
	if c == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-c.ch:
			c.send(ctx, job)
		}
	}
}

func (c *faceTriggerClient) send(ctx context.Context, job faceTriggerJob) {
	body, err := json.Marshal(job)
	if err != nil {
		return
	}
	reqCtx, cancel := context.WithTimeout(ctx, faceTriggerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("face trigger %s: %v", job.CameraID, err)
		}
		return
	}
	_ = resp.Body.Close()
}
