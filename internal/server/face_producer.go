package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	faceAdminMaxCropSize = 5 * 1024 * 1024 // 5 MiB cap for head-and-shoulders reference crops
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

type faceCropRef struct {
	RefID      string  `json:"refId"`
	FacePx     float64 `json:"facePx"`
	Score      float64 `json:"score"`
	CapturedAt string  `json:"capturedAt"`
	Zone       string  `json:"zone,omitempty"`
	CameraID   string  `json:"cameraId,omitempty"`
	EventID    string  `json:"eventId,omitempty"`
}

// faceAdminClient calls strictly loopback admin routes on the co-located
// attest-face sidecar using the pod-ephemeral RAM token.
type faceAdminClient struct {
	baseURL string
	token   string
	client  *http.Client
}

func newFaceAdminClient(triggerURL, token string) *faceAdminClient {
	u := strings.TrimSpace(triggerURL)
	t := strings.TrimSpace(token)
	if u == "" || t == "" || !isLoopbackTriggerURL(u) {
		return nil
	}
	parsed, err := url.Parse(u)
	if err != nil {
		return nil
	}
	base := parsed.Scheme + "://" + parsed.Host
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &faceAdminClient{
		baseURL: base,
		token:   t,
		client: &http.Client{
			Transport: tr,
			Timeout:   faceTriggerTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *faceAdminClient) do(ctx context.Context, method, path string, body any) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("face sidecar is not configured")
	}
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.client.Do(req)
}

func isConfirmedIdentityNotFound(r io.Reader) bool {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r, 4096)).Decode(&body); err != nil {
		return false
	}
	return body.Code == "identity_not_found"
}

func (c *faceAdminClient) Merge(ctx context.Context, sourceID, targetID string) (string, int, int, error) {
	resp, err := c.do(ctx, http.MethodPost, "/admin/identities/merge", map[string]string{
		"sourceId": sourceID,
		"targetId": targetID,
	})
	if err != nil {
		return "", 0, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		if isConfirmedIdentityNotFound(resp.Body) {
			return "", 0, http.StatusNotFound, nil
		}
		return "", 0, http.StatusBadGateway, errors.New("attest-face returned generic 404 without identity_not_found code")
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, resp.StatusCode, fmt.Errorf("attest-face merge returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		PrimaryRef    string `json:"primaryRef"`
		SnapshotCount int    `json:"snapshotCount"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", 0, http.StatusBadGateway, err
	}
	return out.PrimaryRef, out.SnapshotCount, http.StatusOK, nil
}

func (c *faceAdminClient) Delete(ctx context.Context, id string) (int, error) {
	resp, err := c.do(ctx, http.MethodDelete, "/admin/identities/"+url.PathEscape(id), nil)
	if err != nil {
		return http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		if isConfirmedIdentityNotFound(resp.Body) {
			return http.StatusNotFound, nil
		}
		return http.StatusBadGateway, errors.New("attest-face returned generic 404 without identity_not_found code")
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("attest-face delete returned HTTP %d", resp.StatusCode)
}

func (c *faceAdminClient) GetCrop(ctx context.Context, id, refID string) ([]byte, int, error) {
	path := "/admin/crops/" + url.PathEscape(id)
	if refID != "" {
		path += "/" + url.PathEscape(refID)
	}
	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, faceAdminMaxCropSize+1))
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if len(data) > faceAdminMaxCropSize {
		return nil, http.StatusBadGateway, errors.New("crop exceeded size cap")
	}
	return data, http.StatusOK, nil
}

func (c *faceAdminClient) ListRefs(ctx context.Context, id string) ([]faceCropRef, int, error) {
	resp, err := c.do(ctx, http.MethodGet, "/admin/identities/"+url.PathEscape(id)+"/refs", nil)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	var out struct {
		Refs []faceCropRef `json:"refs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, http.StatusBadGateway, err
	}
	if out.Refs == nil {
		out.Refs = []faceCropRef{}
	}
	return out.Refs, http.StatusOK, nil
}

func (s *Server) createUnrecognizedFromFace(w http.ResponseWriter, r *http.Request, p Principal) {
	if s.enroll.faceProducer == "" || p.ID != s.enroll.faceProducer {
		fail(w, http.StatusForbidden, "only the configured face producer may create unrecognized identities")
		return
	}
	var body struct {
		Zone          string `json:"zone"`
		CameraID      string `json:"cameraId"`
		EventID       string `json:"eventId"`
		ObservedAt    string `json:"observedAt"`
		SnapshotRef   string `json:"snapshotRef"`
		SnapshotCount int    `json:"snapshotCount"`
	}
	if !decode(w, r, &body) {
		return
	}
	observedAt := s.now()
	if ts := strings.TrimSpace(body.ObservedAt); ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			observedAt = parsed
		}
	}
	s.unknownMu.Lock()
	if s.nextUnknown < 1 {
		s.nextUnknown = 1
	}
	num := s.nextUnknown
	s.nextUnknown++
	s.unknownMu.Unlock()

	label := fmt.Sprintf("Unknown #%d", num)
	ident := s.registry.CreateUnrecognized(label, strings.TrimSpace(body.Zone), strings.TrimSpace(body.SnapshotRef), body.SnapshotCount, observedAt)
	if err := s.rbac.SetRoles(ident.ID, []string{"unknown"}); err != nil {
		s.registry.Delete(ident.ID)
		fail(w, http.StatusInternalServerError, "could not assign default unknown group")
		return
	}
	if !s.commit(w) {
		return
	}
	reply(w, http.StatusCreated, map[string]any{
		"id":          ident.ID,
		"displayName": ident.DisplayName,
		"status":      ident.Status,
	})
}

func (s *Server) recordFaceSighting(w http.ResponseWriter, r *http.Request, p Principal) {
	if s.enroll.faceProducer == "" || p.ID != s.enroll.faceProducer {
		fail(w, http.StatusForbidden, "only the configured face producer may record sightings")
		return
	}
	var body struct {
		IdentityID    string `json:"identityId"`
		Zone          string `json:"zone"`
		CameraID      string `json:"cameraId"`
		EventID       string `json:"eventId"`
		ObservedAt    string `json:"observedAt"`
		SnapshotRef   string `json:"snapshotRef"`
		SnapshotCount int    `json:"snapshotCount"`
		AttachOnly    bool   `json:"attachOnly"`
	}
	if !decode(w, r, &body) {
		return
	}
	id := strings.TrimSpace(body.IdentityID)
	if id == "" {
		fail(w, http.StatusBadRequest, "identityId is required")
		return
	}
	observedAt := s.now()
	if ts := strings.TrimSpace(body.ObservedAt); ts != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			observedAt = parsed
		}
	}
	if !s.registry.RecordSighting(id, strings.TrimSpace(body.Zone), strings.TrimSpace(body.SnapshotRef), body.SnapshotCount, body.AttachOnly, observedAt) {
		fail(w, http.StatusNotFound, "no such identity")
		return
	}
	if !s.commit(w) {
		return
	}
	reply(w, http.StatusOK, map[string]any{"ok": true})
}
