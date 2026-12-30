package server

import (
	"context"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mad-deecent/attest/internal/integration"
)

const (
	defaultStreamInitialBackoff = 1 * time.Second
	defaultStreamMaxBackoff     = 30 * time.Second
	streamStableResetAfter      = 10 * time.Second
	maxObservedAliases          = 100
	maxAliasLabelLen            = 80
)

type streamWorker struct {
	fingerprint string
	gen         uint64
	cancel      context.CancelFunc
	status      integration.StreamStatus
}

// streamManager supervises one reconnect-backed StreamWatcher goroutine per
// eligible integration. Each worker carries a monotonic generation and target
// fingerprint so cancelled/reconfigured workers can never inject stale events.
type streamManager struct {
	server         *Server
	initialBackoff time.Duration
	maxBackoff     time.Duration

	mu        sync.Mutex
	parentCtx context.Context
	nextGen   uint64
	workers   map[string]*streamWorker
}

func newStreamManager(s *Server, initialBackoff time.Duration) *streamManager {
	if initialBackoff <= 0 {
		initialBackoff = defaultStreamInitialBackoff
	}
	maxBackoff := defaultStreamMaxBackoff
	if initialBackoff > maxBackoff {
		maxBackoff = initialBackoff
	}
	return &streamManager{
		server:         s,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		workers:        map[string]*streamWorker{},
	}
}

// StartStreams attaches parentCtx and launches supervised StreamWatcher workers
// for all eligible integrations. It exits promptly when ctx is cancelled.
func (s *Server) StartStreams(ctx context.Context) {
	s.streams.mu.Lock()
	s.streams.parentCtx = ctx
	s.streams.mu.Unlock()

	if s.faceTrigger != nil {
		go s.faceTrigger.run(ctx)
	}
	s.reconcileStreams()
	<-ctx.Done()

	s.streams.mu.Lock()
	for id, w := range s.streams.workers {
		w.cancel()
		delete(s.streams.workers, id)
	}
	s.streams.parentCtx = nil
	s.streams.mu.Unlock()
}

func streamFingerprint(ig integration.Integration) string {
	return digest(struct {
		Kind               string
		Host               string
		AllowSelfSignedTLS bool
		APIKeyEncrypted    string
		CreatedAt          time.Time
	}{
		Kind:               ig.Kind,
		Host:               ig.Host,
		AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
		APIKeyEncrypted:    ig.APIKeyEncrypted,
		CreatedAt:          ig.CreatedAt,
	})
}

func (s *Server) streamWatcherFor(kind string) (integration.StreamWatcher, bool) {
	conn, ok := s.connectors.Get(kind)
	if !ok {
		return nil, false
	}
	w, ok := conn.(integration.StreamWatcher)
	return w, ok
}

// reconcileStreams ensures the running worker set matches live settings.
// Snapshotting settings under m.mu prevents an older reconciliation from
// overwriting a newer worker set. Safe to call before StartStreams.
func (s *Server) reconcileStreams() {
	m := s.streams
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.parentCtx == nil || m.parentCtx.Err() != nil {
		return
	}

	igs := slices.Clone(s.cur().settings.Integrations)
	desired := map[string]integration.Integration{}
	for _, ig := range igs {
		if _, ok := s.streamWatcherFor(ig.Kind); !ok {
			continue
		}
		if s.secrets == nil || ig.APIKeyEncrypted == "" || ig.Host == "" {
			continue
		}
		desired[ig.ID] = ig
	}

	// Cancel removed or changed workers.
	for id, w := range m.workers {
		ig, keep := desired[id]
		if !keep || streamFingerprint(ig) != w.fingerprint {
			w.cancel()
			delete(m.workers, id)
		}
	}

	// Start workers for newly eligible integrations.
	for id, ig := range desired {
		fp := streamFingerprint(ig)
		if cur, exists := m.workers[id]; exists && cur.fingerprint == fp {
			continue
		}
		watcher, ok := s.streamWatcherFor(ig.Kind)
		if !ok {
			continue
		}
		apiKey, err := s.openAPIKey(ig)
		if err != nil {
			m.nextGen++
			m.workers[id] = &streamWorker{
				fingerprint: fp,
				gen:         m.nextGen,
				cancel:      func() {},
				status: integration.StreamStatus{
					Supported: true,
					State:     integration.StreamError,
					LastError: "stored API key could not be decrypted",
				},
			}
			continue
		}
		m.nextGen++
		gen := m.nextGen
		wctx, cancel := context.WithCancel(m.parentCtx)
		w := &streamWorker{
			fingerprint: fp,
			gen:         gen,
			cancel:      cancel,
			status: integration.StreamStatus{
				Supported: true,
				State:     integration.StreamConnecting,
			},
		}
		m.workers[id] = w
		cfg := integration.ConnectionConfig{
			Host:               ig.Host,
			APIKey:             apiKey,
			AllowSelfSignedTLS: ig.AllowSelfSignedTLS,
		}
		go m.runWorker(wctx, id, gen, watcher, cfg)
	}
}

func (m *streamManager) runWorker(ctx context.Context, id string, gen uint64, watcher integration.StreamWatcher, cfg integration.ConnectionConfig) {
	backoff := m.initialBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		var connectedAt time.Time
		cb := integration.StreamCallbacks{
			OnConnected: func(at time.Time) {
				connectedAt = at
				m.mu.Lock()
				if cur, ok := m.workers[id]; ok && cur.gen == gen {
					ts := at
					cur.status.State = integration.StreamConnected
					cur.status.ConnectedAt = &ts
					cur.status.LastError = ""
				}
				m.mu.Unlock()
			},
			OnEvent: func(ev integration.StreamEvent) {
				m.server.ingestStreamEvent(id, gen, ev)
			},
		}

		err := watcher.Watch(ctx, cfg, cb)
		if ctx.Err() != nil {
			return
		}

		// Reset backoff if the stream stayed healthy for a meaningful window.
		if !connectedAt.IsZero() && m.server.now().Sub(connectedAt) >= streamStableResetAfter {
			backoff = m.initialBackoff
		}

		errMsg := "stream closed"
		if err != nil {
			errMsg = err.Error()
		}
		m.mu.Lock()
		if cur, ok := m.workers[id]; ok && cur.gen == gen {
			cur.status.State = integration.StreamReconnecting
			cur.status.LastError = errMsg
			cur.status.ReconnectCount++
		}
		m.mu.Unlock()

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > m.maxBackoff {
			backoff = m.maxBackoff
		}
	}
}

func (m *streamManager) isCurrent(id string, gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workers[id]
	return ok && w.gen == gen
}

func (m *streamManager) recordEvent(id string, gen uint64, at time.Time, shadow bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workers[id]
	if !ok || w.gen != gen {
		return
	}
	ts := at
	w.status.LastEventAt = &ts
	w.status.EventsReceived++
	if shadow {
		w.status.ShadowEvents++
	} else {
		w.status.ActiveEvents++
	}
}

func (m *streamManager) status(id string, supported bool) *integration.StreamStatus {
	if !supported {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workers[id]
	if !ok {
		return &integration.StreamStatus{
			Supported: true,
			State:     integration.StreamStopped,
		}
	}
	cp := w.status
	cp.Supported = true
	if w.status.ConnectedAt != nil {
		ts := *w.status.ConnectedAt
		cp.ConnectedAt = &ts
	}
	if w.status.LastEventAt != nil {
		ts := *w.status.LastEventAt
		cp.LastEventAt = &ts
	}
	return &cp
}

func (s *Server) ingestStreamEvent(integrationID string, gen uint64, ev integration.StreamEvent) {
	if !s.streams.isCurrent(integrationID, gen) {
		return
	}
	now := s.now()
	// Pre-parse once to discover any unseen personal label before taking settingsMu
	// for final observation (recordObservedAlias acquires settingsMu internally).
	preIgs := s.cur().settings.Integrations
	preIdx := slices.IndexFunc(preIgs, func(x integration.Integration) bool { return x.ID == integrationID })
	if preIdx < 0 || !preIgs[preIdx].TracksDevice(ev.DeviceID) {
		return
	}
	if prePE, ok := integration.BuildStreamParsedEvent(preIgs[preIdx], ev, now); ok && prePE.SourceLabel != "" {
		s.recordObservedAlias(integrationID, prePE.SourceLabel, prePE.RawScore, now)
	}
	if s.onBeforeIngestLock != nil {
		s.onBeforeIngestLock()
	}

	// Final eligibility check + Fusion observation are serialized with
	// shadowIntegration / deleteIntegration under settingsMu so a stale callback
	// can never resurrect evidence after RetireSource.
	s.settingsMu.Lock()
	if !s.streams.isCurrent(integrationID, gen) {
		s.settingsMu.Unlock()
		return
	}
	igs := s.cur().settings.Integrations
	idx := slices.IndexFunc(igs, func(x integration.Integration) bool { return x.ID == integrationID })
	if idx < 0 {
		s.settingsMu.Unlock()
		return
	}
	ig := igs[idx]
	if !ig.TracksDevice(ev.DeviceID) {
		s.settingsMu.Unlock()
		return
	}
	pe, ok := integration.BuildStreamParsedEvent(ig, ev, now)
	if !ok {
		s.settingsMu.Unlock()
		return
	}
	if ig.Mode != integration.ModeActive {
		s.shadowLog.Record(integration.ShadowRecord{
			IntegrationID: ig.ID,
			ReceivedAt:    now,
			CameraID:      pe.CameraID,
			Zone:          pe.Zone,
			EventKind:     pe.EventKind,
			Modality:      pe.Modality,
			Transport:     "stream",
			SourceLabel:   pe.SourceLabel,
			IdentityID:    pe.IdentityID,
			RawScore:      pe.RawScore,
			LLR:           pe.LLR,
			Aligned:       pe.Aligned,
		})
		s.settingsMu.Unlock()
		s.streams.recordEvent(integrationID, gen, now, true)
		return
	}
	obsErr := s.fusion.Observe(pe.Evidence)
	s.settingsMu.Unlock()
	if obsErr != nil {
		log.Printf("stream %s: observe error: %v", ig.ID, obsErr)
		return
	}
	s.streams.recordEvent(integrationID, gen, now, false)
	if s.faceTrigger != nil && (ev.Kind == "face" || ev.Kind == "person") && pe.CameraID != "" && pe.Zone != "" {
		s.faceTrigger.enqueue(ig.ID, pe.CameraID, pe.Zone, ev.EventID)
	}
}

// recordObservedAlias surfaces unseen non-generic face labels as unaligned
// SourceAliases so operators can click-to-link them to Identities in the UI.
// Disk writes occur ONLY when a genuinely new label is appended (capped at 100).
func (s *Server) recordObservedAlias(integrationID, label string, score float64, now time.Time) {
	label = strings.TrimSpace(label)
	if integration.IsGenericFaceLabel(label) || len(label) > maxAliasLabelLen {
		return
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	st := s.cur().settings
	next := slices.Clone(st.Integrations)
	idx := slices.IndexFunc(next, func(x integration.Integration) bool { return x.ID == integrationID })
	if idx < 0 {
		return
	}
	ig := next[idx]
	for _, a := range ig.Aliases {
		if a.SourceLabel == label {
			// Already recorded; avoid disk thrashing on repeated frames.
			return
		}
	}
	if len(ig.Aliases) >= maxObservedAliases {
		return
	}
	ts := now
	ig.Aliases = append(slices.Clone(ig.Aliases), integration.SourceAlias{
		SourceLabel: label,
		LastSeenAt:  &ts,
		LastScore:   score,
	})
	ig.UpdatedAt = now
	next[idx] = ig
	st.Integrations = next
	if _, err := s.apply(st); err != nil {
		log.Printf("integration %s: persist observed alias: %v", integrationID, err)
	}
}
