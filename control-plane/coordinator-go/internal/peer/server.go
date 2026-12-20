package peer

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	peerv1 "github.com/semanticarchitectures/gGateway/control-plane/coordinator-go/gen/peer/v1"
)

type ServerConfig struct {
	GatewayID         string
	PolicyHash        string
	ProducerProbeURL  string
	ProbeInterval     time.Duration
	LatencyThreshold  time.Duration
	NormalMaxRPS      uint32
	BackpressureRPS   uint32
}

type ServerStatus struct {
	GatewayID           string  `json:"gateway_id"`
	Role                string  `json:"role"`
	PolicyHash          string  `json:"policy_hash"`
	PeerConnected       bool    `json:"peer_connected"`
	PeerGatewayID       string  `json:"peer_gateway_id"`
	PeerPolicyHash      string  `json:"peer_policy_hash"`
	HandshakeOK         bool    `json:"handshake_ok"`
	StrictMode          bool    `json:"strict_mode"`
	ShedNonCritical     bool    `json:"shed_non_critical"`
	SuggestedMaxRPS     uint32  `json:"suggested_max_rps"`
	ObservedLatencyMS   int64   `json:"observed_latency_ms"`
	ObservedErrorRatio  float64 `json:"observed_error_ratio"`
}

// CoordinatorServer runs on Enclave A (Coordinator A):
// - Accepts bidirectional mTLS gateway.peer.v1 Negotiate streams from Coordinator B
// - Exchanges CapabilityManifest and triggers PolicySyncRequest(enter_strict_mode=true) on hash drift
// - Probes Enclave A Producer latency/errors and emits proactive BackpressureAdvisory signals
type CoordinatorServer struct {
	peerv1.UnimplementedPeerCoordinatorServer

	cfg   ServerConfig
	seqNo atomic.Uint64

	mu              sync.RWMutex
	peerConnected   bool
	peerGatewayID   string
	peerPolicyHash  string
	handshakeOK     bool
	strictMode      bool
	shedNonCritical bool
	suggestedMaxRPS uint32
	lastLatencyMS   int64
	lastErrorRatio  float64

	advisoryCh chan *peerv1.BackpressureAdvisory
}

func NewCoordinatorServer(cfg ServerConfig) *CoordinatorServer {
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = time.Second
	}
	if cfg.LatencyThreshold <= 0 {
		cfg.LatencyThreshold = 200 * time.Millisecond
	}
	if cfg.NormalMaxRPS == 0 {
		cfg.NormalMaxRPS = 100
	}
	if cfg.BackpressureRPS == 0 {
		cfg.BackpressureRPS = 2
	}
	return &CoordinatorServer{
		cfg:             cfg,
		suggestedMaxRPS: cfg.NormalMaxRPS,
		advisoryCh:      make(chan *peerv1.BackpressureAdvisory, 8),
	}
}

func (s *CoordinatorServer) Status() ServerStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return ServerStatus{
		GatewayID:          s.cfg.GatewayID,
		Role:               "server",
		PolicyHash:         s.cfg.PolicyHash,
		PeerConnected:      s.peerConnected,
		PeerGatewayID:      s.peerGatewayID,
		PeerPolicyHash:     s.peerPolicyHash,
		HandshakeOK:        s.handshakeOK,
		StrictMode:         s.strictMode,
		ShedNonCritical:    s.shedNonCritical,
		SuggestedMaxRPS:    s.suggestedMaxRPS,
		ObservedLatencyMS:  s.lastLatencyMS,
		ObservedErrorRatio: s.lastErrorRatio,
	}
}

func (s *CoordinatorServer) ServeStatusHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.Status())
}

// StartProducerMonitor probes Enclave A Producer on a fixed interval and pushes
// BackpressureAdvisory updates whenever overload state changes.
func (s *CoordinatorServer) StartProducerMonitor(ctx context.Context) {
	if s.cfg.ProducerProbeURL == "" {
		return
	}
	client := &http.Client{Timeout: 3 * time.Second}
	ticker := time.NewTicker(s.cfg.ProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			start := time.Now()
			resp, err := client.Get(s.cfg.ProducerProbeURL)
			elapsed := time.Since(start)
			var errRatio float64
			if err != nil {
				errRatio = 1.0
			} else {
				_ = resp.Body.Close()
				if resp.StatusCode >= 500 {
					errRatio = 1.0
				}
			}

			overloaded := elapsed >= s.cfg.LatencyThreshold || errRatio > 0.0
			targetRPS := s.cfg.NormalMaxRPS
			if overloaded {
				targetRPS = s.cfg.BackpressureRPS
			}

			s.mu.Lock()
			changed := (overloaded != s.shedNonCritical) || (targetRPS != s.suggestedMaxRPS)
			s.lastLatencyMS = elapsed.Milliseconds()
			s.lastErrorRatio = errRatio
			s.shedNonCritical = overloaded
			s.suggestedMaxRPS = targetRPS
			s.mu.Unlock()

			if changed {
				slog.Info("producer_health_transition",
					"overloaded", overloaded,
					"latency_ms", elapsed.Milliseconds(),
					"error_ratio", errRatio,
					"suggested_max_rps", targetRPS,
				)
				adv := &peerv1.BackpressureAdvisory{
					SuggestedMaxRps:        targetRPS,
					ErrorRateRatio:         errRatio,
					ShedNonCriticalTraffic: overloaded,
				}
				select {
				case s.advisoryCh <- adv:
				default:
					// Drop stale advisory and enqueue latest
					select {
					case <-s.advisoryCh:
					default:
					}
					s.advisoryCh <- adv
				}
			}
		}
	}
}

func (s *CoordinatorServer) Negotiate(stream peerv1.PeerCoordinator_NegotiateServer) error {
	slog.Info("peer_stream_connected", "gateway_id", s.cfg.GatewayID)

	// Send our startup CapabilityManifest immediately.
	if err := stream.Send(&peerv1.GatewaySignal{
		GatewayId: s.cfg.GatewayID,
		SeqNo:     s.seqNo.Add(1),
		Payload: &peerv1.GatewaySignal_Capabilities{
			Capabilities: &peerv1.CapabilityManifest{
				SchemaVersions:   []string{"1.0.0"},
				PolicyBundleHash: s.cfg.PolicyHash,
				SupportedCodecs:  []string{"json"},
			},
		},
	}); err != nil {
		return err
	}

	s.mu.Lock()
	s.peerConnected = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.peerConnected = false
		s.handshakeOK = false
		s.mu.Unlock()
		slog.Info("peer_stream_disconnected", "gateway_id", s.cfg.GatewayID)
	}()

	var sendMu sync.Mutex
	safeSend := func(sig *peerv1.GatewaySignal) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(sig)
	}

	// Goroutine forwarding proactive BackpressureAdvisory updates to Coordinator B.
	streamCtx, cancel := context.WithCancel(stream.Context())
	defer cancel()

	go func() {
		for {
			select {
			case <-streamCtx.Done():
				return
			case adv := <-s.advisoryCh:
				slog.Info("sending_backpressure_advisory",
					"suggested_max_rps", adv.SuggestedMaxRps,
					"shed_non_critical", adv.ShedNonCriticalTraffic,
					"error_rate_ratio", adv.ErrorRateRatio,
				)
				if err := safeSend(&peerv1.GatewaySignal{
					GatewayId: s.cfg.GatewayID,
					SeqNo:     s.seqNo.Add(1),
					Payload:   &peerv1.GatewaySignal_Load{Load: adv},
				}); err != nil {
					slog.Warn("failed_sending_backpressure_advisory", "error", err)
					return
				}
			}
		}
	}()

	for {
		sig, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		switch p := sig.Payload.(type) {
		case *peerv1.GatewaySignal_Capabilities:
			peerHash := p.Capabilities.GetPolicyBundleHash()
			match := peerHash == s.cfg.PolicyHash

			s.mu.Lock()
			s.peerGatewayID = sig.GetGatewayId()
			s.peerPolicyHash = peerHash
			s.handshakeOK = match
			s.strictMode = !match
			curShed := s.shedNonCritical
			curRPS := s.suggestedMaxRPS
			curErr := s.lastErrorRatio
			s.mu.Unlock()

			slog.Info("received_peer_capabilities",
				"peer_id", sig.GetGatewayId(),
				"peer_policy_hash", peerHash,
				"local_policy_hash", s.cfg.PolicyHash,
				"policy_match", match,
			)

			// Always reply with explicit PolicySyncRequest so peer knows whether strict mode is active.
			if err := safeSend(&peerv1.GatewaySignal{
				GatewayId: s.cfg.GatewayID,
				SeqNo:     s.seqNo.Add(1),
				Payload: &peerv1.GatewaySignal_PolicySync{
					PolicySync: &peerv1.PolicySyncRequest{
						TargetPolicyHash: s.cfg.PolicyHash,
						EnterStrictMode:  !match,
					},
				},
			}); err != nil {
				return err
			}

			// Sync current load advisory right after handshake.
			if err := safeSend(&peerv1.GatewaySignal{
				GatewayId: s.cfg.GatewayID,
				SeqNo:     s.seqNo.Add(1),
				Payload: &peerv1.GatewaySignal_Load{
					Load: &peerv1.BackpressureAdvisory{
						SuggestedMaxRps:        curRPS,
						ErrorRateRatio:         curErr,
						ShedNonCriticalTraffic: curShed,
					},
				},
			}); err != nil {
				return err
			}

		case *peerv1.GatewaySignal_Load:
			slog.Info("received_peer_load_signal", "peer_id", sig.GetGatewayId(), "rps", p.Load.GetSuggestedMaxRps())

		case *peerv1.GatewaySignal_PolicySync:
			slog.Info("received_peer_policy_sync", "peer_id", sig.GetGatewayId(), "strict", p.PolicySync.GetEnterStrictMode())
		}
	}
}
