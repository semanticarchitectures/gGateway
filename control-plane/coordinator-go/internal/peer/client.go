package peer

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	peerv1 "github.com/semanticarchitectures/gGateway/control-plane/coordinator-go/gen/peer/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// ControlPlaneSink receives dynamic peer-control state changes and pushes them
// to the local Envoy data plane via xDS.
type ControlPlaneSink interface {
	ApplyState(ctx context.Context, strictMode bool, shedNonCritical bool, maxRPS uint32) (string, error)
}

type ClientConfig struct {
	GatewayID      string
	BasePolicyHash string
	PeerAddr       string
	TLSConfig      *tls.Config
	DefaultMaxRPS  uint32
	Sink           ControlPlaneSink
}

type ClientStatus struct {
	GatewayID       string  `json:"gateway_id"`
	Role            string  `json:"role"`
	PolicyHash      string  `json:"policy_hash"`
	PeerConnected   bool    `json:"peer_connected"`
	PeerGatewayID   string  `json:"peer_gateway_id"`
	PeerPolicyHash  string  `json:"peer_policy_hash"`
	HandshakeOK     bool    `json:"handshake_ok"`
	StrictMode      bool    `json:"strict_mode"`
	ShedNonCritical bool    `json:"shed_non_critical"`
	MaxRPS          uint32  `json:"max_rps"`
	ErrorRateRatio  float64 `json:"error_rate_ratio"`
	XDSVersion      string  `json:"xds_version"`
}

// CoordinatorClient runs on Enclave B (Coordinator B):
// - Maintains a persistent mTLS bidirectional Negotiate stream to Coordinator A
// - Exchanges CapabilityManifest and reacts to PolicySyncRequest + BackpressureAdvisory
// - Pushes updated Envoy v3 xDS snapshots to Gateway B immediately on state changes
type CoordinatorClient struct {
	cfg   ClientConfig
	seqNo atomic.Uint64

	mu              sync.RWMutex
	policyOverride  string
	peerConnected   bool
	peerGatewayID   string
	peerPolicyHash  string
	handshakeOK     bool
	strictMode      bool
	shedNonCritical bool
	maxRPS          uint32
	errorRateRatio  float64
	xdsVersion      string

	resendCapsCh chan struct{}
}

func NewCoordinatorClient(cfg ClientConfig) *CoordinatorClient {
	if cfg.DefaultMaxRPS == 0 {
		cfg.DefaultMaxRPS = 100
	}
	return &CoordinatorClient{
		cfg:          cfg,
		maxRPS:       cfg.DefaultMaxRPS,
		resendCapsCh: make(chan struct{}, 4),
	}
}

func (c *CoordinatorClient) activePolicyHash() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.policyOverride != "" {
		return c.policyOverride
	}
	return c.cfg.BasePolicyHash
}

func (c *CoordinatorClient) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	ph := c.cfg.BasePolicyHash
	if c.policyOverride != "" {
		ph = c.policyOverride
	}
	return ClientStatus{
		GatewayID:       c.cfg.GatewayID,
		Role:            "client",
		PolicyHash:      ph,
		PeerConnected:   c.peerConnected,
		PeerGatewayID:   c.peerGatewayID,
		PeerPolicyHash:  c.peerPolicyHash,
		HandshakeOK:     c.handshakeOK,
		StrictMode:      c.strictMode,
		ShedNonCritical: c.shedNonCritical,
		MaxRPS:          c.maxRPS,
		ErrorRateRatio:  c.errorRateRatio,
		XDSVersion:      c.xdsVersion,
	}
}

func (c *CoordinatorClient) ServeStatusHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c.Status())
}

// ServePolicyOverrideHTTP allows local integration tests inside Enclave B to
// simulate policy hash drift (or restore the canonical hash) and immediately
// re-run the CapabilityManifest handshake over the mTLS peer stream.
func (c *CoordinatorClient) ServePolicyOverrideHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		PolicyHash string `json:"policy_hash"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.policyOverride = body.PolicyHash
	c.mu.Unlock()

	select {
	case c.resendCapsCh <- struct{}{}:
	default:
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c.Status())
}

func (c *CoordinatorClient) pushXDS(ctx context.Context) {
	if c.cfg.Sink == nil {
		return
	}
	c.mu.RLock()
	strict := c.strictMode
	shed := c.shedNonCritical
	rps := c.maxRPS
	c.mu.RUnlock()

	ver, err := c.cfg.Sink.ApplyState(ctx, strict, shed, rps)
	if err != nil {
		slog.Error("xds_snapshot_apply_failed", "error", err)
		return
	}
	c.mu.Lock()
	c.xdsVersion = ver
	c.mu.Unlock()
	slog.Info("xds_snapshot_applied",
		"version", ver,
		"strict_mode", strict,
		"shed_non_critical", shed,
		"max_rps", rps,
	)
}

// Run dials Coordinator A over mTLS and maintains the Negotiate stream until ctx is canceled.
func (c *CoordinatorClient) Run(ctx context.Context) {
	// Push initial normal snapshot so Gateway B boots cleanly even before peer connects.
	c.pushXDS(ctx)

	for {
		if ctx.Err() != nil {
			return
		}
		if err := c.connectAndStream(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("peer_stream_reconnecting", "peer_addr", c.cfg.PeerAddr, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func (c *CoordinatorClient) connectAndStream(ctx context.Context) error {
	creds := credentials.NewTLS(c.cfg.TLSConfig)
	conn, err := grpc.NewClient(c.cfg.PeerAddr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	client := peerv1.NewPeerCoordinatorClient(conn)
	stream, err := client.Negotiate(ctx)
	if err != nil {
		return err
	}

	var sendMu sync.Mutex
	sendCaps := func() error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(&peerv1.GatewaySignal{
			GatewayId: c.cfg.GatewayID,
			SeqNo:     c.seqNo.Add(1),
			Payload: &peerv1.GatewaySignal_Capabilities{
				Capabilities: &peerv1.CapabilityManifest{
					SchemaVersions:   []string{"1.0.0"},
					PolicyBundleHash: c.activePolicyHash(),
					SupportedCodecs:  []string{"json"},
				},
			},
		})
	}

	if err := sendCaps(); err != nil {
		return err
	}

	c.mu.Lock()
	c.peerConnected = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.peerConnected = false
		c.mu.Unlock()
	}()

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	go func() {
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-c.resendCapsCh:
				slog.Info("resending_capability_manifest", "policy_hash", c.activePolicyHash())
				if err := sendCaps(); err != nil {
					slog.Warn("resend_capability_manifest_failed", "error", err)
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
			localHash := c.activePolicyHash()
			match := peerHash == localHash

			c.mu.Lock()
			c.peerGatewayID = sig.GetGatewayId()
			c.peerPolicyHash = peerHash
			c.handshakeOK = match
			c.strictMode = !match
			c.mu.Unlock()

			slog.Info("peer_capability_handshake",
				"peer_id", sig.GetGatewayId(),
				"peer_policy_hash", peerHash,
				"local_policy_hash", localHash,
				"handshake_ok", match,
			)
			c.pushXDS(ctx)

		case *peerv1.GatewaySignal_PolicySync:
			strict := p.PolicySync.GetEnterStrictMode()
			c.mu.Lock()
			c.strictMode = strict
			c.handshakeOK = !strict
			c.mu.Unlock()

			slog.Info("applied_policy_sync_request",
				"target_policy_hash", p.PolicySync.GetTargetPolicyHash(),
				"enter_strict_mode", strict,
			)
			c.pushXDS(ctx)

		case *peerv1.GatewaySignal_Load:
			rps := p.Load.GetSuggestedMaxRps()
			if rps == 0 {
				rps = 1
			}
			shed := p.Load.GetShedNonCriticalTraffic()
			errRatio := p.Load.GetErrorRateRatio()

			c.mu.Lock()
			c.maxRPS = rps
			c.shedNonCritical = shed
			c.errorRateRatio = errRatio
			c.mu.Unlock()

			slog.Info("received_backpressure_advisory",
				"suggested_max_rps", rps,
				"shed_non_critical", shed,
				"error_rate_ratio", errRatio,
			)
			c.pushXDS(ctx)
		}
	}
}
