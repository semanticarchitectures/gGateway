package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	peerv1 "github.com/semanticarchitectures/gGateway/control-plane/coordinator-go/gen/peer/v1"
	"github.com/semanticarchitectures/gGateway/control-plane/coordinator-go/internal/peer"
	"github.com/semanticarchitectures/gGateway/control-plane/coordinator-go/internal/policy"
	"github.com/semanticarchitectures/gGateway/control-plane/coordinator-go/internal/xds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envUint32(key string, fallback uint32) uint32 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			return uint32(n)
		}
	}
	return fallback
}

func envDurationMS(key string, fallbackMS int) time.Duration {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Millisecond
		}
	}
	return time.Duration(fallbackMS) * time.Millisecond
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mode := envOr("COORDINATOR_MODE", "server")
	gatewayID := envOr("GATEWAY_ID", "gateway-a")
	policyPath := envOr("POLICY_PATH", "/etc/ggateway/policy_v1.json")
	certPath := envOr("TLS_CERT_PATH", "/etc/ggateway/certs/coordinator-a.crt")
	keyPath := envOr("TLS_KEY_PATH", "/etc/ggateway/certs/coordinator-a.key")
	caPath := envOr("TLS_CA_PATH", "/etc/ggateway/certs/ca.crt")
	statusAddr := envOr("STATUS_LISTEN_ADDR", "0.0.0.0:8090")

	policyHash, err := policy.ComputeCanonicalHashFromFile(policyPath)
	if err != nil {
		slog.Error("failed_to_hash_policy_bundle", "path", policyPath, "error", err)
		os.Exit(1)
	}
	slog.Info("coordinator_booting",
		"mode", mode,
		"gateway_id", gatewayID,
		"policy_hash", policyHash,
	)

	switch mode {
	case "server":
		listenAddr := envOr("PEER_LISTEN_ADDR", "0.0.0.0:9443")
		expectedClientSAN := envOr("EXPECTED_PEER_SAN", "coordinator-b")
		tlsCfg, err := peer.NewServerTLSConfig(certPath, keyPath, caPath, expectedClientSAN)
		if err != nil {
			slog.Error("server_tls_init_failed", "error", err)
			os.Exit(1)
		}

		coord := peer.NewCoordinatorServer(peer.ServerConfig{
			GatewayID:        gatewayID,
			PolicyHash:       policyHash,
			ProducerProbeURL: envOr("PRODUCER_PROBE_URL", "http://producer:9000/admin/probe"),
			ProbeInterval:    envDurationMS("PROBE_INTERVAL_MS", 500),
			LatencyThreshold: envDurationMS("LATENCY_THRESHOLD_MS", 200),
			NormalMaxRPS:     envUint32("NORMAL_MAX_RPS", 100),
			BackpressureRPS:  envUint32("BACKPRESSURE_MAX_RPS", 2),
		})
		go coord.StartProducerMonitor(ctx)

		mux := http.NewServeMux()
		mux.HandleFunc("/status", coord.ServeStatusHTTP)
		go func() {
			slog.Info("status_http_listening", "addr", statusAddr)
			if err := http.ListenAndServe(statusAddr, mux); err != nil {
				slog.Error("status_http_failed", "error", err)
			}
		}()

		lis, err := net.Listen("tcp", listenAddr)
		if err != nil {
			slog.Error("peer_listen_failed", "addr", listenAddr, "error", err)
			os.Exit(1)
		}
		grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))
		peerv1.RegisterPeerCoordinatorServer(grpcServer, coord)

		go func() {
			<-ctx.Done()
			grpcServer.GracefulStop()
		}()

		slog.Info("peer_coordinator_server_listening", "addr", listenAddr, "expected_peer_san", expectedClientSAN)
		if err := grpcServer.Serve(lis); err != nil {
			slog.Error("peer_grpc_serve_failed", "error", err)
			os.Exit(1)
		}

	case "client":
		peerAddr := envOr("PEER_ADDR", "coordinator-a:9443")
		peerServerName := envOr("PEER_SERVER_NAME", "coordinator-a")
		xdsAddr := envOr("XDS_LISTEN_ADDR", "0.0.0.0:18000")
		envoyNodeID := envOr("ENVOY_NODE_ID", "gateway-b-1")

		tlsCfg, err := peer.NewClientTLSConfig(certPath, keyPath, caPath, peerServerName)
		if err != nil {
			slog.Error("client_tls_init_failed", "error", err)
			os.Exit(1)
		}

		xdsSrv := xds.NewServer(envoyNodeID)
		xdsLis, err := net.Listen("tcp", xdsAddr)
		if err != nil {
			slog.Error("xds_listen_failed", "addr", xdsAddr, "error", err)
			os.Exit(1)
		}
		xdsGRPC := grpc.NewServer()
		xdsSrv.Register(ctx, xdsGRPC)

		go func() {
			slog.Info("xds_server_listening", "addr", xdsAddr, "envoy_node_id", envoyNodeID)
			if err := xdsGRPC.Serve(xdsLis); err != nil {
				slog.Error("xds_grpc_serve_failed", "error", err)
			}
		}()

		client := peer.NewCoordinatorClient(peer.ClientConfig{
			GatewayID:      gatewayID,
			BasePolicyHash: policyHash,
			PeerAddr:       peerAddr,
			TLSConfig:      tlsCfg,
			DefaultMaxRPS:  envUint32("NORMAL_MAX_RPS", 100),
			Sink:           xdsSrv,
		})

		mux := http.NewServeMux()
		mux.HandleFunc("/status", client.ServeStatusHTTP)
		mux.HandleFunc("/admin/policy-override", client.ServePolicyOverrideHTTP)
		go func() {
			slog.Info("status_http_listening", "addr", statusAddr)
			if err := http.ListenAndServe(statusAddr, mux); err != nil {
				slog.Error("status_http_failed", "error", err)
			}
		}()

		go func() {
			<-ctx.Done()
			xdsGRPC.GracefulStop()
		}()

		client.Run(ctx)

	default:
		slog.Error("unknown_coordinator_mode", "mode", mode)
		os.Exit(2)
	}
}
