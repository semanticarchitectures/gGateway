package xds

import (
	"context"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	localratelimitv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/local_ratelimit/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	routeservice "github.com/envoyproxy/go-control-plane/envoy/service/route/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	RouteConfigName    = "cross_enclave_routes"
	UpstreamCluster    = "gateway_a_mtls"
	LocalRateLimitName = "envoy.filters.http.local_ratelimit"
)

// Server manages dynamic Envoy v3 RDS snapshots for Gateway B.
type Server struct {
	nodeID  string
	cache   cache.SnapshotCache
	version atomic.Uint64
}

func NewServer(nodeID string) *Server {
	return &Server{
		nodeID: nodeID,
		cache:  cache.NewSnapshotCache(false, cache.IDHash{}, nil),
	}
}

// Register attaches both ADS and RDS v3 services to the provided gRPC server.
func (s *Server) Register(ctx context.Context, grpcServer *grpc.Server) {
	cb := &server.CallbackFuncs{
		StreamOpenFunc: func(_ context.Context, id int64, typeURL string) error {
			slog.Info("xds_stream_opened", "stream_id", id, "type_url", typeURL)
			return nil
		},
		StreamClosedFunc: func(id int64, _ *corev3.Node) {
			slog.Info("xds_stream_closed", "stream_id", id)
		},
	}
	xdsSrv := server.NewServer(ctx, s.cache, cb)
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(grpcServer, xdsSrv)
	routeservice.RegisterRouteDiscoveryServiceServer(grpcServer, xdsSrv)
}

func buildLocalRateLimitFilter(maxRPS uint32) (*anypb.Any, error) {
	if maxRPS == 0 {
		maxRPS = 1
	}
	lrl := &localratelimitv3.LocalRateLimit{
		StatPrefix: "gateway_b_route_rate_limiter",
		Status: &typev3.HttpStatus{
			Code: typev3.StatusCode_TooManyRequests,
		},
		TokenBucket: &typev3.TokenBucket{
			MaxTokens:     maxRPS,
			TokensPerFill: wrapperspb.UInt32(maxRPS),
			FillInterval:  durationpb.New(time.Second),
		},
		FilterEnabled: &corev3.RuntimeFractionalPercent{
			RuntimeKey: "local_rate_limit_enabled",
			DefaultValue: &typev3.FractionalPercent{
				Numerator:   100,
				Denominator: typev3.FractionalPercent_HUNDRED,
			},
		},
		FilterEnforced: &corev3.RuntimeFractionalPercent{
			RuntimeKey: "local_rate_limit_enforced",
			DefaultValue: &typev3.FractionalPercent{
				Numerator:   100,
				Denominator: typev3.FractionalPercent_HUNDRED,
			},
		},
		ResponseHeadersToAdd: []*corev3.HeaderValueOption{
			{
				Header: &corev3.HeaderValue{
					Key:   "x-ggateway-rate-limited",
					Value: "local-xds",
				},
			},
			{
				Header: &corev3.HeaderValue{
					Key:   "x-ggateway-max-rps",
					Value: fmt.Sprintf("%d", maxRPS),
				},
			},
		},
	}
	return anypb.New(lrl)
}

func BuildRouteConfig(strictMode bool, shedNonCritical bool, maxRPS uint32) (*routev3.RouteConfiguration, error) {
	healthRoute := &routev3.Route{
		Name: "healthz",
		Match: &routev3.RouteMatch{
			PathSpecifier: &routev3.RouteMatch_Path{Path: "/healthz"},
		},
		Action: &routev3.Route_Route{
			Route: &routev3.RouteAction{
				ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: UpstreamCluster},
			},
		},
	}

	var routes []*routev3.Route
	routes = append(routes, healthRoute)

	switch {
	case strictMode:
		// Policy hash divergence: fail-safe restricted mode locally at Gateway B.
		routes = append(routes, &routev3.Route{
			Name: "strict_mode_block",
			Match: &routev3.RouteMatch{
				PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"},
			},
			Action: &routev3.Route_DirectResponse{
				DirectResponse: &routev3.DirectResponseAction{
					Status: 503,
					Body: &corev3.DataSource{
						Specifier: &corev3.DataSource_InlineString{
							InlineString: `{"error":"strict_mode_active","message":"peer policy bundle hash mismatch; cross-enclave traffic paused locally at Gateway B"}`,
						},
					},
				},
			},
			ResponseHeadersToAdd: []*corev3.HeaderValueOption{
				{Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"}},
				{Header: &corev3.HeaderValue{Key: "x-ggateway-strict-mode", Value: "policy-hash-mismatch"}},
			},
		})

	case shedNonCritical:
		// Collaborative backpressure:
		// 1) Critical priority traffic still crosses, capped at suggested_max_rps via local_ratelimit.
		// 2) All non-critical traffic is shed locally at Gateway B with 429 before crossing the boundary.
		lrlAny, err := buildLocalRateLimitFilter(maxRPS)
		if err != nil {
			return nil, fmt.Errorf("marshal local_ratelimit filter: %w", err)
		}

		routes = append(routes,
			&routev3.Route{
				Name: "critical_priority_rate_limited",
				Match: &routev3.RouteMatch{
					PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"},
					Headers: []*routev3.HeaderMatcher{
						{
							Name: "x-ggateway-priority",
							HeaderMatchSpecifier: &routev3.HeaderMatcher_StringMatch{
								StringMatch: &matcherv3.StringMatcher{
									MatchPattern: &matcherv3.StringMatcher_Exact{Exact: "critical"},
								},
							},
						},
					},
				},
				Action: &routev3.Route_Route{
					Route: &routev3.RouteAction{
						ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: UpstreamCluster},
					},
				},
				TypedPerFilterConfig: map[string]*anypb.Any{
					LocalRateLimitName: lrlAny,
				},
			},
			&routev3.Route{
				Name: "shed_non_critical_locally",
				Match: &routev3.RouteMatch{
					PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"},
				},
				Action: &routev3.Route_DirectResponse{
					DirectResponse: &routev3.DirectResponseAction{
						Status: 429,
						Body: &corev3.DataSource{
							Specifier: &corev3.DataSource_InlineString{
								InlineString: fmt.Sprintf(`{"error":"local_backpressure_shed","message":"non-critical traffic shed locally at Gateway B due to peer BackpressureAdvisory","suggested_max_rps":%d}`, maxRPS),
							},
						},
					},
				},
				ResponseHeadersToAdd: []*corev3.HeaderValueOption{
					{Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"}},
					{Header: &corev3.HeaderValue{Key: "x-ggateway-shed", Value: "local-backpressure"}},
					{Header: &corev3.HeaderValue{Key: "x-ggateway-max-rps", Value: fmt.Sprintf("%d", maxRPS)}},
				},
			},
		)

	default:
		// Normal operating mode: full traffic forwarded with baseline local rate limit.
		lrlAny, err := buildLocalRateLimitFilter(maxRPS)
		if err != nil {
			return nil, fmt.Errorf("marshal local_ratelimit filter: %w", err)
		}
		routes = append(routes, &routev3.Route{
			Name: "normal_cross_enclave_forward",
			Match: &routev3.RouteMatch{
				PathSpecifier: &routev3.RouteMatch_Prefix{Prefix: "/"},
			},
			Action: &routev3.Route_Route{
				Route: &routev3.RouteAction{
					ClusterSpecifier: &routev3.RouteAction_Cluster{Cluster: UpstreamCluster},
				},
			},
			TypedPerFilterConfig: map[string]*anypb.Any{
				LocalRateLimitName: lrlAny,
			},
		})
	}

	return &routev3.RouteConfiguration{
		Name: RouteConfigName,
		VirtualHosts: []*routev3.VirtualHost{
			{
				Name:    "enclave_a_via_gateway_a",
				Domains: []string{"*"},
				Routes:  routes,
			},
		},
	}, nil
}

// ApplyState builds and publishes a new versioned RDS Snapshot to Gateway B.
func (s *Server) ApplyState(ctx context.Context, strictMode bool, shedNonCritical bool, maxRPS uint32) (string, error) {
	rc, err := BuildRouteConfig(strictMode, shedNonCritical, maxRPS)
	if err != nil {
		return "", err
	}
	ver := fmt.Sprintf("v%d", s.version.Add(1))
	snap, err := cache.NewSnapshot(ver, map[resource.Type][]types.Resource{
		resource.RouteType: {rc},
	})
	if err != nil {
		return "", fmt.Errorf("create xds snapshot: %w", err)
	}
	if err := s.cache.SetSnapshot(ctx, s.nodeID, snap); err != nil {
		return "", fmt.Errorf("set xds snapshot: %w", err)
	}
	return ver, nil
}
