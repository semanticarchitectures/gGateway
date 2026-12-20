package xds

import (
	"context"
	"testing"
)

func TestBuildRouteConfigModes(t *testing.T) {
	normal, err := BuildRouteConfig(false, false, 100)
	if err != nil {
		t.Fatalf("normal mode error: %v", err)
	}
	if got := len(normal.VirtualHosts[0].Routes); got != 2 {
		t.Fatalf("expected 2 routes in normal mode (healthz + forward), got %d", got)
	}

	shed, err := BuildRouteConfig(false, true, 2)
	if err != nil {
		t.Fatalf("shed mode error: %v", err)
	}
	if got := len(shed.VirtualHosts[0].Routes); got != 3 {
		t.Fatalf("expected 3 routes in shed mode (healthz + critical + shed), got %d", got)
	}
	if shed.VirtualHosts[0].Routes[2].GetDirectResponse().GetStatus() != 429 {
		t.Fatalf("expected 429 direct response for non-critical shed route")
	}

	strict, err := BuildRouteConfig(true, false, 100)
	if err != nil {
		t.Fatalf("strict mode error: %v", err)
	}
	if strict.VirtualHosts[0].Routes[1].GetDirectResponse().GetStatus() != 503 {
		t.Fatalf("expected 503 direct response for strict mode route")
	}
}

func TestApplyStateProducesConsistentSnapshots(t *testing.T) {
	srv := NewServer("gateway-b-1")
	v1, err := srv.ApplyState(context.Background(), false, false, 100)
	if err != nil || v1 != "v1" {
		t.Fatalf("expected v1 snapshot, got %q err=%v", v1, err)
	}
	v2, err := srv.ApplyState(context.Background(), false, true, 2)
	if err != nil || v2 != "v2" {
		t.Fatalf("expected v2 snapshot, got %q err=%v", v2, err)
	}
}
