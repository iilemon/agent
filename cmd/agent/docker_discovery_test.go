package main

import (
	"google.golang.org/grpc/metadata"
	"testing"
)

func TestDockerNegotiation(t *testing.T) {
	for _, tc := range []struct {
		socket, version string
		enabled         bool
	}{
		{"", "1", false}, {"tcp://example:2375", "1", false}, {"relative", "1", false},
		{"/tmp/mock", "", false}, {"/tmp/mock", "2", false}, {"/tmp/mock", "1", true},
	} {
		if discoveryAccepted(metadata.Pairs(dockerCapability, tc.version), tc.socket) != tc.enabled {
			t.Fatalf("unexpected decision %+v", tc)
		}
	}
	if md, _ := metadata.FromOutgoingContext(discoveryOffer(t.Context(), "")); len(md.Get(dockerCapability)) != 0 {
		t.Fatal("disabled agent advertised Docker")
	}
}
