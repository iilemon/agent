package main

import (
	"encoding/json"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"google.golang.org/grpc/metadata"
	"strings"
	"testing"
	"time"
)

func TestDockerCompact(t *testing.T) {
	if compactAccepted(nil) || !compactAccepted(metadata.Pairs("nezha-docker-compact", "1")) {
		t.Fatal("negotiation")
	}
	a := dockerdiscovery.Container{ID: "a", Name: "a", Image: "repo:2", State: "running"}
	b := a
	b.ID = "b"
	b.Name = "b"
	rows := []dockerdiscovery.Container{a, b}
	for _, compact := range []bool{false, true} {
		s := dockerSender{compact: compact}
		now := time.Now()
		data := s.sample(rows, now, false).Data
		if strings.Contains(data, "^0") != compact || rows[1] != b {
			t.Fatal(data)
		}
		updated := b
		updated.Health = "healthy"
		data = s.sample([]dockerdiscovery.Container{a, updated}, now, false).Data
		if !json.Valid([]byte(data)) || strings.Contains(data, "repo:2") == compact {
			t.Fatal(data)
		}
		updated.Started = 1710000000
		if !strings.Contains(s.sample([]dockerdiscovery.Container{a, updated}, now, false).Data, "1710000000") {
			t.Fatal("lost start")
		}
	}
}
