package main

import (
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"strings"
	"testing"
	"time"
)

func TestDockerNetworkPatch(t *testing.T) {
	s := dockerSender{compact: true}
	r := dockerdiscovery.Container{ID: "a", Name: "one", Image: "web", Mode: "host", Ports: "[]"}
	sample := func() string { return s.sample([]dockerdiscovery.Container{r}, time.Now(), false).Data }
	if !strings.Contains(sample(), "host") {
		t.Fatal("missing mode")
	}
	r.Mode = "bridge"
	if !strings.Contains(sample(), "upsert") {
		t.Fatal("lost mode")
	}
	r.Ports = `[{"PrivatePort":80,"Type":"tcp"}]`
	if !strings.Contains(sample(), "PrivatePort") {
		t.Fatal("lost ports")
	}
	r.Name = "renamed"
	if strings.Contains(sample(), "PrivatePort") {
		t.Fatal("redundant ports")
	}
	legacy := []dockerdiscovery.Container{r}
	stripNetwork(legacy)
	if legacy[0].Mode != "" || legacy[0].Ports != "" {
		t.Fatal("legacy exposure")
	}
	rows := make([]dockerdiscovery.Container, 512)
	for i := range rows {
		rows[i].Ports = dockerdiscovery.Ports("[" + strings.Repeat(`{"PrivatePort":80,"Type":"tcp"},`, 63) + `{"PrivatePort":81,"Type":"tcp"}]`)
	}
	frame := s.sample(rows, time.Now(), true)
	if !frame.Successful || len(frame.Data) > 512<<10 || !strings.Contains(frame.Data, `"limit"`) {
		t.Fatal("report limit")
	}
}
