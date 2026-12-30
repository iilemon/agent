package main

import (
	"encoding/json"
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"google.golang.org/grpc/metadata"
	"strings"
	"testing"
	"time"
)

func TestDockerKeyAgreement(t *testing.T) {
	md := metadata.Pairs(dockerDeltaCapability, "2", "nezha-docker-compact", "1")
	o := dockerOffer{header: md}
	if o.shortKeys() {
		t.Fatal("compact is not key negotiation")
	}
	md.Set("nezha-docker-keys", "1")
	if !o.shortKeys() {
		t.Fatal("missing handshake")
	}
	md.Append("nezha-docker-keys", "1")
	if o.shortKeys() {
		t.Fatal("ambiguous")
	}
	raw, _ := json.Marshal(map[string]string{"name": "\\\"name\":id", "image": "name"})
	var value map[string]string
	if json.Unmarshal(dockerKeys(raw), &value) != nil || value["n"] != "\\\"name\":id" || value["g"] != "name" {
		t.Fatal(value)
	}
	r := dockerdiscovery.Container{ID: strings.Repeat("a", 64), Name: "app", State: "running", Image: "app:1", Ports: `[{"IP":"127.0.0.1","PublicPort":8080,"PrivatePort":80,"Type":"tcp"}]`}
	for _, short := range []bool{false, true} {
		s := dockerSender{compact: true, shortKeys: short}
		now := time.Now()
		sample := func(rows []dockerdiscovery.Container) *string {
			p := s.sample(rows, now, false)
			if p == nil {
				return nil
			}
			return &p.Data
		}
		full := *sample([]dockerdiscovery.Container{r})
		if strings.Contains(full, "PublicPort") == short || strings.Contains(full, `"f":`) != short || sample([]dockerdiscovery.Container{r}) != nil {
			t.Fatal(full)
		}
		changed := r
		changed.State = "exited"
		patch := *sample([]dockerdiscovery.Container{changed})
		if strings.Contains(patch, `"j":`) != short || !strings.Contains(patch, `"s":"exited"`) {
			t.Fatal(patch)
		}
	}
}
