package main

import (
	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	"google.golang.org/grpc/metadata"
	"strings"
	"testing"
	"time"
)

func TestDockerKeyAgreement(t *testing.T) {
	md := metadata.Pairs(dockerCapability, "1", dockerDeltaCapability, "2")
	if discoveryAccepted(md, "/socket") {
		t.Fatal("missing keys")
	}
	md.Set("nezha-docker-keys", "1")
	if !discoveryAccepted(md, "/socket") {
		t.Fatal("negotiation")
	}
	md.Append("nezha-docker-keys", "1")
	if discoveryAccepted(md, "/socket") {
		t.Fatal("ambiguous")
	}
	var s dockerSender
	row := dockerdiscovery.Container{ID: strings.Repeat("a", 64), Name: "app", State: "running", Image: "app:1", Ports: `[{"IP":"127.0.0.1","PublicPort":8080,"PrivatePort":80,"Type":"tcp"}]`}
	sample := func() string { return s.sample([]dockerdiscovery.Container{row}, time.Now(), false).Data }
	full := sample()
	if !strings.Contains(full, `"f":[{"o":false,"p":[{"a":"127.0.0.1","u":8080,"d":80,"y":"tcp"}]`) {
		t.Fatal(full)
	}
	row.State = "exited"
	if patch := sample(); !strings.Contains(patch, `"j":`) || !strings.Contains(patch, `"s":"exited"`) {
		t.Fatal(patch)
	}
}
