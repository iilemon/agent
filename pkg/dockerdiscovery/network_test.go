package dockerdiscovery

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDockerNetwork(t *testing.T) {
	a := `{"PrivatePort":80,"PublicPort":8080,"IP":"::1","Type":"tcp","Ignored":"PRIVATE"}`
	b := `{"PrivatePort":80,"PublicPort":8080,"IP":"127.0.0.1","Type":"tcp"}`
	c := `{"PrivatePort":53,"Type":"udp"}`
	parse := func(s string) Ports { return bindings([]byte(s)) }
	ports := parse("[" + a + "," + b + "," + c + "]")
	if ports == "" || strings.Contains(string(ports), "PRIVATE") || ports != parse("["+c+","+b+","+a+","+a+"]") {
		t.Fatal(ports)
	}
	for _, s := range []string{"null", "{}", `[{"PrivatePort":0}]`, strings.Replace("["+a+"]", "::1", "private", 1), strings.Replace("["+a+"]", "8080", "99999", 1)} {
		if parse(s) != "" {
			t.Fatal(s)
		}
	}
	if parse("[]") != "[]" || parse("["+strings.Repeat(a+",", 64)+b+"]") != `"limit"` {
		t.Fatal("missing/limit")
	}
	for _, s := range []string{"bridge", "host", "none", "default", "lab_net", "container:worker"} {
		if mode(s) != s {
			t.Fatal(s)
		}
	}
	if mode("container:") != "" || mode("/private") != "" {
		t.Fatal("invalid network")
	}
	var v summary
	v.Ports = json.RawMessage(ports)
	v.HostConfig.NetworkMode = "container:worker"
	v.ID = strings.Repeat("a", 64)
	v.Names[0] = "/demo"
	v.State = "running"
	v.Image = "app"
	data, _ := json.Marshal([]summary{v})
	list, err := decode(strings.NewReader(string(data)))
	if err != nil || list[0].Ports != ports || list[0].Mode != "container:worker" {
		t.Fatalf("proxy round trip: %v", err)
	}
}
