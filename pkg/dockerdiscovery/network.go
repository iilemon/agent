package dockerdiscovery

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

// Keep the normalized vector comparable for change detection. Empty (no
// observation), [] (none) and "limit" (too many to send) are distinct.
type Ports string

// Only bindings' validated IP literals, port numbers and protocol enums
// are encoded here. Keep the proxy projection in Engine format.
var portKeys = strings.NewReplacer(`"IP":`, `"a":`, `"PublicPort":`, `"u":`, `"PrivatePort":`, `"d":`, `"Type":`, `"y":`)

func (p Ports) MarshalJSON() ([]byte, error) { return []byte(portKeys.Replace(string(p))), nil }

type port struct {
	IP          string `json:",omitempty"`
	PublicPort  uint16 `json:",omitempty"`
	PrivatePort uint16
	Type        string
}

func bindings(raw json.RawMessage) Ports {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if len(raw) > 16<<10 || string(raw) == `"limit"` {
		return `"limit"`
	}
	var ports []port
	if json.Unmarshal(raw, &ports) != nil || ports == nil {
		return ""
	}
	if len(ports) > 64 {
		return `"limit"`
	}
	for i, p := range ports {
		if p.PrivatePort == 0 || (p.Type != "tcp" && p.Type != "udp" && p.Type != "sctp") {
			return ""
		}
		if p.IP != "" {
			addr, err := netip.ParseAddr(p.IP)
			if err != nil || addr.Zone() != "" || p.PublicPort == 0 {
				return ""
			}
			ports[i].IP = addr.String()
		}
	}
	slices.SortFunc(ports, func(a, b port) int {
		if a.PrivatePort != b.PrivatePort {
			return int(a.PrivatePort) - int(b.PrivatePort)
		}
		if a.Type != b.Type {
			return strings.Compare(a.Type, b.Type)
		}
		if a.PublicPort != b.PublicPort {
			return int(a.PublicPort) - int(b.PublicPort)
		}
		return strings.Compare(a.IP, b.IP)
	})
	data, _ := json.Marshal(slices.Compact(ports))
	return Ports(data)
}

func mode(s string) string {
	if len(s) > 255 || !namePattern.MatchString(strings.TrimPrefix(s, "container:")) {
		return ""
	}
	return s
}
