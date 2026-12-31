package dockerdiscovery

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// No merge keys, aliases or anchored ancestors on the edited path: changing
// a single scalar must not change a second service via YAML indirection.
func projectMap(n *yaml.Node) map[string]*yaml.Node {
	if n == nil || n.ShortTag() != "!!map" || n.Kind != yaml.MappingNode || n.Anchor != "" {
		return nil
	}
	m := make(map[string]*yaml.Node)
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || m[k.Value] != nil {
			return nil
		}
		m[k.Value] = n.Content[i+1]
	}
	return m
}

func projectDocument(data []byte) map[string]*yaml.Node {
	var doc, extra yaml.Node
	d := yaml.NewDecoder(bytes.NewReader(data))
	if d.Decode(&doc) != nil || len(doc.Content) != 1 || d.Decode(&extra) != io.EOF {
		return nil
	}
	return projectMap(doc.Content[0])
}

// Use the YAML coordinates only for an exact source match. No remarshal:
// comments, interpolations, scalar types and other services stay byte-identical.
func (f *projectFile) patch(target, old *yaml.Node, field, value, service string) bool {
	pos := old
	if pos == nil {
		if field != "restart" || target.Style&yaml.FlowStyle != 0 {
			return false
		}
		pos = target.Content[0]
	}
	lines := bytes.SplitAfter(f.before, []byte("\n"))
	if pos.Line < 1 || pos.Line > len(lines) || pos.Column < 1 {
		return false
	}
	line := lines[pos.Line-1]
	i := 0
	for col := 1; col < pos.Column && i < len(line); col++ {
		_, width := utf8.DecodeRune(line[i:])
		i += width
	}
	from, to := "", strconv.Quote(value)
	if old == nil {
		if len(bytes.Trim(line[:i], " ")) != 0 {
			return false
		}
		nl := "\n"
		if bytes.HasSuffix(line, []byte("\r\n")) {
			nl = "\r\n"
		}
		to = field + ": " + to + nl + string(line[:i])
	} else {
		from = old.Value
		switch old.Style {
		case yaml.SingleQuotedStyle:
			from = "'" + from + "'"
		case yaml.DoubleQuotedStyle:
			from = strconv.Quote(from)
		case 0:
		default:
			return false
		}
		if from == "" || !bytes.HasPrefix(line[i:], []byte(from)) {
			return false
		}
	}
	lines[pos.Line-1] = []byte(string(line[:i]) + to + string(line[i+len(from):]))
	next := bytes.Join(lines, nil)
	if len(next) > 65536 {
		return false
	}
	check := projectMap(projectMap(projectDocument(next)["services"])[service])[field]
	if field == "ports" && check != nil && len(check.Content) == 1 {
		check = check.Content[0]
	}
	if check == nil || check.Kind != yaml.ScalarNode || check.Value != value || check.ShortTag() != "!!str" {
		return false
	}
	f.after = next
	return true
}

func projectArgs(n *yaml.Node, defaults, actual []string) bool {
	if n == nil {
		return slices.Equal(defaults, actual)
	}
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str" && !strings.ContainsAny(n.Value, "'\"\\") {
		return slices.Equal(strings.Fields(n.Value), actual)
	}
	var args []string
	return n.Kind == yaml.SequenceNode && n.Decode(&args) == nil && slices.Equal(args, actual)
}

func projectMemory(s string) int64 {
	if s == "" {
		return 0
	}
	s = strings.TrimSuffix(strings.ToLower(s), "b")
	if s == "" {
		return -1
	}
	scale := int64(1)
	if i := strings.Index("kmg", s[len(s)-1:]); i >= 0 {
		scale <<= 10 * (i + 1)
		s = s[:len(s)-1]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 || n > (1<<40)/scale {
		return -1
	}
	return n * scale
}

// Short syntax for project-scoped named volumes only. A bind or anonymous
// volume cannot be inferred from a matching destination alone.
func (x *change) projectVolumes(project string, definitions *yaml.Node, specs []string) bool {
	// Compose also encodes named volumes as Binds. Require an exact
	// named-volume match in both requested and resolved mounts.
	binds := x.info.HostConfig.Binds
	if len(specs) != len(x.info.Mounts) || len(x.info.HostConfig.Mounts) != 0 || len(binds) != len(specs) {
		return false
	}
	vols := projectMap(definitions)
	expected := make(map[string]string)
	for _, spec := range specs {
		src, dst, ok := strings.Cut(spec, ":")
		def := vols[src]
		if !ok || !namePattern.MatchString(src) || def == nil || !(def.Kind == yaml.ScalarNode && def.ShortTag() == "!!null" || def.Kind == yaml.MappingNode && len(def.Content) == 0) {
			return false
		}
		expected[strings.TrimSuffix(dst, ":rw")] = project + "_" + src
	}
	for _, raw := range x.info.Mounts {
		var m struct {
			Type, Name, Destination string
			RW                      bool
		}
		if json.Unmarshal(raw, &m) != nil || m.Type != "volume" || m.Name == "" {
			return false
		}
		key, mode := m.Destination, ":rw"
		if !m.RW {
			key, mode = key+":ro", ":ro"
		}
		if expected[key] != m.Name || !slices.Contains(binds, m.Name+":"+m.Destination+mode) {
			return false
		}
		delete(expected, key)
	}
	return true
}

func (x *change) editProject(file *projectFile, service string, refs, cmd, entrypoint []string) bool {
	x.reason = "compose_yaml"
	root := projectDocument(file.before)
	services := projectMap(root["services"])
	target := services[service]
	fields := projectMap(target)
	if fields == nil || len(services) > 64 {
		return false
	}
	for k := range root {
		switch k {
		case "name", "version", "services", "volumes", "networks", "configs", "secrets":
		default:
			if !strings.HasPrefix(k, "x-") {
				return false
			}
		}
	}
	// A neighbouring service could inherit the changed value via extends.
	for _, other := range services {
		if m := projectMap(other); m == nil || m["extends"] != nil {
			return false
		}
	}
	for k, n := range fields {
		switch k {
		case "environment", "labels", "depends_on", "healthcheck", "logging", "profiles":
			// Opaque, never evaluated or used to construct an engine request.
			continue
		case "image", "container_name", "command", "entrypoint", "network_mode", "read_only", "restart", "cpus", "mem_limit", "ports", "volumes":
		default:
			if strings.HasPrefix(k, "x-") {
				continue
			}
			return false
		}
		if n.Kind != yaml.ScalarNode && n.Kind != yaml.SequenceNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
			return false
		}
		if strings.Contains(n.Value, "$") {
			x.reason = "compose_variable"
			return false
		}
		for _, v := range n.Content {
			if v.Kind != yaml.ScalarNode || v.Anchor != "" || v.Style&yaml.TaggedStyle != 0 {
				return false
			}
			if strings.Contains(v.Value, "$") {
				x.reason = "compose_variable"
				return false
			}
		}
	}
	var s struct {
		Image, Restart, CPUs string
		Container            string `yaml:"container_name"`
		Network              string `yaml:"network_mode"`
		ReadOnly             bool   `yaml:"read_only"`
		Memory               string `yaml:"mem_limit"`
		Ports, Volumes       []string
	}
	if target.Decode(&s) != nil {
		return false
	}
	project := x.info.Config.Labels["com.docker.compose.project"]
	if s.Container == "" {
		s.Container = project + "-" + service + "-1"
	}
	if s.Network == "" {
		if root["networks"] != nil {
			return false
		}
		s.Network = project + "_default"
	} else if s.Network != "none" && s.Network != "bridge" {
		return false
	}
	if s.Restart == "" {
		s.Restart = "no"
	}
	var cpu int64
	if s.CPUs != "" {
		n, err := strconv.ParseFloat(s.CPUs, 64)
		if err != nil || !(n > 0 && n <= 64) {
			return false
		}
		cpu = int64(n * 1e9)
	}
	x.reason = "compose_mismatch"
	h, cfg := x.info.HostConfig, x.info.Config
	if s.Container != x.Name || !imagePattern.MatchString(s.Image) || s.Image != x.info.Image && !slices.Contains(refs, s.Image) ||
		!projectArgs(fields["command"], cmd, cfg.Cmd) || !projectArgs(fields["entrypoint"], entrypoint, cfg.Entrypoint) ||
		s.ReadOnly != h.ReadonlyRootfs || s.Network != h.NetworkMode || !x.projectVolumes(project, root["volumes"], s.Volumes) ||
		s.Restart != h.RestartPolicy.Name || h.RestartPolicy.MaximumRetryCount != 0 || cpu != h.NanoCpus || projectMemory(s.Memory) != h.Memory ||
		len(s.Ports) != len(h.PortBindings) {
		return false
	}
	seen := make(map[string]bool)
	for _, p := range s.Ports {
		address, key, ok := strings.Cut(strings.TrimPrefix(p, "127.0.0.1:"), ":")
		if !ok || !strings.HasPrefix(p, "127.0.0.1:") {
			return false
		}
		if !strings.Contains(key, "/") {
			key += "/tcp"
		}
		b := h.PortBindings[key]
		if seen[key] || len(b) != 1 || b[0].HostIp != "127.0.0.1" || b[0].HostPort != address {
			return false
		}
		seen[key] = true
	}
	x.reason = "compose_yaml"
	field := map[string]string{"cpu": "cpus", "memory": "mem_limit", "policy": "restart", "port": "ports"}[x.Action]
	old, value := fields[field], x.after
	switch x.Action {
	case "start", "stop", "restart", "delete":
		x.reason = ""
		return true
	case "port":
		if len(s.Ports) != 1 || old == nil || len(old.Content) != 1 {
			return false
		}
		old = old.Content[0]
		value = "127.0.0.1:" + x.after + ":" + x.key
	case "policy":
	case "memory":
		value += "m"
	case "cpu":
		n, _ := strconv.Atoi(value)
		value = strconv.FormatFloat(float64(n)/1000, 'f', -1, 64)
	default:
		return false
	}
	if !file.patch(target, old, field, value, service) {
		return false
	}
	x.reason = ""
	return true
}
