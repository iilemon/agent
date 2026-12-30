package dockerdiscovery

import (
	"bytes"
	"encoding/json"
	"gopkg.in/yaml.v3"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// Project names are not paths. Labels alone never designate a writable file.
var projectName = regexp.MustCompile("^[a-z0-9][a-z0-9_-]*$")

type projectSpec struct {
	Services map[string]*serviceSpec `yaml:"services"`
}
type serviceSpec struct {
	Image    string   `yaml:"image"`
	Command  []string `yaml:"command,omitempty"`
	Network  string   `yaml:"network_mode"`
	ReadOnly bool     `yaml:"read_only,omitempty"`
	Policy   string   `yaml:"restart,omitempty"`
	CPUs     string   `yaml:"cpus,omitempty"`
	Memory   string   `yaml:"mem_limit,omitempty"`
	Ports    []string `yaml:"ports,omitempty"`
}

func trusted(path string, dir bool) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.IsDir() != dir || fi.Mode()&0022 != 0 || !dir && (!fi.Mode().IsRegular() || fi.Size() > 65536) {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && (dir || st.Nlink == 1 && fi.Mode().Perm() == 0600)
}

// Derive the candidate roots locally. An explicit root replaces the list,
// never the ownership, identity, schema or live engine checks.
func projectRoot(root string) bool {
	if !filepath.IsAbs(root) || root == "/" || filepath.Clean(root) != root {
		return false
	}
	if explicit, set := os.LookupEnv("NDM_COMPOSE_ROOT"); set {
		return explicit == root
	}
	home, _ := os.UserHomeDir()
	return root == "/srv/compose" || root == "/opt/compose" ||
		filepath.IsAbs(home) && home != "/" && (root == filepath.Join(home, "projects") || root == filepath.Join(home, "compose"))
}

func safePath(path string) bool {
	dir := filepath.Dir(path)
	root := filepath.Dir(dir)
	if filepath.Base(path) != "compose.yaml" || !projectName.MatchString(filepath.Base(dir)) || filepath.Clean(path) != path || !projectRoot(root) {
		return false
	}
	// Reject symlinks and replaceable parents, including above the chosen
	// root. A root-owned sticky temporary ancestor protects private children.
	for parent := filepath.Dir(root); parent != "/"; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() {
			return false
		}
		uid := int(info.Sys().(*syscall.Stat_t).Uid)
		if uid != 0 && uid != os.Geteuid() || info.Mode()&0022 != 0 && (uid != 0 || info.Mode()&os.ModeSticky == 0) {
			return false
		}
	}
	return trusted(root, true) && trusted(dir, true) && trusted(path, false)
}
func (x *change) project(e engine) bool {
	labels := x.info.Config.Labels
	const p = "com.docker.compose."
	name, service := labels[p+"project"], labels[p+"service"]
	if !projectName.MatchString(name) || !projectName.MatchString(service) || labels[p+"container-number"] != "1" || labels[p+"oneoff"] != "False" && labels[p+"oneoff"] != "false" || !validID(labels[p+"config-hash"]) {
		return false
	}
	dir := labels[p+"project.working_dir"]
	path := filepath.Join(dir, "compose.yaml")
	if dir != filepath.Dir(path) || filepath.Base(dir) != name || labels[p+"project.config_files"] != path || x.Name != name+"-"+service+"-1" {
		return false
	}
	file := openProject(path)
	if file == nil {
		return false
	}
	data := file.before
	if bytes.ContainsAny(data, "$&*!#|>") || bytes.Contains(data, []byte("---")) || bytes.Contains(data, []byte("...")) {
		return false
	}
	var cfg projectSpec
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if dec.Decode(&cfg) != nil || len(cfg.Services) > 64 {
		return false
	}
	v := cfg.Services[service]
	h := x.info.HostConfig
	if v == nil || v.Image == "" || !imagePattern.MatchString(v.Image) || !reflect.DeepEqual(v.Command, x.info.Config.Cmd) || v.ReadOnly != h.ReadonlyRootfs || v.Network != h.NetworkMode || v.Network != "none" && v.Network != "bridge" || len(h.Mounts)+len(x.info.Mounts) > 0 {
		return false
	}
	// Look up a local immutable image ID only. No pull, build or CLI invocation.
	var image struct {
		ID                    string
		RepoTags, RepoDigests []string
	}
	if !strings.HasPrefix(x.info.Image, "sha256:") || !validID(strings.TrimPrefix(x.info.Image, "sha256:")) || !e.call("GET", "/images/"+x.info.Image+"/json", nil, &image) || image.ID != x.info.Image {
		return false
	}
	same := v.Image == x.info.Image
	for _, ref := range append(image.RepoTags, image.RepoDigests...) {
		same = same || v.Image == ref
	}
	if !same {
		return false
	}
	var rows []struct {
		ID, ImageID string
		Names       []string
		Labels      map[string]string
	}
	if !e.call("GET", "/containers/json?all=1", nil, &rows) || rows == nil {
		return false
	}
	seen := false
	for _, r := range rows {
		if r.Labels[p+"project"] == name && r.Labels[p+"service"] == service {
			if seen || r.ID != x.ID || r.ImageID != x.info.Image || len(r.Names) != 1 || r.Names[0] != "/"+x.Name ||
				r.Labels[p+"project.working_dir"] != dir || r.Labels[p+"project.config_files"] != path || r.Labels[p+"config-hash"] != labels[p+"config-hash"] {
				return false
			}
			seen = true
		}
	}
	if !seen {
		return false
	}
	restart := v.Policy
	if restart == "" {
		restart = "no"
	}
	if restart != h.RestartPolicy.Name || h.RestartPolicy.MaximumRetryCount != 0 {
		return false
	}
	cpu, memory := int64(0), int64(0)
	if v.CPUs != "" {
		num, err := strconv.ParseFloat(v.CPUs, 64)
		if err != nil || num <= 0 || num > 64 {
			return false
		}
		cpu = int64(num * 1e9)
	}
	if v.Memory != "" {
		num, err := strconv.ParseInt(strings.TrimSuffix(v.Memory, "m"), 10, 64)
		if err != nil || num < 1 || num > 1048576 || !strings.HasSuffix(v.Memory, "m") {
			return false
		}
		memory = num * 1048576
	}
	if cpu != h.NanoCpus || memory != h.Memory || len(v.Ports) != len(h.PortBindings) || len(v.Ports) > 1 {
		return false
	}
	for k, b := range h.PortBindings {
		if len(b) != 1 || b[0].HostIp != "127.0.0.1" || v.Ports[0] != "127.0.0.1:"+b[0].HostPort+":"+k {
			return false
		}
	}
	switch x.Action {
	case "port":
		v.Ports[0] = "127.0.0.1:" + x.after + ":" + x.key
	case "policy":
		v.Policy = x.after
	case "memory":
		v.Memory = x.after + "m"
	case "cpu":
		n, _ := strconv.Atoi(x.after)
		v.CPUs = strconv.FormatFloat(float64(n)/1000, 'f', -1, 64)
	default:
		return false
	}
	next, err := yaml.Marshal(cfg)
	if err != nil || len(next) > 65536 {
		return false
	}
	var check projectSpec
	if yaml.Unmarshal(next, &check) != nil || !reflect.DeepEqual(cfg, check) {
		return false
	}
	// Compare the YAML semantics of every untouched service, including types.
	var before, after map[string]any
	if yaml.Unmarshal(data, &before) != nil || yaml.Unmarshal(next, &after) != nil {
		return false
	}
	for _, o := range []map[string]any{before, after} {
		services, ok := o["services"].(map[string]any)
		if !ok {
			return false
		}
		target, ok := services[service].(map[string]any)
		if !ok {
			return false
		}
		delete(target, map[string]string{"cpu": "cpus", "memory": "mem_limit", "policy": "restart", "port": "ports"}[x.Action])
	}
	b1, err1 := json.Marshal(before)
	b2, err2 := json.Marshal(after)
	if err1 != nil || err2 != nil || !bytes.Equal(b1, b2) {
		return false
	}
	file.after = next
	x.file = file
	return true
}

// flock coordinates cooperating writers only. Recheck file identity and
// contents across the preview, confirmation, replacement and recovery.
func openProject(path string) *projectFile {
	if !safePath(path) {
		return nil
	}
	f := &projectFile{path: path}
	f.directory, _ = os.Lstat(filepath.Dir(path))
	f.source, _ = os.Lstat(path)
	if f.directory == nil || f.source == nil {
		return nil
	}
	f.before = f.read()
	if f.before == nil {
		return nil
	}
	return f
}

func (f *projectFile) read() []byte {
	if !safePath(f.path) {
		return nil
	}
	dir, err := os.Lstat(filepath.Dir(f.path))
	if err != nil || !os.SameFile(dir, f.directory) {
		return nil
	}
	in, err := os.OpenFile(f.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !os.SameFile(info, f.source) || !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(in, 65537))
	if err != nil || len(data) > 65536 || int64(len(data)) != info.Size() {
		return nil
	}
	current, err := os.Lstat(f.path)
	if err != nil || !os.SameFile(info, current) || !current.ModTime().Equal(info.ModTime()) || !safePath(f.path) {
		return nil
	}
	return data
}

func (f *projectFile) matches(expected []byte) bool {
	data := f.read()
	return data != nil && bytes.Equal(data, expected)
}

func (f *projectFile) release() {
	if f.lock != nil {
		f.lock.Close()
		f.lock = nil
	}
}

func (f *projectFile) swap(undo bool) bool {
	old, next := f.before, f.after
	if undo {
		if f.lock == nil {
			return false
		}
		old, next = next, old
	} else {
		if f.lock != nil || !f.matches(old) {
			return false
		}
		dir, err := os.OpenFile(filepath.Dir(f.path), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return false
		}
		fi, err := dir.Stat()
		if err != nil || !os.SameFile(fi, f.directory) || syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			dir.Close()
			return false
		}
		f.lock = dir
	}
	if !f.matches(old) || len(next) > 65536 {
		return false
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), ".ndm-*")
	if err != nil {
		return false
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(next)
	synced := tmp.Sync()
	info, statErr := tmp.Stat()
	if tmp.Close() != nil || err != nil || synced != nil || statErr != nil || !f.matches(old) {
		return false
	}
	if os.Rename(tmp.Name(), f.path) != nil {
		return false
	}
	f.source = info
	return true
}
