package dockerdiscovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"sigs.k8s.io/yaml"
)

const compose = "com.docker.compose."

type projectOperation struct {
	socket, revision, resolved        string
	beforeYAML                        []byte
	conflict                          bool
	file                              *projectFile
	files                             []*projectFile
	names                             []string
	originalReplicas                  []replica
	replicas                          int
	docker, dir, name, service, paths string
}

// Keep the original project directory and file precedence. Only the selected
// source comes from stdin during validation; deployment always uses disk.
func (p *projectOperation) arguments(input []byte) []string {
	args := []string{"--host", "unix://" + p.socket, "compose", "--project-directory", p.dir, "-p", p.name}
	for _, f := range p.files {
		path := f.path
		if input != nil && f == p.file {
			path = "-"
		}
		args = append(args, "-f", path)
	}
	return args
}

func (p *projectOperation) run(ctx context.Context, input []byte, args ...string) ([]byte, bool) {
	fixed := p.arguments(input)
	cmd := exec.CommandContext(ctx, p.docker, append(fixed, args...)...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/nonexistent", "DOCKER_CONFIG=/nonexistent", "COMPOSE_REMOVE_ORPHANS=0", "COMPOSE_MENU=0", "COMPOSE_PROFILES=", "COMPOSE_BAKE=false", "COMPOSE_EXPERIMENTAL_GIT_REMOTE=false", "COMPOSE_EXPERIMENTAL_OCI_REMOTE=false"}
	cmd.Dir = p.dir
	cmd.Stdin = bytes.NewReader(input)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	if input == nil {
		return nil, cmd.Run() == nil
	}
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(out, maxBody+1))
	out.Close()
	return data, cmd.Wait() == nil && err == nil && len(data) <= maxBody
}

func (p *projectOperation) hash(ctx context.Context, data []byte) string {
	out, ok := p.run(ctx, data, "config", "--hash", p.service)
	service, hash, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if !ok || service != p.service || !validID(hash) {
		return ""
	}
	return hash
}

// Without Compose only a literal service in one file can be verified.
// Never interpolate or use this fallback for writes.
func (x *change) literalService() bool {
	l := x.info.Config.Labels
	var doc map[string]any
	if l[compose+"image"] != x.info.Image || !strings.HasPrefix(x.info.Image, "sha256:") ||
		!validID(x.info.Image[7:]) || yaml.UnmarshalStrict(x.file.before, &doc) != nil {
		return false
	}
	services, _ := doc["services"].(map[string]any)
	target, _ := services[x.service].(map[string]any)
	name, _ := target["container_name"].(string)
	if name == "" {
		name = x.name + "-" + x.service + "-" + l[compose+"container-number"]
	}
	return name == x.Name && x.info.Config.Image != "" && target["image"] == x.info.Config.Image
}

type replica struct{ id, state string }

// Use the real service members, including stopped replicas. Exclude one-offs.
// Ambiguous projects or duplicate replica numbers may indicate an in-flight
// replacement. Do not edit while the service membership is changing.
func (p *projectOperation) members(e engine, hash string) []replica {
	var rows []struct {
		ID, State string
		Labels    map[string]string
	}
	if !e.call("GET", "/containers/json?all=1", nil, &rows) {
		return nil
	}
	seen := map[string]bool{}
	var ids []replica
	for _, r := range rows {
		l := r.Labels
		if l[compose+"project"] != p.name || strings.EqualFold(l[compose+"oneoff"], "true") {
			continue
		}
		if l[compose+"project.config_files"] != p.paths || l[compose+"project.working_dir"] != p.dir {
			return nil
		}
		if l[compose+"service"] != p.service {
			continue
		}
		n := l[compose+"container-number"]
		number, err := strconv.Atoi(n)
		if err != nil || number < 1 || seen[n] || !validID(r.ID) || l[compose+"config-hash"] != hash {
			return nil
		}
		seen[n] = true
		ids = append(ids, replica{r.ID, r.State})
	}
	slices.SortFunc(ids, func(a, b replica) int { return strings.Compare(a.id, b.id) })
	return ids
}

// Revision binds the selector, the whole ordered input set, and all replicas.
// The dashboard can only send an index, never a path or command.
func (x *change) sources() bool {
	paths := strings.SplitN(x.paths, ",", 65)
	if x.File < 0 || x.File >= len(paths) || len(paths) > 64 || !filepath.IsAbs(x.dir) || filepath.Clean(x.dir) != x.dir || x.dir != filepath.Dir(paths[0]) {
		return false
	}
	h := sha256.New()
	fmt.Fprint(h, x.File, x.originalReplicas)
	for i, path := range paths {
		if slices.Contains(paths[:i], path) {
			return false
		}
		f := openProject(path, i != x.File || x.YAML == "")
		if f == nil || !utf8.Valid(f.before) {
			return false
		}
		if i == x.File {
			x.file = f
		}
		x.files = append(x.files, f)
		x.names = append(x.names, filepath.Base(path))
		io.WriteString(h, f.revision())
	}
	x.revision = fmt.Sprintf("%x", h.Sum(nil))
	return true
}

func (p *projectOperation) intact(applied bool) bool {
	for _, f := range p.files {
		data := f.before
		if f == p.file && applied {
			data = f.after
		}
		if !f.matches(data) {
			return false
		}
	}
	return true
}

func (x *change) project(e engine) bool {
	l := x.info.Config.Labels
	x.name, x.service = l[compose+"project"], l[compose+"service"]
	x.paths, x.dir = l[compose+"project.config_files"], l[compose+"project.working_dir"]
	old := l[compose+"config-hash"]
	x.reason = "compose_labels"
	if !projectName.MatchString(x.name) || !namePattern.MatchString(x.service) || !strings.EqualFold(l[compose+"oneoff"], "false") || !validID(old) || x.paths == "" || x.dir == "" {
		return false
	}
	x.reason = "compose_mismatch"
	x.originalReplicas = x.members(e, old)
	x.replicas = len(x.originalReplicas)
	if !slices.ContainsFunc(x.originalReplicas, func(r replica) bool { return r.id == x.ID }) || !e.allowed() {
		return false
	}
	x.reason = "compose_path"
	if !x.sources() {
		return false
	}
	if x.Revision != "" && x.revision != x.Revision {
		x.conflict = true
		return false
	}
	for _, bin := range []string{"/usr/bin/docker", "/usr/local/bin/docker"} {
		if _, err := exec.LookPath(bin); err == nil {
			x.docker = bin
			break
		}
	}
	x.beforeYAML = x.file.before
	var hash string
	if x.docker != "" {
		hash = x.hash(e.ctx, x.beforeYAML)
	}
	x.reason = "compose_cli"
	if hash == "" {
		return x.YAML == "" && len(x.files) == 1 && x.literalService() && x.intact(false)
	}
	x.reason = "compose_mismatch"
	if hash != old {
		return false
	}
	if x.YAML == "" {
		return x.intact(false)
	}
	x.reason = "compose_yaml"
	x.file.after = []byte(x.YAML)
	if bytes.Equal(x.beforeYAML, x.file.after) {
		return false
	}
	if _, ok := x.run(e.ctx, x.file.after, "config", "-q"); !ok {
		return false
	}
	x.resolved = x.hash(e.ctx, x.file.after)
	x.after = "running"
	return x.resolved != "" && x.intact(false)
}

func (p *projectOperation) up(e engine) bool {
	if !e.allowed() {
		return false
	}
	// Preserve the existing count, including replicas created via --scale.
	_, ok := p.run(e.ctx, nil, "up", "-d", "--no-deps", "--no-build", "--pull", "never",
		"--scale", p.service+"="+strconv.Itoa(p.replicas), "--wait", "--", p.service)
	// A service without a healthcheck may exit just after Compose returns.
	if ok {
		select {
		case <-time.After(250 * time.Millisecond):
		case <-e.ctx.Done():
			return false
		}
	}
	return ok
}

func allRunning(rows []replica) bool {
	return !slices.ContainsFunc(rows, func(r replica) bool { return r.state != "running" })
}

func (x *change) deploy(e, recovery engine) string {
	p := &x.projectOperation
	old := x.info.Config.Labels[compose+"config-hash"]
	defer p.file.release()
	if !slices.Equal(p.originalReplicas, p.members(e, old)) || !e.allowed() || !p.intact(false) || !p.file.swap(false) {
		return "conflict"
	}
	if !p.intact(true) {
		return "uncertain"
	}
	ok := p.up(e)
	rows := p.members(e, p.resolved)
	if e.ctx.Err() != nil || !p.intact(true) {
		return "uncertain"
	}
	if ok && len(rows) == p.replicas && allRunning(rows) {
		return "done"
	}

	// Never reapply on an ambiguous engine result or a partially replaced
	// service. If no instance changed, only restore the selected file.
	unchanged := slices.Equal(p.originalReplicas, p.members(recovery, old))
	if (!unchanged && len(rows) != p.replicas) || !recovery.allowed() || !p.file.swap(true) || !p.intact(false) {
		return "uncertain"
	}
	if unchanged {
		return "reverted"
	}
	if allRunning(p.originalReplicas) && p.up(recovery) {
		restored := p.members(recovery, old)
		if len(restored) == p.replicas && allRunning(restored) && p.intact(false) {
			return "reverted"
		}
	}
	return "uncertain"
}
