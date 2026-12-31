package dockerdiscovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const MaxControl = 400 << 10

type DockerOperation struct {
	File     int    `json:"file,omitempty"`
	YAML     string `json:"yaml,omitempty"`
	Revision string `json:"revision,omitempty"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Action   string `json:"action"`
	Value    string `json:"value,omitempty"`
	Old      int    `json:"old,omitempty"`
	Token    string `json:"token,omitempty"`
	Confirm  string `json:"confirm,omitempty"`
}
type DockerRequest struct {
	DockerOperation
	Request string
	Expires int64
}
type DockerReply struct {
	Files    []string `json:"files,omitempty"`
	Replicas int      `json:"replicas,omitempty"`
	YAML     string   `json:"yaml,omitempty"`
	Revision string   `json:"revision,omitempty"`
	Request  string   `json:"request,omitempty"`
	Code     string   `json:"code"`
	Token    string   `json:"token,omitempty"`
	Before   string   `json:"before,omitempty"`
	After    string   `json:"after,omitempty"`
	Compose  bool     `json:"compose,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

// The sole pending preview is scoped to a task stream. A different preview
// invalidates it. A process-wide lock also excludes a reconnect during rollback.
type Controller struct{ plan *proposal }
type proposal struct {
	token     string
	operation [32]byte
	until     time.Time
	digest    [32]byte
}

var mutation sync.Mutex

type binding struct{ HostIp, HostPort string }
type policy struct {
	Name              string
	MaximumRetryCount int
}
type hostSettings struct {
	AutoRemove, Privileged, ReadonlyRootfs, PublishAllPorts     bool
	NetworkMode, PidMode, IpcMode, UTSMode, UsernsMode, Runtime string
	PortBindings                                                map[string][]binding
	RestartPolicy                                               policy
	Binds, CapAdd, VolumesFrom, Links, SecurityOpt              []string
	Devices, DeviceRequests                                     []json.RawMessage
	Mounts                                                      []struct{ Source, Target, Type string }
}
type mount struct {
	Type, Source, Destination, Name string
	RW                              bool
}
type inspection struct {
	ID, Name, Image, Created string
	State                    struct {
		Status, StartedAt, FinishedAt string
		Health                        *struct{ Status string }
	}
	Config struct {
		Image  string
		Labels map[string]string
	}
	HostConfig      hostSettings
	Mounts          []mount
	NetworkSettings struct {
		Networks map[string]struct {
			IPAMConfig json.RawMessage
			Aliases    []string
			Links      []string
		}
	}
}
type change struct {
	DockerOperation
	info          inspection
	raw           map[string]json.RawMessage
	before, after string
	compose       bool
	reason        string
	projectOperation
	pins map[string][]binding
}

type engine struct {
	client  *http.Client
	ctx     context.Context
	allowed func() bool
}

func (e engine) call(method, path string, body any, out any) bool {
	status := e.request(method, path, body, out)
	return status >= 200 && status < 300
}

func (e engine) request(method, path string, body any, out any) int {
	if e.ctx.Err() != nil || method != "GET" && !e.allowed() {
		return 0
	}
	var buf bytes.Buffer
	if body != nil && json.NewEncoder(&buf).Encode(body) != nil {
		return 0
	}
	req, err := http.NewRequestWithContext(e.ctx, method, "http://docker"+path, &buf)
	if err != nil {
		return 0
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := e.client.Do(req)
	if err != nil {
		return 0
	}
	defer r.Body.Close()
	if r.StatusCode < 200 || r.StatusCode >= 300 || out == nil {
		return r.StatusCode
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(b) > maxBody || json.Unmarshal(b, out) != nil {
		return 0
	}
	return r.StatusCode
}
func (e engine) inspect(id string) (inspection, map[string]json.RawMessage, bool) {
	var data json.RawMessage
	var obj inspection
	var raw map[string]json.RawMessage
	ok := validID(id) && e.call("GET", "/containers/"+id+"/json", nil, &data) && json.Unmarshal(data, &obj) == nil && obj.ID == id && json.Unmarshal(data, &raw) == nil
	return obj, raw, ok
}
func (c *Controller) Handle(ctx context.Context, socket, raw string, allowed func() bool) string {
	var in DockerRequest
	reply := DockerReply{Code: "refused"}
	done := func() string { b, _ := json.Marshal(reply); return string(b) }
	now := time.Now()
	if len(raw) > MaxControl || !utf8.ValidString(raw) || json.Unmarshal([]byte(raw), &in) != nil || len(in.Request) != 32 {
		return done()
	}
	reply.Request = in.Request
	if !mutation.TryLock() {
		reply.Code = "conflict"
		return done()
	}
	defer mutation.Unlock()
	if !filepath.IsAbs(socket) || !allowed() || ctx.Err() != nil || !inWindow(in.Expires, now) || !validID(in.ID) || len(in.Name) > 255 || !namePattern.MatchString(in.Name) {
		c.plan = nil
		return done()
	}
	plan := c.plan
	c.plan = nil
	token := in.Token
	if in.Action == "compose" {
		if in.File < 0 || in.File >= 64 || in.Value != "" || in.Old != 0 || len(in.YAML) > 65536 || ((in.YAML != "" || in.Revision != "" || token != "") && (!validID(in.Revision) || in.YAML == "")) {
			return done()
		}
	} else if in.File != 0 || in.Revision != "" || in.YAML != "" || token != "" && in.Action == "delete" && in.Confirm != in.Name {
		return done()
	}
	in.Confirm = ""
	in.Token = ""
	// Persist only a digest of the exact operation, never the user's source.
	payload, _ := json.Marshal(in.DockerOperation)
	operation := sha256.Sum256(payload)
	if token != "" && (plan == nil || plan.operation != operation || plan.token != token || !now.Before(plan.until)) {
		reply.Code = "conflict"
		return done()
	}
	client := localClient(socket)
	client.Timeout = 7 * time.Second
	e := engine{client, ctx, allowed}
	x := change{DockerOperation: in.DockerOperation}
	if in.Action == "compose" {
		prepareCtx, cancel := context.WithDeadline(ctx, time.Unix(in.Expires, 0))
		defer cancel()
		e.ctx = prepareCtx
		x.socket = socket
	}
	if !x.prepare(e) {
		if x.conflict {
			reply.Code = "conflict"
		} else if token == "" && x.compose {
			reply.Reason = x.reason
			if reply.Reason == "" {
				reply.Reason = "compose_unsafe"
			}
		}
		return done()
	}
	if !allowed() || e.ctx.Err() != nil {
		return done()
	}
	if in.Action == "compose" && in.YAML == "" {
		reply.Files, reply.Replicas = x.names, x.replicas
		reply.Code, reply.YAML, reply.Revision, reply.Compose = "source", string(x.beforeYAML), x.revision, true
		return done()
	}
	spec, _ := json.Marshal([]any{x.info.ID, x.info.Created, x.info.Image, x.info.Name, x.info.State, x.raw["Config"], x.raw["HostConfig"], x.raw["Mounts"], x.info.NetworkSettings, x.resolved, x.replicas})
	fingerprint := sha256.Sum256(spec)
	if token == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return done()
		}
		in.Token = hex.EncodeToString(b[:])
		c.plan = &proposal{operation: operation, token: in.Token, until: time.Now().Add(30 * time.Second), digest: fingerprint}
		reply.Replicas = x.replicas
		reply.Code, reply.Token, reply.Before, reply.After, reply.Compose = "preview", in.Token, x.before, x.after, x.compose
		return done()
	}
	if !allowed() || ctx.Err() != nil || !inWindow(in.Expires, time.Now()) || plan.digest != fingerprint || !time.Now().Before(plan.until) {
		reply.Code = "conflict"
		return done()
	}
	// A lost stream must not cancel verification or recovery after admission.
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 36*time.Second)
	defer cancel()
	e.ctx = work
	reply.Code = x.apply(e)
	return done()
}
func inWindow(expires int64, now time.Time) bool {
	return expires > now.Unix() && expires <= now.Unix()+12
}
func (x *change) prepare(e engine) bool {
	r, raw, ok := e.inspect(x.ID)
	if !ok || r.Name != "/"+x.Name {
		return false
	}
	for k := range r.Config.Labels {
		if strings.HasPrefix(k, "com.docker.swarm.") || strings.HasPrefix(k, "io.kubernetes.") {
			return false
		}
		x.compose = x.compose || strings.HasPrefix(k, "com.docker.compose.")
	}
	x.info, x.raw, x.before = r, raw, r.State.Status
	if x.Action == "compose" {
		return x.compose && x.project(e)
	}
	if x.before != "running" && x.before != "exited" {
		return false
	}
	h := r.HostConfig
	running := x.before == "running"
	// Lifecycle actions always use the exact Engine ID, even without a CLI.
	switch x.Action {
	case "start":
		x.after = "running"
		return !running
	case "stop", "restart":
		x.after = "exited"
		if x.Action == "restart" {
			x.after = "running"
		}
		return running && !h.AutoRemove
	case "delete":
		x.after = "removed"
		return !running
	}
	if x.compose || running && r.State.Health != nil && r.State.Health.Status != "healthy" {
		return false
	}
	switch x.Action {
	case "policy":
		switch x.Value {
		case "no", "always", "unless-stopped", "on-failure":
		default:
			return false
		}
		x.before = h.RestartPolicy.Name
		if h.RestartPolicy.MaximumRetryCount != 0 {
			return false
		}
	case "port":
		n, err := strconv.ParseInt(x.Value, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != x.Value || n < 1024 || n > 65535 || x.Old < 1 || x.Old > 65535 || !running {
			return false
		}
		x.before = strconv.Itoa(x.Old)
		x.pins = r.remap(x.before, x.Value)
		if x.pins == nil {
			return false
		}
		var rows []struct{ Ports []struct{ PublicPort int64 } }
		if !e.call("GET", "/containers/json?all=1", nil, &rows) || rows == nil {
			return false
		}
		for _, row := range rows {
			for _, b := range row.Ports {
				if b.PublicPort == n {
					return false
				}
			}
		}
	default:
		return false
	}
	x.after = x.Value
	return x.before != x.after
}

// Recreating a standalone container needs more information than lifecycle
// actions. Replay the original HostConfig only for reproducible bindings.
func (r inspection) remap(old, next string) map[string][]binding {
	h := r.HostConfig
	if h.AutoRemove || h.Privileged || h.PublishAllPorts || h.PidMode != "" || h.UTSMode != "" || h.IpcMode == "host" || strings.HasPrefix(h.IpcMode, "container:") ||
		len(h.CapAdd)+len(h.Devices)+len(h.DeviceRequests)+len(h.VolumesFrom)+len(h.Links)+len(h.SecurityOpt) > 0 ||
		h.Runtime != "" && h.Runtime != "runc" || !strings.HasPrefix(r.Image, "sha256:") || !validID(r.Image[7:]) {
		return nil
	}
	net, ok := r.NetworkSettings.Networks["bridge"]
	if !ok || len(r.NetworkSettings.Networks) != 1 || h.NetworkMode != "bridge" && h.NetworkMode != "default" ||
		len(net.Aliases)+len(net.Links) > 0 || len(net.IPAMConfig) > 0 && string(net.IPAMConfig) != "null" {
		return nil
	}
	// Implicit (anonymous) volumes would acquire a new identity on create.
	for _, m := range r.Mounts {
		if m.Type == "bind" {
			continue
		}
		pair := m.Name + ":" + m.Destination
		named := slices.ContainsFunc(h.Binds, func(v string) bool { return v == pair || strings.HasPrefix(v, pair+":") })
		for _, spec := range h.Mounts {
			named = named || spec.Type == "volume" && spec.Target == m.Destination && spec.Source == m.Name
		}
		if m.Type != "volume" || m.Name == "" || !named {
			return nil
		}
	}
	// One host port can represent both IPv4 and IPv6 on the same target.
	// The wire selector cannot distinguish different targets with that number.
	pins := make(map[string][]binding, len(h.PortBindings))
	target := ""
	for key, values := range h.PortBindings {
		pins[key] = slices.Clone(values)
		for i, b := range values {
			if b.HostPort == "" || b.HostPort == "0" || b.HostPort == next {
				return nil
			}
			if b.HostPort == old {
				if target != "" && target != key || !strings.HasSuffix(key, "/tcp") && !strings.HasSuffix(key, "/udp") {
					return nil
				}
				target = key
				pins[key][i].HostPort = next
			}
		}
	}
	if target == "" {
		return nil
	}
	return pins
}

func (e engine) action(id, action string) bool {
	return validID(id) && e.call("POST", "/containers/"+id+"/"+action, nil, nil)
}

type verification uint8

const (
	pending verification = iota
	verified
	failed
)

func healthy(r inspection) bool {
	return r.State.Status == "running" && (r.State.Health == nil || r.State.Health.Status == "healthy")
}

// "starting" and transport loss are not failed health checks. Never tear
// down a replacement just because the verification budget ran out.
func (e engine) verify(id, name string, live bool, want *policy) verification {
	ctx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
	defer cancel()
	e.ctx = ctx
	stable := false
	for ctx.Err() == nil {
		r, _, ok := e.inspect(id)
		if !ok || r.Name != "/"+name || want != nil && r.HostConfig.RestartPolicy != *want {
			return pending
		}
		switch {
		case !live:
			if r.State.Status == "exited" {
				return verified
			}
			if want != nil || r.State.Status != "running" {
				return pending
			}
		case healthy(r):
			if stable {
				return verified
			}
			stable = true
		case r.State.Status == "exited" || r.State.Status == "running" && r.State.Health != nil && r.State.Health.Status == "unhealthy":
			return failed
		default:
			stable = false
		}
		select {
		case <-ctx.Done():
			return pending
		case <-time.After(250 * time.Millisecond):
		}
	}
	return pending
}

// Docker can keep stopping after the HTTP request times out. Only read
// back the admitted ID. Never repeat the stop, force a kill or assume exit.
func (e engine) stop(id, name string) bool {
	if !e.allowed() {
		return false
	}
	e.action(id, "stop?t=-1")
	ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
	defer cancel()
	e.ctx = ctx
	return e.verify(id, name, false, nil) == verified
}

func (e engine) remove(id, name string) bool {
	r, _, ok := e.inspect(id)
	if !ok || r.Name != "/"+name || r.State.Status != "exited" && r.State.Status != "created" {
		return false
	}
	if e.call("DELETE", "/containers/"+id+"?force=0&v=0", nil, nil) {
		return true
	}
	// Lost acknowledgement. Only a definite absence resolves it.
	return e.request("GET", "/containers/"+id+"/json", nil, nil) == http.StatusNotFound
}
func (e engine) update(id string, value policy) (bool, bool) {
	var response struct{ Warnings []string }
	status := e.request("POST", "/containers/"+id+"/update", map[string]policy{"RestartPolicy": value}, &response)
	return status == http.StatusOK && len(response.Warnings) == 0, status != 0
}

func (x *change) apply(e engine) string {
	if !e.allowed() || e.ctx.Err() != nil {
		return "refused"
	}
	// Leave at least twelve seconds of the admitted work window for recovery.
	recovery := e
	forward, cancel := context.WithTimeout(e.ctx, 24*time.Second)
	defer cancel()
	e.ctx = forward
	id := x.ID
	running := x.info.State.Status == "running"
	switch x.Action {
	case "compose":
		return x.deploy(e, recovery)
	case "delete":
		if e.remove(id, x.Name) {
			return "done"
		}
		return "uncertain"
	case "stop":
		if e.stop(id, x.Name) {
			return "done"
		}
		return "uncertain"
	case "restart", "start":
		action := x.Action
		if running {
			action = "restart?t=-1"
		}
		if !e.action(id, action) {
			return "uncertain"
		}
		switch e.verify(id, x.Name, true, nil) {
		case verified:
			return "done"
		case failed:
			if !running && recovery.stop(id, x.Name) {
				return "reverted"
			}
		}
		return "uncertain"
	}
	if x.Action == "port" {
		return x.replace(e, recovery)
	}
	return x.update(e, recovery, running)
}

func (x *change) update(e, recovery engine, running bool) string {
	original, updated := x.info.HostConfig.RestartPolicy, policy{Name: x.Value}
	applied, answered := e.update(x.ID, updated)
	if applied {
		switch e.verify(x.ID, x.Name, running, &updated) {
		case verified:
			return "done"
		case pending:
			return "uncertain"
		}
	}
	// A concurrent policy edit or a lost reply is not permission to
	// unconditionally overwrite the current value with our preview.
	r, _, ok := recovery.inspect(x.ID)
	if !ok || r.Name != "/"+x.Name || r.State.Status != x.info.State.Status {
		return "uncertain"
	}
	if r.HostConfig.RestartPolicy == updated {
		if restored, _ := recovery.update(x.ID, original); !restored {
			return "uncertain"
		}
	} else if !answered || r.HostConfig.RestartPolicy != original {
		// After a timeout the original value might still change underneath us.
		return "uncertain"
	}
	if recovery.verify(x.ID, x.Name, running, &original) == verified {
		return "reverted"
	}
	return "uncertain"
}

func (x *change) replace(e, recovery engine) string {
	backup := "ndm-" + x.ID[:24]
	var config, host map[string]json.RawMessage
	if json.Unmarshal(x.raw["Config"], &config) != nil || json.Unmarshal(x.raw["HostConfig"], &host) != nil || config == nil || host == nil {
		return "refused"
	}
	pins := x.pins
	host["PortBindings"], _ = json.Marshal(pins)
	config["Image"], _ = json.Marshal(x.info.Image)
	config["HostConfig"], _ = json.Marshal(host)
	matches := func(r inspection, name string, want map[string][]binding) bool {
		return r.Name == "/"+name && r.Image == x.info.Image && reflect.DeepEqual(r.HostConfig.PortBindings, want) &&
			r.HostConfig.ReadonlyRootfs == x.info.HostConfig.ReadonlyRootfs && r.HostConfig.NetworkMode == x.info.HostConfig.NetworkMode &&
			len(r.Mounts) == len(x.info.Mounts) && !slices.ContainsFunc(x.info.Mounts, func(m mount) bool { return !slices.Contains(r.Mounts, m) })
	}
	if !e.stop(x.ID, x.Name) {
		return "uncertain"
	}
	rename := func(client engine, name string) bool {
		return client.action(x.ID, "rename?name="+url.QueryEscape(name))
	}
	renamed := rename(e, backup)
	var next struct {
		ID       string
		Warnings []string
	}
	if renamed {
		status := e.request("POST", "/containers/create?name="+url.QueryEscape(x.Name), config, &next)
		if status == 0 {
			return "uncertain"
		}
		created := status >= 200 && status < 300
		if created && validID(next.ID) && next.ID != x.ID {
			if len(next.Warnings) == 0 {
				status = e.request("POST", "/containers/"+next.ID+"/start", nil, nil)
				if status == 0 {
					return "uncertain"
				}
			}
			if len(next.Warnings) == 0 && status >= 200 && status < 300 {
				switch e.verify(next.ID, x.Name, true, nil) {
				case pending:
					return "uncertain"
				case verified:
					r, _, ok := e.inspect(next.ID)
					if !ok || !healthy(r) || !matches(r, x.Name, pins) {
						return "uncertain"
					}
					if !e.remove(x.ID, backup) {
						return "uncertain"
					}
					r, _, ok = recovery.inspect(next.ID)
					if ok && healthy(r) && matches(r, x.Name, pins) {
						return "done"
					}
					return "uncertain"
				}
			}
			r, _, ok := recovery.inspect(next.ID)
			if !ok || !matches(r, x.Name, pins) {
				return "uncertain"
			}
			if r.State.Status == "running" && !recovery.stop(next.ID, x.Name) {
				return "uncertain"
			}
			if !recovery.remove(next.ID, x.Name) {
				return "uncertain"
			}
		} else if created {
			return "uncertain"
		}
	}
	r, _, ok := recovery.inspect(x.ID)
	if !ok || r.State.Status != "exited" {
		return "uncertain"
	}
	if matches(r, backup, x.info.HostConfig.PortBindings) {
		if !rename(recovery, x.Name) {
			return "uncertain"
		}
	} else if !matches(r, x.Name, x.info.HostConfig.PortBindings) {
		return "uncertain"
	}
	if recovery.action(x.ID, "start") && recovery.verify(x.ID, x.Name, true, nil) == verified {
		r, _, ok = recovery.inspect(x.ID)
		if ok && healthy(r) && matches(r, x.Name, x.info.HostConfig.PortBindings) {
			return "reverted"
		}
	}
	return "uncertain"
}
