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
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

type DockerOperation struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Action  string `json:"action"`
	Value   string `json:"value,omitempty"`
	Old     int    `json:"old,omitempty"`
	Token   string `json:"token,omitempty"`
	Confirm string `json:"confirm,omitempty"`
}
type DockerRequest struct {
	DockerOperation
	Request string
	Expires int64
}
type DockerReply struct {
	Request string `json:"request,omitempty"`
	Code    string `json:"code"`
	Token   string `json:"token,omitempty"`
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
	Compose bool   `json:"compose,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// The sole pending preview is scoped to a task stream. A different preview
// invalidates it. A process-wide lock also excludes a reconnect during rollback.
type Controller struct{ plan *proposal }
type proposal struct {
	op     DockerOperation
	until  time.Time
	digest [32]byte
	source os.FileInfo
}

var mutation sync.Mutex

type binding struct{ HostIp, HostPort string }
type policy struct {
	Name              string
	MaximumRetryCount int
}
type hostSettings struct {
	AutoRemove, Privileged, ReadonlyRootfs, PublishAllPorts              bool
	NetworkMode, PidMode, IpcMode, UTSMode, UsernsMode, Runtime          string
	PortBindings                                                         map[string][]binding
	RestartPolicy                                                        policy
	NanoCpus, Memory, MemorySwap, CpuPeriod, CpuQuota, MemoryReservation int64
	Binds, CapAdd, VolumesFrom, Links, SecurityOpt                       []string
	Devices, DeviceRequests, Mounts                                      []json.RawMessage
	Tmpfs                                                                map[string]string
}
type inspection struct {
	ID, Name, Image, Created string
	State                    struct {
		Status, StartedAt, FinishedAt string
		Health                        *struct{ Status string }
	}
	Config struct {
		Image, Hostname, StopSignal string
		Labels                      map[string]string
		Cmd, Entrypoint             []string
		Volumes                     map[string]json.RawMessage
	}
	HostConfig      hostSettings
	Mounts          []json.RawMessage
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
	info              inspection
	raw               map[string]json.RawMessage
	before, after     string
	compose           bool
	reason            string
	file              *projectFile
	key               string
	updated, original map[string]any
}
type projectFile struct {
	path              string
	before, after     []byte
	source, directory os.FileInfo
	lock              *os.File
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
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &in) != nil || len(in.Request) != 32 {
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
	token := in.Token
	if token != "" && in.Action == "delete" && in.Confirm != in.Name {
		c.plan = nil
		return done()
	}
	in.Confirm = ""
	in.Token = ""
	plan := c.plan
	c.plan = nil
	if token != "" {
		expected := in.DockerOperation
		expected.Token = token
		if plan == nil || plan.op != expected || !now.Before(plan.until) {
			reply.Code = "conflict"
			return done()
		}
	}
	client := localClient(socket)
	client.Timeout = 7 * time.Second
	e := engine{client, ctx, allowed}
	x := change{DockerOperation: in.DockerOperation}
	if !x.prepare(e) {
		if token == "" && x.compose {
			reply.Reason = x.reason
			if reply.Reason == "" {
				reply.Reason = "compose_unsafe"
			}
		}
		return done()
	}
	spec, _ := json.Marshal([]any{x.info.ID, x.info.Created, x.info.Image, x.info.Name, x.info.State, x.raw["Config"], x.raw["HostConfig"], x.raw["Mounts"], x.info.NetworkSettings})
	fingerprint := sha256.Sum256(append(spec, x.file.content()...))
	if token == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return done()
		}
		in.Token = hex.EncodeToString(b[:])
		c.plan = &proposal{op: in.DockerOperation, until: now.Add(30 * time.Second), digest: fingerprint}
		if x.file != nil {
			c.plan.source = x.file.source
		}
		reply.Code, reply.Token, reply.Before, reply.After, reply.Compose = "preview", in.Token, x.before, x.after, x.compose
		return done()
	}
	if !allowed() || ctx.Err() != nil || !inWindow(in.Expires, time.Now()) || plan.digest != fingerprint || !time.Now().Before(plan.until) ||
		(x.file != nil && (plan.source == nil || !sameProjectSource(plan.source, x.file.source))) {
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
func (p *projectFile) content() []byte {
	if p != nil {
		return p.before
	}
	return nil
}
func (x *change) prepare(e engine) bool {
	r, raw, ok := e.inspect(x.ID)
	if !ok || r.Name != "/"+x.Name || r.State.Status != "running" && r.State.Status != "exited" {
		return false
	}
	for k := range r.Config.Labels {
		if strings.HasPrefix(k, "com.docker.compose.") {
			x.compose = true
		}
	}
	h := r.HostConfig
	if r.Config.StopSignal != "" && r.Config.StopSignal != "SIGTERM" && r.Config.StopSignal != "15" {
		return false
	}
	if h.AutoRemove || h.Privileged || h.PidMode != "" || h.UTSMode != "" || h.IpcMode == "host" || strings.HasPrefix(h.IpcMode, "container:") || h.NetworkMode == "host" || strings.HasPrefix(h.NetworkMode, "container:") || len(h.Binds)+len(h.CapAdd)+len(h.Devices)+len(h.DeviceRequests)+len(h.VolumesFrom)+len(h.Links) > 0 {
		return false
	}
	for k := range r.Config.Labels {
		if strings.HasPrefix(k, "com.docker.swarm.") || strings.HasPrefix(k, "io.kubernetes.") {
			return false
		}
	}
	for _, m := range r.Mounts {
		var v struct{ Type string }
		if json.Unmarshal(m, &v) != nil || v.Type != "volume" {
			return false
		}
	}
	x.info, x.raw = r, raw
	x.before = r.State.Status
	running := x.before == "running"
	// Lifecycle operations never rewrite the project. They still require
	// the same verified single-service identity as configuration changes.
	switch x.Action {
	case "start", "stop", "restart", "delete":
		if x.compose && !x.project(e) {
			return false
		}
	}
	switch x.Action {
	case "start":
		x.after = "running"
		return !running
	case "stop":
		x.after = "exited"
		return running
	case "restart":
		x.after = "running"
		return running
	case "delete":
		x.after = "removed"
		return !running
	}
	if running && r.State.Health != nil && r.State.Health.Status != "healthy" {
		return false
	}
	x.original = map[string]any{}
	x.updated = map[string]any{}
	n, err := strconv.ParseInt(x.Value, 10, 64)
	if x.Action != "policy" && (err != nil || strconv.FormatInt(n, 10) != x.Value) {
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
		x.original["RestartPolicy"] = h.RestartPolicy
		x.updated["RestartPolicy"] = policy{Name: x.Value}
	case "cpu":
		var limits struct{ CpuCfsQuota, CpuCfsPeriod bool }
		if !e.call("GET", "/info", nil, &limits) || !limits.CpuCfsQuota || !limits.CpuCfsPeriod || h.NanoCpus == 0 {
			return false
		}
		if n < 10 || n > 64000 || h.CpuPeriod != 0 || h.CpuQuota != 0 || h.NanoCpus%1000000 != 0 {
			return false
		}
		x.before = strconv.FormatInt(h.NanoCpus/1000000, 10)
		x.original["NanoCpus"] = h.NanoCpus
		x.updated["NanoCpus"] = n * 1000000
	case "memory":
		var limits struct{ MemoryLimit bool }
		if !e.call("GET", "/info", nil, &limits) || !limits.MemoryLimit {
			return false
		}
		if n < 64 || n > 1048576 || h.Memory%1048576 != 0 || h.MemoryReservation > n*1048576 || h.MemorySwap > 0 && h.MemorySwap < n*1048576 || h.Memory == 0 {
			return false
		}
		// A first limit cannot be removed reliably with the update endpoint.
		x.before = strconv.FormatInt(h.Memory/1048576, 10)
		x.original["Memory"] = h.Memory
		x.updated["Memory"] = n * 1048576
	case "port":
		if !running || !h.ReadonlyRootfs || len(h.SecurityOpt) > 0 || h.Runtime != "" && h.Runtime != "runc" || !strings.HasPrefix(r.Image, "sha256:") || !validID(strings.TrimPrefix(r.Image, "sha256:")) || len(r.Mounts)+len(h.Mounts)+len(h.Tmpfs)+len(r.Config.Volumes) > 0 || h.PublishAllPorts || len(h.PortBindings) != 1 || n < 1024 || n > 65535 || x.Old < 1 || x.Old > 65535 || len(r.NetworkSettings.Networks) != 1 || h.NetworkMode != "bridge" && h.NetworkMode != "default" {
			return false
		}
		for name, net := range r.NetworkSettings.Networks {
			if name != "bridge" || len(net.Aliases)+len(net.Links) > 0 || len(net.IPAMConfig) > 0 && string(net.IPAMConfig) != "null" {
				return false
			}
		}
		x.before = strconv.Itoa(x.Old)
		for k, v := range h.PortBindings {
			if len(v) != 1 || v[0].HostPort != x.before || v[0].HostIp != "127.0.0.1" && v[0].HostIp != "::1" || !strings.HasSuffix(k, "/tcp") && !strings.HasSuffix(k, "/udp") {
				return false
			}
			x.key = k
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
	if x.before == x.after {
		return false
	}
	return !x.compose || x.project(e)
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

func settingsMatch(h hostSettings, update map[string]any) bool {
	if v, ok := update["RestartPolicy"]; ok && v != h.RestartPolicy {
		return false
	}
	if v, ok := update["Memory"]; ok && v != h.Memory {
		return false
	}
	if v, ok := update["NanoCpus"]; ok && v != h.NanoCpus {
		return false
	}
	return true
}

func healthy(r inspection) bool {
	return r.State.Status == "running" && (r.State.Health == nil || r.State.Health.Status == "healthy")
}

// "starting" and transport loss are not failed health checks. Never tear
// down a replacement just because the verification budget ran out.
func (e engine) verify(id, name string, live bool, update map[string]any) verification {
	ctx, cancel := context.WithTimeout(e.ctx, 12*time.Second)
	defer cancel()
	e.ctx = ctx
	stable := false
	for ctx.Err() == nil {
		r, _, ok := e.inspect(id)
		if !ok || r.Name != "/"+name || !settingsMatch(r.HostConfig, update) {
			return pending
		}
		switch {
		case !live:
			if r.State.Status == "exited" {
				return verified
			}
			return pending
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
	for ctx.Err() == nil {
		r, _, ok := e.inspect(id)
		if !ok || r.Name != "/"+name {
			return false
		}
		if r.State.Status == "exited" {
			return true
		}
		if r.State.Status != "running" {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(250 * time.Millisecond):
		}
	}
	return false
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
func (e engine) update(id string, values map[string]any) (bool, bool) {
	var response struct{ Warnings []string }
	status := e.request("POST", "/containers/"+id+"/update", values, &response)
	return status == http.StatusOK && len(response.Warnings) == 0, status != 0
}

func (x *change) intact() bool { return x.file == nil || x.file.matches(x.file.after) }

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
	if x.file != nil && x.file.after == nil && !x.file.matches(x.file.before) {
		return "conflict"
	}
	switch x.Action {
	case "delete":
		if e.remove(id, x.Name) {
			return "done"
		}
		return "uncertain"
	case "stop", "restart", "start":
		if running && !e.stop(id, x.Name) {
			return "uncertain"
		}
		if x.Action == "stop" {
			return "done"
		}
		if !e.action(id, "start") {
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
	if x.file != nil {
		defer x.file.release()
		if !x.file.swap(false) {
			return "conflict"
		}
		if !x.intact() {
			return "uncertain"
		}
	}
	result := "uncertain"
	if !e.allowed() || e.ctx.Err() != nil {
		result = "refused" // No engine mutation attempted.
	} else if x.Action == "port" {
		result = x.replace(e, recovery)
	} else {
		result = x.update(e, recovery, running)
	}
	if x.file != nil {
		if !x.intact() {
			return "uncertain"
		}
		// An uncertain engine result must never silently reinstall the old file.
		if result == "reverted" || result == "refused" {
			if !x.file.swap(true) || !x.file.matches(x.file.before) {
				return "uncertain"
			}
		}
	}
	return result
}

func (x *change) update(e, recovery engine, running bool) string {
	applied, answered := e.update(x.ID, x.updated)
	if applied {
		switch e.verify(x.ID, x.Name, running, x.updated) {
		case verified:
			return "done"
		case pending:
			return "uncertain"
		}
	}
	// An external resource edit or a lost reply is not permission to
	// unconditionally overwrite the current value with our preview.
	r, _, ok := recovery.inspect(x.ID)
	if !ok || r.Name != "/"+x.Name || r.State.Status != x.info.State.Status || !x.intact() {
		return "uncertain"
	}
	if settingsMatch(r.HostConfig, x.updated) {
		if restored, _ := recovery.update(x.ID, x.original); !restored {
			return "uncertain"
		}
	} else if !answered || !settingsMatch(r.HostConfig, x.original) {
		// After a timeout the original value might still change underneath us.
		return "uncertain"
	}
	if recovery.verify(x.ID, x.Name, running, x.original) == verified {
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
	// Preserve the original binding for rollback verification.
	bindingCopy := x.info.HostConfig.PortBindings[x.key][0]
	bindingCopy.HostPort = x.after
	pins := map[string][]binding{x.key: {bindingCopy}}
	host["PortBindings"], _ = json.Marshal(pins)
	config["Image"], _ = json.Marshal(x.info.Image)
	config["HostConfig"], _ = json.Marshal(host)
	matches := func(r inspection, name string, want map[string][]binding) bool {
		return r.Name == "/"+name && r.Image == x.info.Image && reflect.DeepEqual(r.HostConfig.PortBindings, want) && r.HostConfig.ReadonlyRootfs && r.HostConfig.NetworkMode == x.info.HostConfig.NetworkMode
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
					if !ok || !healthy(r) || !matches(r, x.Name, pins) || !x.intact() {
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
			if !ok || !matches(r, x.Name, pins) || !x.intact() {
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
	if !ok || r.State.Status != "exited" || !x.intact() {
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
