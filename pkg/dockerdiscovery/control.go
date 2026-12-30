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
}

// The sole pending preview is scoped to a task stream. A different preview
// invalidates it. A process-wide lock also excludes a reconnect during rollback.
type Controller struct{ plan *proposal }
type proposal struct {
	op     DockerOperation
	until  time.Time
	digest [32]byte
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
		Cmd                         []string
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
	file              *projectFile
	key               string
	updated, original map[string]any
}
type projectFile struct {
	path          string
	before, after []byte
}
type engine struct {
	client  *http.Client
	ctx     context.Context
	allowed func() bool
}

func (e engine) call(method, path string, body any, out any) bool {
	if method != "GET" && !e.allowed() {
		return false
	}
	var buf bytes.Buffer
	if body != nil && json.NewEncoder(&buf).Encode(body) != nil {
		return false
	}
	req, err := http.NewRequestWithContext(e.ctx, method, "http://docker"+path, &buf)
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := e.client.Do(req)
	if err != nil {
		return false
	}
	defer r.Body.Close()
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return false
	}
	if out == nil {
		return true
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	return err == nil && len(b) <= maxBody && json.Unmarshal(b, out) == nil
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
	if len(raw) > 2048 || json.Unmarshal([]byte(raw), &in) != nil || !filepath.IsAbs(socket) || !allowed() || ctx.Err() != nil || len(in.Request) != 32 || !inWindow(in.Expires, now) || !validID(in.ID) || len(in.Name) > 255 || !namePattern.MatchString(in.Name) {
		return done()
	}
	reply.Request = in.Request
	if !mutation.TryLock() {
		reply.Code = "conflict"
		return done()
	}
	defer mutation.Unlock()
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
		c.plan = &proposal{in.DockerOperation, now.Add(30 * time.Second), fingerprint}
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
	h := r.HostConfig
	if r.Config.StopSignal != "" && r.Config.StopSignal != "SIGTERM" && r.Config.StopSignal != "15" {
		return false
	}
	if h.AutoRemove || h.Privileged || h.PidMode != "" || h.UTSMode != "" || h.IpcMode == "host" || strings.HasPrefix(h.IpcMode, "container:") || h.NetworkMode == "host" || strings.HasPrefix(h.NetworkMode, "container:") || len(h.Binds)+len(h.CapAdd)+len(h.Devices)+len(h.DeviceRequests)+len(h.VolumesFrom)+len(h.Links) > 0 {
		return false
	}
	for k := range r.Config.Labels {
		if strings.HasPrefix(k, "com.docker.compose.") {
			x.compose = true
		}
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
func (e engine) verify(id, name string, live bool, update map[string]any) bool {
	for i := 0; i < 16 && e.ctx.Err() == nil; i++ {
		r, _, ok := e.inspect(id)
		if !ok || r.Name != "/"+name {
			return false
		}
		h := r.HostConfig
		if v, ok := update["RestartPolicy"]; ok && v != h.RestartPolicy {
			return false
		}
		if v, ok := update["Memory"]; ok && v != h.Memory {
			return false
		}
		if v, ok := update["NanoCpus"]; ok && v != h.NanoCpus {
			return false
		}
		if !live {
			return r.State.Status == "exited"
		}
		if r.State.Status != "running" {
			return false
		}
		if r.State.Health == nil || r.State.Health.Status == "healthy" {
			if i > 0 {
				return true
			}
		} else if r.State.Health.Status != "starting" {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}
func (e engine) remove(id, name string) bool {
	r, _, ok := e.inspect(id)
	if !ok || r.Name != "/"+name || r.State.Status != "exited" && r.State.Status != "created" {
		return false
	}
	return e.call("DELETE", "/containers/"+id+"?force=0&v=0", nil, nil)
}
func (e engine) update(id string, values map[string]any) bool {
	var response struct{ Warnings []string }
	return e.call("POST", "/containers/"+id+"/update", values, &response) && len(response.Warnings) == 0
}
func (x *change) apply(e engine) string {
	id := x.ID
	running := x.info.State.Status == "running"
	switch x.Action {
	case "delete":
		if e.remove(id, x.Name) {
			return "done"
		}
		return "uncertain"
	case "stop", "restart", "start":
		if running && (!e.action(id, "stop?t=-1") || !e.verify(id, x.Name, false, nil)) {
			return "uncertain"
		}
		if x.Action == "stop" || e.action(id, "start") && e.verify(id, x.Name, true, nil) {
			return "done"
		}
		if !running && e.action(id, "stop?t=-1") && e.verify(id, x.Name, false, nil) {
			return "reverted"
		}
		return "uncertain"
	}
	if !e.allowed() {
		return "refused"
	}
	if x.file != nil && !x.file.swap(false) {
		return "conflict"
	}
	result := "uncertain"
	if x.Action == "port" {
		result = x.replace(e)
	} else if e.update(id, x.updated) && e.verify(id, x.Name, running, x.updated) {
		result = "done"
	} else if e.update(id, x.original) && e.verify(id, x.Name, running, x.original) {
		result = "reverted"
	}
	if x.file != nil && result == "done" && !x.file.matches(x.file.after) {
		return "uncertain"
	}
	if x.file != nil && result != "done" && (!x.file.swap(true) || !x.file.matches(x.file.before)) {
		return "uncertain"
	}
	return result
}
func (x *change) replace(e engine) string {
	// No mount, writable root or custom network is accepted here. Keep the old
	// object intact until the pinned replacement has passed verification.
	backup := "ndm-" + x.ID[:24]
	var config, host map[string]json.RawMessage
	if json.Unmarshal(x.raw["Config"], &config) != nil || json.Unmarshal(x.raw["HostConfig"], &host) != nil {
		return "refused"
	}
	pins := x.info.HostConfig.PortBindings
	pins[x.key][0].HostPort = x.after
	host["PortBindings"], _ = json.Marshal(pins)
	config["Image"], _ = json.Marshal(x.info.Image)
	config["HostConfig"], _ = json.Marshal(host)
	if !e.action(x.ID, "stop?t=-1") || !e.verify(x.ID, x.Name, false, nil) {
		return "uncertain"
	}
	rename := func(name string) bool { return e.action(x.ID, "rename?name="+url.QueryEscape(name)) }
	renamed := rename(backup)
	var next struct {
		ID       string
		Warnings []string
	}
	if renamed && e.call("POST", "/containers/create?name="+url.QueryEscape(x.Name), config, &next) && validID(next.ID) {
		if len(next.Warnings) == 0 && e.action(next.ID, "start") && e.verify(next.ID, x.Name, true, nil) {
			r, _, ok := e.inspect(next.ID)
			if ok && r.Image == x.info.Image && reflect.DeepEqual(r.HostConfig.PortBindings, pins) && r.HostConfig.ReadonlyRootfs && r.HostConfig.NetworkMode == x.info.HostConfig.NetworkMode {
				if e.remove(x.ID, backup) {
					return "done"
				}
				// Do not destroy a verified replacement after an ambiguous DELETE.
				return "uncertain"
			}
		}
		r, _, ok := e.inspect(next.ID)
		if !ok || r.Name != "/"+x.Name {
			return "uncertain"
		}
		if r.State.Status == "running" && !e.action(next.ID, "stop?t=-1") {
			return "uncertain"
		}
		if !e.remove(next.ID, x.Name) {
			return "uncertain"
		}
	}
	if (!renamed || rename(x.Name)) && e.action(x.ID, "start") && e.verify(x.ID, x.Name, true, nil) {
		return "reverted"
	}
	return "uncertain"
}

func (f *projectFile) matches(content []byte) bool {
	data, err := os.ReadFile(f.path)
	return err == nil && bytes.Equal(data, content)
}
