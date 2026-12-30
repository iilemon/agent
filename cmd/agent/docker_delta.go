package main

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/metadata"

	"github.com/nezhahq/agent/pkg/dockerdiscovery"
	pb "github.com/nezhahq/agent/proto"
)

func dockerDeltaAccepted(md metadata.MD) bool {
	v := md.Get(dockerDeltaCapability)
	return len(v) == 1 && v[0] == "2"
}

func compactAccepted(md metadata.MD) bool {
	v := md.Get("nezha-docker-compact")
	return len(v) == 1 && v[0] == "1"
}

func signalsAccepted(md metadata.MD) bool {
	v := md.Get("nezha-docker-signals")
	return len(v) == 1 && v[0] == "1"
}

type dockerSession struct {
	shortKeys          bool
	alerts, engineDown bool
	network            bool
	signals            bool
	startRetry         time.Duration

	compact bool

	ops    chan string
	resync chan struct{}
	pulse  atomic.Pointer[dockerPulse]
}
type dockerPulse struct {
	seq     uint64
	checked time.Time
	polling bool
}

// Reuse the existing task keepalive. Send an elapsed duration instead of
// assuming the dashboard and agent clocks are synchronized.
func (d *dockerSession) heartbeat(now time.Time) string {
	p := d.pulse.Load()
	if p == nil {
		return ""
	}
	mode := "e"
	if p.polling {
		mode = "p"
	}
	return strconv.FormatUint(p.seq, 10) + ":" + strconv.FormatInt(max(0, int64(now.Sub(p.checked)/time.Second)), 10) + ":" + mode
}

type dockerEdit struct {
	Name   string `json:"n"`
	State  string `json:"s"`
	Health string `json:"h,omitempty"`
}
type dockerFrame struct {
	Epoch   uint64                       `json:"epoch,omitempty"`
	Sampled int64                        `json:"sampled,omitempty"`
	Edit    map[string]dockerEdit        `json:"edit,omitempty"`
	Full    *[]dockerdiscovery.Container `json:"full,omitempty"`
	Upsert  []dockerdiscovery.Container  `json:"upsert,omitempty"`
	Remove  []string                     `json:"remove,omitempty"`
}

type dockerSender struct {
	shortKeys bool
	epoch     uint64
	compact   bool
	seq       uint64
	last      []dockerdiscovery.Container
	fullAt    time.Time
	failed    bool
}

// A ^ prefix is outside Docker's image alphabet. References are local to one
// vector and never survive a reconnect, removal or stream ownership change.
func packImages(rows []dockerdiscovery.Container) *[]dockerdiscovery.Container {
	seen := make(map[string]int, len(rows))
	out := rows
	copied := false
	for i, r := range rows {
		k := r.Image
		if j, found := seen[k]; found {
			if !copied {
				out = append([]dockerdiscovery.Container(nil), rows...)
				copied = true
			}
			out[i].Image = "^" + strconv.Itoa(j)
		} else {
			seen[k] = i
		}
	}
	return &out
}
func (s *dockerSender) sample(rows []dockerdiscovery.Container, now time.Time, force bool) *pb.TaskResult {
	var data []byte
	frame := dockerFrame{}
	if rows != nil {
		// Cap network metadata before comparing, so a stable overflow does not
		// generate a stream of identical replacement frames.
		budget := 256 << 10
		for i, r := range rows {
			if len(r.Ports) > budget && len(r.Ports) > 2 {
				rows[i].Ports = `"limit"`
			} else {
				budget -= len(r.Ports)
			}
		}
		if s.last == nil || force || now.Sub(s.fullAt) >= time.Hour {
			frame.Full = &rows
			if s.compact {
				frame.Full = packImages(rows)
			}
		} else {
			byID := make(map[string]dockerdiscovery.Container, len(s.last))
			for _, r := range s.last {
				byID[r.ID] = r
			}
			for _, r := range rows {
				prev, found := byID[r.ID]
				if prev != r {
					if s.compact && found && prev.Image == r.Image && prev.Created == r.Created && prev.Started == r.Started && prev.Mode == r.Mode && prev.Compose == r.Compose && prev.Ports == r.Ports && prev.Crash == r.Crash && prev.Restarts == r.Restarts {
						if frame.Edit == nil {
							frame.Edit = make(map[string]dockerEdit)
						}
						frame.Edit[r.ID] = dockerEdit{r.Name, r.State, r.Health}
					} else {
						frame.Upsert = append(frame.Upsert, r)
					}
				}
				delete(byID, r.ID)
			}
			for id := range byID {
				frame.Remove = append(frame.Remove, id)
			}
			if len(frame.Remove)+len(frame.Upsert)+len(frame.Edit) == 0 && !s.failed {
				return nil
			}
		}
		if s.compact && len(frame.Upsert) > 1 {
			frame.Upsert = *packImages(frame.Upsert)
		}
		// Include a clock reference only in reports carrying start times or event evidence.
		for _, row := range rows {
			if row.Started != 0 || row.Restarts != "" || row.Crash {
				frame.Sampled = now.Unix()
				if frame.Full == nil && len(frame.Remove)+len(frame.Upsert)+len(frame.Edit) == 0 {
					frame.Full = &rows
				}
				break
			}
		}
		if frame.Full != nil {
			frame.Epoch = s.epoch
		}
		data, _ = json.Marshal(frame)
		if len(data) > 512<<10 {
			frame = dockerFrame{Full: &rows, Sampled: frame.Sampled, Epoch: s.epoch}
			if s.compact {
				frame.Full = packImages(rows)
			}
			data, _ = json.Marshal(frame)
		}
	}
	if len(data) == 0 || len(data) > 512<<10 {
		if s.failed {
			return nil
		}
		s.failed = true
		s.seq++
		return &pb.TaskResult{Type: dockerReportV2, Id: s.seq}
	}
	if frame.Full != nil {
		s.fullAt = now
	}
	s.seq++
	if s.shortKeys {
		data = dockerKeys(data)
	}
	s.last = rows
	s.failed = false
	return &pb.TaskResult{Type: dockerReportV2, Id: s.seq, Successful: true, Data: string(data)}
}

func (d *dockerSession) run(tasks *requestTaskSession, socket string) {
	ctx, cancel := context.WithCancel(tasks.Context())
	var signals *dockerdiscovery.Signals
	if d.signals || d.alerts {
		signals = new(dockerdiscovery.Signals)
	}
	mode, dirty, done := make(chan bool, 2), make(chan struct{}, 1), make(chan struct{})
	go func() {
		defer close(done)
		dockerdiscovery.Watch(ctx, socket, mode, dirty, signals)
	}()
	defer func() { cancel(); <-done }()
	d.loop(ctx, mode, dirty, func() []dockerdiscovery.Container {
		rows, err := dockerdiscovery.List(ctx, socket)
		_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
		d.engineDown = d.alerts && dockerdiscovery.EngineDown(err, proxy)
		if !d.network {
			stripNetwork(rows)
		}
		if signals != nil && rows != nil {
			if d.signals {
				d.startRetry = signals.Backfill(ctx, socket, proxy, rows)
			}
			signals.Apply(rows)
			for i := range rows {
				if !d.alerts {
					rows[i].Crash = false
					rows[i].Restarts = ""
				}
				if !d.signals {
					rows[i].Started = 0
				}
			}
		}
		return rows
	}, tasks.Send)
}

// One reconciliation loop owns the baseline. Events only move the next
// check earlier; a continuous burst cannot postpone it. Failed reads never
// become removals, and subscriptions are restored independently.
func (d *dockerSession) loop(ctx context.Context, mode <-chan bool, dirty <-chan struct{}, read func() []dockerdiscovery.Container, send func(*pb.TaskResult) error) {
	state := dockerSender{shortKeys: d.shortKeys, compact: d.compact}
	var active, force, down bool
	select {
	case active = <-mode:
	case <-ctx.Done():
		return
	}
	if d.alerts && active {
		state.epoch = 1
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	var due, last time.Time
	fallback := dockerPollInterval()
	retry := time.Second * 2
	schedule := func(delay time.Duration) {
		when := time.Now().Add(delay)
		if minNext := last.Add(time.Second); when.Before(minNext) {
			when = minNext
		}
		if due.IsZero() || when.Before(due) {
			due = when
			timer.Reset(time.Until(due))
		}
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case up := <-mode:
			active = up
			if d.alerts {
				if up {
					state.epoch = state.seq + 1
				} else {
					state.epoch = 0
				}
			}
			if up {
				force = true
			}
			if !state.failed {
				schedule(0)
			}
		case <-d.resync:
			force = true
			if !state.failed {
				schedule(0)
			}
		case <-dirty:
			if !state.failed {
				schedule(750 * time.Millisecond)
			}
		case <-timer.C:
			due = time.Time{}
			rows := read()
			last = time.Now()
			if ctx.Err() != nil {
				return
			}
			if down != d.engineDown && rows == nil {
				state.failed = false
			}
			result := state.sample(rows, last, force)
			down = d.engineDown
			if result != nil && !result.Successful && down {
				result.Data = "engine"
			}
			if result != nil && send(result) != nil {
				return
			}
			d.pulse.Store(&dockerPulse{state.seq, last, !active})
			if state.failed {
				schedule(retry)
				retry = min(2*retry, time.Minute)
				continue
			}
			retry = 2 * time.Second
			force = false
			interval := 5 * time.Minute
			if !active {
				interval = fallback
			}
			if d.startRetry > 0 {
				interval = min(interval, d.startRetry)
			}
			schedule(min(interval, time.Until(state.fullAt.Add(time.Hour))))
		}
	}
}
