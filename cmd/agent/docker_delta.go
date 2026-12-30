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
	resumed, timeEdit  bool
	refill             func(*dockerSender) (dockerFrame, bool)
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
	Started *int64 `json:"t,omitempty"`
	Name    string `json:"n"`
	State   string `json:"s"`
	Health  string `json:"h,omitempty"`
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
	timeEdit  bool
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
func (s *dockerSender) change(frame *dockerFrame, prev, r dockerdiscovery.Container) {
	if s.compact {
		edit := dockerEdit{Name: r.Name, State: r.State, Health: r.Health}
		prev.Name, prev.State, prev.Health = r.Name, r.State, r.Health
		if s.timeEdit && prev.Started != r.Started {
			stamp := r.Started
			edit.Started = &stamp
			prev.Started = stamp
		}
		if prev == r {
			if frame.Edit == nil {
				frame.Edit = make(map[string]dockerEdit)
			}
			frame.Edit[r.ID] = edit
			return
		}
	}
	frame.Upsert = append(frame.Upsert, r)
}

func (s *dockerSender) sample(rows []dockerdiscovery.Container, now time.Time, force bool) *pb.TaskResult {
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
			byID := make(map[string]int, len(s.last))
			for i, r := range s.last {
				byID[r.ID] = i
			}
			for _, r := range rows {
				if i, found := byID[r.ID]; !found {
					frame.Upsert = append(frame.Upsert, r)
				} else if prev := s.last[i]; prev != r {
					s.change(&frame, prev, r)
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
	}
	return s.encode(frame, rows, now)
}
func (s *dockerSender) encode(frame dockerFrame, rows []dockerdiscovery.Container, now time.Time) *pb.TaskResult {
	var data []byte
	if rows != nil {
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

func (d *dockerSession) run(tasks *requestTaskSession, w *dockerWatch) {
	ctx := tasks.Context()
	signals, socket := w.signals, w.socket
	_, proxy := os.LookupEnv("NDM_DOCKER_PROXY")
	if d.signals {
		d.refill = func(s *dockerSender) (dockerFrame, bool) {
			d.startRetry = signals.Backfill(ctx, socket, proxy, s.last)
			var f dockerFrame
			ok := signals.VisitStarts(s.last, func(i int, stamp int64) {
				prev := s.last[i]
				s.last[i].Started = stamp
				s.change(&f, prev, s.last[i])
			})
			return f, ok
		}
	}
	d.loop(ctx, w.mode, w.dirty, func() []dockerdiscovery.Container {
		rows, err := dockerdiscovery.List(ctx, socket)
		d.engineDown = d.alerts && dockerdiscovery.EngineDown(err, proxy)
		if !d.network {
			stripNetwork(rows)
		}
		if signals != nil && err != nil && ctx.Err() == nil {
			signals.Invalidate()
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
	state := dockerSender{shortKeys: d.shortKeys, compact: d.compact, timeEdit: d.timeEdit}
	var force, down bool
	active := d.resumed
	if !active {
		select {
		case active = <-mode:
		case <-ctx.Done():
			return
		}
	}
	if d.alerts && active {
		state.epoch = 1
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	var due, last, checked, nextList time.Time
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
			nextList = time.Time{}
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
			nextList = time.Time{}
			if !state.failed {
				schedule(750 * time.Millisecond)
			}
		case <-timer.C:
			due = time.Time{}
			var result *pb.TaskResult
			now := time.Now()
			// A budget retry is not a new inventory check. Reuse the sender's
			// only baseline, never move the reconciliation or freshness deadline.
			refill := active && d.refill != nil && !state.failed && !force && now.Before(nextList) && now.Sub(state.fullAt) < time.Hour && len(mode)+len(dirty) == 0
			if refill {
				frame, ok := d.refill(&state)
				refill = ok && len(mode)+len(dirty) == 0
				if !refill {
					// A concurrent invalidation can revoke an in-place edit.
					force = len(frame.Edit)+len(frame.Upsert) > 0
				} else if len(frame.Edit)+len(frame.Upsert) > 0 {
					result = state.encode(frame, state.last, time.Now())
					if state.failed {
						force = true
					}
				}
			}
			if !refill {
				rows := read()
				checked = time.Now()
				if down != d.engineDown && rows == nil {
					state.failed = false
				}
				result = state.sample(rows, checked, force)
				nextList = checked.Add(5 * time.Minute)
				if !active {
					nextList = checked.Add(fallback)
				}
			}
			last = time.Now()
			if ctx.Err() != nil {
				return
			}
			down = d.engineDown
			if result != nil && !result.Successful && down {
				result.Data = "engine"
			}
			if result != nil && send(result) != nil {
				return
			}
			d.pulse.Store(&dockerPulse{state.seq, checked, !active})
			if state.failed {
				schedule(retry)
				retry = min(2*retry, time.Minute)
				continue
			}
			retry = 2 * time.Second
			force = false
			interval := time.Until(nextList)
			if d.startRetry > 0 {
				interval = min(interval, d.startRetry)
			}
			schedule(min(interval, time.Until(state.fullAt.Add(time.Hour))))
		}
	}
}
