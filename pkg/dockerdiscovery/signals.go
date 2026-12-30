package dockerdiscovery

import (
	"encoding/json"
	"sync"
	"time"
)

type signalEvent struct {
	Type, Action string
	Actor        struct {
		ID string `json:"ID,omitempty"`
	}
	TimeNano int64 `json:"timeNano,omitempty"`
}
type signalState struct {
	started int64
	last    int64
}
type Signals struct {
	mu   sync.Mutex
	byID map[string]signalState
}

func (s *Signals) observe(line []byte) {
	s.observeAt(line, time.Now())
}

func (s *Signals) observeAt(line []byte, now time.Time) {
	var e signalEvent
	if json.Unmarshal(line, &e) != nil || e.Type != "container" {
		return
	}
	id := e.Actor.ID
	s.mu.Lock()
	defer s.mu.Unlock()
	switch e.Action {
	case "start", "restart", "create", "stop", "kill", "die", "destroy":
	default:
		return
	}
	// Never carry evidence through an ambiguous lifecycle event.
	if !validID(id) {
		s.byID = nil
		return
	}
	if age := now.Sub(time.Unix(0, e.TimeNano)); e.TimeNano <= 0 || age < -time.Second || age > 30*time.Second {
		delete(s.byID, id)
		return
	}
	if s.byID == nil {
		s.byID = map[string]signalState{}
	}
	v, ok := s.byID[id]
	if !ok && len(s.byID) >= 512 || e.TimeNano <= v.last {
		return
	}
	switch e.Action {
	case "start":
		v.started = e.TimeNano / 1e9
	case "restart":
		// Docker may emit restart just after start. It is not itself a start.
		if v.started == 0 || e.TimeNano/1e9-v.started > 5 {
			v.started = 0
		}
	case "die", "stop", "kill", "create":
		v.started = 0
	case "destroy":
		delete(s.byID, id)
		return
	}
	v.last = e.TimeNano
	s.byID[id] = v
}
func (s *Signals) disconnected() { s.mu.Lock(); defer s.mu.Unlock(); s.byID = nil }
func (s *Signals) Apply(rows []Container) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.byID) == 0 {
		for i := range rows {
			rows[i].Started = 0
		}
		return
	}
	alive := make(map[string]bool, len(rows))
	for i, r := range rows {
		alive[r.ID] = true
		v := s.byID[r.ID]
		rows[i].Started = 0
		if r.State == "running" && v.started >= r.Created {
			rows[i].Started = v.started
		} else if v.started != 0 {
			v.started = 0
			s.byID[r.ID] = v
		}
	}
	for id := range s.byID {
		if !alive[id] {
			delete(s.byID, id)
		}
	}
}
