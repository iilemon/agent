package dockerdiscovery

import (
	"encoding/json"
	"sync"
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
	var e signalEvent
	if json.Unmarshal(line, &e) != nil || e.Type != "container" || e.TimeNano <= 0 || !idPattern.MatchString(e.Actor.ID) {
		return
	}
	id := e.Actor.ID
	s.mu.Lock()
	defer s.mu.Unlock()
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

	case "die":
		v.started = 0
	case "stop", "kill", "create":
		v.started = 0

	case "destroy":
		delete(s.byID, id)
		return
	default:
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
		return
	}
	alive := make(map[string]bool, len(rows))
	for i, r := range rows {
		alive[r.ID] = true
		v := s.byID[r.ID]
		rows[i].Started = 0
		if r.State == "running" && v.started >= r.Created {
			rows[i].Started = v.started
		}

	}
	for id := range s.byID {
		if !alive[id] {
			delete(s.byID, id)
		}
	}
}
