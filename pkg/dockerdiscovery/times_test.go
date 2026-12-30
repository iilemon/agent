package dockerdiscovery

import (
	"fmt"
	"strings"
	"testing"
)

func TestDockerObservedTimes(t *testing.T) {
	id := strings.Repeat("a", 64)
	rows, err := decode(strings.NewReader(fmt.Sprintf(`[{"Id":"%s","Names":["/one"],"Image":"example","State":"running","Created":1700000000,"Status":"Up 12 hours"}]`, id)))
	if err != nil || rows[0].Created != 1700000000 || rows[0].Started != 0 {
		t.Fatal(rows, err)
	}
	var s Signals
	event := func(action string, n int64) {
		s.observe([]byte(fmt.Sprintf(`{"Type":"container","Action":"%s","Actor":{"ID":"%s"},"timeNano":%d}`, action, id, n*1e9)))
		s.Apply(rows)
	}
	event("start", 1700000040)
	event("start", 1700000020)
	if rows[0].Started != 1700000040 {
		t.Fatal(rows)
	}
	event("die", 1700000050)
	if rows[0].Started != 0 {
		t.Fatal(rows)
	}
	event("start", 1700000060)
	if rows[0].Started != 1700000060 {
		t.Fatal(rows)
	}
	s.disconnected()
	rows[0].Started = 0
	s.Apply(rows)
	if rows[0].Started != 0 {
		t.Fatal(rows)
	}
}
