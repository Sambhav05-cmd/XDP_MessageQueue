package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestDurableProgress(t *testing.T) {
	dir := t.TempDir()
	s := &progress{dir: dir, tail: 3}
	p := &partition{progress: s, log: make([]message, 3), waiting: make(map[key]poll), send: func(netip.AddrPort, frame) {}}
	peer := netip.MustParseAddrPort("127.0.0.1:4000")
	// Request [1, 6), then replay an earlier record with a smaller limit.
	for _, f := range []frame{{0: 2, 15: 1, 20: 5, 24: 7}, {0: 2, 24: 7}} {
		if err := p.handle(peer, f, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.lookup(7, nil); err != nil || got != (position{6, 0}) {
		t.Fatal(got, err)
	}
	next := uint64(4)
	if _, err := s.lookup(7, &next); err != errAhead {
		t.Fatal(err)
	}
	next = 2
	for range 2 {
		if _, err := s.lookup(7, &next); err != nil {
			t.Fatal(err)
		}
	}
	reopened := &progress{dir: dir, tail: 3}
	if got, err := reopened.lookup(7, nil); err != nil || got != (position{6, 2}) {
		t.Fatal(got, err)
	}
	next = 1
	if _, err := reopened.lookup(7, &next); err != errRegression {
		t.Fatal(err)
	}
	if _, err := reopened.lookup(8, &next); err != errAhead {
		t.Fatal(err)
	}
	other := &progress{dir: dir, part: partitionID{1, 0}, tail: 3}
	if got, err := other.lookup(7, nil); err != nil || got != (position{}) {
		t.Fatal(got, err)
	}
}
