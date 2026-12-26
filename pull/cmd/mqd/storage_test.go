package main

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"
)

type testDisk struct {
	short   bool
	synced  bool
	failure error
}

func (d *testDisk) Write(b []byte) (int, error) {
	if d.short {
		return len(b) - 1, nil
	}
	return len(b), nil
}

func (d *testDisk) Sync() error {
	d.synced = d.failure == nil
	return d.failure
}

func TestDurabilityBarrier(t *testing.T) {
	for _, d := range []*testDisk{{}, {short: true}, {failure: errors.New("sync failed")}} {
		var statuses []byte
		p := partition{disk: d, waiting: make(map[key]poll), send: func(_ netip.AddrPort, f frame) {
			if !d.synced {
				t.Fatal("reply before successful sync")
			}
			statuses = append(statuses, f[0])
		}}
		peer := netip.MustParseAddrPort("127.0.0.1:4000")
		if err := p.handle(peer, frame{2, 0, 100, 0}, time.Now()); err != nil {
			t.Fatal(err)
		}
		err := p.handle(peer, frame{1}, time.Now())
		if d.short || d.failure != nil {
			if err == nil || len(statuses) != 0 || len(p.log) != 0 || (d.short && !errors.Is(err, io.ErrShortWrite)) {
				t.Fatal(err, statuses)
			}
		} else if err != nil || len(statuses) != 2 || statuses[0] != 3 || statuses[1] != 4 {
			t.Fatal(err, statuses)
		}
	}
}

func TestShardRecovery(t *testing.T) {
	dir := t.TempDir() + "/logs"
	if err := prepareDir(dir); err != nil {
		t.Fatal(err)
	}
	var replies []frame
	open := func(topic byte) (*partition, *os.File) {
		p := &partition{topic: topic, send: func(_ netip.AddrPort, f frame) { replies = append(replies, f) }}
		file, err := p.recoverLog(dir)
		if err != nil {
			t.Fatal(err)
		}
		return p, file
	}
	a, fa := open(0)
	b, fb := open(1)
	if err := syncDir(dir); err != nil {
		t.Fatal(err)
	}
	parts := shard{{0, 0}: a, {1, 0}: b}
	event := func(topic, op, offset, payload byte) []byte {
		data := make([]byte, eventSize)
		data[6], data[21], data[22], data[23] = op, offset, topic, payload
		return data
	}
	for _, data := range [][]byte{event(0, 1, 0, 42), event(1, 1, 0, 33), event(0, 1, 1, 55)} {
		if err := parts.consume(data); err != nil {
			t.Fatal(err)
		}
	}
	if len(replies) != 3 || replies[2][15] != 1 || b.log[0][0] != 33 {
		t.Fatal(replies)
	}
	if parts.consume(event(0, 1, 4, 0)) == nil || len(replies) != 3 {
		t.Fatal("accepted gap")
	}
	if _, err := fa.Write([]byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	fa.Close()
	fb.Close()
	a, fa = open(0)
	parts[partitionID{}] = a
	if err := parts.consume(event(0, 2, 1, 0)); err != nil || replies[3][17] != 55 {
		t.Fatal(err, replies)
	}
	if err := parts.consume(event(0, 1, 2, 99)); err != nil {
		t.Fatal(err)
	}
	fa.Close()
	a, fa = open(0)
	if len(a.log) != 3 || a.log[2][0] != 99 {
		t.Fatal(a.log)
	}
	if _, err := fa.Write(make([]byte, len(record{}))); err != nil {
		t.Fatal(err)
	}
	fa.Close()
	if _, err := new(partition).recoverLog(dir); err == nil {
		t.Fatal("accepted corrupt record")
	}
}
