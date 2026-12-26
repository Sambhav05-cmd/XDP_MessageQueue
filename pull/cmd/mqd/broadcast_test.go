package main

import (
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestBroadcastFallback(t *testing.T) {
	var replies []netip.AddrPort
	p := &partition{delivery: "polling", disk: discardLog{}, waiting: make(map[key]poll), send: func(peer netip.AddrPort, f frame) {
		if f[0] == 4 {
			replies = append(replies, peer)
		}
	}}
	var event [broadcastEventSize]byte
	event[6], event[23] = 1, 42
	for i := 0; i < 10; i++ {
		peer := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.1"), uint16(4000+i))
		if err := p.handle(peer, frame{0: 2, 2: 100, 7: 9}, time.Now()); err != nil {
			t.Fatal(err)
		}
		if i < 8 {
			slot := event[87+10*i:]
			copy(slot, peer.Addr().AsSlice())
			order.PutUint16(slot[4:], peer.Port())
			order.PutUint32(slot[6:], 9)
		}
	}
	parts := shard{{}: p}
	if err := parts.consume(event[:]); err != nil {
		t.Fatal(err)
	}
	if len(replies) != 2 || len(p.waiting) != 0 || len(p.log) != 1 || p.log[0][0] != 42 {
		t.Fatal(replies)
	}
	for _, peer := range replies {
		if peer.Port() < 4008 {
			t.Fatal("duplicate", peer)
		}
	}
}

// Load without attaching. The separate broadcast target provides the object.
func TestBroadcastObject(t *testing.T) {
	path := os.Getenv("BROADCAST_OBJECT")
	if path == "" {
		t.Skip("run make -C broadcast test")
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Programs["replicate"].AttachType != ebpf.AttachTCXIngress || spec.Maps["handoffs"].ValueSize != 180 {
		t.Fatal("invalid fanout ABI")
	}
	if err = resizeCPUMaps(spec); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]uint32{"delivery": 1, "broker_ifindex": 1, "broker_ip": 0x0a000002} {
		if err = spec.Variables[k].Set(v); err != nil {
			t.Fatal(err)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if errors.Is(err, unix.EPERM) && os.Getenv("REQUIRE_BPF") == "" {
		t.Skip(err)
	}
	if err != nil {
		t.Fatalf("%+v", err)
	}
	coll.Close()
}

func TestBroadcastRetry(t *testing.T) {
	var replies []frame
	p := partition{disk: discardLog{}, send: func(_ netip.AddrPort, f frame) { replies = append(replies, f) }}
	peer := netip.MustParseAddrPort("192.168.1.14:4000")
	for _, op := range []byte{1, 9} {
		if err := p.handle(peer, frame{0: op, 7: 12, 17: 42}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if len(p.log) != 1 || len(replies) != 2 || replies[0] != replies[1] || replies[0][0] != 3 {
		t.Fatal("expected one append and two identical ACKs")
	}
}
