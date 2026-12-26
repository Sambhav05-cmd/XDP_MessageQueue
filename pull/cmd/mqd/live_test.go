package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestSplitDelivery(t *testing.T) {
	for _, mode := range []string{"polling", "registry"} {
		t.Run(mode, func(t *testing.T) {
			a := netip.MustParseAddrPort("10.0.0.1:3000")
			b := netip.MustParseAddrPort("10.0.0.2:4000")
			producer := netip.MustParseAddrPort("10.0.0.3:5000")
			replies := make(map[netip.AddrPort][]frame)
			p := &partition{delivery: mode, log: []message{{42}}, disk: discardLog{}, waiting: make(map[key]poll),
				send: func(peer netip.AddrPort, f frame) { replies[peer] = append(replies[peer], f) }}
			parts := shard{{0, 0}: p}
			submit := func(peer netip.AddrPort, f frame, sent key) {
				t.Helper()
				var event [eventSize]byte
				copy(event[:], peer.Addr().AsSlice())
				order.PutUint16(event[4:], peer.Port())
				copy(event[6:], f[:])
				if sent.peer.IsValid() {
					copy(event[87:], sent.peer.Addr().AsSlice())
					order.PutUint16(event[91:], sent.peer.Port())
					order.PutUint32(event[93:], sent.id)
				}
				if err := parts.consume(event[:]); err != nil {
					t.Fatal(err)
				}
			}
			// Two clients issue the same ID and range. Only one gets the direct copy.
			for _, peer := range []netip.AddrPort{a, b} {
				submit(peer, frame{0: 2, 2: 100, 7: 9, 20: 3}, key{})
				if len(replies[peer]) != 1 || replies[peer][0][17] != 42 {
					t.Fatal("missing historical prefix")
				}
			}
			submit(producer, frame{0: 1, 7: 7, 15: 1, 17: 33}, key{a, 9})
			if len(replies[a]) != 1 || len(replies[b]) != 2 || replies[b][1][17] != 33 {
				t.Fatal("duplicate or missing live copy")
			}
			submit(producer, frame{0: 1, 7: 8, 15: 2, 17: 44}, key{})
			if len(p.waiting) != 0 || len(replies[a]) != 2 || len(replies[b]) != 3 || p.log[2][0] != 44 {
				t.Fatal("fallback or retirement failed")
			}
			if len(replies[producer]) != 2 || replies[producer][0][0] != 3 || replies[producer][0][7] != 7 {
				t.Fatal("producer ACK corrupted")
			}
		})
	}
}

func TestRegistryWithoutPoll(t *testing.T) {
	peer := netip.MustParseAddrPort("10.0.0.1:3000")
	now := time.Now()
	var replies []frame
	p := partition{delivery: "registry", waiting: make(map[key]poll), disk: discardLog{}, send: func(_ netip.AddrPort, f frame) { replies = append(replies, f) }}
	send := func(f frame) {
		t.Helper()
		if err := p.handle(peer, f, now); err != nil {
			t.Fatal(err)
		}
	}
	send(frame{0: 2, 7: 1, 20: 3})
	send(frame{0: 2, 7: 2, 15: 1, 20: 1})
	if len(p.waiting) != 1 || len(replies) != 2 || replies[1][0] != 5 {
		t.Fatal("request replacement")
	}
	send(frame{0: 1})
	if len(replies) != 3 {
		t.Fatal("delivery below requested start")
	}
	send(frame{0: 1, 15: 1})
	if len(replies) != 5 || replies[4][0] != 4 || replies[4][7] != 2 || len(p.waiting) != 0 {
		t.Fatal("missing registry fallback")
	}
	send(frame{0: 2, 3: 10, 7: 3, 15: 2})
	p.expire(now.Add(time.Second))
	p.expire(now.Add(2 * time.Second))
	if len(replies) != 6 || len(p.waiting) != 1 {
		t.Fatal("expiry must only notify once")
	}
	send(frame{0: 1, 15: 2})
	if len(replies) != 8 || replies[7][0] != 4 {
		t.Fatal("missing post-timeout record")
	}
}

// Non-live dispatch tests never transmit packets. Supply a deterministic
// egress interface after registration so the test needs no ARP neighbour.
func TestLiveKernel(t *testing.T) {
	for _, mode := range []string{"polling", "registry"} {
		t.Run(mode, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("%+v", err)
				}
			}
			spec, err := ebpf.LoadCollectionSpec("../../mq.o")
			must(err)
			must(resizeCPUMaps(spec))
			for name, v := range map[string]uint32{"delivery": deliveries[mode], "broker_ip": 0x0a000002, "broker_ifindex": 1} {
				must(spec.Variables[name].Set(v))
			}
			c, err := ebpf.NewCollection(spec)
			if errors.Is(err, unix.EPERM) && os.Getenv("REQUIRE_BPF") == "" {
				t.Skip(err)
			}
			must(err)
			defer c.Close()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			var mask unix.CPUSet
			must(unix.SchedGetaffinity(0, &mask))
			defer unix.SchedSetaffinity(0, &mask)
			cpus, err := cpuPool(nil, mask)
			must(err)
			cpu := cpus[0]
			must(pin(0, cpu))
			reader, err := registerCPU(c, spec, cpu)
			must(err)
			defer reader.Close()
			must(c.Maps["owners"].Put(uint32(0), uint32(cpu)))
			must(c.Maps["topics"].Put(uint32(0), topicRange{0, 1}))
			dispatch := func(pkt []byte, want uint32) ([]byte, []byte) {
				t.Helper()
				action, out, err := c.Programs["dispatch"].Test(pkt)
				must(err)
				if action != want {
					t.Fatalf("action %d, expected %d", action, want)
				}
				reader.SetDeadline(time.Now().Add(time.Second))
				rec, err := reader.Read()
				must(err)
				if len(rec.RawSample) != eventSize {
					t.Fatal("ring ABI mismatch")
				}
				return out, rec.RawSample
			}
			pkt := packet()
			pkt[42], pkt[49], pkt[62] = 2, 77, 2
			if mode == "polling" {
				order.PutUint16(pkt[44:], 30000)
			}
			_, event := dispatch(pkt, 1)
			if event[6] != 2 || event[13] != 77 || event[26] != 2 {
				t.Fatal("lost FETCH")
			}
			var slot [56]byte
			must(c.Maps["consumers"].Lookup(uint32(0), &slot))
			if order.Uint16(slot[40:]) != 4000 || binary.NativeEndian.Uint64(slot[8:]) != 2 {
				t.Fatal("missing registration")
			}
			binary.NativeEndian.PutUint32(slot[36:], 1)
			slot[42], slot[48] = 2, 4
			must(c.Maps["consumers"].Put(uint32(0), slot))
			for i := byte(0); i < 2; i++ {
				pub := packet()
				pub[29], pub[42], pub[49], pub[59] = 3, 1, 88, 42
				order.PutUint16(pub[34:], 5000)
				reply, ring := dispatch(pub, 4)
				if reply[29] != 2 || reply[33] != 1 || order.Uint16(reply[36:]) != 4000 || reply[42] != 4 || reply[49] != 77 || reply[57] != i || reply[59] != 42 {
					t.Fatal("bad direct DATA")
				}
				if ring[3] != 3 || order.Uint16(ring[4:]) != 5000 || ring[6] != 1 || ring[13] != 88 || ring[21] != i || ring[23] != 42 || ring[90] != 1 || ring[96] != 77 {
					t.Fatal("bad persistence event")
				}
			}
			must(c.Maps["consumers"].Lookup(uint32(0), &slot))
			if (order.Uint16(slot[40:]) != 0) != (mode == "registry") {
				t.Fatal("wrong retention")
			}
		})
	}
}
