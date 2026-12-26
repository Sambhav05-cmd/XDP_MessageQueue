package main

import (
	"errors"
	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("../../mq.o")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Maps["queues"].InnerMap.Type != ebpf.RingBuf || spec.Programs["ingest"] == nil || spec.Programs["dispatch"].AttachType != ebpf.AttachXDPCPUMap {
		t.Fatal("invalid object")
	}
	for _, name := range []string{"broker_ip", "mode"} {
		if err := spec.Variables[name].Set(uint32(1)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPartition(t *testing.T) {
	var out []frame
	p := partition{disk: discardLog{}, number: 2, waiting: make(map[key]poll), send: func(_ netip.AddrPort, f frame) { out = append(out, f) }}
	now := time.Now()
	peer := netip.MustParseAddrPort("127.0.0.1:4000")
	fetch := frame{2, 2, 0, 10}
	p.handle(peer, fetch, now)
	p.handle(peer, fetch, now)
	fetch[7] = 1
	p.handle(peer, fetch, now)
	if len(out) != 0 || len(p.waiting) != 2 {
		t.Fatal("pending polls")
	}
	pub := frame{1}
	pub[17] = 42
	p.handle(peer, pub, now)
	if len(out) != 3 || out[0][0] != 3 || out[1][0] != 4 || out[2][17] != 42 || len(p.waiting) != 0 {
		t.Fatal("wake")
	}
	p.handle(peer, fetch, now)
	if out[3][17] != 42 {
		t.Fatal("replay")
	}
	fetch[15] = 1
	p.handle(peer, fetch, now)
	p.expire(now.Add(10 * time.Millisecond))
	if len(out) != 5 || out[4][0] != 5 {
		t.Fatal("timeout")
	}
	for i := 1; i <= 10000; i++ {
		order.PutUint64(pub[8:], uint64(i))
		p.handle(peer, pub, now)
		if order.Uint64(out[4+i][8:]) != uint64(i) {
			t.Fatal("offset", i)
		}
	}
}

// TestRun executes synthetic packets without attaching to a network interface.
func TestRun(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("../../mq.o")
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.Variables["broker_ip"].Set(uint32(0x0a000002)); err != nil {
		t.Fatal(err)
	}
	if err := resizeCPUMaps(spec); err != nil {
		t.Fatal(err)
	}
	c, err := ebpf.NewCollection(spec)
	if errors.Is(err, unix.EPERM) && os.Getenv("REQUIRE_BPF") == "" {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for id, topic := range []topicRange{{0, 2}, {2, 1}} {
		if err := c.Maps["topics"].Put(uint32(id), topic); err != nil {
			t.Fatal(err)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var mask unix.CPUSet
	if err := unix.SchedGetaffinity(0, &mask); err != nil {
		t.Fatal(err)
	}
	defer unix.SchedSetaffinity(0, &mask)
	cpus, err := cpuPool(nil, mask)
	if err != nil {
		t.Fatal(err)
	}
	cpu := cpus[len(cpus)-1]
	if err := pin(0, cpus[0]); err != nil {
		t.Fatal(err)
	}
	r, err := registerCPU(c, spec, cpu)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for i := 0; i < 3; i++ {
		if err := c.Maps["owners"].Put(uint32(i), uint32(cpu)); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	var replies []frame
	parts := make(shard)
	for _, id := range []partitionID{{0, 0}, {0, 1}, {1, 0}} {
		p := &partition{topic: id.topic, number: id.number, send: func(_ netip.AddrPort, f frame) { replies = append(replies, f) }}
		file, err := p.recoverLog(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		parts[id] = p
	}
	pkt := packet()
	h := uint32(2166136261)
	for _, v := range []uint32{0x0a000001, 0x0a000002, 4000, 9092, 17} {
		h = (h ^ v) * 16777619
	}
	target := (h ^ (h >> 16)) % 2
	for i, op := range []byte{1, 1, 2, 1, 2} {
		pkt[42] = op
		if op == 2 {
			target ^= 1
			pkt[43] = byte(target)
		}
		if i >= 3 {
			pkt[58] = 1
			pkt[43] = 0
			target = 2
		}
		action, _, err := c.Programs["ingest"].Test(pkt)
		if err != nil || action != 4 {
			t.Fatalf("redirect %d: %v", action, err)
		}
		// Run a synthetic live frame through the actual CPUMAP queue.
		// The only configured target is dispatch, which consumes the frame.
		_, err = c.Programs["ingest"].Run(&ebpf.RunOptions{Data: pkt, Flags: unix.BPF_F_TEST_XDP_LIVE_FRAMES, Repeat: 1})
		if err != nil {
			t.Fatal(err)
		}

		r.SetDeadline(time.Now().Add(time.Second))
		rec, err := r.Read()
		if err != nil || len(rec.RawSample) != eventSize || rec.RawSample[6] != op || rec.RawSample[7] != byte(target%2) || order.Uint64(rec.RawSample[14:]) != []uint64{0, 1, 0, 0, 0}[i] {
			t.Fatalf("ring event %v %v", rec, err)
		}
		if err := parts.consume(rec.RawSample); err != nil {
			t.Fatal(err)
		}
		if len(replies) != i+1 || replies[i][0] != []byte{3, 3, 5, 3, 4}[i] {
			t.Fatal(replies)
		}

	}
}

func TestTopics(t *testing.T) {
	topics, err := layout([]int{2, 3})
	if err != nil || topics[0] != (topicRange{0, 2}) || topics[1] != (topicRange{2, 3}) {
		t.Fatal(topics, err)
	}
	for _, args := range [][]int{{0}, {2, 63}, {-1}} {
		if _, err := layout(args); err == nil {
			t.Fatal(args)
		}
	}
	var replies []frame
	var parts [2]partition
	for i := range parts {
		parts[i] = partition{disk: discardLog{}, topic: byte(i), waiting: make(map[key]poll), send: func(_ netip.AddrPort, f frame) { replies = append(replies, f) }}
	}
	now := time.Now()
	peer := netip.MustParseAddrPort("127.0.0.1:4000")
	parts[0].handle(peer, frame{2, 0, 0, 100}, now)
	parts[1].handle(peer, frame{0: 1, 16: 1, 17: 42}, now)
	if len(replies) != 1 || replies[0][16] != 1 || len(parts[0].waiting) != 1 {
		t.Fatal("cross-topic wakeup")
	}
	parts[0].handle(peer, frame{0: 1, 17: 99}, now)
	if len(replies) != 3 || replies[2][17] != 99 || replies[2][16] != 0 || order.Uint64(replies[1][8:]) != 0 {
		t.Fatal("topic isolation")
	}
}

func packet() []byte {
	pkt := make([]byte, 123)
	pkt[12] = 8
	pkt[14] = 0x45
	pkt[17] = 109
	pkt[23] = 17
	pkt[26] = 10
	pkt[29] = 1
	pkt[30] = 10
	pkt[33] = 2
	order.PutUint16(pkt[34:], 4000)
	order.PutUint16(pkt[36:], 9092)
	pkt[39] = 89
	pkt[0], pkt[6] = 2, 4
	return pkt
}

func TestBenchmarkPackets(t *testing.T) {
	for _, name := range []string{"drop", "echo"} {
		t.Run(name, func(t *testing.T) {
			spec, err := ebpf.LoadCollectionSpec("../../mq.o")
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range map[string]uint32{"broker_ip": 0x0a000002, "mode": modes[name]} {
				if err := spec.Variables[k].Set(v); err != nil {
					t.Fatal(err)
				}
			}
			if err := resizeCPUMaps(spec); err != nil {
				t.Fatal(err)
			}
			c, err := ebpf.NewCollection(spec)
			if errors.Is(err, unix.EPERM) && os.Getenv("REQUIRE_BPF") == "" {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Maps["topics"].Put(uint32(0), topicRange{0, 1}); err != nil {
				t.Fatal(err)
			}
			pkt := packet()
			pkt[42] = 8
			action, out, err := c.Programs["ingest"].Test(pkt)
			if err != nil {
				t.Fatal(err)
			}
			if name == "echo" {
				if action != 3 || len(out) != len(pkt) || out[0] != 4 || out[6] != 2 || out[29] != 2 || out[33] != 1 || order.Uint16(out[34:]) != 9092 || order.Uint16(out[36:]) != 4000 || out[42] != 8 {
					t.Fatalf("bad echo %d %x", action, out)
				}
			} else if action != 1 {
				t.Fatal(action)
			}
			pkt[42] = 1
			if action, _, err := c.Programs["ingest"].Test(pkt); err != nil || action != 1 {
				t.Fatal(action, err)
			}
			var samples []counters
			if err := c.Maps["stats"].Lookup(uint32(0), &samples); err != nil {
				t.Fatal(err)
			}
			var total uint64
			for _, v := range samples {
				total += v.Requests
			}
			if total != 1 {
				t.Fatal(total)
			}
		})
	}
}

type discardLog struct{}

func (discardLog) Write(b []byte) (int, error) { return len(b), nil }
func (discardLog) Sync() error                 { return nil }
