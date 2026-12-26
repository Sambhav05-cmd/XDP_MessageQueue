package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%+v", err)
	}
}
func openTest(t *testing.T, path string) *queue {
	t.Helper()
	q, err := openQueue(path, time.Second)
	must(t, err)
	t.Cleanup(func() { q.file.Close() })
	return q
}

func TestPoliciesAndReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue")
	q := openTest(t, path)
	a := dest(1, netip.MustParseAddrPort("10.0.0.1:1000"))
	b := dest(2, netip.MustParseAddrPort("10.0.0.2:2000"))
	now := time.Now()
	for i := uint64(1); i <= 3; i++ {
		r := record{ID: i, Sticky: i == 1, Target: a, Payload: [64]byte{byte(i)}}
		if i == 3 {
			r.Target = target{}
		}
		must(t, q.accept(r, true, now))
	}
	var turn uint64
	var sent []record
	q.send = func(peer target, id uint64, attempt uint32, p [64]byte) {
		sent = append(sent, record{Target: peer, ID: id, Attempt: attempt, Payload: p})
	}
	must(t, q.retry(now.Add(2*time.Second), []target{b}, &turn))
	if len(sent) != 2 || sent[0].Target != b || sent[0].Attempt != 2 || sent[1].Attempt != 1 || sent[1].ID != 3 {
		t.Fatal(sent)
	}
	must(t, q.ack(2, a, 1))
	must(t, q.ack(2, b, 1))
	must(t, q.ack(2, a, 2))
	if q.pending.Len() != 3 {
		t.Fatal("stale ACK removed work")
	}
	must(t, q.ack(2, b, 2))
	must(t, q.ack(2, b, 2))
	if q.pending.Len() != 2 || len(q.index) != 2 || q.index[2] != nil {
		t.Fatal("bad ACK removal")
	}
	_, err := q.file.Write([]byte("torn"))
	must(t, err)
	must(t, q.file.Close())
	restored := openTest(t, path)
	restored.send = q.send
	a.Port++
	sent = nil
	must(t, restored.retry(now, []target{a, b}, &turn))
	if len(sent) != 2 || sent[0].Target != a || sent[0].Attempt != 2 || sent[0].Payload[0] != 1 || sent[1].Target != a {
		t.Fatal(sent)
	}
	for _, r := range sent {
		must(t, restored.ack(r.ID, r.Target, r.Attempt))
	}
	must(t, restored.file.Close())
	if openTest(t, path).pending.Len() != 0 {
		t.Fatal("acked messages replayed")
	}
}

func TestIDReservations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue")
	seen := map[uint64]bool{}
	var prev uint64
	for _, cpus := range []int{16, 1, 10, 11, 256} {
		q := openTest(t, path)
		base, step, limit, err := q.lease(cpus)
		must(t, err)
		if base < prev {
			t.Fatal("lease reused")
		}
		for cpu := 0; cpu < cpus; cpu++ {
			for _, n := range []uint64{base, base + step, base + 2*step, limit - step} {
				id := n*10 + uint64(cpu)
				if seen[id] || id >= limit*10 {
					t.Fatal("collision", id)
				}
				seen[id] = true
			}
		}
		prev = limit
		must(t, q.file.Close())
	}
}

func TestQueueCorruptionAndLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queue")
	q := openTest(t, path)
	if _, err := openQueue(path, time.Second); err == nil {
		t.Fatal("second writer")
	}
	_, _, _, err := q.lease(16)
	must(t, err)
	must(t, q.file.Close())
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	must(t, err)
	_, err = f.Write([]byte{99})
	must(t, err)
	must(t, f.Close())
	if _, err = openQueue(path, time.Second); err == nil {
		t.Fatal("corrupt record accepted")
	}
}

func TestPushKernel(t *testing.T) {
	s, err := ebpf.LoadCollectionSpec("../../push.o")
	must(t, err)
	if s.Maps["sequence"].Type != ebpf.PerCPUArray || s.Maps["peers"].ValueSize != 40 {
		t.Fatal("map layout")
	}
	for name, value := range map[string]any{"broker_ip": uint32(0x0a000002), "broker_ifindex": uint32(1), "stride": uint64(2), "ceiling": uint64(1000)} {
		must(t, s.Variables[name].Set(value))
	}
	c, err := ebpf.NewCollection(s)
	if errors.Is(err, unix.EPERM) && os.Getenv("REQUIRE_BPF") == "" {
		t.Skip(err)
	}
	must(t, err)
	defer c.Close()
	reader, err := ringbuf.NewReader(c.Maps["events"])
	must(t, err)
	defer reader.Close()
	var route [40]byte
	le.PutUint64(route[:], ^uint64(0))
	le.PutUint32(route[8:], 7)
	le.PutUint32(route[12:], 1)
	route[16], route[19] = 10, 3
	be.PutUint16(route[20:], 4000)
	route[22], route[28] = 2, 4
	must(t, c.Maps["peers"].Put(uint32(0), route))
	must(t, c.Maps["peer_count"].Put(uint32(0), uint32(1)))
	pkt := make([]byte, 130)
	pkt[12], pkt[14], pkt[17], pkt[23] = 8, 0x45, 116, 17
	pkt[26], pkt[29], pkt[30], pkt[33] = 10, 1, 10, 2
	be.PutUint16(pkt[34:], 3000)
	be.PutUint16(pkt[36:], 9093)
	pkt[39] = 96
	copy(pkt[42:], "XPQ1")
	pkt[46], pkt[53], pkt[66] = publish, 99, 42
	action, reply, err := c.Programs["push_ingress"].Test(pkt)
	must(t, err)
	if action != 4 || reply[46] != data || reply[53] != 1 || reply[57] != 7 || reply[66] != 42 || reply[33] != 3 {
		t.Fatalf("bad redirect %d %x", action, reply)
	}
	reader.SetDeadline(time.Now().Add(time.Second))
	rec, err := reader.Read()
	must(t, err)
	r := rec.RawSample
	if len(r) != 114 || r[6] != 1 || r[12] != publish || r[19] != 99 || r[23] != 7 || r[32] != 42 || be.Uint64(r[24:]) != be.Uint64(reply[58:]) {
		t.Fatalf("bad event %x", r)
	}
}

func TestUDPDeliveryAndAck(t *testing.T) {
	listen := func() *net.UDPConn {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		must(t, err)
		t.Cleanup(func() { sock.Close() })
		must(t, sock.SetDeadline(time.Now().Add(3*time.Second)))
		return sock
	}
	producer, consumer, server := listen(), listen(), listen()
	q := openTest(t, filepath.Join(t.TempDir(), "queue"))
	b := broker{q: q, socket: server, sticky: true}
	q.send = func(t target, id uint64, attempt uint32, p [64]byte) {
		b.send(t.addr(), data, attempt, t.Consumer, id, p)
	}
	from := func(s *net.UDPConn) []byte {
		peer := s.LocalAddr().(*net.UDPAddr)
		raw := make([]byte, 114)
		copy(raw, peer.IP.To4())
		be.PutUint16(raw[4:], uint16(peer.Port))
		copy(raw[8:], "XPQ1")
		return raw
	}
	pub := from(producer)
	pub[12], pub[19], pub[23], pub[31], pub[32] = publish, 99, 7, 53, 42
	copy(pub[96:102], from(consumer)[:6])
	must(t, b.handle(pub))
	read := func(s *net.UDPConn) [88]byte {
		var pkt [88]byte
		n, _, err := s.ReadFromUDP(pkt[:])
		must(t, err)
		if n != 88 || string(pkt[:4]) != "XPQ1" {
			t.Fatal("bad frame")
		}
		return pkt
	}
	if pkt := read(producer); pkt[4] != accepted || pkt[11] != 99 || pkt[23] != 53 {
		t.Fatal("acceptance mismatch")
	}
	pkt := read(consumer)
	if pkt[4] != data || pkt[11] != 1 || pkt[15] != 7 || pkt[23] != 53 || pkt[24] != 42 {
		t.Fatal("bad data")
	}
	raw := from(consumer)
	copy(raw[8:], pkt[:])
	raw[12] = ack
	must(t, b.handle(raw))
	if q.pending.Len() != 0 {
		t.Fatal("ACK did not remove item")
	}
}
