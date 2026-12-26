package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

const (
	publish    = 1
	register   = 2
	accepted   = 3
	data       = 4
	ack        = 5
	registered = 6
	ttl        = 15 * time.Second
)

var be = binary.BigEndian

type client struct {
	target
	expires uint64
	mac     [12]byte
}
type broker struct {
	q       *queue
	clients []client
	sticky  bool
	iface   uint32
	maps    map[string]*ebpf.Map
	socket  *net.UDPConn
	turn    uint64
}

func clockNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		panic(err)
	}
	return uint64(ts.Nano())
}
func (b *broker) send(peer netip.AddrPort, op byte, serial, id uint32, off uint64, body [64]byte) {
	var w [88]byte
	copy(w[:], "XPQ1")
	w[4] = op
	be.PutUint32(w[8:], serial)
	be.PutUint32(w[12:], id)
	be.PutUint64(w[16:], off)
	copy(w[24:], body[:])
	if _, err := b.socket.WriteToUDPAddrPort(w[:], peer); err != nil {
		log.Print(err)
	}
}
func (b *broker) store(i int, c client) error {
	var route [40]byte
	binary.NativeEndian.PutUint64(route[:], c.expires)
	binary.NativeEndian.PutUint32(route[8:], c.Consumer)
	if c.mac != [12]byte{} {
		binary.NativeEndian.PutUint32(route[12:], b.iface)
	}
	copy(route[16:], c.IP[:])
	be.PutUint16(route[20:], c.Port)
	copy(route[22:], c.mac[:])
	return b.maps["peers"].Put(uint32(i), route)
}
func (b *broker) expire(now uint64) error {
	for i := 0; i < len(b.clients); {
		if b.clients[i].expires > now {
			i++
			continue
		}
		last := len(b.clients) - 1
		if err := b.maps["peer_count"].Put(uint32(0), uint32(last)); err != nil {
			return err
		}
		if i != last {
			b.clients[i] = b.clients[last]
			if err := b.store(i, b.clients[i]); err != nil {
				return err
			}
		}
		if err := b.maps["peers"].Delete(uint32(last)); err != nil {
			return err
		}
		b.clients = b.clients[:last]
	}
	return nil
}
func (b *broker) join(t target, mac [12]byte) error {
	now := clockNS()
	if err := b.expire(now); err != nil {
		return err
	}
	c := client{t, now + uint64(ttl), mac}
	for i, old := range b.clients {
		if old.Consumer == t.Consumer {
			if old.target != t {
				log.Printf("consumer %d already active at %s", t.Consumer, old.addr())
				return nil
			}
			b.clients[i] = c
			if err := b.store(i, c); err != nil {
				return err
			}
			b.send(t.addr(), registered, 0, t.Consumer, 0, [64]byte{})
			return nil
		}
	}
	if len(b.clients) >= 256 {
		log.Print("consumer table full")
		return nil
	}
	if err := b.store(len(b.clients), c); err != nil {
		return err
	}
	b.clients = append(b.clients, c)
	if err := b.maps["peer_count"].Put(uint32(0), uint32(len(b.clients))); err != nil {
		return err
	}
	log.Printf("consumer=%d peer=%s direct_route=%t", t.Consumer, t.addr(), mac != [12]byte{})
	b.send(t.addr(), registered, 0, t.Consumer, 0, [64]byte{})
	return nil
}

func (b *broker) handle(raw []byte) error {
	if len(raw) != 114 || string(raw[8:12]) != "XPQ1" {
		return errors.New("invalid event ABI")
	}
	peer := netip.AddrPortFrom(netip.AddrFrom4([4]byte(raw[:4])), be.Uint16(raw[4:]))
	w := raw[8:96]
	serial, id, off := be.Uint32(w[8:]), be.Uint32(w[12:]), be.Uint64(w[16:])
	switch w[4] {
	case register:
		return b.join(dest(id, peer), [12]byte(raw[102:114]))
	case ack:
		return b.q.ack(off, dest(id, peer), serial)
	case publish:
		r := record{ID: off, Payload: [64]byte(w[24:]), Sticky: b.sticky}
		if id != 0 {
			r.Target = target{id, [4]byte(raw[96:100]), be.Uint16(raw[100:102])}
		}
		if err := b.q.accept(r, raw[6] != 0, time.Now()); err != nil {
			return err
		}
		b.send(peer, accepted, serial, id, off, [64]byte{})
		return nil
	}
	return errors.New("invalid event opcode")
}

func (b *broker) tick() error {
	if err := b.expire(clockNS()); err != nil {
		return err
	}
	clients := make([]target, len(b.clients))
	for i, c := range b.clients {
		clients[i] = c.target
	}
	if err := b.q.retry(time.Now(), clients, &b.turn); err != nil {
		return err
	}
	var dropped uint64
	if err := b.maps["dropped"].Lookup(uint32(0), &dropped); err != nil {
		return err
	}
	log.Printf("consumers=%d unacked=%d ring_drops=%d", len(clients), b.q.pending.Len(), dropped)
	return nil
}

func run() error {
	name := flag.String("interface", "", "broker ingress device")
	address := flag.String("ip", "", "local IPv4")
	policy := flag.String("retry", "sticky", "sticky or rebalance")
	interval := flag.Duration("interval", 2*time.Second, "resend scan interval")
	path := flag.String("queue", "data/queue.wal", "permanent event journal")
	generic := flag.Bool("generic", false, "generic XDP")
	flag.Parse()
	ip, err := netip.ParseAddr(*address)
	if err != nil || !ip.Is4() || *interval < 10*time.Millisecond || (*policy != "sticky" && *policy != "rebalance") {
		return errors.New("need -interface DEV -ip IPv4 [-retry sticky|rebalance] [-interval 2s] (minimum 10ms)")
	}
	iface, err := net.InterfaceByName(*name)
	if err != nil {
		return err
	}
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9093)))
	if err != nil {
		return err
	}
	defer sock.Close()
	q, err := openQueue(*path, *interval)
	if err != nil {
		return err
	}
	defer q.file.Close()
	spec, err := ebpf.LoadCollectionSpec("push.o")
	if err != nil {
		return err
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	base, step, limit, err := q.lease(cpus)
	if err != nil {
		return err
	}
	for k, v := range map[string]any{"broker_ip": be.Uint32(ip.AsSlice()), "broker_ifindex": uint32(iface.Index), "stride": step, "ceiling": limit} {
		if err = spec.Variables[k].Set(v); err != nil {
			return err
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load XDP: %+v", err)
	}
	defer coll.Close()
	seeds := make([]uint64, cpus)
	for i := range seeds {
		seeds[i] = base
	}
	if err = coll.Maps["sequence"].Put(uint32(0), seeds); err != nil {
		return err
	}
	b := broker{q: q, sticky: *policy == "sticky", maps: coll.Maps, socket: sock, iface: uint32(iface.Index)}
	q.send = func(t target, id uint64, attempt uint32, p [64]byte) {
		b.send(t.addr(), data, attempt, t.Consumer, id, p)
	}
	reader, err := ringbuf.NewReader(coll.Maps["events"])
	if err != nil {
		return err
	}
	defer reader.Close()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	flags := link.XDPDriverMode
	if *generic {
		flags = link.XDPGenericMode
	}
	ingress, err := link.AttachXDP(link.XDPOptions{Program: coll.Programs["push_ingress"], Interface: iface.Index, Flags: flags})
	if err != nil {
		return err
	}
	defer ingress.Close()
	log.Printf("ready push=%s:9093 policy=%s cpus=%d stride=%d recovered=%d", ip, *policy, cpus, step, q.pending.Len())
	next := time.Now().Add(*interval)
	closing := false
	var rec ringbuf.Record
	for {
		select {
		case <-stop:
			if !closing {
				if err = ingress.Close(); err != nil {
					return err
				}
				if err = reader.Flush(); err != nil {
					return err
				}
				closing = true
			}
		default:
		}
		now := time.Now()
		if !closing && !now.Before(next) {
			if err = b.tick(); err != nil {
				return err
			}
			next = time.Now().Add(*interval)
		}
		deadline := now.Add(200 * time.Millisecond)
		if next.Before(deadline) && !closing {
			deadline = next
		}
		reader.SetDeadline(deadline)
		err = reader.ReadInto(&rec)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if errors.Is(err, ringbuf.ErrFlushed) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = b.handle(rec.RawSample); err != nil {
			return err
		}
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
