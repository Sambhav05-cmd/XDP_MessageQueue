package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

type partitionID struct{ topic, number byte }
type shard map[partitionID]*partition

// The broadcast build uses the same broker with a different BPF object.
var brokerObject = "mq.o"

const eventSize = 6 + len(frame{}) + 10
const broadcastEventSize = 6 + len(frame{}) + 8*10

func (parts shard) consume(b []byte) error {
	if len(b) != eventSize && len(b) != broadcastEventSize {
		return fmt.Errorf("bad event size %d", len(b))
	}
	peer := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[:4])), order.Uint16(b[4:6]))
	f := frame(b[6:])
	id := partitionID{f[16], f[1]}
	p := parts[id]
	if p == nil {
		return fmt.Errorf("unexpected partition %v", id)
	}
	var sent [8]key
	n := 0
	for recipients := b[87:]; len(recipients) > 0; recipients = recipients[10:] {
		if port := order.Uint16(recipients[4:6]); port != 0 {
			sent[n] = key{netip.AddrPortFrom(netip.AddrFrom4([4]byte(recipients[:4])), port), order.Uint32(recipients[6:10])}
			n++
		}
	}
	if err := p.handleEvent(peer, f, time.Now(), sent[:n]); err != nil {
		return fmt.Errorf("partition %v: %w", id, err)
	}
	return nil
}

func worker(cpu int, r *ringbuf.Reader, parts shard, ready chan<- struct{}) {
	runtime.LockOSThread()
	check(pin(0, cpu))
	ready <- struct{}{}
	var rec ringbuf.Record
	for {
		now := time.Now()
		var deadline time.Time
		for _, p := range parts {
			p.expire(now)
			for _, w := range p.waiting {
				if !w.deadline.IsZero() && (deadline.IsZero() || w.deadline.Before(deadline)) {
					deadline = w.deadline
				}
			}
		}
		r.SetDeadline(deadline)
		err := r.ReadInto(&rec)
		if errors.Is(err, ringbuf.ErrFlushed) {
			return
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		check(err)
		// Fail closed on a storage failure or sequence gap.
		check(parts.consume(rec.RawSample))
	}
}

func resizeCPUMaps(spec *ebpf.CollectionSpec) error {
	n, err := ebpf.PossibleCPU()
	if err != nil {
		return err
	}
	for _, name := range []string{"queues", "targets"} {
		spec.Maps[name].MaxEntries = uint32(n)
	}
	return nil
}

func registerCPU(c *ebpf.Collection, spec *ebpf.CollectionSpec, cpu int) (*ringbuf.Reader, error) {
	ring, err := ebpf.NewMap(spec.Maps["queues"].InnerMap)
	if err != nil {
		return nil, err
	}
	defer ring.Close()
	if err = c.Maps["queues"].Put(uint32(cpu), ring); err != nil {
		return nil, err
	}
	target := [2]uint32{2048, uint32(c.Programs["dispatch"].FD())}
	if err = c.Maps["targets"].Put(uint32(cpu), target); err != nil {
		return nil, err
	}
	return ringbuf.NewReader(ring)
}

type topicRange struct{ Base, Count uint32 }

func layout(args []int) ([]topicRange, error) {
	var topics []topicRange
	total := 0
	for _, n := range args {
		if n < 1 || n > 64-total {
			return nil, fmt.Errorf("need positive partition counts, at most 64 total")
		}
		topics = append(topics, topicRange{uint32(total), uint32(n)})
		total += n
	}
	return topics, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-bench" {
		check(runLatency(os.Args[2:]))
		return
	}
	cfg, err := configuration(os.Args[1:])
	check(err)
	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		log.Fatalf("lookup interface %q: %v. Check ip -br -4 addr or use sudo ./run-local.sh for the sample config", cfg.Interface, err)
	}
	ip, err := netip.ParseAddr(cfg.IP)
	check(err)
	var allowed unix.CPUSet
	check(unix.SchedGetaffinity(0, &allowed))
	cpus, err := cpuPool(cfg.CPUs, allowed)
	check(err)
	topics, err := layout(cfg.Partitions)
	check(err)
	mode := modes[cfg.Mode]
	if !ip.Is4() {
		log.Fatal("need IPv4")
	}
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9092)))
	check(err)
	defer sock.Close()
	send := func(peer netip.AddrPort, f frame) {
		if _, err := sock.WriteToUDPAddrPort(f[:], peer); err != nil {
			log.Printf("UDP send failed peer=%s status=%d id=%d err=%v", peer, f[0], order.Uint32(f[4:]), err)
		} else if brokerObject == "broadcast.o" && cfg.LogFetches && f[0] == 3 {
			log.Printf("publish synced ACK sent peer=%s id=%d offset=%d", peer, order.Uint32(f[4:]), order.Uint64(f[8:]))
		}
	}
	spec, err := ebpf.LoadCollectionSpec(brokerObject)
	check(err)
	check(spec.Variables["broker_ip"].Set(order.Uint32(ip.AsSlice())))

	check(spec.Variables["mode"].Set(mode))
	check(spec.Variables["delivery"].Set(deliveries[cfg.Delivery]))
	check(spec.Variables["broker_ifindex"].Set(uint32(iface.Index)))
	if mask := spec.Variables["lan_mask"]; mask != nil {
		addresses, err := iface.Addrs()
		check(err)
		for _, a := range addresses {
			network, ok := a.(*net.IPNet)
			if ok && network.IP.Equal(net.IP(ip.AsSlice())) && len(network.Mask) == 4 {
				check(mask.Set(order.Uint32(network.Mask)))
				log.Printf("broadcast on-link fallback network=%s", network)
				break
			}
		}
	}
	check(resizeCPUMaps(spec))
	coll, err := ebpf.NewCollection(spec)
	check(err)
	defer coll.Close()
	ready := make(chan struct{})
	var workers []workerInfo
	shards := make(map[int]shard)
	api := make(progressAPI)
	if mode == 0 {
		check(prepareDir(cfg.DataDir))
	}
	total := 0
	for id, topic := range topics {
		total += int(topic.Count)
		check(coll.Maps["topics"].Put(uint32(id), topic))
		for i := uint32(0); mode == 0 && i < topic.Count; i++ {
			vpid := topic.Base + i
			cpu := cpus[int(vpid)%len(cpus)]
			if shards[cpu] == nil {
				shards[cpu] = make(shard)
			}
			p := &partition{delivery: cfg.Delivery, logFetches: cfg.LogFetches, topic: byte(id), number: byte(i), waiting: make(map[key]poll), send: send}
			file, err := p.recoverLog(cfg.DataDir)
			check(err)
			defer file.Close()
			pid := partitionID{p.topic, p.number}
			p.progress = &progress{dir: cfg.DataDir, part: pid, tail: uint64(len(p.log))}
			api[pid] = p.progress
			shards[cpu][pid] = p
			check(coll.Maps["owners"].Put(vpid, uint32(cpu)))
			check(coll.Maps["offsets"].Put(vpid, [8]uint64{uint64(len(p.log))}))
			workers = append(workers, workerInfo{cpu})
			log.Printf("topic %d partition %d VPID %d on CPU %d next=%d", id, i, vpid, cpu, len(p.log))
		}
	}
	if mode == 0 {
		check(syncDir(cfg.DataDir))
		srv, err := api.listen(sock.LocalAddr().String())
		check(err)
		defer srv.Close()
	}
	var readers []*ringbuf.Reader
	var running sync.WaitGroup
	for cpu, parts := range shards {
		reader, err := registerCPU(coll, spec, cpu)
		check(err)
		defer reader.Close()
		readers = append(readers, reader)
		running.Add(1)
		go func() { defer running.Done(); worker(cpu, reader, parts, ready) }()
		<-ready
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	opts := link.XDPOptions{Program: coll.Programs["ingest"], Interface: iface.Index}
	if brokerObject == "broadcast.o" {
		if mode != 0 || cfg.Delivery == "userspace" {
			log.Fatal("broadcast requires broker mode with polling or registry")
		}
		tc, err := link.AttachTCX(link.TCXOptions{Interface: iface.Index, Program: coll.Programs["replicate"], Attach: ebpf.AttachTCXIngress})
		check(err)
		defer tc.Close()
		opts.Flags = link.XDPGenericMode
		log.Print("broadcast enabled: generic XDP + TCX ingress, up to 8 kernel copies per publish")
	}
	l, err := link.AttachXDP(opts)
	check(err)

	log.Printf("ready mode=%s delivery=%s", cfg.Mode, cfg.Delivery)
	monitor(stop, coll.Maps["stats"], total, workers, cpus, cfg, coll.Maps["fanout_stats"])
	check(l.Close())
	for _, r := range readers {
		check(r.Flush())
	}
	running.Wait()
}
