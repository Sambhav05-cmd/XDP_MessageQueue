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

func (parts shard) consume(b []byte) error {
	if len(b) != 6+len(frame{}) {
		return fmt.Errorf("bad event size %d", len(b))
	}
	peer := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[:4])), order.Uint16(b[4:6]))
	f := frame(b[6:])
	id := partitionID{f[16], f[1]}
	p := parts[id]
	if p == nil {
		return fmt.Errorf("unexpected partition %v", id)
	}
	if err := p.handle(peer, f, time.Now()); err != nil {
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
				if deadline.IsZero() || w.deadline.Before(deadline) {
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
	cfg, err := configuration(os.Args[1:])
	check(err)
	iface, err := net.InterfaceByName(cfg.Interface)
	check(err)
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
			log.Print(err)
		}
	}
	spec, err := ebpf.LoadCollectionSpec("mq.o")
	check(err)
	check(spec.Variables["broker_ip"].Set(order.Uint32(ip.AsSlice())))

	check(spec.Variables["mode"].Set(mode))
	check(resizeCPUMaps(spec))
	coll, err := ebpf.NewCollection(spec)
	check(err)
	defer coll.Close()
	ready := make(chan struct{})
	var workers []workerInfo
	shards := make(map[int]shard)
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
			p := &partition{topic: byte(id), number: byte(i), waiting: make(map[key]poll), send: send}
			file, err := p.recoverLog(cfg.DataDir)
			check(err)
			defer file.Close()
			shards[cpu][partitionID{p.topic, p.number}] = p
			check(coll.Maps["owners"].Put(vpid, uint32(cpu)))
			check(coll.Maps["offsets"].Put(vpid, [8]uint64{uint64(len(p.log))}))
			workers = append(workers, workerInfo{cpu})
			log.Printf("topic %d partition %d VPID %d on CPU %d next=%d", id, i, vpid, cpu, len(p.log))
		}
	}
	if mode == 0 {
		check(syncDir(cfg.DataDir))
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
	l, err := link.AttachXDP(link.XDPOptions{Program: coll.Programs["ingest"], Interface: iface.Index})
	check(err)

	log.Printf("ready mode=%s", cfg.Mode)
	monitor(stop, coll.Maps["stats"], total, workers, cpus, cfg)
	check(l.Close())
	for _, r := range readers {
		check(r.Flush())
	}
	running.Wait()
}
