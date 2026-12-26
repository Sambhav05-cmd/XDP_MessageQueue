package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

type sampleKey struct {
	Offset           uint64
	ID, Addr         uint32
	Port             uint16
	Topic, Partition byte
	Reserved         uint32
}

type timing struct{ Start, Elapsed uint64 }

func exportLatency(path, attach string, samples *ebpf.Map) error {
	out := bufio.NewWriter(os.Stdout)
	fmt.Fprintln(out, "path,attach,client_ip,port,topic,partition,id,offset,start_ns,elapsed_ns")
	var k sampleKey
	var t timing
	var total, pending int
	it := samples.Iterate()
	for it.Next(&k, &t) {
		var ip [4]byte
		order.PutUint32(ip[:], k.Addr)
		fmt.Fprintf(out, "%s,%s,%s,%d,%d,%d,%d,%d,%d,%d\n", path, attach, netip.AddrFrom4(ip), k.Port, k.Topic, k.Partition, k.ID, k.Offset, t.Start, t.Elapsed)
		total++
		if t.Elapsed == 0 {
			pending++
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	log.Printf("recorded=%d incomplete=%d", total, pending)
	return out.Flush()
}

// The two paths use the same hot read-only topic. Never open the production log.
func runLatency(args []string) error {
	flags := link.XDPDriverMode
	attach := "native"
	if len(args) > 1 && args[1] == "-generic" {
		flags = link.XDPGenericMode
		attach = "generic"
		args = append([]string{args[0]}, args[2:]...)
	}
	if len(args) != 3 || (args[0] != "xdp" && args[0] != "go") || args[1] != "-config" {
		return fmt.Errorf("usage: mqd -bench xdp|go [-generic] -config mq.json")
	}
	path := args[0]
	cfg, err := configuration(args[1:])
	if err != nil {
		return err
	}
	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(cfg.IP)
	if err != nil || !ip.Is4() {
		return fmt.Errorf("need local IPv4 address")
	}
	var allowed unix.CPUSet
	if err = unix.SchedGetaffinity(0, &allowed); err != nil {
		return err
	}
	cpus, err := cpuPool(cfg.CPUs, allowed)
	if err != nil {
		return err
	}
	cpu := cpus[0]
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9092)))
	if err != nil {
		return err
	}
	defer sock.Close()
	spec, err := ebpf.LoadCollectionSpec("latency.o")
	if err != nil {
		return err
	}
	if err = resizeCPUMaps(spec); err != nil {
		return err
	}
	var direct uint32
	if path == "xdp" {
		direct = 1
		delete(spec.Programs, "reply_time")
	}
	for name, value := range map[string]uint32{"broker_ip": order.Uint32(ip.AsSlice()), "direct": direct, "output_ifindex": uint32(iface.Index), "mode": 0} {
		if err = spec.Variables[name].Set(value); err != nil {
			return err
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load benchmark: %+v", err)
	}
	defer coll.Close()
	for name, value := range map[string]any{"topics": topicRange{0, 1}, "owners": uint32(cpu)} {
		if err = coll.Maps[name].Put(uint32(0), value); err != nil {
			return err
		}
	}
	rows := make([]message, spec.Maps["records"].MaxEntries)
	for i := range rows {
		copy(rows[i][:], fmt.Sprintf("record-%d", i))
		if err = coll.Maps["records"].Put(uint32(i), rows[i]); err != nil {
			return err
		}
	}
	reader, err := registerCPU(coll, spec, cpu)
	if err != nil {
		return err
	}
	defer reader.Close()
	done := make(chan struct{})
	if path == "go" {
		tc, err := link.AttachTCX(link.TCXOptions{Interface: iface.Index, Program: coll.Programs["reply_time"], Attach: ebpf.AttachTCXEgress})
		if err != nil {
			return fmt.Errorf("attach TCX egress: %w", err)
		}
		defer tc.Close()
		p := &partition{log: rows, waiting: make(map[key]poll), send: func(peer netip.AddrPort, f frame) {
			if _, err := sock.WriteToUDPAddrPort(f[:], peer); err != nil {
				log.Print(err)
			}
		}}
		ready := make(chan struct{})
		go func() {
			defer close(done)
			worker(cpu, reader, shard{{0, 0}: p}, ready)
		}()
		<-ready
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	ingress, err := link.AttachXDP(link.XDPOptions{Program: coll.Programs["ingest"], Interface: iface.Index, Flags: flags})
	if err != nil {
		if path == "go" {
			if reader.Flush() == nil {
				<-done
			}
		}
		return fmt.Errorf("attach %s XDP: %w", attach, err)
	}
	log.Printf("ready bench=%s attach=%s cpu=%d records=%d, stop after client completes to export CSV", path, attach, cpu, len(rows))
	<-stop
	if err = ingress.Close(); err != nil {
		return err
	}
	if path == "go" {
		if err = reader.Flush(); err != nil {
			return err
		}
		<-done
	}
	return exportLatency(path, attach, coll.Maps["samples"])
}
