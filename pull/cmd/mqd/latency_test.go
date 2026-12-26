package main

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestLatencyObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpec("../../latency.o")
	if err != nil {
		t.Fatal(err)
	}
	m := spec.Maps["samples"]
	if int(m.KeySize) != binary.Size(sampleKey{}) || int(m.ValueSize) != binary.Size(timing{}) ||
		m.MaxEntries != 65536 || spec.Maps["records"].MaxEntries != 1024 ||
		spec.Programs["reply_time"].AttachType != ebpf.AttachTCXEgress ||
		spec.Programs["dispatch"].AttachType != ebpf.AttachXDPCPUMap {
		t.Fatal("benchmark ABI mismatch")
	}
}

// Non-live test runs don't transmit the redirected packet.
func TestLatencyKernel(t *testing.T) {
	for _, path := range []string{"xdp", "go"} {
		t.Run(path, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			spec, err := ebpf.LoadCollectionSpec("../../latency.o")
			must(err)
			must(resizeCPUMaps(spec))
			must(spec.Variables["broker_ip"].Set(uint32(0x0a000002)))
			must(spec.Variables["output_ifindex"].Set(uint32(1)))
			if path == "xdp" {
				must(spec.Variables["direct"].Set(uint32(1)))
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
			r, err := registerCPU(c, spec, cpu)
			must(err)
			defer r.Close()
			must(c.Maps["owners"].Put(uint32(0), uint32(cpu)))
			must(c.Maps["topics"].Put(uint32(0), topicRange{0, 1}))
			must(c.Maps["records"].Put(uint32(9), message{77}))
			pkt := packet()
			pkt[42], pkt[49], pkt[57] = 2, 5, 9
			k := sampleKey{Offset: 9, ID: 5, Addr: 0x0a000001, Port: 4000}
			var v timing
			action, _, err := c.Programs["ingest"].Test(pkt)
			must(err)
			must(c.Maps["samples"].Lookup(k, &v))
			if action != 4 || v.Start == 0 || v.Elapsed != 0 {
				t.Fatalf("invalid start %+v", v)
			}
			if path == "xdp" {
				action, reply, err := c.Programs["dispatch"].Test(pkt)
				must(err)
				if action != 4 || reply[42] != 4 || reply[59] != 77 || reply[29] != 2 || reply[33] != 1 || order.Uint16(reply[34:]) != 9092 {
					t.Fatal("bad redirect")
				}
			} else {
				pkt[29], pkt[33], pkt[42] = 2, 1, 4
				order.PutUint16(pkt[34:], 9092)
				order.PutUint16(pkt[36:], 4000)
				pkt[49] = 6
				_, _, err = c.Programs["reply_time"].Test(pkt)
				must(err)
				must(c.Maps["samples"].Lookup(k, &v))
				if v.Elapsed != 0 {
					t.Fatal("wrong request matched")
				}
				pkt[49] = 5
				_, _, err = c.Programs["reply_time"].Test(pkt)
				must(err)
			}
			must(c.Maps["samples"].Lookup(k, &v))
			if v.Elapsed == 0 {
				t.Fatal("missing elapsed time")
			}
		})
	}
}
