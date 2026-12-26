package main

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPlacement(t *testing.T) {
	path := t.TempDir() + "/mq.json"
	if err := os.WriteFile(path, []byte(`{"interface":"eth0","ip":"192.0.2.10","partitions":[4,4],"hot_pps":50000}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := configuration([]string{"-config", path})
	if err != nil || cfg.Hot != 50000 || len(cfg.Partitions) != 2 {
		t.Fatal(cfg, err)
	}
	cpus := []int{2, 5, 8}
	workers := make([]workerInfo, 9)
	for i := range workers {
		workers[i].cpu = cpus[i%3]
	}
	rates := []uint64{100, 0, 0, 200, 1, 1, 0, 0, 0}
	plan := placement(workers, cpus, rates, 100)
	if plan[0] == plan[3] {
		t.Fatal(plan)
	}
	for i, cpu := range plan {
		if i != 0 && i != 3 && (cpu == plan[0] || cpu == plan[3]) {
			t.Fatal(plan)
		}
		workers[i].cpu = cpu
	}
	for i, cpu := range placement(workers, cpus, rates, 100) {
		if cpu != plan[i] {
			t.Fatal("unstable", plan)
		}
	}
}

// Exercise the real client and broker state machine without requiring XDP.
func TestClient(t *testing.T) {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	p := partition{waiting: make(map[key]poll), send: func(peer netip.AddrPort, f frame) {
		if _, err := sock.WriteToUDPAddrPort(f[:], peer); err != nil {
			t.Error(err)
		}
	}}
	dir := t.TempDir()
	p.progress = &progress{dir: dir}
	api := progressAPI{partitionID{}: p.progress}
	srv, err := api.listen(sock.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	file, err := p.recoverLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			var f frame
			n, peer, err := sock.ReadFromUDPAddrPort(f[:])
			if err != nil {
				return
			}
			if n != 81 {
				t.Error(n)
				return
			}
			if f[0] == 8 {
				p.send(peer, f)
			} else {
				if f[0] == 1 {
					order.PutUint64(f[8:], uint64(len(p.log)))
				} // emulate owner XDP
				if err := p.handle(peer, f, time.Now()); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	defer func() { sock.Close(); <-done }()
	run := func(action, want string, args ...string) {
		t.Helper()
		cmd := exec.Command("python3", append([]string{"../../mq.py", action, "127.0.0.1", "--port", strconv.Itoa(sock.LocalAddr().(*net.UDPAddr).Port)}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), want) {
			t.Fatalf("%s %s %v", action, out, err)
		}
	}
	run("produce", "offset=0")
	run("consume", "hello")
	run("consume", "offset=0", "--consumer-id", "7")
	run("position", "requested_next=1 committed_next=0", "--consumer-id", "7")
	run("commit", "committed_next=1", "--consumer-id", "7", "--offset", "1")
	run("produce", "offset=1")
	run("consume", "offset=1", "--consumer-id", "7", "--auto-commit")
	run("position", "requested_next=2 committed_next=2", "--consumer-id", "7")
	run("consume", "empty offset=2", "--consumer-id", "8", "--count", "5", "--wait-ms", "0", "--auto-commit")
	run("position", "requested_next=5 committed_next=2", "--consumer-id", "8")
	run("poll", "received=3/3", "--count", "3")
	run("echo", "received=3/3", "--count", "3")
}
