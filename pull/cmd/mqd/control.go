package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

var modes = map[string]uint32{"broker": 0, "drop": 1, "echo": 2}

var deliveries = map[string]uint32{"userspace": 0, "polling": 1, "registry": 2}

type config struct {
	Delivery   string `json:"delivery"`
	LogFetches bool   `json:"log_fetches"`
	DataDir    string `json:"data_dir"`
	Interface  string `json:"interface"`
	IP         string `json:"ip"`
	Partitions []int  `json:"partitions"`
	CPUs       []int  `json:"cpus"`
	Mode       string `json:"mode"`
	Interval   int    `json:"interval_ms"`
	Hot        uint64 `json:"hot_pps"`
}

func configuration(args []string) (config, error) {
	c := config{Delivery: "polling", DataDir: "../data", Mode: "broker", Interval: 2000}
	if len(args) == 2 && args[0] == "-config" {
		data, err := os.ReadFile(args[1])
		if err != nil {
			return c, err
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err = d.Decode(&c); err != nil {
			return c, err
		}
		if d.Decode(new(any)) != io.EOF {
			return c, fmt.Errorf("unexpected trailing JSON")
		}
	} else if len(args) >= 3 && args[0] != "-config" {
		c.Interface, c.IP = args[0], args[1]
		for _, arg := range args[2:] {
			n, err := strconv.Atoi(arg)
			if err != nil {
				return c, err
			}
			c.Partitions = append(c.Partitions, n)
		}
	}
	if _, ok := deliveries[c.Delivery]; !ok {
		return c, fmt.Errorf("delivery must be polling, registry or userspace")
	}
	if _, ok := modes[c.Mode]; !ok || c.DataDir == "" || c.Interval < 100 || c.Interval > 3600000 || len(c.Partitions) == 0 || c.Interface == "" || c.IP == "" {
		return c, fmt.Errorf("usage: mqd -config mq.json or mqd INTERFACE LOCAL_IPV4 COUNT ... (mode broker/drop/echo, interval_ms 100..3600000)")
	}
	return c, nil
}

func cpuPool(ids []int, allowed unix.CPUSet) ([]int, error) {
	if len(ids) == 0 {
		for i := 0; len(ids) < allowed.Count(); i++ {
			if allowed.IsSet(i) {
				ids = append(ids, i)
			}
		}
	}
	var used unix.CPUSet
	for _, id := range ids {
		if id < 0 || !allowed.IsSet(id) || used.IsSet(id) {
			return nil, fmt.Errorf("unavailable or duplicate CPU %d", id)
		}
		used.Set(id)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("empty CPU mask")
	}
	return ids, nil
}

type workerInfo struct{ cpu int }

func pin(tid, cpu int) error {
	var mask unix.CPUSet
	mask.Set(cpu)
	return unix.SchedSetaffinity(tid, &mask)
}

// Keep one hot VPID per CPU where possible. Start from round robin so cooled VPIDs return home.
func placement(workers []workerInfo, cpus []int, rates []uint64, threshold uint64) []int {
	result := make([]int, len(workers))
	var hot []int
	for i := range workers {
		result[i] = cpus[i%len(cpus)]
		if threshold > 0 && rates[i] >= threshold {
			hot = append(hot, i)
		}
	}
	if len(hot) == 0 || len(workers) <= len(cpus) {
		return result
	}
	sort.SliceStable(hot, func(i, j int) bool { return rates[hot[i]] > rates[hot[j]] })
	isolated := map[int]bool{}
	keep := map[int]bool{}
	// Reserve at least one CPU for the remaining VPIDs.
	for _, i := range hot {
		if len(isolated) >= len(cpus)-1 {
			break
		}
		cpu := result[i]
		if isolated[cpu] {
			for _, candidate := range cpus {
				if !isolated[candidate] {
					cpu = candidate
					break
				}
			}
		}
		result[i] = cpu
		isolated[cpu] = true
		keep[i] = true
	}
	load := map[int]uint64{}
	var displaced []int
	for i, cpu := range result {
		if isolated[cpu] {
			if !keep[i] {
				displaced = append(displaced, i)
			}
			continue
		}
		load[cpu] += rates[i] + 1
	}
	sort.SliceStable(displaced, func(i, j int) bool { return rates[displaced[i]] > rates[displaced[j]] })
	for _, i := range displaced {
		best := -1
		for _, cpu := range cpus {
			if !isolated[cpu] && (best < 0 || load[cpu] < load[best]) {
				best = cpu
			}
		}
		result[i] = best
		load[best] += rates[i] + 1
	}
	return result
}

type counters struct{ Requests, Full, Cached, Unresolved, Overflow, Redirects uint64 }

func monitor(stop <-chan os.Signal, stats *ebpf.Map, total int, workers []workerInfo, cpus []int, cfg config, fanout *ebpf.Map) {
	prev := make([]counters, total)
	rates := make([]uint64, total)
	last := time.Now()
	ticker := time.NewTicker(time.Duration(cfg.Interval) * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if fanout != nil {
				reportFanout(fanout)
			}
			now := time.Now()
			elapsed := now.Sub(last).Seconds()
			last = now
			var sum uint64
			for i := range prev {
				var samples []counters
				check(stats.Lookup(uint32(i), &samples))
				var cur counters
				for _, v := range samples {
					cur.Requests += v.Requests
					cur.Full += v.Full
					cur.Cached += v.Cached
					cur.Unresolved += v.Unresolved
					cur.Overflow += v.Overflow
					cur.Redirects += v.Redirects
				}
				rates[i] = uint64(float64(cur.Requests-prev[i].Requests) / elapsed)
				sum += cur.Requests - prev[i].Requests
				if cur != prev[i] {
					log.Printf("vpid=%d pps=%d ring_full=%d hot=%t fib_cached=%d fib_miss=%d slots_full=%d xdp_redirects=%d", i, rates[i], cur.Full-prev[i].Full, cfg.Hot > 0 && rates[i] >= cfg.Hot,
						cur.Cached-prev[i].Cached, cur.Unresolved-prev[i].Unresolved, cur.Overflow-prev[i].Overflow, cur.Redirects-prev[i].Redirects)
				}
				prev[i] = cur
			}
			log.Printf("ingress_pps=%.0f packets=%d", float64(sum)/elapsed, sum)
			for i, cpu := range placement(workers, cpus, rates, cfg.Hot) {
				w := &workers[i]
				if cpu == w.cpu {
					continue
				}
				log.Printf("vpid=%d suggested_cpu=%d (static owner=%d)", i, cpu, w.cpu)
			}
		}
	}
}

// Cumulative totals distinguish successful clone helper calls from Go replay.
func reportFanout(m *ebpf.Map) {
	type totals struct{ Batches, Copies, Failed, Missing, Publishes, Owner, Queued, Duplicates uint64 }
	var samples []totals
	check(m.Lookup(uint32(0), &samples))
	var sum totals
	for _, v := range samples {
		sum.Batches += v.Batches
		sum.Copies += v.Copies
		sum.Failed += v.Failed
		sum.Missing += v.Missing
		sum.Publishes += v.Publishes
		sum.Owner += v.Owner
		sum.Queued += v.Queued
		sum.Duplicates += v.Duplicates
	}
	log.Printf("broadcast batches=%d kernel_copies=%d clone_errors=%d missing=%d publish_rx=%d owner_rx=%d queued=%d duplicates=%d", sum.Batches, sum.Copies, sum.Failed, sum.Missing, sum.Publishes, sum.Owner, sum.Queued, sum.Duplicates)
}
