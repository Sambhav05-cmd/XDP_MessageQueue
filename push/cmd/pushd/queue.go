package main

import (
	"container/list"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	reserve byte = iota + 1
	enqueue
	assigned
	acked
)

type target struct {
	Consumer uint32
	IP       [4]byte
	Port     uint16
}

func dest(id uint32, peer netip.AddrPort) target {
	return target{id, peer.Addr().As4(), peer.Port()}
}
func (t target) addr() netip.AddrPort { return netip.AddrPortFrom(netip.AddrFrom4(t.IP), t.Port) }

// Each durable transition is a fixed-size little-endian record followed by CRC32.
// The original enqueue and each subsequent assignment remain in the journal.
type record struct {
	Kind    byte
	ID      uint64
	Attempt uint32
	Target  target
	Payload [64]byte
	Sticky  bool
}
type item struct {
	record
	due time.Time
}
type queue struct {
	file     *os.File
	pending  list.List
	index    map[uint64]*list.Element
	high     uint64
	interval time.Duration
	send     func(target, uint64, uint32, [64]byte)
}

var le = binary.LittleEndian

func openQueue(path string, interval time.Duration) (*queue, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	q := &queue{file: f, index: make(map[uint64]*list.Element), interval: interval, high: 1}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		err = q.recover()
	}
	if err == nil {
		for _, name := range []string{dir, filepath.Dir(dir)} {
			d, e := os.Open(name)
			if e != nil {
				err = e
				break
			}
			err = d.Sync()
			d.Close()
			if err != nil {
				break
			}
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return q, nil
}
func (q *queue) recover() error {
	size := binary.Size(record{})
	buf := make([]byte, size+4)
	for pos := int64(0); ; pos += int64(len(buf)) {
		_, err := io.ReadFull(q.file, buf)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			if err = q.file.Truncate(pos); err != nil {
				return err
			}
			return q.file.Sync()
		}
		if err != nil {
			return err
		}
		if crc32.ChecksumIEEE(buf[:size]) != le.Uint32(buf[size:]) {
			return fmt.Errorf("invalid queue checksum at byte %d", pos)
		}
		var r record
		if _, err = binary.Decode(buf, le, &r); err != nil {
			return err
		}
		if err = q.apply(r); err != nil {
			return fmt.Errorf("queue byte %d: %w", pos, err)
		}
	}
}

func (q *queue) apply(r record) error {
	node := q.index[r.ID]
	switch r.Kind {
	case reserve:
		if r.ID <= q.high {
			return errors.New("non-increasing reservation")
		}
		q.high = r.ID
	case enqueue:
		if node != nil {
			return errors.New("duplicate pending ID")
		}
		q.index[r.ID] = q.pending.PushBack(&item{record: r})
	case assigned, acked:
		if node == nil {
			return errors.New("unknown message")
		}
		m := node.Value.(*item)
		if r.Kind == acked {
			if r.Target != m.Target || r.Attempt != m.Attempt {
				return errors.New("invalid ACK")
			}
			q.pending.Remove(node)
			delete(q.index, r.ID)
		} else {
			if r.Attempt != m.Attempt+1 || r.Target.Consumer == 0 || (m.Sticky && m.Target.Consumer != 0 && m.Target.Consumer != r.Target.Consumer) {
				return errors.New("invalid reassignment")
			}
			m.Target, m.Attempt = r.Target, r.Attempt
		}
	default:
		return errors.New("unknown queue record")
	}
	return nil
}

// The event loop stops on any journal error. Do not expose a transition
// or acknowledge acceptance until the journal is synchronized.
func (q *queue) commit(r record) error {
	b, err := binary.Append(nil, le, r)
	if err != nil {
		return err
	}
	b = le.AppendUint32(b, crc32.ChecksumIEEE(b))
	if _, err = q.file.Write(b); err != nil {
		return err
	}
	if err = q.file.Sync(); err != nil {
		return err
	}
	return q.apply(r)
}

// IDs span [base*10, ceiling*10). Spacing by ceil(N/10) keeps each
// round of N CPUs disjoint, including across changes in possible CPU count.
func (q *queue) lease(cpus int) (base, stride, ceiling uint64, err error) {
	if cpus < 1 {
		return 0, 0, 0, errors.New("no CPUs")
	}
	base = q.high
	stride = (uint64(cpus) + 9) / 10
	ceiling = base + stride*(1<<32)
	if ceiling <= base || ceiling > math.MaxUint64/10 {
		return 0, 0, 0, errors.New("offset space exhausted")
	}
	err = q.commit(record{Kind: reserve, ID: ceiling})
	return
}

func (q *queue) accept(r record, direct bool, now time.Time) error {
	r.Kind = enqueue
	if r.Target.Consumer != 0 {
		r.Attempt = 1
	}
	if err := q.commit(r); err != nil {
		return err
	}
	m := q.index[r.ID].Value.(*item)
	if r.Attempt != 0 {
		m.due = now.Add(q.interval)
		if !direct {
			q.send(r.Target, r.ID, r.Attempt, r.Payload)
		}
	}
	return nil
}

func (q *queue) ack(id uint64, from target, attempt uint32) error {
	node := q.index[id]
	if node == nil || attempt == 0 {
		return nil
	}
	m := node.Value.(*item)
	if m.Target != from || m.Attempt != attempt {
		return nil
	}
	return q.commit(record{Kind: acked, ID: id, Attempt: attempt, Target: from})
}

// One owner serializes the list scan, assignments and ACK removal.
func (q *queue) retry(now time.Time, clients []target, turn *uint64) error {
	if len(clients) == 0 {
		return nil
	}
	byID := make(map[uint32]target, len(clients))
	for _, t := range clients {
		byID[t.Consumer] = t
	}
	for n := q.pending.Front(); n != nil; n = n.Next() {
		m := n.Value.(*item)
		if now.Before(m.due) {
			continue
		}
		var t target
		if m.Sticky && m.Target.Consumer != 0 {
			t = byID[m.Target.Consumer]
			if t.Consumer == 0 {
				continue
			}
		} else {
			t = clients[*turn%uint64(len(clients))]
			*turn++
			if len(clients) > 1 && t.Consumer == m.Target.Consumer {
				t = clients[*turn%uint64(len(clients))]
				*turn++
			}
		}
		if m.Attempt == math.MaxUint32 {
			return errors.New("attempt overflow")
		}
		if err := q.commit(record{Kind: assigned, ID: m.ID, Attempt: m.Attempt + 1, Target: t}); err != nil {
			return err
		}
		m.due = now.Add(q.interval)
		q.send(t, m.ID, m.Attempt, m.Payload)
	}
	return nil
}
