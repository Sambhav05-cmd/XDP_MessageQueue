package main

import (
	"encoding/binary"
	"log"
	"net/netip"
	"slices"
	"time"
)

type frame [81]byte
type message [64]byte
type key struct {
	peer netip.AddrPort
	id   uint32
}
type poll struct {
	offset, limit uint64
	deadline      time.Time
}

// Only the pinned ring reader accesses this state.
type partition struct {
	progress      *progress
	delivery      string
	logFetches    bool
	topic, number byte
	log           []message
	disk          syncWriter
	waiting       map[key]poll
	send          func(netip.AddrPort, frame)
}

var order = binary.BigEndian

func (p *partition) reply(k key, status byte, offset uint64) {
	f := frame{status, p.number}
	f[16] = p.topic
	order.PutUint32(f[4:], k.id)
	order.PutUint64(f[8:], offset)
	if status == 4 {
		copy(f[17:], p.log[offset][:])
	}
	p.send(k.peer, f)
}

// Expire polls before processing arrivals, even on a continuously busy ring.
func (p *partition) expire(now time.Time) {
	for k, w := range p.waiting {
		if !w.deadline.IsZero() && !now.Before(w.deadline) {
			if p.delivery == "registry" {
				w.deadline = time.Time{}
				p.waiting[k] = w
			} else {
				delete(p.waiting, k)
			}
			p.reply(k, 5, w.offset)
		}
	}
}

func (p *partition) handle(peer netip.AddrPort, f frame, now time.Time) error {
	return p.handleEvent(peer, f, now, nil)
}

func (p *partition) handleEvent(peer netip.AddrPort, f frame, now time.Time, sent []key) error {
	p.expire(now)
	k := key{peer, order.Uint32(f[4:])}
	tail := uint64(len(p.log))
	if f[0] == 9 {
		// A retry follows the original in the same owner's ring. Only
		// acknowledge a matching record that has completed disk sync.
		off := order.Uint64(f[8:])
		if off < tail && p.log[off] == message(f[17:]) {
			p.reply(k, 3, off)
		}
		return nil
	}
	if f[0] == 1 {
		if err := p.persist(f); err != nil {
			return err
		}
		now = time.Now()
		p.expire(now)
		p.log = append(p.log, message(f[17:]))
		if p.progress != nil {
			p.progress.advance(tail + 1)
		}
		p.reply(k, 3, tail)
		for consumer, w := range p.waiting {
			if w.offset != tail {
				continue
			}
			// The ring event identifies the recipients selected for kernel delivery.
			if !slices.Contains(sent, consumer) {
				p.reply(consumer, 4, tail)
			}
			w.offset++
			if w.offset == w.limit {
				delete(p.waiting, consumer)
			} else {
				p.waiting[consumer] = w
			}
		}
		return nil
	}
	offset := order.Uint64(f[8:])
	count := uint64(order.Uint32(f[17:21]))
	if count == 0 {
		count = 1
	}
	limit := offset + count
	wait := time.Duration(order.Uint16(f[2:])) * time.Millisecond
	if p.logFetches {
		log.Printf("fetch peer=%s id=%d topic=%d partition=%d offset=%d count=%d tail=%d", peer, k.id, p.topic, p.number, offset, count, tail)
	}
	if p.delivery == "registry" || p.delivery == "polling" {
		for old := range p.waiting {
			if old.peer == peer {
				delete(p.waiting, old)
			}
		}
	} else {
		delete(p.waiting, k)
	}
	if count > 1024 || limit <= offset || (offset > tail && p.delivery != "registry") {
		p.reply(k, 6, tail)
		return nil
	}
	consumerID := order.Uint32(f[21:25])
	if consumerID != 0 && p.progress != nil {
		if err := p.progress.observe(consumerID, limit); err != nil {
			return err
		}
	}
	// The owner submitted the FETCH before any later publish. Its historical
	// prefix ends exactly at the Go tail when this event reaches the worker.
	for offset < tail && offset < limit {
		p.reply(k, 4, offset)
		offset++
	}
	if offset == limit {
		return nil
	}
	if wait == 0 && p.delivery != "registry" {
		p.reply(k, 5, offset)
		return nil
	}
	if len(p.waiting) >= 256 {
		p.reply(k, 7, tail)
		return nil
	}
	w := poll{offset: offset, limit: limit}
	if wait > 0 {
		w.deadline = now.Add(wait)
	} else {
		p.reply(k, 5, offset)
	}
	p.waiting[k] = w
	return nil
}
