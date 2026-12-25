package main

import (
	"encoding/binary"
	"net/netip"
	"time"
)

type frame [81]byte
type message [64]byte
type key struct {
	peer netip.AddrPort
	id   uint32
}
type poll struct {
	offset   uint64
	deadline time.Time
}

// Only the pinned ring reader accesses this state.
type partition struct {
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
		if !now.Before(w.deadline) {
			delete(p.waiting, k)
			p.reply(k, 5, w.offset)
		}
	}
}

func (p *partition) handle(peer netip.AddrPort, f frame, now time.Time) error {
	p.expire(now)
	k := key{peer, order.Uint32(f[4:])}
	tail := uint64(len(p.log))
	if f[0] == 1 {
		if err := p.persist(f); err != nil {
			return err
		}
		now = time.Now()
		p.expire(now)
		p.log = append(p.log, message(f[17:]))
		p.reply(k, 3, tail)
		// Only requests at the previous tail can be pending.
		for consumer, w := range p.waiting {
			delete(p.waiting, consumer)
			p.reply(consumer, 4, w.offset)
		}
		return nil
	}
	offset := order.Uint64(f[8:])
	wait := time.Duration(order.Uint16(f[2:])) * time.Millisecond
	delete(p.waiting, k)
	switch {
	case offset < tail:
		p.reply(k, 4, offset)
	case offset > tail:
		p.reply(k, 6, tail)
	case wait == 0:
		p.reply(k, 5, tail)
	case len(p.waiting) >= 256:
		p.reply(k, 7, tail)
	default:
		p.waiting[k] = poll{offset, now.Add(wait)}
	}
	return nil
}
