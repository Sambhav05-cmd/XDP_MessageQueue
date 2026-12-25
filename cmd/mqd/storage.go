package main

import (
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Each file is a sequence of big-endian offset, payload and CRC32.
type record [8 + 64 + 4]byte

type syncWriter interface {
	io.Writer
	Sync() error
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Require an existing parent so one parent sync covers directory creation.
func prepareDir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	return syncDir(filepath.Dir(filepath.Clean(path)))
}

func (p *partition) recoverLog(dir string) (*os.File, error) {
	name := filepath.Join(dir, fmt.Sprintf("topic-%d-part-%d.log", p.topic, p.number))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR|os.O_APPEND|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		err = p.replay(f)
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	p.disk = f
	return f, nil
}

func (p *partition) replay(f *os.File) error {
	var r record
	for {
		_, err := io.ReadFull(f, r[:])
		if err == io.ErrUnexpectedEOF {
			// An incomplete final append could never have been acknowledged.
			if err := f.Truncate(int64(len(p.log)) * int64(len(r))); err != nil {
				return err
			}
			break
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if order.Uint64(r[:]) != uint64(len(p.log)) || order.Uint32(r[72:]) != crc32.ChecksumIEEE(r[:72]) {
			return fmt.Errorf("invalid log record at offset %d", len(p.log))
		}
		p.log = append(p.log, message(r[8:72]))
	}
	return f.Sync()
}

func (p *partition) persist(f frame) error {
	offset := order.Uint64(f[8:])
	if offset != uint64(len(p.log)) {
		return fmt.Errorf("got offset %d, expected %d", offset, len(p.log))
	}
	var r record
	copy(r[:8], f[8:16])
	copy(r[8:72], f[17:])
	order.PutUint32(r[72:], crc32.ChecksumIEEE(r[:72]))
	n, err := p.disk.Write(r[:])
	if err != nil {
		return err
	}
	if n != len(r) {
		return io.ErrShortWrite
	}
	return p.disk.Sync()
}
