package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Both values are exclusive. Requested is a high-water mark, never evidence
// that the consumer processed a record.
type position struct {
	Requested uint64 `json:"requested_next"`
	Committed uint64 `json:"committed_next"`
}

type progress struct {
	mu   sync.Mutex
	dir  string
	part partitionID
	tail uint64
}

func (s *progress) path(id uint32) string {
	return filepath.Join(s.dir, fmt.Sprintf("consumer-%d-topic-%d-part-%d.json", id, s.part.topic, s.part.number))
}

func (s *progress) read(id uint32) (position, error) {
	var p position
	b, err := os.ReadFile(s.path(id))
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if p.Committed > p.Requested || p.Committed > s.tail {
		return p, errors.New("inconsistent consumer checkpoint")
	}
	return p, nil
}

func (s *progress) save(id uint32, p position) error {
	f, err := os.CreateTemp(s.dir, ".progress-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(p)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.path(id)); err != nil {
		return err
	}
	return syncDir(s.dir)
}

func (s *progress) observe(id uint32, limit uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.read(id)
	if err != nil || limit <= p.Requested {
		return err
	}
	p.Requested = limit
	return s.save(id, p)
}

func (s *progress) advance(tail uint64) {
	s.mu.Lock()
	s.tail = tail
	s.mu.Unlock()
}

var errRegression = errors.New("commit below saved offset")
var errAhead = errors.New("commit exceeds requested range or durable partition tail")

func (s *progress) lookup(id uint32, next *uint64) (position, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.read(id)
	if err != nil || next == nil {
		return p, err
	}
	if *next < p.Committed {
		return p, errRegression
	}
	if *next > s.tail || *next > p.Requested {
		return p, errAhead
	}
	if *next == p.Committed {
		return p, nil
	}
	p.Committed = *next
	return p, s.save(id, p)
}

// The pull XDP program passes TCP to Linux. Progress never goes through
// the UDP event ring and does not modify consumer slots or partition cursors.
type progressAPI map[partitionID]*progress

func (api progressAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/position" || (r.Method != "GET" && r.Method != "POST") {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	topic, e1 := strconv.ParseUint(q.Get("topic"), 10, 8)
	part, e2 := strconv.ParseUint(q.Get("partition"), 10, 8)
	id, e3 := strconv.ParseUint(q.Get("consumer"), 10, 32)
	s := api[partitionID{byte(topic), byte(part)}]
	if e1 != nil || e2 != nil || e3 != nil || id == 0 || s == nil {
		http.Error(w, "invalid consumer or partition", 400)
		return
	}
	var next *uint64
	if r.Method == "POST" {
		n, err := strconv.ParseUint(q.Get("next"), 10, 64)
		if err != nil {
			http.Error(w, "invalid next offset", 400)
			return
		}
		next = &n
	}
	p, err := s.lookup(uint32(id), next)
	switch err {
	case nil:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(p)
	case errRegression:
		http.Error(w, err.Error(), 409)
	case errAhead:
		http.Error(w, err.Error(), 425)
	default:
		log.Print(err)
		http.Error(w, "checkpoint storage error", 500)
	}
}

func (api progressAPI) listen(address string) (*http.Server, error) {
	ln, err := net.Listen("tcp4", address)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: api, ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	return srv, nil
}
