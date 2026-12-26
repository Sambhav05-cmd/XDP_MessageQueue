all: mq.o
	go build -o mqd ./cmd/mqd

mq.o: bpf/mq.c bpf/live.h ../lab/bpf/vmlinux.h ../lab/bpf/parse_helpers.h
	clang -O2 -g -target bpf -I../lab/bpf -c $< -o $@

latency.o: bpf/mq.c bpf/latency.h ../lab/bpf/vmlinux.h ../lab/bpf/parse_helpers.h
	clang -O2 -g -target bpf -I../lab/bpf -DLATENCY -c $< -o $@

bench: all latency.o

test: mq.o latency.o
	@set -e; bin=$$(mktemp); trap 'rm -f "$$bin"' EXIT; \
	for policy in 1 2; do \
		clang -O2 -I../lab/bpf -DTEST_POLICY=$$policy tests/live.c -o "$$bin"; \
		"$$bin"; echo "live delivery policy $$policy passed"; \
	done
	go test -count=1 -race ./cmd/...
	python3 -B -m unittest test_mq
	python3 -B -m unittest discover -s benchmarks
.PHONY: all test bench
