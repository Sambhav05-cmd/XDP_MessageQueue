.PHONY: all test
all: broadcast.o
	go build -ldflags '-X main.brokerObject=broadcast.o' -o broadcastd ../pull/cmd/mqd

broadcast.o: bpf/broadcast.c bpf/fanout.h ../pull/bpf/mq.c ../pull/bpf/live.h ../lab/bpf/vmlinux.h ../lab/bpf/parse_helpers.h
	clang -O2 -g -target bpf -I../lab/bpf -Ibpf -c $< -o $@

test: all
	@set -e; bin=$$(mktemp); trap 'rm -f "$$bin"' EXIT; \
	clang -O2 -no-pie -I../lab/bpf -Ibpf tests/fanout.c -o "$$bin"; "$$bin"; echo "broadcast packet tests passed"
	BROADCAST_OBJECT=$(CURDIR)/broadcast.o go test -count=1 -race -v ../pull/cmd/mqd -run TestBroadcast
	python3 -B -m unittest
