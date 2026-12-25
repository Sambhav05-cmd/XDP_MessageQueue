all: mq.o
	go build -o mqd ./cmd/mqd

mq.o: bpf/mq.c lab/bpf/vmlinux.h lab/bpf/parse_helpers.h
	clang -O2 -g -target bpf -Ilab/bpf -c $< -o $@

test: mq.o
	go test -race ./...
.PHONY: all test
