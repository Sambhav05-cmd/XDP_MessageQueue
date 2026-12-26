.PHONY: all test
all: push.o
	go build -o pushd ./cmd/pushd

push.o: bpf/push.c ../lab/bpf/vmlinux.h ../lab/bpf/parse_helpers.h
	clang -O2 -g -target bpf -mcpu=v3 -I../lab/bpf -c $< -o $@

test: all
	@set -e; bin=$$(mktemp); trap 'rm -f "$$bin"' EXIT; \
	clang -O2 -no-pie -I../lab/bpf tests/ingress.c -o "$$bin"; "$$bin"; echo "push ingress passed"
	go test -race -count=1 ./cmd/...
	python3 -B -m unittest
