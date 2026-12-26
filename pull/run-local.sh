#!/bin/sh
# Run the sample broker and its client on opposite ends of a veth pair.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" != 0 ]; then
    echo "Run sudo ./run-local.sh from the project directory" >&2
    exit 1
fi

ip netns add xdp-mq-broker
trap 'ip netns del xdp-mq-broker' EXIT
ip netns add xdp-mq-client
trap 'ip netns del xdp-mq-client; ip netns del xdp-mq-broker' EXIT
ip -n xdp-mq-broker link add eth0 type veth peer name eth0 netns xdp-mq-client
ip -n xdp-mq-broker addr add 192.0.2.10/24 dev eth0
ip -n xdp-mq-client addr add 192.0.2.11/24 dev eth0
for ns in xdp-mq-broker xdp-mq-client; do
    ip -n "$ns" link set lo up
    ip -n "$ns" link set eth0 up
done

echo "After ready mode=broker, run in a second terminal:"
echo "sudo ip netns exec xdp-mq-client python3 mq.py produce 192.0.2.10 --message hello"
ip netns exec xdp-mq-broker ./mqd -config mq.json
