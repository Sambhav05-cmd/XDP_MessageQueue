# Design notes • Push-based work queue

See the [implemented push version](../push/README.md) for the actual journal, pending list and ACK rules.

A RabbitMQ-style competing-consumer experiment alongside the [XDP-MQ range-fetch design](xdp-mq-architecture.md). Each publish goes immediately to one eligible consumer and also to a userspace logging worker. A consumer ACK confirms processing of that delivery.

## Proposed flow

1. Assign a stable message ID, such as (VPID, offset). Select one ready consumer with available credit.
2. Insert an UNACKED entry in a shared BPF LRU hash keyed by message ID. Include consumer ID, delivery attempt, send time and retry deadline.
3. Submit the message and initial state to the userspace worker and forward the frame to the selected consumer. If no consumer is ready, queue it in userspace for later delivery.
4. When a consumer ACK arrives, validate its message ID, consumer and attempt. Mark the matching entry ACKED.
5. Userspace copies ACK state from the LRU into a persistent log alongside the payload. It tracks deadlines and redelivers overdue unacknowledged messages, possibly to another consumer.

## Open race • ACK during retry

Userspace sees UNACKED and decides to resend just as XDP receives the ACK. A stale retry could duplicate work or overwrite the ACK.

A starting point is to serialize ACK and retry decisions per message at one owner. Before resending, claim the still-unacknowledged attempt and advance its generation. Include that generation in each delivery and ACK. Define how a late ACK from an older attempt affects a newer delivery. A retry may already be on the wire, so assume at-least-once delivery and let consumers deduplicate by stable message ID.

## Other ideas to test

- LRU eviction can occur before userspace copies state. Send publish and ACK events to userspace as well, reconcile missed updates and keep the durable log authoritative for recovery. A missing LRU entry does not imply ACKED.
- Use a deadline heap or timer wheel in userspace to avoid scanning the whole map for retries.
- Bound outstanding deliveries per consumer. Add retry backoff and a dead-letter queue for repeated failures.
- Keep producer acceptance, durable persistence and consumer processing ACKs distinct.
