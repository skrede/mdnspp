# tc_wait_min in mdns_options

| Attribute | Value |
|-----------|-------|
| **Type** | `std::chrono::milliseconds` |
| **Default** | `400` ms |
| **One-liner** | Minimum wait before a truncated query is answered |

## What

`tc_wait_min` defines the lower bound of the random wait applied after a query with the TC (truncation) bit set (RFC 6762 §6). The first packet starts a wait drawn uniformly from `[tc_wait_min, tc_wait_max]`. Every further packet with the TC bit set that the sequence keeps restarts a wait of the same kind after that packet, up to `tc_wait_cap` after the first packet, so the answer comes a pause of `[tc_wait_min, tc_wait_max]` after the last such packet. During this time, continuation packets carrying additional questions and known answers are collected.

A packet without the TC bit from the same source ends the wait at once: its questions and known answers join the sequence and the sequence is answered with the usual response timing (unique records at once, shared records after the 20-120 ms response delay).

The TC bit signals that the sender's known-answer list was too large to fit in a single UDP packet and that more packets will follow. The wait allows the continuation packets to arrive before the responder decides whether to suppress its answer.

## Why

RFC 6762 §6 recommends the 400-500 ms wait:

> In the case where the query has the TC (truncated) bit set, indicating that subsequent Known-Answer packets will follow, responders SHOULD delay their responses by a random amount of time selected with uniform random distribution in the range 400-500 ms, to allow enough time for all the Known-Answer packets to arrive, as described in Section 7.2, "Multipacket Known-Answer Suppression".

It is a SHOULD, not a requirement, so the range is configurable. The default should rarely be changed.

Reasons to reduce it:

- **Controlled networks with negligible jitter** — in a wired lab with sub-millisecond round-trip times, a lower value (e.g., 200 ms) can reduce visible response latency without risking missed continuation packets.

Reasons to increase it:

- **High-jitter or satellite links** — if continuation packets may arrive more than 400 ms after the previous packet, increasing `tc_wait_min` prevents premature processing.

## Danger

Reducing below 400 ms departs from the RFC recommendation and may cause a premature response before all continuation packets have arrived on slow or high-jitter links. If the responder processes the known-answer set before all continuations are received, it may re-announce records the querier already has, increasing network traffic. More importantly, the incomplete known-answer set may cause the responder to send announcements that the querier explicitly suppressed, violating RFC 6762 §7.1.

`tc_wait_min` must be non-negative and less than or equal to `tc_wait_max`; a reversed range is rejected when the object is constructed.
