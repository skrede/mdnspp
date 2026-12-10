# tc_continuation_delay in mdns_options

| Attribute | Value |
|-----------|-------|
| **Type** | `std::chrono::microseconds` |
| **Default** | `0` µs (no delay) |
| **Validation** | Must lie between 0 and one hour (3 600 000 000 µs) inclusive; otherwise the constructor reports `mdns_error::invalid_argument` |
| **One-liner** | Delay inserted between successive TC continuation packets |

## What

`tc_continuation_delay` controls the inter-packet spacing when a query must be split into multiple TC (truncation) continuation packets due to exceeding `max_query_payload` (RFC 6762 §7.2). With the default of `0`, all continuation packets are sent back-to-back as fast as the socket allows, subject only to OS scheduling. The delay separates the continuation packets of one truncated query only; independent query packets of one send are not delayed and go out at once.

A non-zero value inserts a fixed pause between each successive continuation packet, spreading the burst across time. The continuation timer counts whole milliseconds: a delay that is not a whole number of milliseconds is rounded up to the next one, so 500 µs waits one millisecond. Only zero sends the continuation packets at once.

## Why

RFC 6762 §7.2 has the querier follow a truncated packet immediately with its continuation (MUST), so the default adds no delay (zero). A non-zero delay is a library choice that departs from "immediately". Reasons to add delay:

- **Congested links** — on a network where multicast bursts cause buffer overflow or packet loss (e.g., a busy 2.4 GHz Wi-Fi channel), inserting a small delay (e.g., 1–5 ms) between continuation packets reduces burst size at the cost of longer total transmission time for the known-answer list.
- **Rate-limited infrastructure** — some managed switches rate-limit multicast traffic per source. Spreading continuation packets with a deliberate delay avoids hitting the rate limiter.

Reasons to keep at zero:

- **Low-traffic networks** — when the total known-answer list rarely exceeds one packet's worth, this field has no practical effect. When set to zero, continuation packets are sent within the same executor drain cycle without scheduling inter-packet timers.

## Danger

Adding delay slows down large known-answer list transmission. If a query spans many continuation packets, each delayed by `tc_continuation_delay`, the total time to transmit the full known-answer set grows linearly.

RFC 6762 §7.2 says a responder SHOULD extend its delay to ensure a pause of 400-500 ms after the last continuation packet with the TC bit set; this library's responder does so, up to `tc_wait_cap` after the first packet (the bound is a library choice, the RFC sets none). Continuation packets are therefore lost to the receiver when the delay between two of them reaches the receiver's wait, or when the whole sequence outlasts its cap. A continuation packet that arrives after the answer finds no pending sequence and is ignored, so the receiver answers with an incomplete known-answer set, potentially re-announcing records the querier already has.

Set `tc_continuation_delay` well below the `tc_wait_min` of the receivers, and keep `tc_continuation_delay * num_continuation_packets` below their `tc_wait_cap`.
