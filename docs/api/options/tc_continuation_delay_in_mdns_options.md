# tc_continuation_delay in mdns_options

| Attribute | Value |
|-----------|-------|
| **Type** | `std::chrono::microseconds` |
| **Default** | `0` µs (no delay) |
| **One-liner** | Delay inserted between successive TC continuation packets |

## What

`tc_continuation_delay` controls the inter-packet spacing when a query must be split into multiple TC (truncation) continuation packets due to exceeding `max_query_payload` (RFC 6762 §7.2). With the default of `0`, all continuation packets are sent back-to-back as fast as the socket allows, subject only to OS scheduling. Only the continuation of a packet with the TC bit set waits for the delay; independent question packets of one send are sent at once.

A non-zero value inserts a fixed pause between each successive continuation packet, spreading the burst across time.

## Why

The RFC default is no added delay (zero). Reasons to add delay:

- **Congested links** — on a network where multicast bursts cause buffer overflow or packet loss (e.g., a busy 2.4 GHz Wi-Fi channel), inserting a small delay (e.g., 1–5 ms) between continuation packets reduces burst size at the cost of longer total transmission time for the known-answer list.
- **Rate-limited infrastructure** — some managed switches rate-limit multicast traffic per source. Spreading continuation packets with a deliberate delay avoids hitting the rate limiter.

Reasons to keep at zero:

- **Low-traffic networks** — when the total known-answer list rarely exceeds one packet's worth, this field has no practical effect. When set to zero, continuation packets are sent within the same executor drain cycle without scheduling inter-packet timers.

## Danger

Adding delay slows down large known-answer list transmission. If a query spans many continuation packets, each delayed by `tc_continuation_delay`, the total time to transmit the full known-answer set grows linearly.

A responder following RFC 6762 §7.2 waits 400-500 ms after each continuation packet with the TC bit set; this library's responder does the same, up to `tc_wait_cap` after the first packet. Continuation packets are therefore lost to the receiver when the delay between two of them reaches the receiver's wait, or when the whole sequence outlasts its cap. A continuation packet that arrives after the answer finds no pending sequence and is ignored, so the receiver answers with an incomplete known-answer set, potentially re-announcing records the querier already has.

Set `tc_continuation_delay` well below the `tc_wait_min` of the receivers, and keep `tc_continuation_delay * num_continuation_packets` below their `tc_wait_cap`.
