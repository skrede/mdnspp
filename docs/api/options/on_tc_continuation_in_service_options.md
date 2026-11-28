# on_tc_continuation in service_options

| | |
|---|---|
| **Type** | `void(const endpoint& sender, std::size_t continuation_count)` |
| **Default** | `{}` (empty — no notification) |
| **One-liner** | Fired once, just before `on_query`, for a truncated query sequence in which a question matched a record of this server; reports the sender and the number of packets after the first. |

## What

`on_tc_continuation` is a `move_only_function` callback invoked when the service server answers a truncated query (TC) sequence in which a question matched a record of the service. It fires exactly when `on_query` fires for the sequence.

Signature:

```cpp
void on_tc_continuation(
    const endpoint& sender,              // source of the TC query chain
    std::size_t     continuation_count   // packets of the sequence after the first one
);
```

When an mDNS query arrives with the TC (truncation) bit set (RFC 6762 §6), the service waits for follow-up packets carrying further questions and known-answer records. When the final packet without the TC bit arrives, or when the delay (`mdns_options::tc_wait_min`/`tc_wait_max` after the last continuation with the TC bit, at most `tc_wait_cap` after the first packet) has passed, the sequence is answered for the questions it asked and this callback fires once, before `on_query`, with the number of packets that arrived from `sender` after the first: the continuations with the TC bit set plus the final packet without it. A sequence of a single packet reports 0.

The callback fires also when known-answer suppression leaves nothing to send. A sequence whose only matching questions are a DNS-SD service type enumeration (`_services._dns-sd._udp.local.`) or a subtype question is still answered with the enumeration or subtype response but, like the same question in a single packet, fires neither this callback nor `on_query`. A sequence that matches nothing this server serves fires neither callback and gets no response.

The callback is informational. It fires when the sequence is answered; it cannot modify or delay the response.

## Why

Use `on_tc_continuation` for:

- **Diagnostics** — detect clients sending unusually large known-answer lists.
- **Capacity planning** — measure how frequently TC fragmentation occurs on the network.
- **Debugging known-answer suppression** — verify that TC accumulation is working when expected suppressions are not occurring.

## Danger

- **Blocking inside the callback is unsafe.** The callback runs on the executor thread.
- **Throwing inside the callback propagates the exception through the executor.** Wrap callback bodies in `try/catch`.
- `continuation_count` is zero if the initial TC packet arrived but no further packet followed before the delay passed; this represents a truncated query that was never completed by the sender. It counts packets, not records.
