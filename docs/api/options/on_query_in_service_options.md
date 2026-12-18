# on_query in service_options

| | |
|---|---|
| **Type** | `void(const endpoint& sender, dns_type type, response_mode mode)` |
| **Default** | `{}` (empty — no notification) |
| **One-liner** | Fired once for each incoming query that matches its records, with the type folded over the matched questions. |

## What

`on_query` is a `move_only_function` callback invoked by the service server once for each mDNS query that targets one of its registered records, when the query is answered. A truncated query sequence (RFC 6762 §6) counts as one query: the callback fires when the sequence is answered, never at its first packet, and not at all for a sequence that matched nothing or whose only matching questions are a service type enumeration or a subtype (those are answered without `on_query`, as in a single packet). It also fires when known-answer suppression leaves nothing to send.

Signature:

```cpp
void on_query(
    const endpoint& sender,  // source address and port of the querying host
    dns_type        type,    // record type queried (PTR, SRV, TXT, A, AAAA, ANY, …); ANY when the matched questions ask for different types
    response_mode   mode     // multicast, unicast, or unicast_legacy
);
```

`response_mode` reflects how the service will respond:

- `response_mode::multicast` — standard multicast response; also used when any matched question of the query is QM
- `response_mode::unicast` — unicast response requested via QU bit (every matched question of a query or truncated sequence is QU)
- `response_mode::unicast_legacy` — legacy unicast query (source port ≠ 5353); TTLs capped per `mdns_options::legacy_unicast_ttl`

The callback is informational. It cannot suppress the response or modify it.

## Why

Use `on_query` for:

- **Diagnostics and telemetry** — count how often the service is queried and by whom.
- **Debugging resolution issues** — log unexpected unicast or legacy-mode queries.
- **Activity monitoring** — detect when the service is actively being used by clients.

## Danger

- **Blocking inside the callback is unsafe.** The callback runs on the executor thread; long-running work blocks mDNS processing.
- **Throwing inside the callback propagates the exception through the executor.** Wrap callback bodies in `try/catch`.
- The callback fires once per query, with the type folded over the matched questions (`ANY` when they differ), not once per question.
