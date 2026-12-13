# TC Bit and Multi-Packet Known-Answer Lists

When a querier's known-answer list is too large to fit in a single DNS packet,
it sets the TC (Truncated) bit in the header and sends the overflow records in
one or more continuation packets. RFC 6762 section 6 recommends that the
responder wait for them:

> In the case where the query has the TC (truncated) bit set, indicating that subsequent Known-Answer packets will follow, responders SHOULD delay their responses by a random amount of time selected with uniform random distribution in the range 400-500 ms, to allow enough time for all the Known-Answer packets to arrive, as described in Section 7.2, "Multipacket Known-Answer Suppression".

The 400-500 ms wait is a SHOULD, not a requirement, so `mdns_options` makes it
configurable. Without the wait, the responder would answer with records the
querier already holds.

**RFC Reference:** RFC 6762 section 6 (responder delay on TC queries),
section 7.2 (multi-packet known-answer lists), section 15.2 (association by
source address), section 18.5 (TC bit semantics)

## Example

TC bit handling is automatic in `service_server`. The wait and its bound are
configurable via `mdns_options`:

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/service_info.h>

int main()
{
    mdnspp::context ctx;

    mdnspp::service_info info{
        .service_name = "MyApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname     = "myhost.local.",
        .port         = 8080,
        .addresses    = {mdnspp::make_ip_address("192.168.1.42")},
    };

    // The wait defaults to [400 ms, 500 ms] and is bounded by 2000 ms from
    // the first packet: no tuning needed
    mdnspp::service_server srv{ctx, std::move(info)};

    srv.async_start(
        [](std::error_code ec) { /* ready */ },
        [&ctx](std::error_code) { ctx.stop(); });

    ctx.run();
}
```

To tighten or extend the wait:

```cpp
#include <mdnspp/mdns_options.h>

mdnspp::mdns_options opts{
    .tc_wait_min = std::chrono::milliseconds{350},
    .tc_wait_max = std::chrono::milliseconds{450},
    .tc_wait_cap = std::chrono::milliseconds{1500},
};
mdnspp::service_server srv{ctx, std::move(info), {}, opts};
```

`tc_wait_cap` must be at least `tc_wait_max`; a smaller value is rejected when
the server is constructed. `tc_wait_max` and `tc_wait_cap` are at most one hour;
a larger value is rejected too.

See also: [examples/service_server/](../../examples/service_server/)

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | TC bit detection on incoming queries | A query with the TC bit set from a source on the configured multicast port is held; `server_dispatch.h` |
| Implemented | 400-500 ms wait (SHOULD) | Drawn uniformly from `tc_wait_min` to `tc_wait_max`, 400 ms to 500 ms by default, both configurable |
| Implemented | Extension per continuation (SHOULD) | Every retained continuation with the TC bit set moves the deadline to a fresh wait after that packet, never earlier |
| Departure | `tc_wait_cap` | The total delay is bounded by `tc_wait_cap` (2000 ms by default) from the first packet. Section 7.2 sets no bound and accepts the risk of an indefinite delay, so the cap has no RFC basis |
| Implemented | Matched questions only | The sequence is answered for the questions of all its packets, as the union of their questions; each keeps its own QU bit, and one question without it makes the response multicast |
| Implemented | Known-answer suppression across packets | Answer-section records of class IN from every retained packet are applied as in an immediate query, with `tc_suppression_fraction` |
| Implemented | Per-sequence and per-table bounds | 16 packets, 256 known answers, 64 questions per sequence and 64 pending sources; internal constants, not options |
| Implemented | Oldest-first eviction | A full table drops the sequence with the oldest first packet to admit a new source |
| Implemented | Early answer on the final packet | A packet without the TC bit from a pending source ends the wait: the sequence is answered at once |
| Implemented | Orphans ignored | A packet with the TC bit set and no questions, or a packet without the TC bit and no questions, from a source with nothing pending gives no response and keeps no state |
| Implemented | Legacy-port queries answered at once | A query from a port other than the configured multicast port is never held (section 6.7) |
| Implemented | Source address association (section 15.2) | The source endpoint is the key; with the legacy port excluded it equals the source IP |
| Implemented | State discard when the server stops answering queries | Sequences are held while the server answers queries (live, or announcing with `respond_while_announcing`); a rename, a re-probe and a stop discard every pending sequence and cancel its timer |
| Implemented | `on_tc_continuation` and `on_query` | Both fire once per sequence in which a question matches a record of the service, `on_tc_continuation` first; a sequence of only enumeration or subtype questions is answered without either |
| Implemented | TC bit on received responses (section 18.5) | A response with the TC bit set is processed like one without it |
| Implemented | Querier-side TC splitting (section 7.2) | The service monitor splits every query whose known answers exceed `max_query_payload` (PTR queries, instance and refresh queries, follow-ups): each packet but the last of a chain sets TC; continuation packets carry no questions |
| Implemented | Querier-side continuation timing (section 7.2) | A continuation follows its truncated packet after `tc_continuation_delay`, zero by default, which sends it back to back as the section 7.2 MUST (immediately) asks; a non-zero delay is a library choice, and independent question packets are never delayed |

## In-Depth

### Life of a sequence

The first packet of a truncated query from a source opens a sequence for that
source, provided it carries at least one question the server can keep. A
packet without a question opens nothing: there is nothing to answer, so no
state and no timer exist for it. The first packet draws a wait from
`[tc_wait_min, tc_wait_max]` and sets the deadline that far ahead.

Every further packet from the same source joins the sequence, whether or not
it carries questions: its questions are added to the set, and its known
answers to the retained ones. A packet with the TC bit set that the sequence
retains also extends the deadline, as section 7.2 says a responder SHOULD do:

> If the responder receives additional Known-Answer packets with the TC bit set, it SHOULD extend the delay as necessary to ensure a pause of 400-500 ms after the last such packet before it sends its answer.

The extension is computed in whole milliseconds relative to the first packet.
The elapsed time since the first packet is rounded up, and the time left is
`tc_wait_cap` minus the elapsed time. With nothing left the deadline stays.
Otherwise the new deadline is the later of the current one and now plus the
smaller of a freshly drawn wait and the time left. A continuation therefore
never moves a deadline earlier, and one that arrives at exactly first packet
plus `tc_wait_cap` does not extend it. A retained continuation without known
answers extends as well.

Section 7.2 names the risk of this rule and accepts it:

> This opens the potential risk that a continuous stream of Known-Answer packets could, theoretically, prevent a responder from answering indefinitely.

> In this (rare) situation, sacrificing speed to preserve reliable network operation is the right trade-off.

`tc_wait_cap` is a deliberate departure from that trade-off. Without it, any host on the link
could hold a sequence open, and its state with it, for as long as it keeps
sending. With it, the worst case is a delay of `tc_wait_cap` for that source
only, after which the sequence is answered for the questions and known answers
it holds. Because the default is a fixed 2000 ms, raising `tc_wait_max` above
it requires raising `tc_wait_cap` too.

A packet without the TC bit is the final packet of the sequence. Section 18.5
says what its absence of the bit means:

> If the TC bit is clear, it means that the querying host has no additional Known Answers.

The sequence therefore does not wait out its deadline: the final packet's
questions and known answers join the set and the sequence is answered at once,
whatever its question count. A final packet that arrives after a bound was
reached still ends the sequence, so the querier is never left without an
answer; its contents are not retained. A packet without the TC bit from a
source with nothing pending is an ordinary query.

If no final packet arrives, the one timer, armed for the earliest deadline of
all pending sequences, fires and every sequence that is due is drained in
deadline order, ties in the order the sequences were opened. The timer is
armed again for the next deadline, and disarmed when none is left.

### Answering

A finished sequence is answered through the path of an immediate query. Its
stored questions are matched against the service exactly like the questions of
one packet, so a plain, meta-query or subtype question is answered as it would
be in a single packet, and a question that matches nothing the server serves
gets no response. The records come from the union of the questions, and a
question repeated in several packets yields one copy of each record. The type
`on_query` reports is the matched type, or ANY when the matched types differ.

The response timing is the immediate path's: unique records are sent at once
and shared records (PTR) wait for the random response delay of 20-120 ms. The
400-500 ms wait is therefore added to the response delay, not substituted for
it. Section 6 gives both delays as SHOULDs without saying whether they add up, so
adding them is a library choice.

Known-answer suppression uses the Answer-section records of class IN from the
retained packets, with `tc_suppression_fraction` as the TTL threshold, the
rule the immediate path applies. Records in the Additional section are not
known answers.

`on_tc_continuation` receives the source endpoint and the number of packets
that arrived after the first: the continuations with the TC bit set plus the
final packet, also those that were not retained because a bound was reached. A
single-packet sequence reports 0. It fires exactly when `on_query` fires: once,
just before it, for a sequence in which a question matches a record of the
service, also when suppression leaves nothing to send. A sequence whose only
matching questions are a service type enumeration or a subtype is still
answered with the enumeration or subtype response but, as in a single packet,
fires neither callback. A sequence that matched nothing fires neither callback
and sends nothing.

### Bounds

| Bound | Value | Where |
|-------|-------|-------|
| Packets retained per sequence | 16 | `tc_session::max_packets` |
| Known answers retained per sequence | 256 | `tc_session::max_known_answers` |
| Questions retained per sequence | 64 | `tc_session::max_questions` |
| Pending sources | 64 | `tc_accumulator::max_pending_sources` |

When a sequence holds 16 packets or 256 known answers, further packets are
counted for the continuation count and, if they carry the TC bit, do not
extend the deadline, but their contents are discarded. Questions beyond 64 of
a sequence are discarded. In each case the result is less suppression, never
no answer: the sequence is still answered for what it holds.

When the table of 64 pending sources is full, a new sequence evicts the one
with the oldest first packet, ties in opening order. The first packet is the
key, not the deadline: a source that keeps sending continuations can push its
own deadline out, but not its age. The evicted sequence is not answered.

These limits are internal constants, not options.

### Residual risk

First packets are not screened against the service before a sequence is
opened. 64 unrelated sources, each sending a truncated query that holds a
question, can therefore evict a sequence that a querier of this service is
still completing. The evicted sequence gets no answer from this server;
`on_tc_continuation` does not fire for it, and the querier has to ask again.
Identical continuation payloads are not deduplicated; the bounds above limit
what they cost. The bounds exist so that a flood from spoofed sources costs
bounded memory, not so that it can be told apart from a real one. With the `mdnspp-encrypt` policy
(`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay window), used with
`encrypt_options::accept_cleartext = false`, a packet from a host that does not hold the key fails authentication and is
dropped before it can open a sequence, although verifying it still costs CPU (the [threat model](../encrypt/threat-model.md)
lists denial of service as not protected); it does not protect against a host that holds the key, nor while
`accept_cleartext` is enabled.

### Querier side

The service monitor splits every query whose known answers do not fit in
`max_query_payload` (1452 bytes by default, the size the server builds its
responses to): the scheduled PTR queries, the instance and refresh queries, the
follow-up queries and the PTR queries of a reconfirmation alike. No other query
path carries known answers, so no outgoing list escapes the split.
`max_known_answers` (default 0, unlimited) first caps the list of each question,
keeping the records with the most remaining TTL. Section 7.2 describes the
packets:

> It MUST immediately follow the packet with another query packet containing no questions and as many more Known-Answer records as will fit.  If there are still too many records remaining to fit in the packet, it again sets the TC bit and continues until all the Known-Answer records have been sent.

Each packet of a chain but the last sets the TC bit and the continuations carry
no questions. With the default `tc_continuation_delay` of zero a continuation
follows at once, as the RFC asks. A non-zero delay (a library choice for
congested links) applies only after a packet with the TC bit set; packets that
carry independent questions, such as the several packets of one follow-up
sweep, are sent together.

### Endpoint key

Section 15.2 says how a responder pairs the packets of a sequence:

> Multicast DNS responders associate the initial truncated query with its continuation packets by examining the source IP address in each packet.

The key is the source `endpoint` (address and port). A source whose port is
not the configured multicast port is a legacy querier (section 6.7), which
never sends continuation packets, and its query is answered at once before any
truncated-query state is consulted. Every key therefore carries the same port,
and the endpoint is equivalent to the source IP address.

### State discard

Sequences are held while the server answers queries: when it is live, and
while it announces after probing unless
`service_options::respond_while_announcing` is `false`. Probing again after a
rename (a conflict, or an `update_service_info` with a new name or hostname),
a deferred re-probe and `stop()` discard every pending sequence and cancel its
timer, so a sequence for the old name is never answered once the server
answers again. An update that does not rename keeps pending sequences, and they
are answered from the current service information. A timer that expires while
the server does not answer queries clears the table instead of answering.

### Implementation references

- `mdnspp/detail/tc_session.h` — `tc_session`: the questions as an uncompressed query packet, the retained known answers, the bounds
- `mdnspp/detail/tc_accumulator.h` — `tc_accumulator<Clock>`: the table of sequences, eviction, drain
- `mdnspp/detail/tc_deadline.h` — the extension arithmetic and the cap
- `mdnspp/detail/server_tc_queries.h` — the timer, the final packet, the answer
- `mdnspp/detail/server_dispatch.h` — the legacy-port bypass and the routing of packets
- `mdnspp/detail/monitor_tc_chains.h` — the querier-side continuation chains
- `mdnspp/mdns_options.h` — `tc_wait_min`, `tc_wait_max`, `tc_wait_cap`, `tc_suppression_fraction`, `max_query_payload`, `tc_continuation_delay`

## See Also

- [mdns-options](../mdns-options.md) — full `mdns_options` struct reference
- [service_server API](../api/service_server.md)
- [Known-Answer Suppression](known-answer-suppression.md) — suppression applied after TC accumulation
