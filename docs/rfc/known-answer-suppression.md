# Known-Answer Suppression

mdnspp suppresses redundant responses when the querier already knows the
answer, reducing multicast traffic on the network. When a query includes
answer records that the server would otherwise send, those records are omitted
from the response — or the response is skipped entirely if all records are
suppressed.

**RFC Reference:** RFC 6762 section 7.1 (a responder MUST NOT answer a question
whose answer is listed with at least half the correct TTL; a querier SHOULD NOT
list a record with less than half of its original TTL left)

## Example

Known-answer suppression is enabled by default. No special setup is needed:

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

    // suppress_known_answers defaults to true -- nothing extra needed
    mdnspp::service_server srv{ctx, std::move(info)};

    srv.async_start(
        [](std::error_code ec)
        {
            if (!ec)
                std::cout << "server is live with KAS enabled" << std::endl;
        },
        [&ctx](std::error_code)
        {
            ctx.stop();
        });

    ctx.run();
}
```

To disable suppression (not recommended: a responder that answers a listed known
answer departs from the section 7.1 MUST NOT):

```cpp
mdnspp::service_options opts{
    .suppress_known_answers = false,
};
mdnspp::service_server srv{ctx, std::move(info), std::move(opts)};
```

See also: [examples/service_server/](../../examples/service_server/)

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | Server-side known-answer suppression | Enabled by default; configurable via `suppress_known_answers` |
| Implemented | Rdata matching (§7.1) | A known answer suppresses only when its name, type, class AND rdata match the record the server would send; a stale SRV (old port) does not suppress the correct answer |
| Implemented | Per-record-type suppression | PTR, SRV, A, AAAA, TXT suppressed independently; the A or AAAA records only when every address of that family is known |
| Implemented | Enumeration and subtype PTRs | The service type enumeration PTR (`_services._dns-sd._udp.local.` naming the service type) and each subtype PTR (`<label>._sub.<type>` naming the instance) are suppressed like the other records, also through TC continuation packets; the threshold derives from `fallback_record_ttl` |
| Implemented | Full-response suppression when all records are suppressed | Response skipped if nothing remains to send |
| Implemented | Client-side known-answer inclusion | The continuous service monitor appends cached records to its scheduled PTR queries and to its instance queries (TTL refresh, follow-ups, `query_service_instance()`); one-shot querier and discovery operations, including the follow-ups of a browse, send no known answers |
| Implemented | Half-TTL threshold per record type | Record suppressed only when known TTL >= `ka_suppression_fraction` (default 0.5) of the per-type TTL the server would send |
| Implemented | Querier-side cap | `mdns_options::max_known_answers` (default 0, unlimited) caps the known answers of each outgoing question after the half-TTL filter, keeping those with the most remaining TTL |
| Implemented | Every received known answer honored | The server honors every known answer it receives in one packet, and up to 256 across truncated packets, whatever its own `max_known_answers` holds |

## In-Depth

### Server side

When the server receives a query that contains answer records in its Answer
section, it compares each answer against its own authoritative records.
Suppression requires the known answer to assert exactly the server's record:
matching owner name, type, class, and rdata (byte-exact for SRV/A/AAAA/TXT;
for PTR, the rdata target must equal the service instance name). A querier
holding stale rdata — for example an SRV with an old port — therefore still
receives the correct answer.
A PTR or SRV known answer suppresses only when its target name lies wholly
inside its own RDATA: a name that would run past the end of the record, into
the next record of the packet, does not suppress.

In addition, the known answer's TTL must be at least
`mdns_options::ka_suppression_fraction` (default 0.5, the RFC's half-TTL
rule) of the per-type TTL the server would send: `ptr_ttl`, `srv_ttl`,
`txt_ttl`, `a_ttl`, or `aaaa_ttl` from `service_options`. With the defaults
this is 2250 s for PTR/TXT and 60 s for SRV/A/AAAA.

If all record types that would have been included in the response are
suppressed, the server skips the response entirely. Partial suppression is
also supported: individual record types (PTR, SRV, A, AAAA, TXT) are
suppressed independently when queried with a specific type. For `ANY` queries,
all five types are checked.

The A records, and likewise the AAAA records, of a host form one unique RRset
that is sent whole with the cache-flush bit on every member (RFC 6762 §10.2:
"it MUST send the entire RRSet"). Known answers therefore suppress them only
when every address of that family is known with enough TTL, whether the known
answers arrive in one query or across a truncated query and its continuations.
A querier that knows one of two IPv4 addresses receives both A records: sending
only the other one with the cache-flush bit would evict the known one from its
cache.

The service type enumeration PTR and the subtype PTRs are shared records
with their own owners. A known answer suppresses the enumeration answer only
when its owner is the enumeration name, its target is this service's type and
its TTL is at least `ka_suppression_fraction` of `fallback_record_ttl`, the TTL
those records are sent with. A subtype PTR is suppressed the same way when its
owner is one of this service's subtype names and its target is this instance;
another subtype label, another instance or another service type does not
suppress it. Each suppresses only its own answer: the service type PTR and the
other subtypes are still sent. The same rules apply to known answers that
arrive in the continuation packets of a truncated query, with
`tc_suppression_fraction` in place of `ka_suppression_fraction`.

The server requires at least one record type to actually be sendable before
suppression can take effect — this avoids vacuous suppression where no
records would have been sent regardless.

### Client side

The continuous `service_monitor` includes known answers in its scheduled PTR
queries: cached PTR records whose remaining TTL exceeds
`ka_suppression_fraction` (default 0.5) of their wire TTL are appended to
the query's Answer section, allowing responding servers to suppress records
the monitor already has. Section 7.1 asks a querier (SHOULD NOT) to leave out a
record with less than half of its original TTL left; the monitor leaves out a
record at exactly the fraction as well, and another fraction is a library
choice. Queries exceeding
`mdns_options::max_query_payload` are split into TC continuation packets
(see [tc-handling.md](tc-handling.md)).

The monitor's instance queries ask for the SRV and TXT records of an instance
and the A and AAAA records of its SRV target. Every question carries the cached
records of its own name and type as known answers when more than
`ka_suppression_fraction` of their TTL remains; a record awaiting a cache flush
is never listed, and neither is the disputed PTR of a reconfirm. Questions that
share a packet share its known-answer list, and a list that does not fit
continues in truncated packets (RFC 6762 section 7.2; see
[tc-handling.md](tc-handling.md)). The same applies to the follow-up queries the
monitor sends for missing records and to `query_service_instance()`.

One-shot operations (`querier`, `service_discovery`) hold no record cache
when their queries are built, so their queries, including the follow-up
queries of `async_browse`, carry an empty Answer section — they never suppress
any responder.

`mdns_options::max_known_answers` caps the list of each question. It is
applied after the half-TTL filter: when more records qualify than the cap, the
monitor keeps the ones with the most remaining TTL, and records with equal
remaining TTL keep their cache order. The default, 0, keeps the whole list. The
cap is a library choice: section 7.2 only describes how a list that does not fit
continues in further packets, and a record left out simply goes unsuppressed.
Every outgoing list, capped or not, is split at `max_query_payload` (1452 bytes
by default, the size the server builds its responses to); no query path appends
known answers without that split.

The cap is querier-side only. A responder honors every known answer it
receives in one packet, and across truncated packets up to the per-sequence
bounds of [tc-handling.md](tc-handling.md#bounds) (256 known answers):
"A Multicast DNS responder MUST NOT answer a Multicast DNS query if the answer
it would give is already included in the Answer Section with an RR TTL at least
half the correct value." The server's `max_known_answers` plays no part in that
decision.

### Relationship to duplicate answer suppression

Section 7.1 (this feature) and section 7.4 (duplicate answer suppression)
both suppress sending, but they operate differently:

- **Section 7.1** uses the 50% TTL threshold and is driven by records
  carried in the querier's own query packet.
- **Section 7.4** uses the 100% TTL threshold and is driven by observing
  multicast answers from other responders during the response delay window.

See [duplicate-suppression.md](duplicate-suppression.md) for section 7.4.

### Configuration

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `suppress_known_answers` | `bool` | `true` | Enable server-side known-answer suppression. |

`suppress_known_answers` is part of `service_options`; see its API page for the full struct reference.

## See Also

- [service_options](../api/service_options.md)
- [mdns-options](../mdns-options.md) — `max_query_payload` and the other query tunables
- [max_known_answers](../api/options/max_known_answers_in_mdns_options.md) — the querier-side cap
- [Traffic Reduction](traffic-reduction.md) — other mechanisms that reduce network load
- [Duplicate Answer Suppression](duplicate-suppression.md) — section 7.4 complement
