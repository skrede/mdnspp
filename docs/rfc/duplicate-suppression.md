# Duplicate Answer Suppression

During the 20–120 ms response aggregation delay a responder listens to all
multicast traffic on the segment. If another responder has already multicast
an identical answer record with a TTL at least as large as the local TTL, the
local responder suppresses that record from its own pending response. This
prevents two hosts from sending the same data within milliseconds of each
other.

**RFC Reference:** RFC 6762 section 7.4

## Example

Duplicate answer suppression is always active in `service_server`. No user
configuration is required:

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/service_info.h>

int main()
{
    mdnspp::context ctx;

    mdnspp::service_info info{
        .service_name = "MyPrinter._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname     = "printer.local.",
        .port         = 631,
        .addresses    = {mdnspp::make_ip_address("192.168.1.50")},
    };

    // Duplicate suppression monitors multicast during the response delay.
    // If another host answers first with the same data and sufficient TTL,
    // those records are omitted from this server's response automatically.
    mdnspp::service_server srv{ctx, std::move(info)};

    srv.async_start(
        [](std::error_code ec) { /* ready */ },
        [&ctx](std::error_code) { ctx.stop(); });

    ctx.run();
}
```

See also: [examples/service_server/](../../examples/service_server/)

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | Multicast monitoring during response delay | Server observes all incoming answer records during 20–120 ms window |
| Implemented | Suppression when `observed_ttl >= our_ttl` | RFC 6762 section 7.4 threshold (100%), not the 50% rule from section 7.1 |
| Implemented | Per-record suppression | Individual answers are suppressed; the remaining records are still sent. The A or AAAA records are suppressed only when the other responder sent every address of that family |
| Implemented | Enumeration and subtype PTRs | A multicast of the service type enumeration PTR or of one of our subtype PTRs with a TTL at least ours suppresses that answer only, with the same rule as the service records |

## In-Depth

### Suppression algorithm

The `detail::duplicate_suppression_state` accumulates observed records via
`observe(record, ttl)`. Each call appends a `seen_answer` to an internal
vector. The vector uses a linear scan — the set of pending answers per
response is always small (typically fewer than 5 records for a single service),
so hashing overhead is not justified.

When the response timer fires, each pending answer record is checked with
`is_suppressed(record, our_ttl)`. The check iterates `m_seen` and returns
`true` if any entry satisfies:

```
record_identity_equal(seen.record, record) && seen.observed_ttl >= our_ttl
```

`record_identity_equal` compares name, DNS class, and rdata equality. TTL is
intentionally excluded from identity: two records are identical if they carry
the same data for the same name and type, regardless of the TTL they arrived
with.

The A records, and likewise the AAAA records, of a host are one unique RRset,
sent whole with the cache-flush bit on every member (RFC 6762 §10.2: "it MUST
send the entire RRSet"). They are dropped from the pending response only when
every address of that family was seen with a TTL at least ours; another
responder that sent one of two A records leaves both in ours.

### Threshold: 100% not 50%

RFC 6762 section 7.1 (known-answer suppression) uses a 50% TTL threshold:
the querier's known TTL must be at least half the record's original TTL for
suppression to apply. Section 7.4 is different: any observed TTL that is at
least as large as the local TTL suppresses the answer. mdnspp follows the
section 7.4 rule exactly.

### Scope

Suppression only applies to the immediate response being built. After the
response timer fires and any remaining records are sent, `duplicate_suppression_state::reset()`
clears the seen-answer list. The next query triggers a fresh observation window.

### Short TTL repeats (section 6.6)

Section 7.4 and section 6.6 look at the same kind of event, another responder
multicasting one of the server's records with identical rdata, and differ in
the TTL it carries:

- a TTL at least the server's own suppresses the server's pending answer for
  that record (section 7.4), and only while a response is pending;
- a TTL above 0 but less than half the server's own makes the live server
  multicast the record again with its true TTL (section 6.6), whether or not a
  response is pending. Otherwise caches that heard the other responder would
  drop the record early.

The comparison is exact (twice the observed TTL less than ours): with a TTL of
120 an observed 59 triggers the correction and 60 does not; with 121, 60
triggers and 61 does not. A TTL 0 record is a goodbye, possibly the server's
own looped back, and triggers nothing. The correction is merged into the
pending response, so it takes the 20–120 ms delay, aggregates with a pending
answer and obeys the one-second per-record limit of section 6.

### Implementation references

- `mdnspp/detail/duplicate_answer_suppression.h` — `duplicate_suppression_state`,
  `seen_answer`, `is_suppressed`, `observe`
- `mdnspp/record_cache.h` — `record_identity_equal`, `rdata_equal`
- `mdnspp/detail/server_corrective.h` — `corrective_plan`, the section 6.6
  check

## See Also

- [Traffic Reduction](traffic-reduction.md) — response delay during which suppression runs; also covers duplicate *question* suppression (section 7.3, querier side, with the empty-known-answer rule)
- [Known-Answer Suppression](known-answer-suppression.md) — complementary mechanism (section 7.1)
- [service_server API](../api/service_server.md)
