# QU/QM Response Routing

RFC 6762 §5.4 defines two classes of mDNS queries: QU (Query requesting Unicast
response) and QM (Query requesting Multicast response). A querier sets the
QU bit (the top bit of the QCLASS field in the DNS question) to indicate that
it prefers a unicast response. Responders examine this bit to decide where to
send their answers.

**RFC Reference:** RFC 6762 §5.4

## Example

QU/QM routing is automatic and requires no user configuration. A `service_server`
respects the QU bit in incoming queries and sends the response to the correct
destination:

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

    mdnspp::service_server srv{ctx, std::move(info)};

    srv.async_start();
    ctx.run();
}
```

No explicit QU/QM configuration is exposed; the implementation follows RFC 6762 §5.4
automatically for every incoming query.

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | QU bit detection | Reads the top bit of QCLASS in incoming questions |
| Implemented | Unicast response routing | QU queries receive a unicast response to the sender |
| Implemented | Quarter-TTL multicast rule (§5.4) | Each answer record is judged by its own TTL: one not multicast within the last quarter of that TTL is answered via multicast instead |
| Implemented | Multicast response routing | QM queries receive a multicast response |
| Implemented | Probe QU queries | Outgoing probes use QU to reduce multicast load during probing; servers in a `nic_group` probe with QM (§15.1) |
| Implemented | Unicast response acceptance (§6) | A unicast response is accepted only if it answers a QU question this peer sent within `qu_response_window` |

## In-Depth

### QU semantics

A question with the QU bit set signals that the querier is willing to accept a
unicast response. This is used in two scenarios:

1. **First-time queries**: A fresh querier that has not yet heard recent multicast
   traffic sets QU to avoid unnecessary multicast responses from all responders on
   the link.

2. **Probing**: During RFC 6762 §8 probing, outgoing probes use QU queries so that
   a defending host can answer immediately by unicast instead of waiting out the
   multicast rate limit (section 8.1). Servers in a `nic_group` probe with QM
   questions instead, see [nic_group](../nic-group.md#unicast-replies).

### QM semantics

A question without the QU bit set (the default) expects a multicast response.
This is appropriate for queries that seek all responders, not just one.

### Response routing rules (RFC 6762 §5.4, §6)

When a `service_server` receives a query:
- If the QU bit is set, each answer record is decided by its own history: a record
  multicast within the last quarter of its own TTL goes by unicast to the querier's
  address and port; a record not multicast that recently, or never, is multicast, so
  passive listeners and new joiners on the segment also see it (§5.4). One query may
  therefore be answered partly by unicast and partly by multicast.
- The history is kept per server, which is per interface (each `nic_group` member
  has its own). It covers the records of the instance, the service type
  enumeration PTR and the subtype PTRs (all with `fallback_record_ttl`), and the
  negative answers. A multicast response or announcement counts as a multicast of
  every record it carried; a unicast answer counts as nothing, and a goodbye clears
  the history of the records it withdraws.
- A probe (a query with a non-empty Authority section) with the QU bit set is always
  answered by unicast, whatever the history says: "In the case of answering a probe
  question (Section 8.1) with the unicast-response bit set, the responder should
  always generate the requested unicast response". The multicast rate limit never
  delays a unicast answer.
- If the QU bit is clear (QM query), the response is multicast to `224.0.0.251:5353`
  (IPv4) or `[ff02::fb]:5353` (IPv6).

### Accepting unicast responses (RFC 6762 §6)

> A Multicast DNS querier MUST only accept unicast responses if they answer a recently sent query (e.g., sent within the last two seconds) that explicitly requested unicast responses.  A Multicast DNS querier MUST silently ignore all other unicast responses.

Every peer records the QU questions it sends: a querier or service discovery
started with `response_mode::unicast` records its question, and a probing
standalone `service_server` records the two QU ANY questions of each probe, so a defender
that answers a probe by unicast still triggers conflict handling. A response
sent to one of this host's unicast addresses is accepted only if a record of
its answer section answers one of these questions sent within
[`mdns_options::qu_response_window`](../api/options/qu_response_window_in_mdns_options.md)
(2 s by default): the name matches ignoring ASCII case, the type matches unless
the question asked for ANY, and the class matches unless the question asked for
class ANY. Every other unicast response is silently ignored, so an observer or a
service monitor, which send no QU questions, accept no unicast response.

The RFC's rule applies outside legacy unicast. No mdnspp peer is a legacy
querier, because each binds the configured multicast port; the rule therefore
covers every unicast response a peer receives.

Where the platform does not report a datagram's destination, the rule is
skipped and only the on-link source test of §11 applies, so on such a platform
an on-link unicast response outside a window is accepted.

## See Also

- [probing](probing.md) — QU queries during probe phase
- [tc-handling](tc-handling.md) — TC bit and known-answer handling
- [RFC Compliance](README.md)
