# Negative Responses (NSEC)

RFC 6762 §6.1 allows a responder to explicitly indicate the absence of records for a
queried name using NSEC (Next Secure) records in the additional section of an mDNS
response. A negative response tells queriers that the responder is authoritative for the
queried name and that no records of the requested type exist, preventing unnecessary
retries.

**RFC Reference:** RFC 6762 §6.1

## Example

Negative responses are generated automatically by `service_server` when it receives a
query for a name it owns but for a record type it does not have:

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
        // no IPv6 address — AAAA queries will receive an NSEC negative response
    };

    mdnspp::service_server srv{ctx, std::move(info)};

    srv.async_start();
    ctx.run();
}
```

When a remote host queries for an AAAA record for `myhost.local.` and the service server
has no IPv6 address, it responds with an NSEC record indicating that no AAAA record
exists for that name.

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | NSEC in additional section | Included automatically when a queried name exists but the queried type does not |
| Implemented | Per-question owner name | The NSEC owner is the queried name whose type does not exist (instance name or hostname); the shared service type name never gets one |
| Implemented | Truthful type bitmap | The bitmap lists exactly the types that DO exist at that owner name (RFC 4034 §4.1.2 window block 0), without the NSEC bit (§6.1) |
| Implemented | Negative-cache lifetime | The NSEC TTL is the smallest TTL of the types its bitmap lists, as the records would have had |
| Implemented | Group members | A `nic_group` member sends no hostname NSEC unless its records hold both address families |
| Implemented | Legacy unicast replies | Carry NSEC records like multicast replies |
| Implemented | Authoritative scope | Only generated for names the server is authoritative for |
| Implemented | Never suppressed | NSEC assertions are exempt from known-answer suppression (library behavior) |
| Not implemented | Querier-side NSEC consumption | Received NSEC records are not used to suppress querier retries |

## In-Depth

### NSEC record structure

An NSEC record in mDNS (repurposed from DNSSEC, RFC 4034 §4) carries:
- **Owner name**: the domain name for which absence is asserted.
- **Next Domain Name**: in mDNS NSEC records this is the same as the owner name
  (the record is a "compact" NSEC, not a full DNSSEC chain).
- **Type Bit Maps**: a bitmap of the DNS record types that DO exist for this name.

A querier that receives an NSEC record can infer that any type absent from the bitmap
does not exist at that name under the current authoritative owner. This suppresses
retries and speeds up negative caching.

### When mdnspp generates NSEC records

`service_server` includes NSEC records in the additional section when a query
names its service instance name or its hostname with a record type that does not
exist at that name. The NSEC owner is the specific queried name — a query for
`myhost.local. PTR` yields an NSEC owned by `myhost.local.`, not by the instance
name — and the type bitmap lists exactly the types that do exist at that owner:
TXT and SRV for the instance name, A and AAAA for the address families the host
holds. The NSEC bit is never set (RFC 6762 §6.1). Two questions for absent types
of one name yield one NSEC. A hostname with no address record gets none, and
neither does an external host.

The service type name is shared by every instance of the type, so a question
for a type other than PTR or ANY on it gets no response at all: for shared
records "NXDOMAIN and other error responses MUST NOT be sent" (RFC 6762 §6).

The NSEC TTL is the smallest TTL among the types the bitmap lists: the smaller
of `srv_ttl` and `txt_ttl` for the instance name, and `a_ttl` and `aaaa_ttl` of
the families present for the hostname. With the defaults both are 120 seconds.
Legacy unicast replies cap it like every other record.

A server with only an IPv4 address responding to a combined A+AAAA query for its
hostname answers the A record and adds an NSEC owned by the hostname whose
bitmap contains A (and not AAAA).

### Members of a `nic_group`

A member holding one address family would tell its peers that the other family
does not exist, which its sibling serving that family contradicts (RFC 6762
§6.2). A member therefore sends a hostname NSEC only when its records hold both
families. A standalone server keeps the NSEC for a missing family.

### Interaction with known-answer suppression

NSEC assertions are never suppressed by known-answer suppression, which
applies to the positive answer records only (library behavior). Conversely,
mdnspp's queriers do not currently consume received NSEC records to suppress
their own retries.

## See Also

- [known-answer-suppression](known-answer-suppression.md)
- [probing](probing.md)
- [RFC Compliance](README.md)
