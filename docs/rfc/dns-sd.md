# DNS-SD: Enumeration, Subtypes and Resolution

mdnspp supports DNS-Based Service Discovery (DNS-SD) features for discovering
service types on the network, filtering discovery by subtype, and resolving a
service instance name to its host, port, addresses and TXT data. These are
built on top of the standard mDNS query mechanism and require no extra
infrastructure beyond standard mDNS.

**RFC Reference:** RFC 6763 section 9 (service type enumeration), section 7.1
(selective instance enumeration via subtypes), sections 4.2 and 5 (resolving a
service instance name), section 12 (clients work without additional records)

## Example

### Enumerate all service types

```cpp
#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;
    mdnspp::service_discovery sd{ctx};

    sd.async_enumerate_types(
        [&ctx](std::error_code ec, std::vector<mdnspp::service_type_info> types)
        {
            for (const auto &t : types)
                std::cout << t.type_name << "." << t.protocol << "." << t.domain << std::endl;
            ctx.stop();
        });

    ctx.run();
}
```

### Discover services by subtype

```cpp
#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;
    mdnspp::service_discovery sd{ctx};

    sd.async_discover_subtype("_http._tcp.local.", "_printer",
        [&ctx](std::error_code ec, const std::vector<mdnspp::mdns_record_variant> &results)
        {
            std::cout << results.size() << " subtype record(s)" << std::endl;
            ctx.stop();
        });

    ctx.run();
}
```

### Resolve a saved instance name

```cpp
#include <mdnspp/defaults.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::monitor_options opts{
        .on_found = [](const mdnspp::resolved_service &svc)
        {
            std::cout << svc.instance_name.str() << " at " << svc.hostname.str()
                      << ":" << svc.port << std::endl;
        },
    };

    mdnspp::service_monitor mon{ctx, std::move(opts)};
    mon.async_start();
    mon.query_service_instance("MyPrinter._http._tcp.local.");

    ctx.run();
}
```

See also: [examples/service_discovery/](../../examples/service_discovery/)

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | Service type enumeration (section 9) | `async_enumerate_types()` via `_services._dns-sd._udp.local.` |
| Implemented | Subtype queries (section 7.1) | `async_discover_subtype()` constructs `_sub._service._tcp.local.` queries |
| Implemented | Server-side meta-query response | `respond_to_meta_queries` in `service_options` (default: `true`); the enumeration PTR is also announced together with the service records |
| Implemented | Subtype PTR records in announcements | On by default; `announce_subtypes` in `service_options` turns it off |
| Implemented | Resolving an instance name (section 5) | One derivation shared by `service_monitor`, `aggregate()` and `async_browse`: SRV anchor by priority and weight, addresses of the anchor target, one TXT record; the same records give the same result in any order within one packet or one snapshot; across packets the monitor follows arrival time |
| Implemented | Resolving a saved instance name (sections 4.2 and 5) | `query_service_instance()` asks for the SRV and TXT records of the name and needs no PTR |
| Implemented | Clients work without additional records (section 12) | Follow-up queries in the monitor (`discover` and `ttl_refresh`) and in `async_browse` for the SRV, TXT and address records a responder left out |
| Library choice | Listing an instance named only by an SRV record | `aggregate()` and `async_browse` list it; the monitor lists an instance only with an SRV and an address. Not an RFC requirement |
| Library choice | Follow-up send count and cap | A question is sent at most four times and at most 256 questions are pending. The spacing (first-query delay, then 1 s, 2 s and 4 s) follows the intervals of RFC 6762 section 5.2; the counts do not come from an RFC |
| Implemented | Configurable per-record TTL | `service_options` per-type TTLs (`ptr_ttl`, `srv_ttl`, `txt_ttl`, `a_ttl`, `aaaa_ttl`); defaults are the TTLs RFC 6762 §10 recommends (SHOULD 120 s for records that carry a host name; 75 minutes, 4500 s, for the others) |

## In-Depth

### Service type enumeration (section 9)

`async_enumerate_types()` queries the well-known meta-query name
`_services._dns-sd._udp.local.` with PTR type. Responding servers that have
`respond_to_meta_queries` enabled reply with PTR records pointing to their
service type (e.g., `_http._tcp.local.`). The enumeration PTR is a shared
record: it is answered like the service type PTR, after the random 20-120 ms
delay, in one packet with any other answer pending, by unicast when the
question carries the QU bit, and with a legacy unicast reply to a querier that
does not use the multicast port.

The results are returned as a vector of `service_type_info` structs, each
containing the parsed service type name, protocol, and domain. Parsing is
done by `make_service_type()`, which decomposes names like
`_http._tcp.local` into their components and rejects names that break
section 7 (see below); a response naming such a type is not listed.

### Service names (section 7)

RFC 6763 §7: "The <Service> portion of a Service Instance Name consists of a
pair of DNS labels, following the convention already established for SRV
records [RFC2782]. The first label of the pair is an underscore character
followed by the Service Name [RFC6335]." The second label is "_tcp" for TCP and
"_udp" for any other transport. The rules for Service Names "state that they
may be no more than fifteen characters long (not counting the mandatory
underscore), consisting of only letters, digits, and hyphens, must begin and
end with a letter or digit, must not contain consecutive hyphens, and must
contain at least one letter."

`make_service_type()` enforces these rules, and `service_info::make()` applies
it to the type it is given. `_tcp` and `_udp` match without regard to ASCII
case, as DNS names do (RFC 6762 §16).

### Subtype queries (section 7.1)

`async_discover_subtype()` constructs a subtype query name in the form
`_subtype._sub._service._tcp.local.` and delegates to the standard
`async_discover()` flow. The query form is `<Subtype>._sub.<Service>.<Domain>`
(RFC 6763 §7.1: "_printer._sub._http._tcp.<Domain>"), and "Subtype strings are
not required to begin with an underscore, though they often do."
`make_service_type()` accepts this form and reports the label in
`service_type_info::subtype`; `service_info::make()` rejects it, since subtypes
are supplied through `subtypes`. On the server side, unless `announce_subtypes` is
turned off, the server includes subtype PTR records in its announcement burst.

Servers always respond to subtype queries for their registered subtypes,
regardless of the `announce_subtypes` setting. The `announce_subtypes` option
only controls whether subtype PTR records are included in unsolicited
announcements.

A subtype answer is a shared answer like the service type PTR: it is delayed
20-120 ms, aggregated with other pending answers, routed by the QU bit and
answered on the legacy port. It carries the instance's SRV, TXT and address
records as additionals (RFC 6763 section 12.1), and every subtype question of
one query is answered.

### Registering subtypes

Subtypes are registered on the server via the `subtypes` field of
`service_info`. Each entry is one label in presentation form: RFC 6763 section
7.1 allows "arbitrary 8-bit data values", so a dot that belongs to the subtype
is written `\.` and other bytes may be written `\DDD`. `service_info::make()`
returns `mdns_error::invalid_name`, and a server refuses to start or update,
when an entry is not exactly one label of 1 to 63 octets, when its browse name
`<subtype>._sub.<type>` exceeds 255 octets, or when two entries differ only in
ASCII case: section 7.1 states that "DNS name comparisons are still
case-insensitive" for subtypes. For the same reason, changing only the case of
a subtype is not an identity change and sends no goodbyes.

```cpp
mdnspp::service_info info{
    .service_name = "MyPrinter._http._tcp.local.",
    .service_type = "_http._tcp.local.",
    .hostname     = "printer.local.",
    .port         = 631,
    .addresses    = {mdnspp::make_ip_address("192.168.1.50")},
    .subtypes     = {"_printer"},
};
```

### Configuration

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `respond_to_meta_queries` | `bool` | `true` | Respond to `_services._dns-sd._udp.local.` queries. |
| `announce_subtypes` | `bool` | `true` | Include subtype PTR records in announcement bursts. |

These fields are part of `service_options`. See
[service_options](../api/service_options.md) for the full struct reference.

### Resolution (sections 4.2 and 5)

Browsing yields instance names. Resolving turns a name into the data a client
needs to connect (RFC 6763 section 5):

> When a client needs to contact a particular service, identified by a Service Instance Name, previously discovered via Service Instance Enumeration (browsing), it queries for the SRV and TXT records of that name.  The SRV record for a service gives the port number and target host name where the service may be found.  The TXT record gives additional information about the service, as described in Section 6, "Data Syntax for DNS-SD TXT Records".

A name found by browsing may be kept and resolved later (section 4.2):

> Once the user has selected the desired named instance, the Service Instance Name may then be used immediately, or saved away in some persistent user-preference data structure for future use, depending on what is appropriate for the application in question.

`service_monitor::query_service_instance()` does that for a saved name, without a
PTR record. It sends one query asking for the SRV and TXT records of the name and,
once an SRV record is cached, the A and AAAA records of its target (address
records are owned by the target, not by the instance name). The instance is
tracked under the service type taken from the labels after its first label,
listed once its SRV record and an address of the target are cached, and followed
up like a browsed one. Until a PTR record names the instance its SRV record
stands in for the PTR: an SRV goodbye or expiry ends it, after an SRV reconfirm
in `discover` and `ttl_refresh` mode. A name nobody answers is given up silently
after its follow-up questions. The SRV stand-in, its reconfirm and the silent
give-up are library choices; RFC 6763 sections 4.2 and 5 ask only for the SRV and
TXT query. See
[service_monitor](../api/service_monitor.md#query_service_instance).

### One derivation for every resolver

`service_monitor`, `aggregate()` and `async_browse` derive a service from a set
of cached or collected records with the same rules, so the same records give
the same service in every order within one packet. Across packets the monitor follows arrival
time, so a record that arrives after its goodbye lists the instance again, while `aggregate()` and a
browse treat their collected records as one snapshot:

- The anchor SRV record decides the host and port: the lowest priority, then the
  highest weight, then the lowest target, then the lowest port. The service
  reports the anchor's `priority` and `weight`; it does not pick among equal
  priorities at random.
- The addresses are those of the anchor SRV record's target only.
- One TXT record is used whole. Of several variants the one first in content
  order is picked and variants are never merged (section 6.8); inside it keys
  compare ASCII case-insensitively and the first occurrence of a key wins (see
  [TXT records](txt-records.md)).
- A record with a TTL of zero is a goodbye (RFC 6762 section 10.1). Inside one
  packet or one snapshot (`aggregate()`, a browse) a goodbye wins over its record
  wherever it sits; across packets the monitor follows arrival time. The RFC says
  nothing about the order of records inside a packet, so that rule is a library
  choice.

The section 5 sentence on priority and weight, which the anchor rule follows:

> In the event that more than one SRV is returned, clients MUST correctly interpret the priority and weight fields -- i.e., lower-numbered priority servers should be used in preference to higher-numbered priority servers, and servers with equal priority should be selected randomly in proportion to their relative weights.  However, in the overwhelmingly common case, a single advertised DNS-SD service instance is described by exactly one SRV record, and in this common case the priority and weight fields of the SRV record SHOULD both be set to zero.

The anchor is a deterministic library choice of one SRV record, where the RFC
selects among equal priorities randomly in proportion to weight. Selecting among
equal weights randomly, and trying the other SRV records when the anchor fails to
connect, is left to the caller, who connects.

### Partial and complete instances

`aggregate()` and `async_browse` return partial instances: an instance named by a
PTR record, or owned by an SRV record, is listed with whatever its records
supply. A partial instance has an empty `hostname`, port 0 and no addresses when
no SRV record is known. Listing an instance from its SRV record alone, without a
PTR, is a library choice for hand-collected records. RFC 6763 does not ask for it.
A PTR goodbye that names the instance suppresses that listing.

`service_monitor` lists an instance only while it is complete: an SRV record and
at least one address of that SRV record's target. An instance that loses either
leaves `services()` with `removed` events for every record type it had and returns
with `added` events for every record type it has. That, too, is a library choice: a listed service is
always one a client can connect to.

### Clients work without additional records (section 12)

RFC 6763 section 12 recommends that a responder include the SRV, TXT and address
records of an instance next to its PTR record (SHOULD), and does not require it of
a responder:

> Clients MUST be capable of functioning correctly with DNS servers (and Multicast DNS Responders) that fail to generate these additional records automatically, by issuing subsequent queries for any further record(s) they require.  The additional-record generation rules in this section are RECOMMENDED for improving network efficiency, but are not required for correctness.

Both resolvers that listen to the network ask for what is missing:

- `service_monitor` in `discover` and `ttl_refresh` mode asks for the SRV and TXT
  records of an instance a PTR record names, and for the A and AAAA records of an
  SRV target without a cached address. `observe` mode sends nothing.
- `async_browse` asks the same questions for the instances of the browsed type.
  `async_discover` and `async_enumerate_types` return what arrives and ask
  nothing further.

The pacing follows RFC 6762 section 5.2: the first question waits the random
first-query delay, then follow-ups go out 1 s, 2 s and 4 s later. A question is
sent four times at most and at most 256 questions are pending; questions due
together share a packet. The send count, the cap and the batching are library
choices, not RFC requirements. The monitor's follow-up queries carry cached
records as known answers (RFC 6762 section 7.1); those of a browse carry none. See
[service_monitor](../api/service_monitor.md#follow-up-queries) and
[service_discovery](../api/service_discovery.md#async_browse).

`async_browse` keeps only the records that bear on the browsed type, at most 4096 of them and at most 1024 from
one sender address, and ends at the latest 30 seconds (`query_options::max_duration`) after it started even while
relevant responses keep arriving; all four are library choices, not RFC requirements.

Records are not authenticated. Section 12 says of additional records that "it is
the client's responsibility to determine whether or not to trust them"; any host
on the link can answer a question, and the cache of a monitor is bounded. The `mdnspp-encrypt` policy (`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay window), used with `encrypt_options::accept_cleartext = false`, drops records from hosts that do not hold the key; it does not protect against a host that holds the key, nor while `accept_cleartext` is enabled (see the [threat model](../encrypt/threat-model.md)).

## See Also

- [service_discovery](../api/service_discovery.md) — full API reference for discovery methods
- [service_options](../api/service_options.md) — server-side DNS-SD configuration
- [Probing and Conflict Resolution](probing.md) — server lifecycle for DNS-SD servers
