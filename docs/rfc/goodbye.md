# Goodbye Packets

mdnspp sends goodbye packets when a service server shuts down, telling
network caches that the server's records are about to become invalid. A
receiving cache shortens those records to a second and then drops them.
Without goodbye packets, peers would hold stale records until their TTL
expires — up to 4500 seconds by default.

**RFC Reference:** RFC 6762 section 10.1 (a host that knows its records are about
to become invalid SHOULD send goodbye packets; a receiver SHOULD NOT delete at
once), section 8.4 (goodbyes when rdata changes)

## Example

Goodbye packets are sent by default. To disable them:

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

    mdnspp::service_options opts{
        .send_goodbye = false, // no goodbye on shutdown
    };

    mdnspp::service_server srv{ctx, std::move(info), std::move(opts)};

    srv.async_start(
        [](std::error_code ec)
        {
            if (!ec)
                std::cout << "server is live (no goodbye on stop)" << std::endl;
        },
        [&ctx](std::error_code)
        {
            ctx.stop();
        });

    ctx.run();
}
```

See also: [examples/service_server/](../../examples/service_server/)

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | Goodbye packet (TTL=0) on shutdown | Sent when `send_goodbye = true` (default) |
| Implemented | Goodbyes for the records an identity change removes | Sent by `update_service_info()` and by a rename after a hostname conflict, whatever `send_goodbye` says; an instance name lost to another host is left without a goodbye |
| Implemented | Stop goodbye covers the last announcement | The type PTR, SRV, TXT, the owned A/AAAA and, with `announce_subtypes`, the subtype PTRs; nothing when nothing was announced. Also sent while re-probing after a live conflict or a renaming update |
| Implemented | Best-effort send on the executor | Built and sent by the teardown that `stop()` posts; one multicast UDP packet, or several back to back when the records do not fit one |
| Implemented | Cache-side goodbye handling | `record_cache` shortens a cached record to at most `goodbye_grace` (default 1 s), never lengthens it, creates nothing and never flushes |
| Implemented | Goodbye flag on the cached entry | `cache_entry::goodbye` is true from the goodbye until a positive record of the same identity clears it |
| Implemented | Monitor loss follows the PTR goodbye | `service_monitor` reports `on_lost(goodbye)` once the PTR's grace has passed; an SRV goodbye alone is an SRV-removed update |

## In-Depth

### Send path

When `stop()` is called on a `service_server` and the `send_goodbye` option is
`true`, the server sends the records of its last announcement with TTL set to 0:
the service type PTR, SRV, TXT, the A and AAAA records of a host the server owns
and, with `announce_subtypes`, the subtype PTRs. They are sent to the configured
multicast group before the receive loop is torn down, in one multicast UDP packet
when they fit. A goodbye that does not fit one packet (a large TXT record, for
example) is sent as several packets back to back, each holding at most 1452 bytes
of DNS payload unless it carries a single larger record, and every record is
withdrawn exactly once.

A TTL of 0 tells mDNS caches on the network that the associated records are
about to become invalid, so they drop them a second later.
Without goodbye packets, other hosts would continue to cache stale records
until their original TTL expires (4500 seconds by default).

The teardown that `stop()` posts to the executor builds the goodbye and sends
it; the send therefore happens on the executor thread, serialized with the
receive path (no cross-thread data race), and is best-effort UDP without a
completion handler. A send failure is reported through
`service_options::on_error` when set. A server still in its first probing
sends no goodbye, because nothing was announced. After a live conflict or a
renaming `update_service_info()` the server probes again while peers may still
cache what it announced before; `stop()` then withdraws those records, and
nothing of the identity that is still being probed. A teardown after a failed
conflict resolution is not `stop()` and sends no goodbye.
The destructor sends no goodbye: it drops the teardown, including one that an
earlier `stop()` posted and the executor has not run yet, so stop the server and
let the executor run before destroying it.

Two kinds of records are never withdrawn by `stop()`. The
`_services._dns-sd._udp` PTR is shared by every instance of the type. A
subtype PTR that the server only served in answers, with `announce_subtypes`
off, was never announced and expires at its TTL.

### Identity changes

`update_service_info()` and a rename after a hostname conflict send goodbyes for what they take off the wire, before the new identity is probed or announced. They are sent whatever `send_goodbye` says; that option governs only `stop()` and the removal of an interface.

RFC 6762 §8.4 requires the goodbye for shared records:

> In the case of shared records, a host MUST send a "goodbye" announcement with RR TTL zero (see Section 10.1, "Goodbye Packets") for the old rdata, to cause it to be deleted from peer caches, before announcing the new rdata.  In the case of unique records, a host SHOULD omit the "goodbye" announcement, since the cache-flush bit on the newly announced records will cause old rdata to be flushed from peer caches anyway.

RFC 6762 §10.1 covers the unique records whose name goes away:

> In the case where a host knows that certain resource record data is about to become invalid (for example, when the host is undergoing a clean shutdown), the host SHOULD send an unsolicited Multicast DNS response packet, giving the same resource record name, rrtype, rrclass, and rdata, but an RR TTL of zero.  This has the effect of updating the TTL stored in neighboring hosts' cache entries to zero, causing that cache entry to be promptly deleted.

The server remembers the records of its last announcement and compares them with the new identity:

- A shared PTR that the new identity no longer carries is withdrawn: the service type's PTR to the old instance, and, with `announce_subtypes`, the PTR of a removed subtype.
- A unique RRset whose name and type no longer exist is withdrawn: the SRV and TXT of the old instance, and the A or AAAA of a host the server no longer owns or no longer has an address for.
- A unique record whose data changes under the same name and type, such as a new port, new TXT entries or a new address, is not withdrawn; the cache-flush bit of its next announcement replaces it.
- Only announced records are withdrawn. An update while the first probing still runs sends nothing, and an identity that was never announced is never withdrawn.
- The `_services._dns-sd._udp` PTR is never withdrawn, as in `stop()`; neither is a subtype PTR that was only served in answers.

A server that loses its instance name in a conflict sends no goodbye for it. The winner's PTR records are identical to
the loser's, and its TXT record may be, so a goodbye would remove the winner's records from every cache. The loser's PTR
may therefore stay cached for up to its TTL, 75 minutes by default, but it names the winner's instance. A server that
stops while it probes again after a live conflict has not lost the name yet and withdraws what it announced.

### Cache-side TTL 0 handling

RFC 6762 §10.1 says what a receiver does with a goodbye (a SHOULD NOT, so the
handling below is the recommended one):

> Queriers receiving a Multicast DNS response with a TTL of zero SHOULD NOT immediately delete the record from the cache, but instead record a TTL of 1 and then delete the record one second later.  In the case of multiple Multicast DNS responders on the network described in Section 6.6 above, if one of the responders shuts down and incorrectly sends goodbye packets for its records, it gives the other cooperating responders one second to send out their own response to "rescue" the records before they expire and are deleted.

`record_cache` follows it. A record with TTL 0 is matched by name, type, class and rdata, from any origin (the RFC names those four and no sender), and then:

- It **only shortens**. The cached record's remaining lifetime becomes the smaller of what is left and `cache_options::goodbye_grace`. One second is the RFC value; any other value is a departure. A goodbye never lengthens a lifetime, and a second goodbye never lengthens the first.
- It **creates nothing**. A goodbye for a record that is not cached, or for other rdata, changes nothing.
- It **never flushes**. A goodbye with the cache-flush bit set does not touch other records of its name, type and class; see [cache-flush.md](cache-flush.md).
- A positive record of the same identity **rescues** the record: it is a refresh that restores the full TTL and clears the goodbye.
- The entry reports `cache_entry::goodbye == true` and keeps its original `wire_ttl`, so a reader can tell a record that is going away from one that merely has little time left.

The second's purpose is the RFC's: a rescue window for cooperating responders. It is not a period for the application to observe the goodbye.

### Monitor loss

A `service_monitor` reports the end of an instance when its PTR record leaves the cache; that the PTR, and not the SRV record, ends an instance is a library choice. A PTR goodbye shortens the cached PTR; when its grace has passed and the sweep removes it, the monitor fires `on_lost(loss_reason::goodbye)`. A goodbye for the SRV record alone does not end the instance: the instance is hidden with `on_updated(removed, type)` for every record type it had, and it waits for its PTR. RFC 6762 §8.4 covers the goodbye that precedes an announcement of changed rdata: a shared record's is a MUST, a unique record's is a SHOULD omit:

> In the case of shared records, a host MUST send a "goodbye" announcement with RR TTL zero (see Section 10.1, "Goodbye Packets") for the old rdata, to cause it to be deleted from peer caches, before announcing the new rdata.  In the case of unique records, a host SHOULD omit the "goodbye" announcement, since the cache-flush bit on the newly announced records will cause old rdata to be flushed from peer caches anyway.

See [monitor_options](../api/monitor_options.md#event-contract) for the event contract.

### Configuration

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `send_goodbye` | `bool` | `true` | Send TTL=0 records on shutdown. |

This field is part of `service_options`. See
[service_options](../api/service_options.md) for the full struct reference.

## See Also

- [service_options](../api/service_options.md)
- [service_server](../api/service_server.md)
- [Probing and Conflict Resolution](probing.md) — the lifecycle leading up to goodbye
- [Cache-Flush Bit](cache-flush.md) — section 10.2, related cache eviction mechanism
