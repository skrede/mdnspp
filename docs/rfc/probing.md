# Probing and Conflict Resolution

mdnspp probes the network before claiming a service name, detecting conflicts
and optionally renaming the service via a user-supplied callback. After
probing succeeds, the server announces its records to the network before
entering the live state, and continues to monitor for conflicts while live.

**RFC Reference:** RFC 6762 section 8.1 (probing), section 8.2.1
(simultaneous probe tiebreaking), section 8.3 (announcing), section 9
(conflict resolution)

## Example

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/service_info.h>

#include <iostream>
#include <string>
#include <optional>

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
        .on_conflict = [](const mdnspp::conflict_info &info) -> std::optional<std::string>
        {
            if (info.attempt >= 3)
                return std::nullopt; // give up
            auto new_name = "MyApp-" + std::to_string(info.attempt + 2) + "._http._tcp.local.";
            std::cout << "conflict on " << info.name << ", retrying as " << new_name << std::endl;
            return new_name;
        },
    };

    mdnspp::service_server srv{ctx, std::move(info), std::move(opts)};

    srv.async_start(
        [](std::error_code ec)
        {
            if (ec)
                std::cerr << "start failed: " << ec.message() << std::endl;
            else
                std::cout << "server is live" << std::endl;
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
| Departure | Three probes at 250 ms intervals, the first with QU questions | With 0–250 ms random initial delay; probe queries use message ID 0 (§18.1). §8.1 says the probes SHOULD be QU questions; a standalone server asks QU in the first probe of a round only and QM in the others, because a unicast defense reaches only one of the sockets sharing the port (§15.1). Servers in a `nic_group` probe with QM questions throughout: [nic_group](../nic-group.md#unicast-replies) |
| Implemented | All proposed unique names probed | Probe questions cover the service instance name AND the hostname, QTYPE=ANY (§8.1) |
| Implemented | Authority section carries the full proposed record set | SRV + TXT + A/AAAA, for §8.2.1 tiebreaking. The probe must fit one packet of at most `service_options::max_probe_payload` bytes of DNS payload (8952 by default, up to 8972 on an IPv4 group): "the Authority Section must contain *all* the records and proposed rdata being probed for uniqueness" (§8.2), so a probe is never split, and a service whose probe would exceed the limit is rejected with `mdns_error::probe_too_large` at construction and at `update_service_info()`; a probe that grows past it later (resolved addresses, a rename) stops the server instead of being sent |
| Implemented | Simultaneous probe tiebreaking (§8.2.1) | Decided per probed name: the records with that owner name in both probes are compared in uncompressed form ordered by class, then type, then rdata; a name the peer's probe has no record for is not contested; an identical record set is NOT a conflict |
| Implemented | Probe defense interval (§6) | A query with a non-empty Authority section is a probe. A server answering one by multicast waits only until 250 ms have passed since it last multicast the record sets the probe asks for, instead of a second; every other record in the same send, ordinary answers and announcements alike, keeps the one-second limit, and RRsets stay whole: "In this special case only, when responding via multicast to a probe, a Multicast DNS responder is only required to delay its transmission as necessary to ensure an interval of at least 250 ms since the last time the record was multicast on that interface." |
| Implemented | Tiebreak loss deferral | Loser defers by `probe_defer_delay` (default 1 s) before re-probing |
| Implemented | Probe rate limiting (§8.1) | After 15 conflicts within 10 s, each subsequent probe attempt waits 5 s; a live conflict counts once, when it resets the server to probing, also if the re-probe then confirms it |
| Implemented | Conflict callback with rename | `on_conflict` returns `std::optional<std::string>`; `std::nullopt` gives up |
| Implemented | Announcement burst after probing | Configurable `announce_count` (2 to 8, other counts are rejected), `announce_interval` and `announce_growth_factor`; the wait after each announcement grows by the factor, doubling by default, starting at `announce_interval` (§8.3) |
| Implemented | Post-probe conflict detection (§9) | A response observed while announcing or live that asserts different rdata for the server's unique names resets the server to probing under the same names; `on_conflict` is called only if that probing meets a conflict |
| Departure | Address changes are not announced on their own (§8.4) | The server resolves its addresses at `async_start` and `update_service_info()` and does not watch the interface, so the application must call `update_service_info()` when an address changes |
| Implemented | A zero-TTL record is no conflict while probing or live (§10.1) | A goodbye in a response, such as one a sibling server of a `nic_group` sends when its interface goes away or the previous instance of a restarted service sends, withdraws a record and claims nothing, so it neither renames a probing server nor resets a live one; a probe's authority records are compared whatever their TTL |
| Implemented | Responses before the first probe are ignored (§8.1) | Applies to every round of probing: at startup, after a rename, after a lost tiebreak and after a live conflict. A probe from another host is still compared |
| Implemented | Stock rename (§9) | `mdnspp::rename_on_conflict` appends or increments ` (N)` on an instance name and `-N` on a hostname |
| Implemented | Identical rdata is never a conflict (§9) | Records equal to the server's own or a group member's are ignored by the conflict screen, also while probing (library choice; §8.1 counts any answer); own records are compared in wire form |
| Implemented | Recent own announcements are not a conflict | The identities announced in the last ten seconds (at most eight) are recognized as the server's own, so a looped-back or delayed announcement from before an `update_service_info` does not rename the server (library choice) |

## In-Depth

### Probing state machine

When `async_start()` is called on a `service_server`, the server enters a
probe-announce-live state machine:

1. **Probing.** After a random delay of 0–250 ms, the server sends three
   probe queries at 250 ms intervals. Each probe carries two questions
   with QTYPE=ANY, QU in the first probe of a round and QM in the others (QM
   throughout for a server in a `nic_group`, see
   [nic_group](../nic-group.md#unicast-replies)) — one for the proposed service instance name and one for
   the proposed hostname — and the full proposed record set (SRV, TXT,
   A/AAAA) in the authority section for tiebreaking. Probe queries use
   message ID 0 per RFC 6762 section 18.1; loopback of the server's own
   probes is filtered by record-set identity, not by message ID.
   A service with `host_ownership::external` probes only its instance
   name: the hostname question and the address records are left out, and
   records for the hostname are never treated as conflicting.

2. **Conflict detection.** A response naming one of the probed unique names
   with different rdata is a conflict. RFC 6762 section 9 puts it this way:

   > What may be considered inconsistent is context sensitive, except that resource records with identical rdata are never considered inconsistent, even if they originate from different hosts.

   A record with one of our names and types and identical rdata is therefore
   never a conflict. While probing, section 8.1 is broader:

   > In the case of a host probing using query type "ANY" as recommended above, any answer containing a record with that name, of any type, MUST be considered a conflicting response and handled accordingly.

   As a library choice, the identical-rdata rule also applies while probing,
   so two servers that share a hostname and advertise the same address both
   go live. The server's own records are compared in wire form, so any
   address spelling or TXT list the library accepts matches the server's own
   announcement when it loops back. Also as a library choice, the server
   recognizes the identities it announced in the last ten seconds (at most
   eight), so an announcement of the identity before an
   `update_service_info` that is looped back or delayed is not a conflict; a
   peer claiming our name with such rdata is reported only after that
   window.

   A simultaneous probe from another host (a query whose authority section
   names the same unique names) is resolved by the section 8.2.1 tiebreak,
   which compares the records of one probed name at a time:

   > When a host is probing for a set of records with the same name, or a message is received containing multiple tiebreaker records answering a given probe question in the Question Section, the host's records and the tiebreaker records from the message are each sorted into order, and then compared pairwise, using the same comparison technique described above, until a difference is found.

   Each probed name (the service instance name and, for a server that owns
   its host records, the hostname) is therefore decided by the records with
   that owner name in both probes: they are compared in uncompressed form,
   ordered by class, then type, then raw rdata bytes, and records under
   another owner name take no part. A name for which the peer's probe has no
   record is not contested. If the local records of any contested name are
   lexicographically smaller, the local server defers by
   `probe_defer_delay` before restarting its probe sequence. Identical
   record sets are explicitly not a conflict (fault-tolerant duplicate
   advertising). A probe whose authority section cannot be parsed is treated
   as a conflict, and the names in the authority section (an SRV target or a
   PTR name) are read within their own record, so they cannot run into the
   records that follow.

3. **Conflict handling.** On conflict the server calls the `on_conflict`
   callback from `service_options` with the conflicting name, whether it is
   the service instance or the hostname, the attempt count, and the
   `conflict_type`. Returning a replacement name replaces that name and
   restarts probing with it; when both names are contested at once the
   instance is reported first. A returned name that is empty, the root name
   or not encodable is refused and reported through `on_error` as
   `mdns_error::invalid_name`. Returning `std::nullopt` (or having no
   callback) tears the server down: `on_ready` fires with `mdns_error::probe_conflict` and
   `on_done` fires after teardown. Probing is rate-limited per section 8.1:
   after fifteen conflicts within ten seconds, every subsequent probe
   attempt is delayed by five seconds. A conflict seen while the server is
   live counts toward the same limit once, when it resets the server to
   probing, also when the re-probe then confirms it.

   RFC 6762 section 9 describes how a conflicted name is renamed:

   > 1. Programmatically change the resource record name in an attempt to find a new name that is unique.  This could be done by adding some further identifying information (e.g., the model name of the hardware) if it is not already present in the name, or appending the digit "2" to the name, or incrementing a number at the end of the name if one is already present.

   `mdnspp::rename_on_conflict` implements this step: an instance
   `MyService._http._tcp.local.` becomes `MyService (2)._http._tcp.local.`
   and a hostname `myhost.local.` becomes `myhost-2.local.`; an existing
   trailing number is incremented. Install it with
   `opts.on_conflict = mdnspp::rename_on_conflict;`.

4. **Announcing.** After probing succeeds, the server sends an announcement
   burst: `announce_count` unsolicited responses, 2 to 8 of them. The wait
   after the first is `announce_interval` and each later wait is the previous
   one times `announce_growth_factor`, rounded up to a whole millisecond
   (defaults: 2 announcements 1 s apart; four announcements wait 1 s, 2 s and
   4 s). The interval runs from one second to one hour and the factor from 1.0
   to 4.0; an interval other than one second and a factor below 2.0 depart
   from the section. RFC 6762 §8.3:

   > The Multicast DNS responder MUST send at least two unsolicited responses, one second apart.  To provide increased robustness against packet loss, a responder MAY send up to eight unsolicited responses, provided that the interval between unsolicited responses increases by at least a factor of two with every response sent.

   The announcement contains all resource records
   (PTR, SRV, TXT, A/AAAA); a record multicast less than a second before a
   round is held and sent when its second is up (RFC 6762 §6).

   Probing has verified the names, so the server answers queries while it
   announces, the same way as once it is live: ordinary, QU, legacy unicast
   and truncated queries, and probes from other hosts for its names, which it
   defends. Section 8.3 does not say whether a responder answers while
   announcing; this is the library's reading, and
   `service_options::respond_while_announcing = false` keeps the server silent
   until it is live. Answers and announcements share the one-second limit.

   An `update_service_info()` that changes record data repeats the Announcing
   step (RFC 6762 §8.4):

   > At any time, if the rdata of any of a host's Multicast DNS records changes, the host MUST repeat the Announcing step described above to update neighboring caches.  For example, if any of a host's IP addresses change, it MUST re-announce those address records.

   While the server is still announcing, the update does not wait for the
   pending announcement: it sends the new records at once and starts a fresh
   round of `announce_count` announcements, and `on_ready` follows the last
   announcement of that round.

   The server does not watch the addresses of its interface, which departs from
   the rule quoted above: when an address changes, the application must call
   `update_service_info()`, which resolves the addresses again and announces
   them.

5. **Live.** After the announcement burst completes, the server is live and
   the `on_ready` handler fires with a success error code. The server
   keeps answering incoming queries and continues to watch incoming responses:
   per RFC 6762 section 9, a response asserting different rdata for one of
   the server's probe-verified unique names resets the server to probing:

   > Whenever a Multicast DNS responder receives any Multicast DNS response (solicited or otherwise) containing a conflicting resource record in any of the Resource Record Sections, the Multicast DNS responder MUST immediately reset its conflicted unique record to probing state, and go through the startup steps described above in Section 8, "Probing and Announcing on Startup".  The protocol used in the Probing phase will determine a winner and a loser, and the loser MUST cease using the name, and reconfigure.

   The server therefore probes the same names again without calling
   `on_conflict`; only a conflict that this probing finds is resolved as
   during startup. In every round of probing, at startup, after a rename, after
   a lost tiebreak and after a live conflict, a response received before the
   first probe is ignored:

   > Apparently conflicting Multicast DNS responses received *before* the first probe packet is sent MUST be silently ignored (see discussion of stale probe packets in Section 8.2, "Simultaneous Probe Tiebreaking", below).

### Configuration

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `on_conflict` | `conflict_callback` | `{}` (none) | Called on a name conflict found by probing. Return the replacement name, or `std::nullopt` to give up. `mdnspp::rename_on_conflict` is a ready-made callable. |
| `probe_count` | `uint8_t` | `3` | Number of probe packets. |
| `probe_interval` | `std::chrono::milliseconds` | `250` | Interval between probe packets. |
| `probe_initial_delay_max` | `std::chrono::milliseconds` | `250` | Upper bound of the random initial probe delay. |
| `probe_authority_ttl` | `std::chrono::seconds` | `120` | TTL on authority-section records in probe queries. |
| `probe_defer_delay` | `std::chrono::milliseconds` | `1000` | Deferral after losing a simultaneous-probe tiebreak. |
| `announce_count` | `uint8_t` | `2` | Number of announcement packets in the burst, 2 to 8; other values are rejected. |
| `announce_interval` | `std::chrono::milliseconds` | `1000` | Wait after the first announcement; each later wait grows by `announce_growth_factor`. One second to one hour, other values are rejected; any value other than one second departs from §8.3. |
| `announce_growth_factor` | `double` | `2.0` | Growth of each announcement wait over the previous one. 1.0 to 4.0, other values (NaN and infinity included) are rejected; factors below 2.0 depart from §8.3. |
| `respond_while_announcing` | `bool` | `true` | Whether queries are answered while the server announces, once probing has finished. |

These fields are part of `service_options`. See
[service_options](../api/service_options.md) for the full struct reference.

## See Also

- [service_options](../api/service_options.md)
- [service_server](../api/service_server.md)
- [Goodbye Packets](goodbye.md) — shutdown behavior after the live state
