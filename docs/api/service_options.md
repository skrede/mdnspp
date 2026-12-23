# service_options

## Overview

`service_options` controls the behavior of a service server during its
lifecycle: probing for name uniqueness, announcing the service, sending
goodbye packets on shutdown, suppressing responses when the querier already
knows the answer, responding to DNS-SD meta-queries, announcing subtypes,
and handling name conflicts. All fields have RFC-compliant defaults -- construct
a server with `service_options{}` and the server probes, announces twice at
one-second intervals, sends goodbye on stop, suppresses known answers, and
responds to meta-queries.

Options are validated at server construction: zero `probe_count`, an
`announce_count` outside 2 to 8, an `announce_interval` below one second or above one hour, an
`announce_growth_factor` outside 1.0 to 4.0 (NaN and infinity included), a `probe_interval`
that is not positive or above one hour, a negative `probe_initial_delay_max` or
`probe_defer_delay` or one above one hour, a non-positive TTL, and a `max_probe_payload` of 0
or above its limit for the multicast group fail with `mdns_error::invalid_argument`; empty or
invalid service names fail with `mdns_error::invalid_name` -- thrown as
`std::system_error` from the throwing constructor, or reported through the
`std::error_code` overload. Both codes compare equal to the condition
`std::errc::invalid_argument`. One hour is the limit every interval, delay and wait of the
library shares. A service whose probe exceeds `max_probe_payload`
fails with `mdns_error::probe_too_large`. The full list, including the `mdns_options` fields
the server checks, is in [service_server](service_server.md#throwing).

**Header:**

```cpp
#include <mdnspp/service_options.h>
```

Included transitively by `#include <mdnspp/defaults.h>`.

## service_options struct

```cpp
namespace mdnspp {

struct service_options
{
    using conflict_callback = move_only_function<std::optional<std::string>(const conflict_info &)>;

    conflict_callback on_conflict{};
    move_only_function<void(const endpoint &sender, dns_type type, response_mode mode)> on_query{};
    move_only_function<void(const endpoint &sender, std::size_t continuation_count)> on_tc_continuation{};
    move_only_function<void(std::error_code ec, std::string_view context)> on_error{};
    uint8_t announce_count{2};
    std::chrono::milliseconds announce_interval{1000};
    double announce_growth_factor{2.0};
    bool respond_while_announcing{true};
    bool send_goodbye{true};
    bool suppress_known_answers{true};
    bool respond_to_meta_queries{true};
    bool announce_subtypes{true};
    uint8_t probe_count{3};
    std::chrono::milliseconds probe_interval{250};
    std::chrono::milliseconds probe_initial_delay_max{250};
    bool respond_to_legacy_unicast{true};
    bool rate_limit_additionals{true};
    std::chrono::seconds ptr_ttl{4500};
    std::chrono::seconds srv_ttl{120};
    std::chrono::seconds txt_ttl{4500};
    std::chrono::seconds a_ttl{120};
    std::chrono::seconds aaaa_ttl{120};
    std::chrono::seconds fallback_record_ttl{4500};
    std::chrono::seconds probe_authority_ttl{120};
    std::chrono::milliseconds probe_defer_delay{1000};
    std::size_t max_probe_payload{8952};
};

}
```

## Fields

| Field | Type | Default | RFC Section | Description |
|-------|------|---------|-------------|-------------|
| `on_conflict` | `conflict_callback` | `{}` (none) | RFC 6762 §8.1, §9 | Called when a name conflict is detected during probing. See [conflict_callback](#conflict_callback) for signature and parameters. |
| `on_query` | `move_only_function<void(const endpoint&, dns_type, response_mode)>` | `{}` (none) | RFC 6762 §5.4 | Called once per answered query, including a truncated query sequence when it is answered. |
| `on_tc_continuation` | `move_only_function<void(const endpoint&, std::size_t)>` | `{}` (none) | RFC 6762 §6 | Fired once, just before `on_query`, for a truncated query sequence in which a question matched a record of this server. Reports the sender endpoint and the number of packets after the first. |
| `on_error` | `move_only_function<void(std::error_code, std::string_view)>` | `{}` (none) | -- | Called on fire-and-forget send failures and other errors without a completion handler. Receives the `std::error_code` and a context string identifying the failure site. |
| `announce_count` | `uint8_t` | `2` | RFC 6762 §8.3 | Number of announcement packets sent after probing completes, 2 to 8; other values are rejected with `mdns_error::invalid_argument`. Also controls the number of announcements sent by `update_service_info()`. |
| `announce_interval` | `std::chrono::milliseconds` | `1000ms` | RFC 6762 §8.3 | Wait after the first announcement packet; each later wait grows by `announce_growth_factor` (1 s, 2 s, 4 s, ... by default). One second to one hour; other values are rejected with `mdns_error::invalid_argument`. Any value other than one second departs from RFC 6762 §8.3. See [announce_interval](options/announce_interval_in_service_options.md). |
| `announce_growth_factor` | `double` | `2.0` | RFC 6762 §8.3 | Each announcement wait is the previous one times this factor, rounded up to a whole millisecond; it applies to the announcements of `update_service_info()` too. 1.0 to 4.0; other values, NaN and infinity are rejected with `mdns_error::invalid_argument`. Factors below 2.0 depart from RFC 6762 §8.3, which requires the interval to grow by at least a factor of two. See [announce_growth_factor](options/announce_growth_factor_in_service_options.md). |
| `respond_while_announcing` | `bool` | `true` | RFC 6762 §8.3 | Whether the server answers queries while it announces, once probing has finished. Answers share the one-second multicast limit with the announcements. With `false` the server is silent to queries until it is live. See [respond_while_announcing](options/respond_while_announcing_in_service_options.md). |
| `send_goodbye` | `bool` | `true` | RFC 6762 §10.1 | Whether to send a goodbye packet (TTL=0) on `stop()`. |
| `suppress_known_answers` | `bool` | `true` | RFC 6762 §7.1 | Whether to suppress responses when the querier includes matching known answers with TTL at least half of the default. |
| `respond_to_meta_queries` | `bool` | `true` | RFC 6763 §9 | Whether to respond to DNS-SD service type enumeration queries (`_services._dns-sd._udp.local.`). |
| `announce_subtypes` | `bool` | `true` | RFC 6763 §7.1 | Whether to include subtype PTR records in announcement bursts. |
| `probe_count` | `uint8_t` | `3` | RFC 6762 §8.1 | Number of probe packets sent before a service is considered conflict-free and announcing begins. Must be at least 1: the server constructors reject `0` with `mdns_error::invalid_argument`. |
| `probe_interval` | `std::chrono::milliseconds` | `250ms` | RFC 6762 §8.1 | Interval between successive probe packets. Above zero and at most one hour; other values are rejected with `mdns_error::invalid_argument`. |
| `probe_initial_delay_max` | `std::chrono::milliseconds` | `250ms` | RFC 6762 §8.1 | Upper bound on the random initial delay before the first probe is sent. The first probe is delayed by a uniform random value in `[0, probe_initial_delay_max]` to desynchronize simultaneous startups. Zero to one hour; other values are rejected with `mdns_error::invalid_argument`. |
| `respond_to_legacy_unicast` | `bool` | `true` | RFC 6762 §6.7 | Whether to respond to legacy unicast queries (source port != 5353). When enabled, the responder sends a unicast reply that repeats the query ID and the whole question section, with TTLs capped at `mdns_options::legacy_unicast_ttl`. A query whose questions cannot all be repeated gets no reply. |
| `rate_limit_additionals` | `bool` | `true` | RFC 6762 §6 | Whether additional records count toward the one-second multicast limit. With `true` an additional record multicast within the last second is left out of a multicast response; with `false` it is added whatever the limit and still counts as multicast for later answers. Answers keep the limit either way. `false` departs from section 6 under the reading that an additional record is a multicast record. See [rate_limit_additionals](options/rate_limit_additionals_in_service_options.md). |
| `ptr_ttl` | `std::chrono::seconds` | `4500s` | RFC 6762 §10 | TTL for PTR records in outgoing responses. |
| `srv_ttl` | `std::chrono::seconds` | `120s` | RFC 6762 §10 | TTL for SRV records in outgoing responses. SRV rdata contains a host name; §10 recommends 120 s for host-name-containing records. |
| `txt_ttl` | `std::chrono::seconds` | `4500s` | RFC 6762 §10 | TTL for TXT records in outgoing responses. |
| `a_ttl` | `std::chrono::seconds` | `120s` | RFC 6762 §10 | TTL for A records in outgoing responses. A records name a host; §10 recommends 120 s. |
| `aaaa_ttl` | `std::chrono::seconds` | `120s` | RFC 6762 §10 | TTL for AAAA records in outgoing responses. Same rationale as `a_ttl`. |
| `fallback_record_ttl` | `std::chrono::seconds` | `4500s` | RFC 6762 §10 | Fallback TTL used for meta-query PTR and subtype PTR records, which have no per-record-type TTL field. |
| `probe_authority_ttl` | `std::chrono::seconds` | `120s` | RFC 6762 §8.2 | TTL for the records placed in the authority section of probe queries (the full proposed record set: SRV, TXT, A/AAAA) for simultaneous-probe tiebreaking. This value is not cached by recipients; changing it has no interoperability impact. A non-positive value fails server construction with `mdns_error::invalid_argument`. |
| `probe_defer_delay` | `std::chrono::milliseconds` | `1000ms` | RFC 6762 §8.2 | Delay before re-probing after losing a simultaneous-probe tiebreak. When the tiebreaking comparison indicates the remote probe wins, the local node defers by this duration before restarting its probe sequence. Zero to one hour; other values are rejected with `mdns_error::invalid_argument`. |
| `max_probe_payload` | `std::size_t` | `8952` | RFC 6762 §17 | The most DNS payload a probe may have. A service whose probe exceeds it is refused with `mdns_error::probe_too_large` at construction and on `update_service_info()`, and a probe that grows past it later stops the server unsent. 1 to 8952 bytes, or up to 8972 when the multicast group is an IPv4 address; 0 and larger values fail construction with `mdns_error::invalid_argument`. 8952 and 8972 are the 9000-byte bound of RFC 6762 §17 less the IPv6 or IPv4 and UDP headers. See [max_probe_payload](options/max_probe_payload_in_service_options.md). |

The TTL fields (`ptr_ttl`, `srv_ttl`, `txt_ttl`, `a_ttl`, `aaaa_ttl`, `fallback_record_ttl` and
`probe_authority_ttl`) are sent as at most 2^31 - 1 s (2147483647 s): RFC 2181 section 8 limits a TTL to 31 bits and
has a receiver treat a value with the top bit set as zero. A larger configured value is sent as 2^31 - 1.

### on_conflict

Called when probing detects a name conflict, or when post-probe conflict
monitoring (RFC 6762 §9) observes another responder asserting different
rdata for the server's unique names. The callback receives the conflicting
name, the current attempt number (starting at 0), and a `conflict_type`
value indicating whether this is a name conflict or a tiebreak deferral.
Return the replacement service instance name to retry probing with it, or
`std::nullopt` to give up. Giving up tears the server down: `on_ready`
fires with `mdns_error::probe_conflict`, the full teardown runs, and
`on_done` then fires with `std::error_code{}`.

When no callback is set, the server gives up immediately on conflict.

Probing is rate-limited per RFC 6762 §8.1: after fifteen conflicts within
ten seconds, the server waits five seconds before the next probe attempt.

**RFC reference:** RFC 6762 section 8.1 (probing), section 8.2 (tiebreaking), section 9 (conflict resolution).

```cpp
mdnspp::service_options opts;
opts.on_conflict = [](const mdnspp::conflict_info &info) -> std::optional<std::string>
{
    if (info.attempt >= 3)
        return std::nullopt; // give up after 3 retries
    auto dot = info.name.find('.');
    return std::string(info.name.substr(0, dot)) + "-" + std::to_string(info.attempt + 2)
         + std::string(info.name.substr(dot));
};
```

### on_query

Called when an incoming mDNS query matches the server's service name, type,
or hostname while the server answers queries: in the live state, and while it
announces after probing unless `respond_while_announcing` is `false`. It can
therefore fire before `on_ready`. A truncated query sequence
calls it once, when the sequence is answered, with the type folded over its
matched questions (`ANY` when they differ) and the final response mode; a
sequence that matched nothing does not call it.

**Default:** None (no notification on queries).

```cpp
mdnspp::service_options opts;
opts.on_query = [](const mdnspp::endpoint &sender, mdnspp::dns_type qtype, mdnspp::response_mode mode)
{
    std::cout << sender << " queried " << to_string(qtype) << std::endl;
};
```

### on_tc_continuation

Called once per truncated query sequence in which a question matched a record
of the service, when the sequence is answered, immediately before `on_query`:
it fires exactly when `on_query` fires for the sequence. It is also called when
known answers leave nothing to send. Reports the sender endpoint and the number
of packets after the first one: continuations with the TC bit set plus the
final packet without it, so a single-packet sequence reports 0. A sequence
whose only matching questions are a service type enumeration or a subtype is
still answered but, like the same question in a single packet, calls neither
callback; a sequence that matched nothing calls neither and sends nothing.
Useful for diagnosing large known-answer list processing.

**Default:** None (TC continuations are handled silently).

```cpp
mdnspp::service_options opts;
opts.on_tc_continuation = [](const mdnspp::endpoint &sender, std::size_t count)
{
    std::cout << "TC from " << sender << ": " << count << " continuation packet(s)" << std::endl;
};
```

### announce_count

Number of unsolicited announcements sent after probing completes
successfully. Each announcement contains all records (PTR, SRV, TXT,
A/AAAA). Also controls the number of announcements sent by
`update_service_info()`. The value must be between 2 and 8 (RFC 6762
section 8.3: at least two, up to eight); any other value is rejected at
construction with `mdns_error::invalid_argument`. The waits between the
announcements grow by `announce_growth_factor` (see `announce_interval`), so more
announcements take longer: four announcements last 7 s with the defaults.

**Default:** `2` (the minimum RFC 6762 section 8.3 requires).

**RFC reference:** RFC 6762 section 8.3.

```cpp
mdnspp::service_options opts;
opts.announce_count = 3; // send 3 announcements instead of 2
```

### announce_interval

The wait after the first announcement packet; each later wait is the previous
one times `announce_growth_factor`, rounded up to a whole millisecond (1 s, 2 s
and 4 s for four announcements with the default doubling, the least growth RFC
6762 section 8.3 allows). The first announcement is sent immediately after
probing completes, and the announcements of `update_service_info()` follow the
same schedule. The interval runs from one second to one hour: other values are
rejected at construction with `mdns_error::invalid_argument`. Any value other
than one second departs from RFC 6762 section 8.3, which sends the first two
announcements one second apart. A record multicast less than a second before a
round is held until its second is up (see
[service_server](service_server.md#rate-limit)).

**Default:** `1000ms` (1 second).

**RFC reference:** RFC 6762 section 8.3.

```cpp
mdnspp::service_options opts;
opts.announce_interval = std::chrono::milliseconds{2000}; // waits of 2 s, then 4 s, ...
```

### send_goodbye

When `true`, `stop()` sends a goodbye packet holding the records of the
last announcement with TTL=0 before tearing down the receive loop. This tells
other hosts to flush cached records immediately rather than waiting for TTL
expiry.

**Default:** `true`.

**RFC reference:** RFC 6762 section 10.1.

```cpp
mdnspp::service_options opts;
opts.send_goodbye = false; // skip goodbye on shutdown
```

### suppress_known_answers

When `true`, the server checks the Answer section of incoming queries for
records the querier already knows (known-answer suppression). If all records
that would be sent are already known with a TTL at least half of the
default, the response is suppressed entirely.

**Default:** `true`.

**RFC reference:** RFC 6762 section 7.1.

```cpp
mdnspp::service_options opts;
opts.suppress_known_answers = false; // always respond, even to known answers
```

### respond_to_meta_queries

When `true`, the server responds to DNS-SD service type enumeration queries
(`_services._dns-sd._udp.local.`) with a PTR record pointing to its service
type. This allows discovery clients using `async_enumerate_types()` to find
the server's service type. The answer is a shared record: it waits the random
20-120 ms delay, joins any answer already pending, takes the unicast route of a
QU question and is answered on the legacy port.

**Default:** `true`.

**RFC reference:** RFC 6763 section 9.

```cpp
mdnspp::service_options opts;
opts.respond_to_meta_queries = false; // hide from service type enumeration
```

### announce_subtypes

When `true`, announcement bursts also include subtype PTR records for each
entry in `service_info::subtypes`. Each subtype PTR record maps from
`_subtype._sub._service._tcp.local.` to the service instance name. A query for a
subtype is answered whether or not this option is set; the answer is delayed
20-120 ms, aggregated and routed like the service type PTR and carries the SRV,
TXT and address records as additionals. The server refuses to start or update
with a subtype that is not one valid label (see
[`service_info::make()`](service_info.md)).

**Default:** `true`. RFC 6762 section 8.3 asks for all newly registered records to be announced.

**RFC reference:** RFC 6763 section 7.1, RFC 6762 section 8.3.

```cpp
mdnspp::service_options opts;
opts.announce_subtypes = false; // subtypes are only answered, neither announced nor withdrawn
```

## conflict_callback

```cpp
using conflict_callback = move_only_function<std::optional<std::string>(const conflict_info &)>;
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `info` | `const conflict_info &` | The conflict, described by the fields below. |
| **Return** | `std::optional<std::string>` | The replacement service instance name to retry probing with, or `std::nullopt` to give up. |

When the callback returns `std::nullopt` (or no callback is set), the
server tears down: `on_ready` fires with `mdns_error::probe_conflict`,
then `on_done` fires with `std::error_code{}` after teardown completes.

**conflict_info fields** (`#include <mdnspp/conflict_info.h>`):

```cpp
struct conflict_info
{
    std::string_view name;
    conflict_owner   owner;
    uint32_t         attempt;
    conflict_type    type;
};
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | `std::string_view` | The name that conflicted. It views the server's own storage and is valid only during the call; copy it to keep it. |
| `owner` | `conflict_owner` | Which name conflicted: `conflict_owner::service_instance` or `conflict_owner::hostname`. |
| `attempt` | `uint32_t` | Zero-based attempt counter. |
| `type` | `conflict_type` | `conflict_type::name_conflict` for a straightforward name clash; `conflict_type::tiebreak_deferred` when the local probe lost a simultaneous-probe tiebreak (RFC 6762 §8.2). |

Fields are appended to `conflict_info` in future versions, so read fields by name and do not rely on its size or
layout.

**conflict_owner values:**

| Value | Meaning |
|-------|---------|
| `conflict_owner::service_instance` | The service instance name conflicted. |
| `conflict_owner::hostname` | The hostname conflicted. |

**conflict_type values:**

| Value | When fired |
|-------|------------|
| `conflict_type::name_conflict` | Another host responded during the probe window owning the same name. |
| `conflict_type::tiebreak_deferred` | Two hosts probed simultaneously; the local record set lost the §8.2.1 lexicographic comparison (class, then type, then uncompressed rdata, over the full proposed record sets). An identical record set is not a conflict. |

## Usage Examples

### Minimal (all defaults)

```cpp
mdnspp::context ctx;

auto info = mdnspp::service_info::make("MyApp", "_http._tcp", 8080);
if(!info.has_value())
    return 1;

mdnspp::service_server srv{ctx, std::move(*info)};
srv.async_start();
ctx.run();
```

`service_info::make()` derives the hostname from the OS and leaves the host's
A/AAAA records to the OS responder; with an explicit `hostname` it resolves the
addresses from the announcing interface at `async_start`. The aggregate form
specifies every field explicitly (see [service_info](service_info.md)).

### With conflict resolution

```cpp
mdnspp::context ctx;

mdnspp::service_info info{
    .service_name = "MyApp._http._tcp.local.",
    .service_type = "_http._tcp.local.",
    .hostname     = "myhost.local.",
    .port         = 8080,
    .addresses    = {mdnspp::make_ip_address("192.168.1.10")},
};

mdnspp::service_options opts;
opts.on_conflict = [](const mdnspp::conflict_info &info) -> std::optional<std::string>
{
    if (info.attempt >= 3)
        return std::nullopt;
    // Append attempt number: "MyApp" -> "MyApp-2", "MyApp-3", ...
    auto dot = info.name.find('.');
    return std::string(info.name.substr(0, dot)) + "-" + std::to_string(info.attempt + 2)
         + std::string(info.name.substr(dot));
};

mdnspp::service_server srv{ctx, std::move(info), std::move(opts)};
srv.async_start(
    [](std::error_code ec) {
        if (ec == mdnspp::mdns_error::probe_conflict)
            std::cerr << "all conflict resolution attempts exhausted" << std::endl;
        else
            std::cout << "server is live" << std::endl;
    });
ctx.run();
```

### Full customization

```cpp
mdnspp::service_options opts;
opts.on_conflict = [](const mdnspp::conflict_info &info) -> std::optional<std::string>
{
    if (info.attempt >= 5)
        return std::nullopt;
    auto dot = info.name.find('.');
    return std::string(info.name.substr(0, dot)) + "-" + std::to_string(info.attempt + 2)
         + std::string(info.name.substr(dot));
};
opts.on_query = [](const mdnspp::endpoint &sender, mdnspp::dns_type qtype, mdnspp::response_mode mode) {
    log_query(sender, qtype, mode);
};
opts.on_tc_continuation = [](const mdnspp::endpoint &sender, std::size_t count) {
    log_tc(sender, count);
};
opts.on_error = [](std::error_code ec, std::string_view context) {
    log_error(ec, context);
};
opts.announce_count = 3;
opts.announce_interval = std::chrono::milliseconds{2000};
opts.send_goodbye = true;
opts.suppress_known_answers = true;
opts.respond_to_meta_queries = true;
opts.announce_subtypes = true;
opts.probe_count = 3;
opts.probe_interval = std::chrono::milliseconds{250};
opts.respond_to_legacy_unicast = true;

mdnspp::service_server srv{ctx, std::move(info), std::move(opts)};
```

## See Also

- [service_server](service_server.md) -- the server that uses `service_options`
- [Socket Options](../socket-options.md) -- network-level configuration
- [Policies](../policies.md) -- policy-based design and lifecycle
