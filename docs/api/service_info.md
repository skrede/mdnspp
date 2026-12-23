# service_info

`service_info` describes an mDNS service to announce. It is passed to
[`service_server`](service_server.md) (and to `nic_group` through
`server_peer_options::info`) and determines the PTR, SRV, TXT, and A/AAAA
records the responder publishes (RFC 6762 / RFC 6763).

**Header:**

```cpp
#include <mdnspp/service_info.h>
```

Included transitively by `#include <mdnspp/defaults.h>`.

## Struct

```cpp
namespace mdnspp {

enum class host_ownership : uint8_t
{
    owned,
    external,
};

struct service_info
{
    dns_name service_name;                   // e.g. "MyApp._http._tcp.local."
    dns_name service_type;                   // e.g. "_http._tcp.local."
    dns_name hostname;                       // e.g. "myhost.local."
    uint16_t port{0};
    uint16_t priority{0};
    uint16_t weight{0};
    std::vector<ip_address> addresses;       // e.g. {make_ip_address("192.168.1.10")}
    std::vector<service_txt> txt_records;
    std::vector<std::string> subtypes;
    bool auto_address{false};
    mdnspp::host_ownership host_ownership{mdnspp::host_ownership::owned};

    static expected<service_info, mdns_error>
    make(std::string_view instance, std::string_view service_type,
         uint16_t port, service_make_options opts = {});
};

}
```

### Fields

| Field | Type | Description |
|-------|------|-------------|
| `service_name` | `dns_name` | Fully-qualified service instance name (PTR target, SRV/TXT owner). |
| `service_type` | `dns_name` | Service type (PTR owner), e.g. `"_http._tcp.local."`. |
| `hostname` | `dns_name` | Target hostname of the SRV record, and the owner of the A/AAAA records of an owned host. |
| `port` | `uint16_t` | TCP/UDP port carried in the SRV record. |
| `priority` | `uint16_t` | SRV priority (lower = more preferred). |
| `weight` | `uint16_t` | SRV weight (load balancing among equal-priority targets). |
| `addresses` | `std::vector<ip_address>` | The host's addresses, both families in one list: one A record per IPv4 address and one AAAA record per IPv6 address, in list order. An address listed more than once is sent once, at its first position. Build an element from text with [`make_ip_address`](ip_address.md#make_ip_address), which reports text that does not parse to the caller. A family the list lacks has no record (unless `auto_address`). |
| `txt_records` | `std::vector<service_txt>` | RFC 6763 TXT key/value pairs; key-only entries have no value. The server probes all of them in one packet, so the encoded TXT data must leave the whole probe within `service_options::max_probe_payload` bytes of DNS payload (8952 by default) and can never exceed 65535 bytes; a larger set is rejected with `mdns_error::probe_too_large` (see [service_server](service_server.md#constructors)). |
| `subtypes` | `std::vector<std::string>` | DNS-SD subtype labels (RFC 6763 section 7.1), e.g. `{"_printer"}`. Each is one label in presentation form (`a\.b` for a subtype containing a dot), and no two may differ only in ASCII case. |
| `auto_address` | `bool` | Set by `make()`: the server resolves the families `addresses` lacks at `async_start` (see below). Aggregate initialization leaves it `false`, so a family without an address is omitted. Applies only to owned hosts. |
| `host_ownership` | `host_ownership` | `owned` (default): the service probes, announces, answers and withdraws the A/AAAA records of `hostname`. `external`: the service publishes PTR, SRV and TXT only; the SRV target names a host whose address records another responder, usually the operating system, publishes. See [Host ownership](#host-ownership). |

## Host ownership

An `owned` host is the service's own: it asks for `hostname` when probing, announces the A/AAAA records,
answers queries for the name and sends them with TTL 0 in its goodbye. Aggregate initialization yields `owned`, so
existing code keeps its behavior.

An `external` host is a name another responder already publishes, typically the operating system's responder
(Avahi, systemd-resolved, Bonjour) for the machine's own host name. The service then sends no A or AAAA record in
announcements, query answers, additional sections or goodbyes, never asks for the name in a probe, and sends nothing
for a query about the name. Its addresses are not published.

Set the field on the value to change the ownership:

```cpp
auto info = mdnspp::service_info::make("MyApp", "_http._tcp", 8080);
info->host_ownership = mdnspp::host_ownership::owned;
```

## Several services on one hostname

An `external` service never conflicts over its hostname: records another responder or another service publishes for
the name are neither ours nor a conflict, and the service does not defer to a peer's probe for the name.

Standalone `owned` services that share a hostname must advertise identical address sets. Identical records are not a
conflict (RFC 6762 section 9), so the services go live side by side; a service whose addresses differ conflicts
with the others and renames or fails through `on_conflict`.

To share a host without keeping the addresses identical, use a [`nic_group`](../nic-group.md), whose servers
share the host records, or give the services `external` ownership and let another responder publish the addresses.

Stopping one standalone `owned` service sends goodbyes for the host records it announced. They remove the shared
host records from peer caches, including the ones other services on that host still use, until one of them
announces again. A `nic_group` and `external` ownership avoid this.

## make()

```cpp
static expected<service_info, mdns_error>
make(std::string_view instance, std::string_view service_type,
     uint16_t port, service_make_options opts = {});
```

Builds a validated `service_info` from an unescaped instance label and a
service type:

- `instance` is an unescaped UTF-8 instance label. `'.'` and `'\'` are
  escaped per RFC 1035 §5.1 (`"Dr. Smith"` becomes the single label
  `Dr\. Smith`), as RFC 6763 §4.3 requires of DNS-SD APIs. Byte case and
  UTF-8 sequences are preserved.
- `service_type` is `"_http._tcp"` or `"_http._tcp.local."`; `".local."` is
  appended when the input carries no domain. The trailing dot is optional in
  all forms. An escaped final dot (`_http._tcp.local\.`) is label content, not
  the root: that domain is the one label `local.`, which is legal DNS but is not
  the mDNS domain `local`. The result is validated with
  [`make_service_type()`](service_discovery.md#make_service_type) (RFC 6763 §7), so `"http.tcp.local"` and a
  service label over 15 characters fail. The subtype form (`printer._sub._http._tcp`) is rejected: subtypes are
  the separate `subtypes` field.
- `port` is the SRV port; `0` is rejected.
- `service_name` is the escaped instance label joined with the normalized
  type; `hostname` is derived as described under
  [`service_make_options`](#service_make_options).
- `host_ownership` is `external` when `opts.hostname` is unset and `owned` when it is set. In the external case
  `make()` leaves `addresses` empty and `auto_address` `false`, and ignores the `addresses` and `advertise_addresses`
  options. There is no ownership option: to publish address records for the OS host name, pass it as
  an explicit `hostname`, or set `host_ownership` on the returned value.
- The OS host name is read once by `make()`. If the operating system's responder later renames its host, the SRV
  target stays the old name until the service is updated with a new `service_info`.

### Errors

| Condition | Error |
|-----------|-------|
| Malformed service type (missing type, protocol, or domain label, a service label outside RFC 6763 §7, a protocol label other than `_tcp` or `_udp`) or a subtype form | `mdns_error::invalid_name` |
| Instance label or hostname failing `dns_name::parse()` (empty label, label over 63 octets, name over 255 octets) | `mdns_error::invalid_name` |
| Unusable OS host name (empty, or not a valid label) | `mdns_error::invalid_name` |
| `port == 0` | `mdns_error::invalid_argument` |

## service_make_options

```cpp
namespace mdnspp {

struct service_make_options
{
    std::optional<std::string> hostname{};
    uint16_t priority{0};
    uint16_t weight{0};
    std::vector<ip_address> addresses{};
    bool advertise_addresses{true};
    std::vector<service_txt> txt_records{};
    std::vector<std::string> subtypes{};
};

}
```

| Field | Default | Description |
|-------|---------|-------------|
| `hostname` | unset | Hostname override: a single label or a name ending in `".local"` (trailing dot optional); the `".local."` suffix is appended when missing, ASCII case-insensitively detected. Unset: the OS host name (`::gethostname`), stripped of any domain part and suffixed with `".local."`, and the host is `external`. Set: the host is `owned`. |
| `priority` | `0` | SRV priority. |
| `weight` | `0` | SRV weight. |
| `addresses` | empty | Explicit addresses of an owned host, both families in one list, kept in the given order. A family the list lacks is resolved at `async_start` (see below). Ignored without `hostname`. |
| `advertise_addresses` | `true` | `false`: no A/AAAA records are announced — `addresses` is left empty and `auto_address` stays `false`. Without `hostname` the host is external and none are announced regardless. |
| `txt_records` | empty | RFC 6763 TXT entries. |
| `subtypes` | empty | DNS-SD subtype labels. |

## Address auto-detection (auto_address)

RFC 6762 §6.2 requires the advertised addresses to be valid on the link the
records are announced on. `make()` therefore leaves the families missing
from `addresses` to be resolved by the server rather than guessing at
construction time: for an owned host (one given a `hostname`) it sets
`auto_address` when `advertise_addresses` is `true` and the list lacks an IPv4
or an IPv6 address. Auto-detection applies only to owned hosts; an `external`
host publishes no address records, so nothing is resolved for it. A family the
caller configured is never touched: auto-detection appends addresses only for
a family the list lacks, after the configured ones.

RFC 6762 §6.2 requires all of them: a response "MUST include all addresses that
are valid on the interface on which it is sending the message". At
`async_start` (and again after every `update_service_info()` carrying an
`auto_address` info), `basic_service_server` therefore appends every address of
each missing family that the announcing interface reports, link-local addresses
included. The resolved addresses of a family are sorted by their bytes and each
appears once; IPv4 addresses are appended before IPv6 addresses. With only an
IPv6 address configured, the records are therefore sent AAAA first, then A. The
announcing interface is chosen as follows:

1. When the socket is bound to a specific interface
   (`socket_options::interface_index`, `interface_name`, or
   `interface_address` — see [Socket Options](../socket-options.md)), the
   bound interface's addresses of the respective family are used. An interface
   without an address of a family leaves that family without one; addresses
   of other interfaces are never substituted.
2. When bound by `interface_address` to an address absent from
   `enumerate_interfaces()`, the bound address itself is used for its
   family.
3. Unbound, the addresses come from the interface the server sends on. A
   socket pinned to an interface (an unbound IPv6 socket, see
   [Unbound sockets](../socket-options.md#unbound-sockets)) supplies both
   families from that interface. Otherwise the server asks the operating
   system which interface it sends the configured group on (an IPv6 group
   through the IPv4 mDNS group `224.0.0.251` on the same port): it connects a
   throwaway UDP socket to the group, which sends nothing, and reads the
   local address the route lookup chose. The interface carrying that address
   supplies the IPv4 addresses and, for an IPv4 socket, the IPv6 addresses. An
   unpinned IPv6 socket sends on whatever interface the operating system
   picks for each packet, so its server advertises no IPv6 address. When the
   lookup finds no route, no address of those families is advertised and the
   server reports the failure through `on_error` with the context
   `"egress interface lookup"`; it does not fall back to another interface.
   An unbound server on a host with no route to the group therefore
   advertises no address unless it is bound to an interface or given explicit
   addresses.

A family with no candidate gets no address and its records are simply not
announced (e.g. AAAA on an IPv6-less host) — this is not an error.

Addresses are resolved only at those two points. An address the interface gains
or loses while the server runs is advertised, or withdrawn, from the next
`async_start` or `update_service_info()`; a [`nic_group`](../nic-group.md)
restarts its peers only on the interface changes it describes. This departs from
RFC 6762 section 8.4, which requires a changed address to be announced again:
call `update_service_info()` when an address of the host changes, for example
after a DHCP renewal, or the server keeps answering with the old one. Temporary and
deprecated IPv6 addresses are advertised while the interface reports them,
because interface enumeration does not tell them apart from other addresses.

## Example

```cpp
auto info = mdnspp::service_info::make("MyApp", "_http._tcp", 8080,
                                       {.txt_records = {{"path", "/index.html"}}});
if(!info.has_value())
    return; // mdns_error::invalid_name or mdns_error::invalid_argument

mdnspp::service_server srv{ctx, std::move(*info)};
```

Without a `hostname` this service is `external`: the OS responder publishes the
host's addresses. Pass a `hostname` to publish them from the library. The
aggregate form remains the fully explicit alternative; the host is owned,
addresses are announced exactly as given and a family without an address is
omitted:

```cpp
mdnspp::service_info info{
    .service_name = "MyApp._http._tcp.local.",
    .service_type = "_http._tcp.local.",
    .hostname     = "myhost.local.",
    .port         = 8080,
    .addresses    = {mdnspp::make_ip_address("192.168.1.10")},
    .txt_records  = {{"path", "/index.html"}},
};
```

## Removed fields

`address_ipv4` and `address_ipv6` have been removed from `service_info` and `service_make_options`. Their
replacement is `addresses`, declared at their position, which holds the addresses of both families as `ip_address`
values. Address text is converted where it is written, with [`make_ip_address`](ip_address.md#make_ip_address), so
text that does not parse is reported to the caller (`mdns_error::invalid_ipv4_address` or `invalid_ipv6_address`)
and can no longer reach a server; the server no longer reports an invalid address through `on_error`.

```cpp
// before
.address_ipv4 = "192.168.1.10",
.address_ipv6 = "fe80::1",
// after
.addresses = {mdnspp::make_ip_address("192.168.1.10"), mdnspp::make_ip_address("fe80::1")},
```

Code that names either field no longer compiles. One field replaces two, so positional aggregate initialization of
the fields after it shifts by one; designated initializers of the other fields are unaffected.

## See also

- [service_server](service_server.md) — the responder consuming `service_info`
- [service_options](service_options.md) — probing, announcing, and conflict configuration
- [Socket Options](../socket-options.md) — interface selection feeding the auto-detection rule
- [Errors](errors.md) — `mdns_error` reference
