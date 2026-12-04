# resolved_service

Aggregated view of a discovered mDNS service instance. Combines PTR, SRV, A, AAAA, and TXT records into a single value type following RFC 6763 name-chain correlation.

## Header

```cpp
#include <mdnspp/resolved_service.h>
```

## Fields

```cpp
struct resolved_service {
    dns_name                 instance_name;    // fully-qualified instance name (from PTR)
    dns_name                 hostname;         // target hostname (from SRV)
    uint16_t                 port{0};          // service port (from SRV)
    std::vector<service_txt> txt_entries;      // key/value pairs (from TXT)
    std::vector<std::string> ipv4_addresses;   // IPv4 addresses (from A records)
    std::vector<std::string> ipv6_addresses;   // IPv6 addresses (from AAAA records)
    std::chrono::nanoseconds ttl_remaining{};  // time until SRV record expires
    uint32_t                 wire_ttl{0};      // SRV wire TTL in seconds
    network_interface        source_interface; // NIC on which the service was received
    uint16_t                 priority{0};      // priority of the anchor SRV record
    uint16_t                 weight{0};        // weight of the anchor SRV record
};
```

| Field | Type | Source Record | Description |
|-------|------|---------------|-------------|
| `instance_name` | `dns_name` | PTR | Fully-qualified service instance name (e.g. `"myapp._http._tcp.local."`). [`dns_name`](dns_name.md) holds the escaped FQDN with a trailing dot in its original case and compares ASCII case-insensitively; use `.str()` to obtain a `std::string`. |
| `hostname` | `dns_name` | SRV | Target hostname (e.g. `"myhost.local."`). |
| `port` | `uint16_t` | SRV | TCP/UDP port the service listens on |
| `txt_entries` | `std::vector<service_txt>` | TXT | Key/value metadata pairs |
| `ipv4_addresses` | `std::vector<std::string>` | A | IPv4 address strings (e.g. `"192.168.1.10"`) |
| `ipv6_addresses` | `std::vector<std::string>` | AAAA | IPv6 address strings (e.g. `"fe80::1"`) |
| `wire_ttl` | `uint32_t` | SRV | Original TTL of the anchor SRV record, in seconds, for `aggregate()` and `service_monitor` alike. Zero for a partial instance without an SRV record. |
| `ttl_remaining` | `std::chrono::nanoseconds` | SRV | Time remaining until the SRV anchor record expires. Always zero for `aggregate()`, which has no clock; populated by `service_monitor`'s `services()` snapshot as of the time the monitor last derived the instance before the snapshot was last replaced (a re-announcement that changes nothing listed refreshes the stored value without replacing the snapshot, so the value can be newer than the instance's last listed change and is not as of the call). The address lists are sorted. |
| `source_interface` | `network_interface` | — | Network interface on which the service was received, with its `addresses` (every address and its prefix length). Default-constructed (`name` empty, `addresses` empty, `index` 0, `is_up` false) for one-shot `aggregate()` results and non-nic_group usage; populated by `basic_nic_group` based on `recv_metadata::recv_ifindex`. |
| `priority` | `uint16_t` | SRV | Priority of the anchor SRV record, as sent on the wire. RFC 6763 §5: "In the event that more than one SRV is returned, clients MUST correctly interpret the priority and weight fields -- i.e., lower-numbered priority servers should be used in preference to higher-numbered priority servers, and servers with equal priority should be selected randomly in proportion to their relative weights." The anchor is the SRV with the lowest priority, then the highest weight; only its values are exposed, not a list of every cached SRV. That deterministic pick is a library choice: the RFC has a client select among servers of equal priority at random in proportion to their weights. Zero for a partial instance without an SRV record. |
| `weight` | `uint16_t` | SRV | Weight of the anchor SRV record, as sent on the wire. See `priority`. |

### service_txt

```cpp
struct service_txt {
    std::string                key;
    std::optional<std::string> value;
};
```

Defined in `<mdnspp/records.h>`. Represents a single RFC 6763 TXT key/value pair. Key-only entries have `value == std::nullopt`.

## aggregate()

```cpp
std::vector<resolved_service> aggregate(std::span<const mdns_record_variant> records);
std::vector<resolved_service> aggregate(const std::vector<mdns_record_variant>& records);
```

Free function that correlates a flat sequence of mDNS records into `resolved_service` values. It resolves each instance with the same rules as `service_monitor`, and it treats the sequence as one snapshot: the result does not depend on the order of the records, and a goodbye wins wherever it sits. The monitor gives the same result for the records of one packet in any order; across packets it follows arrival time, so a record that arrives after its goodbye lists the instance again. Plain mDNS records are not authenticated: any host on the link can send any of them. The `mdnspp-encrypt` policy (`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay window), used with `encrypt_options::accept_cleartext = false`, drops records from hosts that do not hold the key; it does not protect against a host that holds the key, nor while `accept_cleartext` is enabled (see the [threat model](../encrypt/threat-model.md)).

**Instances.** An instance is listed when a PTR record names it, or when an SRV record is owned by it. Listing an instance from an SRV record alone is a library choice for hand-collected records, not an RFC requirement. A PTR goodbye that names the instance suppresses that SRV-only listing. The result is sorted by instance name.

**Goodbyes.** A record with a TTL of zero is a goodbye. RFC 6762 §10.1: "giving the same resource record name, rrtype, rrclass, and rdata, but an RR TTL of zero." A span has no arrival time, so a goodbye removes every record that is equal to it in name, type, class and data, wherever either of them sits in the sequence. That immediate removal is a library choice for a snapshot: RFC 6762 §10.1 has a receiving cache keep the record for one second (SHOULD NOT delete it at once). A goodbye that equals no record changes nothing. A goodbye is always an explicit TTL of zero: a record built by hand without a TTL carries the RFC 6762 §10 default (120 seconds for SRV, A and AAAA records, 4500 seconds for PTR and TXT records, see [records](records.md)) and resolves like any live record.

**Fields.**

1. **SRV** records provide `hostname`, `port` and `wire_ttl`. When several SRV records name the instance, the one with the lowest priority is used, then the highest weight, then the lowest target, then the lowest port.
2. **TXT** records provide `txt_entries`. One TXT record is used whole (RFC 6763 §6.8: every instance has exactly one); of several variants the one first in content order is picked (a library choice; RFC 6763 §6.8 calls multiple TXT records variants of one service and names no choice among them), and variants are never merged. Within it the first occurrence of a key wins and keys compare without regard to ASCII case.
3. **A/AAAA** records of the anchor SRV record's target provide `ipv4_addresses` and `ipv6_addresses`, deduplicated by value and sorted. Addresses of any other SRV target are not listed.

An instance without an SRV record is a partial instance: it has its `instance_name` and the TXT entries, an empty `hostname`, port 0 and no addresses. Partial instances are never dropped.

## Usage Example

```cpp
// Discover HTTP services and print resolved service details.

#include <mdnspp/defaults.h>
#include <mdnspp/resolved_service.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    mdnspp::service_discovery sd{ctx};

    sd.async_browse("_http._tcp.local.",
        [&ctx](std::error_code ec, std::vector<mdnspp::resolved_service> services)
        {
            if (ec)
            {
                std::cerr << "browse error: " << ec.message() << "\n";
            }
            else
            {
                std::cout << "Found " << services.size() << " service(s):\n";
                for (const auto& svc : services)
                {
                    std::cout << "  " << svc.instance_name.str() << "\n"
                              << "    host: " << svc.hostname.str()
                              << " port: " << svc.port << "\n";

                    for (const auto& addr : svc.ipv4_addresses)
                        std::cout << "    IPv4: " << addr << "\n";

                    for (const auto& addr : svc.ipv6_addresses)
                        std::cout << "    IPv6: " << addr << "\n";

                    for (const auto& txt : svc.txt_entries)
                    {
                        std::cout << "    TXT: " << txt.key;
                        if (txt.value)
                            std::cout << "=" << *txt.value;
                        std::cout << "\n";
                    }
                }
            }

            ctx.stop();  // ctx.stop() ends ctx.run()
        });

    ctx.run();
}
```

## See Also

- [service_discovery](service_discovery.md) -- discover and browse services (one-shot)
- [service_monitor](service_monitor.md) -- continuous service monitor (populates `wire_ttl` and `ttl_remaining`)
- [querier](querier.md) -- lower-level record queries
