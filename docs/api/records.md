# records

The parsed mDNS resource records delivered by the observer, querier, discovery
and cache APIs, the `mdns_record_variant` that holds them, and the DNS
vocabulary enums.

## Header

```cpp
#include <mdnspp/records.h>
#include <mdnspp/dns.h>      // operator<< for dns_type and dns_class
```

`<mdnspp/records.h>` is included transitively by every `basic_*` header.

## Record structs

```cpp
namespace mdnspp {

struct record_ptr  { static constexpr dns_type rtype = dns_type::ptr;  /* common fields */ dns_name ptr_name; };
struct record_srv  { static constexpr dns_type rtype = dns_type::srv;  /* common fields */
                     uint16_t port{0}; uint16_t weight{0}; uint16_t priority{0}; dns_name srv_name; };
struct record_a    { static constexpr dns_type rtype = dns_type::a;    /* common fields */ std::string address_string; };
struct record_aaaa { static constexpr dns_type rtype = dns_type::aaaa; /* common fields */ std::string address_string; };
struct record_txt  { static constexpr dns_type rtype = dns_type::txt;  /* common fields */ std::vector<service_txt> entries; };

using mdns_record_variant = std::variant<record_ptr, record_srv, record_a, record_aaaa, record_txt>;

dns_type record_type(const mdns_record_variant &rec);

}
```

Every record struct is an aggregate with a defaulted `operator==` and starts with
the same common fields:

| Field | Type | Description |
|-------|------|-------------|
| `name` | `dns_name` | Owner name of the record. |
| `ttl` | `uint32_t` | TTL in seconds; parsed records carry the TTL from the wire, including 0. A record built by hand defaults to the recommended value of RFC 6762 §10 (see below). A TTL of 0 is a goodbye (RFC 6762 §10.1) and must be set explicitly. |
| `rclass` | `dns_class` | Record class with the cache-flush bit removed. |
| `length` | `uint32_t` | RDLENGTH from the wire. |
| `sender_address` | `std::string` | Address of the host that sent the packet. |
| `cache_flush` | `bool` | The cache-flush bit of the class field (RFC 6762 §10.2). |

Default TTLs. RFC 6762 §10: "As a general rule, the recommended TTL value for Multicast DNS resource records with a host name as the resource record's name (e.g., A, AAAA, HINFO) or a host name contained within the resource record's rdata (e.g., SRV, reverse mapping PTR record) SHOULD be 120 seconds. The recommended TTL value for other Multicast DNS resource records is 75 minutes."

| Struct | Default `ttl` |
|--------|---------------|
| `record_srv`, `record_a`, `record_aaaa` | 120 |
| `record_ptr`, `record_txt` | 4500 (75 minutes) |

A record built without a TTL is therefore a live record, never a goodbye. `record_ptr` serves both DNS-SD PTR records and reverse-mapping PTR records; its default is the DNS-SD value, so a hand-built reverse-mapping PTR sets `ttl = 120` itself.

Type-specific fields:

| Struct | Field | Description |
|--------|-------|-------------|
| `record_ptr` | `ptr_name` | PTR target, e.g. a service instance name. |
| `record_srv` | `port`, `weight`, `priority`, `srv_name` | SRV data (RFC 2782); `srv_name` is the target host. |
| `record_a` | `address_string` | IPv4 address in dotted-decimal form, e.g. `"192.168.1.1"`. |
| `record_aaaa` | `address_string` | IPv6 address in colon-hex form, e.g. `"fe80::1"`. |
| `record_txt` | `entries` | TXT key/value pairs (RFC 6763 §6), see `service_txt` below. |

## record_type

```cpp
dns_type record_type(const mdns_record_variant &rec);
```

Returns the `dns_type` of the alternative `rec` currently holds (the `rtype` of its
struct), so a record's type can be checked without `std::visit`:

```cpp
if(mdnspp::record_type(rec) == mdnspp::dns_type::srv)
    handle(std::get<mdnspp::record_srv>(rec));
```

## service_txt

```cpp
struct service_txt
{
    std::string key;
    std::optional<std::string> value;
};
```

One RFC 6763 TXT entry. A key-only entry (a boolean attribute) has
`value == std::nullopt`; `key=` with an empty value has an engaged, empty `value`. The two are
different results (RFC 6763 §6.4) and both survive encoding and parsing unchanged.

A TXT string whose length byte runs past the end of the record data makes the whole record a
parse error: `parse::txt` and `parse::record` return `mdns_error::parse_error`, and the record
is not delivered to `on_record`, an observer, a monitor or a discovery result. Strings starting
with `=` and zero-length strings are ignored.

Every `parse::` function (`a`, `aaaa`, `ptr`, `srv`, `txt` and `record`) returns
`mdns_error::parse_error` for any `record_metadata` whose record does not lie inside the buffer,
whatever the values of `record_offset` and `record_length`; the check cannot overflow.

## Stream output

`operator<<` is provided for each record struct (sender, type, owner name, data,
class, TTL and length on one line) and, through `<mdnspp/dns.h>`, for `dns_type`
and `dns_class`. An enum value without a name prints as `unknown(N)` with its
numeric value.

## See Also

- [dns_name](dns_name.md) &mdash; the name type of `name`, `ptr_name` and `srv_name`
- [cache_entry](cache_entry.md) &mdash; cached records with remaining TTL
- [resolved_service](resolved_service.md) &mdash; records aggregated into services
- [TXT Records](../rfc/txt-records.md) &mdash; TXT parsing rules
