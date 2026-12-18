# ip_address

A raw IPv4 or IPv6 address: an address family and sixteen bytes. It is the address type of
`recv_metadata::destination` and, paired with a prefix length as `ip_network`, of
`network_interface::addresses`. Addresses in `endpoint` remain text (`std::string`).

## Header

```cpp
#include <mdnspp/ip_address.h>
```

---

## address_family

```cpp
enum class address_family : uint8_t { ipv4, ipv6 };
```

---

## ip_address

```cpp
struct ip_address {
    address_family family{address_family::ipv4};
    std::array<std::byte, 16> bytes{};

    bool is_multicast() const noexcept;
    bool operator==(const ip_address &) const = default;
};
```

| Member | Description |
|--------|-------------|
| `family` | The address family. Defaults to `address_family::ipv4`. |
| `bytes` | The address in network byte order. An IPv4 address occupies `bytes[0..3]`; the remaining twelve bytes are zero. An IPv6 address occupies all sixteen. The IPv6 zone (scope id) is not part of the address. |
| `is_multicast()` | `true` for an IPv4 address in `224.0.0.0/4` (first byte `0xE0` to `0xEF`) and for an IPv6 address in `ff00::/8` (first byte `0xFF`). |
| `operator==` | Compares the family and all sixteen bytes. Two addresses with equal bytes but different families are not equal. |

`ip_address` is a plain aggregate and can be built with designated initializers:

```cpp
mdnspp::ip_address group{.family = mdnspp::address_family::ipv4,
                         .bytes = {std::byte{224}, std::byte{0}, std::byte{0}, std::byte{251}}};
bool multicast = group.is_multicast(); // true
```

An IPv4 address must leave `bytes[4..15]` zero; equality compares every byte, so an IPv4
address with non-zero trailing bytes does not equal the same address built by the library.

---

## ip_network

```cpp
struct ip_network {
    ip_address address;
    uint8_t prefix_length{0};

    bool operator==(const ip_network &) const = default;
};
```

| Member | Description |
|--------|-------------|
| `address` | An address assigned to an interface. |
| `prefix_length` | The on-link prefix length in bits: 0 to 32 for IPv4, 0 to 128 for IPv6. `192.0.2.10` on a `255.255.255.0` network has prefix length 24. |
| `operator==` | Compares the address and the prefix length. |

`ip_network` is the element type of `network_interface::addresses`. A custom
`nic_monitor_options::enumerator` builds it with designated initializers:

```cpp
mdnspp::ip_network net{
    .address = {.family = mdnspp::address_family::ipv4,
                .bytes = {std::byte{192}, std::byte{0}, std::byte{2}, std::byte{10}}},
    .prefix_length = 24,
};
```

---

## make_ip_address

```cpp
ip_address make_ip_address(std::string_view text, std::error_code &ec);
ip_address make_ip_address(std::string_view text);
```

Converts address text to an `ip_address`, in the manner of `asio::ip::make_address`. The
`std::error_code` overload clears `ec` on success; on failure it sets `ec` and returns a
default `ip_address`. The other overload throws `std::system_error` carrying the same code.

| Text | Result |
|------|--------|
| Dotted-quad IPv4, e.g. `192.0.2.10` | `address_family::ipv4`, the four bytes in `bytes[0..3]` |
| IPv6 in any form `inet_pton` accepts, e.g. `2001:db8::1`, `::` | `address_family::ipv6` |
| IPv4-mapped IPv6, e.g. `::ffff:192.0.2.1` | `address_family::ipv6` (the mapped form is kept, not converted to IPv4) |
| Multicast or unspecified, e.g. `224.0.0.251`, `0.0.0.0` | Accepted |
| IPv6 with a zone, e.g. `fe80::1%eth0` or `fe80::1%3` | Rejected: `mdns_error::invalid_ipv6_address` |
| Empty or malformed text containing a colon, e.g. `2001:db8::g` | Rejected: `mdns_error::invalid_ipv6_address` |
| Empty or malformed text without a colon, e.g. `""`, `192.0.2.256`, `1.2.3` | Rejected: `mdns_error::invalid_ipv4_address` |
| IPv4, or the IPv4 part of IPv6 text, with a leading zero in an octet, e.g. `192.168.001.010` or `::ffff:192.0.02.1` | Rejected: `mdns_error::invalid_ipv4_address`, or `invalid_ipv6_address` when the text has a colon |

A zone (RFC 4007 §11, the `%` suffix) names a local interface and is not part of the
address; an A or AAAA record carries none, so text with a zone is rejected rather than
silently stripped. The error code is chosen by the text alone: text with a colon reports
`invalid_ipv6_address`, any other text `invalid_ipv4_address`.

A leading zero in an IPv4 octet, also in the IPv4 part of IPv6 text, is rejected because readers
disagree on it: `inet_aton` reads `010` as octal 8, some `inet_pton` implementations (macOS) read
it as decimal 10 and others reject it. mdnspp checks this itself on every platform before the
platform parser sees the text, for `make_ip_address`, endpoint addresses, multicast group options
and the address text of records. A single `0`, as in `0.0.0.0`, and the zero-padded groups of IPv6
text, as in `2001:0db8::0001`, are accepted. Earlier versions of mdnspp read a configured IPv4
address text `192.168.001.010` as `192.168.1.10` on macOS; `make_ip_address` rejects it.

```cpp
std::error_code ec;
mdnspp::ip_address host = mdnspp::make_ip_address("192.0.2.10", ec);
if(ec)
    std::cerr << ec.message() << "\n";

mdnspp::ip_address v6 = mdnspp::make_ip_address("2001:db8::1"); // throws std::system_error on failure
```

Including `<mdnspp/ip_address.h>` brings in the platform socket headers, as
`<mdnspp/network_interface.h>` does.

---

## See Also

- [recv_metadata](recv_metadata.md) — `destination`, the address a received packet was sent to
- [network_interface](../socket-options.md#network_interface-struct) — `addresses`, the addresses of an interface
- [Error Handling](errors.md) — `mdns_error::invalid_ipv4_address` and `invalid_ipv6_address`
