# max_probe_payload in service_options

| | |
|---|---|
| **Type** | `std::size_t` |
| **Default** | `8952` bytes |
| **Range** | 1 to 8952 bytes; up to 8972 bytes when the multicast group is an IPv4 address. `0` and larger values fail construction with `mdns_error::invalid_argument`. |
| **RFC** | RFC 6762 §17 |
| **One-liner** | The most DNS payload a probe may have. |

## What

`max_probe_payload` bounds the DNS payload of the probe a service server sends (UDP payload, without the IP and UDP headers). A probe carries every record the service proposes in its Authority Section and is never split (RFC 6762 §8.2), so the bound decides which services the server accepts:

- At construction, a service whose probe exceeds the ceiling is refused with `mdns_error::probe_too_large`, by the throwing constructor and the `std::error_code` one alike.
- `update_service_info()` refuses such a service through `on_error` with the context `"update_service_info"` and keeps the current one.
- A probe that grows past the ceiling later (a conflict rename to a longer name, or addresses resolved at start) is not sent: the server stops, and `on_ready` receives `mdns_error::probe_too_large`, or `on_error` with the context `"probe send"` once `on_ready` has fired.

The limit depends on the socket's multicast group (`socket_options::multicast_group`): 8972 when the group parses as an IPv4 address, 8952 for any other group. Construction checks the names first, then this ceiling, then the probe size against it, then the other options.

The ceiling applies to probes only. Responses keep their own target of 1452 bytes and ceiling of 8952 bytes.

## Why

RFC 6762 section 17 bounds every Multicast DNS packet:

> A Multicast DNS packet larger than the interface MTU, which is sent using fragments, MUST NOT contain more than one resource record. Even when fragmentation is used, a Multicast DNS packet, including IP and UDP headers, MUST NOT exceed 9000 bytes.

8952 and 8972 are not RFC figures; they are that 9000-byte bound less the headers. 8952 is 9000 minus a 40-byte IPv6 header and the 8-byte UDP header, so it holds on either address family. 8972 is 9000 minus a 20-byte IPv4 header without options and the UDP header, so it holds only on an IPv4 group.

A ceiling at or below the link MTU payload, 1452 bytes on IPv6 Ethernet or 1472 bytes on IPv4 Ethernet, keeps every probe in one unfragmented packet. A probe with several records then never goes out in fragments, which the "MUST NOT contain more than one resource record" sentence above forbids. The price is that a service with more or larger records is refused.

## Danger

- **A probe larger than the link MTU payload and up to the ceiling goes out in fragments with several records.** On a 1500-byte MTU that is 1453 to 8952 bytes on IPv6 with the default, and 1473 bytes up to the ceiling (at most 8972) on IPv4. That departs from the first sentence of section 17; the library accepts it so that a service with a large TXT record can still probe. Lower the ceiling to the link MTU payload to avoid it.
- 8972 relies on an IPv4 header without options, which mDNS packets do not carry. It is refused on an IPv6 group, and a `nic_group` with an IPv6 interface fails the construction of that interface's server (reported through `on_error` with the context `"service_server construction"`) while its IPv4 servers run.
- A ceiling smaller than the service's probe refuses the service, at construction or on update, and stops a running server whose probe grows past it.
