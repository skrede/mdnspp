# max_query_payload in mdns_options

| Attribute | Value |
|-----------|-------|
| **Type** | `std::size_t` |
| **Default** | `1452` bytes |
| **Validation** | Must lie between 17 bytes (the 12-byte header plus the smallest question) and 9000 bytes (RFC 6762 §17); otherwise the constructor reports `mdns_error::invalid_argument` |
| **One-liner** | Maximum UDP payload before a query must be split into TC continuation packets |

## What

`max_query_payload` is the UDP payload size threshold at which the query builder switches from a single packet to a TC (truncation) split (RFC 6762 §7.2). When the serialized query — questions plus known-answer section — exceeds this limit, the TC bit is set and the overflow known answers are sent in one or more continuation packets.

Every outgoing query that carries known answers is split at this size, so no query packet carries an unbounded Known-Answer list. [`max_known_answers`](max_known_answers_in_mdns_options.md) bounds how many known answers a question lists in the first place.

The default of 1452 bytes matches the Ethernet MTU of 1500 bytes minus 40 bytes for the IPv6 header and 8 bytes for the UDP header, so a query fits a single Ethernet frame without IP fragmentation over IPv6 as well as IPv4. It is the same size a server builds its response packets to. Earlier releases defaulted to 1472 bytes (the IPv4 figure); a query that used to fit between 1453 and 1472 bytes is now split into two packets.

## Why

The default is correct for Ethernet-connected hosts. Reasons to reduce it:

- **Lower-MTU links** — IEEE 802.11 with A-MSDU or A-MPDU aggregation overhead effectively reduces the usable payload below 1452 bytes on some access points. On such links, setting `max_query_payload` to 1400 bytes prevents silent IP fragmentation.
- **VPN or tunnel overhead** — encapsulation adds bytes to each packet. If the underlay MTU is 1500 bytes and the tunnel adds 40 bytes of headers, the effective payload limit for the overlay is closer to 1412 bytes over IPv6.

An IPv4-only network can raise it to 1472 bytes (1500 minus the 20-byte IPv4 header and the UDP header), the earlier default.

Reasons to increase it (rare):

- **Jumbo frames** — on networks where jumbo frames (9000-byte MTU) are enabled end-to-end, increasing `max_query_payload` to 8952 reduces TC splitting frequency for large known-answer lists.

## Danger

Reducing forces earlier TC splits, increasing packet count. More packets means more multicast overhead per query and more continuation assembly work on all receivers. On a network with many queriers, frequent TC splits can increase the ambient multicast load substantially.

Increasing risks fragmentation on paths with smaller MTUs. A 1600-byte UDP packet must be fragmented by IP on a 1500-byte MTU link. IP-fragmented mDNS packets may be silently dropped by firewalls, access points, or network switches that block IP fragments in multicast traffic. The result is that large known-answer lists are silently lost — from the querier's perspective the query was sent, but no suppression occurs.
