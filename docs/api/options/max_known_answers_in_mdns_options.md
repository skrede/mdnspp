# max_known_answers in mdns_options

| Attribute | Value |
|-----------|-------|
| **Type** | `std::size_t` |
| **Default** | `0` (unlimited) |
| **One-liner** | Maximum number of known answers an outgoing query lists for one question |

## What

`max_known_answers` caps the Known-Answer list a querier sends with each question (RFC 6762 §7.1). The service monitor is the querier that sends known answers: its PTR queries for a watched type, its instance and follow-up questions, and the PTR queries of a reconfirmation. Service discovery and the querier send none.

The list of one question is built in two steps:

1. Every cached record that answers the question and whose remaining TTL exceeds `wire_ttl * ka_suppression_fraction` is selected (half the TTL by default, the RFC 6762 §7.1 rule: "a Multicast DNS querier SHOULD NOT include records in the Known-Answer list whose remaining TTL is less than half of their original TTL").
2. When `max_known_answers` is not `0` and more records were selected, only the `max_known_answers` records with the most remaining TTL are kept. Records with equal remaining TTL keep their cache order.

`0` keeps the whole list. A list that still does not fit one packet continues in further packets with the TC bit set on all but the last, at [`max_query_payload`](max_query_payload_in_mdns_options.md) bytes per packet (RFC 6762 §7.2).

Responders are not affected. A server honors every known answer it receives in one packet, and up to 256 across a sequence of truncated packets (see [TC handling](../../rfc/tc-handling.md#bounds)), whatever its own `max_known_answers` holds: "A Multicast DNS responder MUST NOT answer a Multicast DNS query if the answer it would give is already included in the Answer Section with an RR TTL at least half the correct value."

Every value is valid; validation rejects none.

## Why

A querier with a large cache sends a long Known-Answer list with every query, which on a busy link means several packets per query, each of which every responder must receive and hold until the list is complete. A cap bounds that traffic.

The records with the most remaining TTL are kept because they are the ones a responder would otherwise answer least often: the answers left out of the list are the ones closest to expiry, which the querier wants refreshed anyway.

## Danger

A record left out of the list is no longer suppressed: every responder holding it answers the query, so a low cap on a link with many instances of one type turns the saved query bytes into more response traffic. Set the cap well above the number of answers a typical query is expected to suppress, or leave it at `0`.
