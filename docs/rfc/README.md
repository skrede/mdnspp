# RFC Compliance

mdnspp targets conformance with [RFC 6762](https://datatracker.ietf.org/doc/html/rfc6762) (Multicast DNS) and [RFC 6763](https://datatracker.ietf.org/doc/html/rfc6763)
(DNS-Based Service Discovery). The table below shows which requirements
are implemented and which remain pending.

**Legend:** `[x]` implemented -- `[~]` partially implemented -- `[ ]` not yet implemented

## RFC 6762 -- Multicast DNS

| RFC Section | Feature | Status | Documentation |
|-------------|---------|--------|---------------|
| 5.2 | Initial query delay (20–120 ms random) | `[x]` | [traffic-reduction.md](traffic-reduction.md) |
| 5.2 | Continuous query backoff (first interval at least 1 s, each interval at least doubling; 60 min cap) | `[x]` | [query-backoff.md](query-backoff.md) |
| 5.2 | TTL refresh queries (80/85/90/95%, the recommended strategy) | `[x]` | [query-backoff.md](query-backoff.md) |
| 5.4 | QU/QM response routing (incl. quarter-TTL multicast rule) | `[x]` | [quqm-routing.md](quqm-routing.md) |
| 5.5 | Direct unicast queries: "responders SHOULD check that the source address in the query packet matches the local subnet for that link (or, in the case of IPv6, the source address has an on-link prefix) and silently ignore the packet if not." | `[x]` | A query sent to a unicast address from a source outside the on-link prefixes of the receiving interface is dropped. A query whose destination is unknown is always kept, so a legacy querier (6.7) is never left without its reply. In-process transports are exempt |
| 6 | TC delay: "In the case where the query has the TC (truncated) bit set, indicating that subsequent Known-Answer packets will follow, responders SHOULD delay their responses by a random amount of time selected with uniform random distribution in the range 400-500 ms, to allow enough time for all the Known-Answer packets to arrive, as described in Section 7.2, "Multipacket Known-Answer Suppression"." | `[x]` | The service server holds a query with the TC bit set, with the questions and known answers of its continuation packets, and answers once a wait drawn from `tc_wait_min` to `tc_wait_max` (400 ms to 500 ms by default) has passed. A SHOULD, so both bounds are configurable: [tc-handling.md](tc-handling.md) |
| 7.2 | Extension: "If the responder receives additional Known-Answer packets with the TC bit set, it SHOULD extend the delay as necessary to ensure a pause of 400-500 ms after the last such packet before it sends its answer." | `[~]` | Every retained continuation with the TC bit set moves the deadline to a fresh wait after that packet, never earlier. The total delay is bounded by [tc_wait_cap](../api/options/tc_wait_cap_in_mdns_options.md) (2000 ms by default) from the first packet, a departure: section 7.2 sets no bound and accepts the risk of an indefinite delay. The sequence is answered for its own questions only, and a final packet without the TC bit answers it at once: [tc-handling.md](tc-handling.md) |
| 7.2 | Querier: "It MUST then set the TC (Truncated) bit in the header before sending the query." and "It MUST immediately follow the packet with another query packet containing no questions and as many more Known-Answer records as will fit." | `[x]` | The service monitor splits a PTR query whose known-answer list exceeds `max_query_payload`: every packet but the last sets TC, and continuation packets carry no questions: [tc-handling.md](tc-handling.md) |
| 6 | Multicast rate limit: "a Multicast DNS responder MUST NOT (except in the one special case of answering probe queries) multicast a record on a given interface until at least one second has elapsed since the last time that record was multicast on that particular interface." | `[x]` | A record multicast less than a second ago is delayed on the response delay timer until it may go out again, never dropped; a mixed response is split by RRset, and additional records multicast within the last second are left out. Announcements are held like answers: a round holds the records multicast within the last second and sends them when their second is up. A probe defense waits only 250 ms, goodbyes and unicast answers are exempt: [service_server](../api/service_server.md#rate-limit), [probing.md](probing.md) |
| 6 | Random response delay (20–120 ms) | `[x]` | [traffic-reduction.md](traffic-reduction.md) |
| 6 | Parameterized response delay (20–120 ms) | `[x]` | [mdns_options](../api/mdns_options.md): response_delay_min/max |
| 6 | Class and type matching of questions (qtype and qclass ANY, QU bit masked) | `[x]` | Questions of a class other than IN or ANY are not answered |
| 6 | Unicast responses: "A Multicast DNS querier MUST only accept unicast responses if they answer a recently sent query (e.g., sent within the last two seconds) that explicitly requested unicast responses.  A Multicast DNS querier MUST silently ignore all other unicast responses." | `[x]` | Every peer type accepts a response sent to a unicast address only if its answer section answers a QU question the peer sent within [qu_response_window](../api/options/qu_response_window_in_mdns_options.md) (2 s by default); queriers, service discovery and probes record their QU questions. In-process transports are held to it. Where the destination is unknown the rule is skipped and only the on-link test (11) applies. No mdnspp peer is a legacy querier: each binds the configured port. [quqm-routing.md](quqm-routing.md) |
| 6 | Source port of received responses: "Multicast DNS implementations MUST silently ignore any Multicast DNS responses they receive where the source UDP port is not 5353." | `[x]` | Every peer type drops a response from a port other than the configured multicast port; queries from any port are kept (6.7). In-process transports are exempt: [inproc-bus.md](../inproc-bus.md) |
| 6.1 | Negative responses: "the synthesized Multicast DNS NSEC records MUST NOT have the NSEC bit set in the Type Bit Map", NSEC TTL of the listed types, none for shared records | `[x]` | The instance name and the hostname get an NSEC listing only their existing types; the shared service type name gets none: [negative-responses.md](negative-responses.md) |
| 6.1 | Querier-side NSEC consumption | `[ ]` | Received NSEC records are not used to suppress retries |
| 6.2 | All addresses: "When a Multicast DNS responder sends a Multicast DNS response message containing its own address records, it MUST include all addresses that are valid on the interface on which it is sending the message, and MUST NOT include addresses that are not valid on that interface (such as addresses that may be configured on the host's other interfaces)." | `[x]` | Every configured address is sent, each once. For a family the configuration lacks, every address of that family on the announcing interface, link-local included, is resolved at `async_start` and `update_service_info()`; none is taken from another interface. An address the interface gains later is advertised from the next of those; temporary and deprecated IPv6 addresses are advertised while present: [service_info](../api/service_info.md#address-auto-detection-auto_address) |
| 6.2 | Other address family in the additional section: "When a Multicast DNS responder places an IPv4 or IPv6 address record (rrtype "A" or "AAAA") into a response message, it SHOULD also place any records of the other address type with the same name into the additional section, if there is space in the message." | `[x]` | A lone A or AAAA answer carries the host's records of the other family as additionals, in multicast, QU and legacy unicast replies; they are left out whole when they do not fit. [service_server](../api/service_server.md) |
| 6.2 | Negative response for the missing address family in the additional section | `[ ]` | Not implemented: an NSEC record is not added for an address family the host does not have |
| 6.6 | Corrective multicast: "If the TTL of B's resource record given in the message is less than half the true TTL from A's point of view, then A MUST mark its record to be announced via multicast." | `[x]` | A live server that sees another responder multicast one of its records with identical name, type, class and rdata and a TTL above 0 but less than half its own merges the record into its pending response, which takes the response delay and the one-second limit. A record with TTL 0, different rdata or an address of a host the service does not own triggers nothing: [duplicate-suppression.md](duplicate-suppression.md#short-ttl-repeats-section-66), [service_server](../api/service_server.md#rate-limit) |
| 6.7 | Legacy unicast responses (ID/question echo, no cache-flush, TTL cap) | `[x]` | [legacy-unicast.md](legacy-unicast.md) |
| 7.1 | Known-answer suppression (rdata-matched) | `[x]` | [known-answer-suppression.md](known-answer-suppression.md) |
| 7.3 | Duplicate question suppression (empty-KA rule) | `[x]` | [traffic-reduction.md](traffic-reduction.md), [duplicate-suppression.md](duplicate-suppression.md) |
| 7.4 | Duplicate answer suppression | `[x]` | [duplicate-suppression.md](duplicate-suppression.md) |
| 8.1 | Probing (3 probes at 250 ms; instance name and hostname) | `[x]` | [probing.md](probing.md) |
| 8.1 | Parameterized probe count and intervals | `[x]` | [service_options](../api/service_options.md): probe_count, probe_interval, probe_initial_delay_max |
| 8.1 | Probe rate limiting (15 conflicts/10 s → 5 s delay) | `[x]` | [probing.md](probing.md) |
| 8.2.1 | Simultaneous probe tiebreaking | `[x]` | [probing.md](probing.md): per probed name, uncompressed record comparison; identical sets are not a conflict |
| 8.3 | Announcing (configurable burst; `announce_interval` at least one second, a shorter one is rejected) | `[x]` | [probing.md](probing.md) |
| 9 | Post-probe conflict detection (re-probe/rename while live) | `[x]` | [probing.md](probing.md) |
| 10 | Recommended record TTLs as defaults (4500 s; 120 s for host-name-containing records) | `[x]` | [service_options](../api/service_options.md) |
| 10.1 | Goodbye packets (TTL=0): sent on shutdown; a received goodbye only shortens a cached record, to one second | `[x]` | [goodbye.md](goodbye.md) |
| 10.2 | Cache-flush bit: any sender, records received more than one second ago, fixed one-second deadline | `[x]` | [cache-flush.md](cache-flush.md) |
| 10.2 | Cache-flush scope: name, rrtype and rrclass | `[x]` | [record-cache.md](../record-cache.md): records of another class are not flushed |
| 10.2 | Whole unique RRset: "Any time a host sends a response packet containing some members of a unique RRSet, it MUST send the entire RRSet, preferably in a single packet, or if the entire RRSet will not fit in a single packet, in a quick burst of packets sent as close together as possible.  The host MUST set the cache-flush bit on all members of the unique RRSet." | `[x]` | An address RRset too large for one packet is sent in consecutive packets with the cache-flush bit on every member; known-answer and duplicate-answer suppression drop it only when every member is known: [known-answer-suppression.md](known-answer-suppression.md), [duplicate-suppression.md](duplicate-suppression.md) |
| 10.4 | Reconfirm: two or more queries, flush after ten seconds without an answer | `[x]` | [service_monitor](../api/service_monitor.md#expiry-and-reconfirm): started when a published instance's SRV expires by TTL while its PTR stays (`ttl_refresh` and `discover`); the section asks for it when a client finds a record stale, so that trigger is a library choice |
| 10.5 | Passive Observation Of Failures (POOF) | `[ ]` | Not implemented |
| 11 | Multicast TTL 255 | `[x]` | [socket-options.md](../socket-options.md) |
| 11 | Receive-side IP TTL check on responses (hardening, no RFC rule; section 11 has only the send-side SHOULD) | `[x]` | [receive-ttl.md](receive-ttl.md) -- [recv_metadata](../api/recv_metadata.md) |
| 11 | Local-link responses: "A host sending Multicast DNS queries to a link-local destination address (including the 224.0.0.251 and FF02::FB link-local multicast addresses) MUST only accept responses to that query that originate from the local link, and silently discard any other response packets." | `[x]` | Every peer type deems a response sent to a multicast address on-link. A response sent to a unicast address passes only if its source lies in an on-link prefix of the receiving interface or is one of this host's own addresses. Where the destination is unknown (the platform does not report it, or the control data was truncated) the same source test applies to every response: an on-link unicast response is accepted, and a multicast response from outside the local prefixes is dropped. In-process transports are exempt: [inproc-bus.md](../inproc-bus.md). See [recv_metadata](../api/recv_metadata.md) |
| 17 | Message size: "Even when fragmentation is used, a Multicast DNS packet, including IP and UDP headers, MUST NOT exceed 9000 bytes." | `[x]` | A response is built as packets of at most 1452 bytes of DNS payload; a record larger than that goes alone and none exceeds 8952 bytes. A record that cannot fit is left out and reported through `on_error` ("record too large to send"). A unique record set is kept whole or spread over a burst with the cache-flush bit on every member: [legacy-unicast.md](legacy-unicast.md), [service_server](../api/service_server.md#response-size) |
| 18.3 | OPCODE: "Multicast DNS messages received with an OPCODE other than zero MUST be silently ignored." | `[x]` | Every peer type drops such packets, and packets shorter than a DNS header |
| 18.5 | TC in responses: "In multicast response messages, the TC bit MUST be zero on transmission, and MUST be ignored on reception." | `[x]` | A multicast or QU response never sets TC. A legacy unicast reply, which cannot be split, sets it when a record set was left out: [legacy-unicast.md](legacy-unicast.md) |
| 18.11 | RCODE: "Multicast DNS messages received with non-zero Response Codes MUST be silently ignored." | `[x]` | Every peer type drops such packets |

## RFC 6763 -- DNS-Based Service Discovery

| RFC Section | Feature | Status | Documentation |
|-------------|---------|--------|---------------|
| 5 | Resolve SRV and TXT of an instance name; SRV priority and weight | `[x]` | [dns-sd.md](dns-sd.md#resolution-sections-42-and-5): one derivation for the monitor, `aggregate()` and browse; the anchor SRV is chosen by priority and weight, selection among equal weights is left to the caller |
| 6 | TXT record key-value pairs: case-insensitive keys, the first occurrence of a key wins, one TXT record per instance, an overrunning string drops its record | `[x]` | [txt-records.md](txt-records.md) |
| 7.1 | Subtype queries | `[x]` | [dns-sd.md](dns-sd.md#subtype-queries-section-71) |
| 9 | Service type enumeration | `[x]` | [dns-sd.md](dns-sd.md) |
| 12 | Work without additional records: follow-up queries | `[x]` | [dns-sd.md](dns-sd.md#clients-work-without-additional-records-section-12): the monitor (`discover`, `ttl_refresh`) and browse ask for the SRV, TXT and address records a responder left out |
| — | Configurable per-record TTL | `[x]` | [service_options](../api/service_options.md) per-type TTLs (ptr_ttl, srv_ttl, txt_ttl, a_ttl, aaaa_ttl) |

## See Also

- [Continuous Querying and Backoff](query-backoff.md)
- [TC Bit and Multi-Packet Known-Answer](tc-handling.md)
- [Duplicate Answer Suppression](duplicate-suppression.md)
- [Cache-Flush Bit](cache-flush.md)
- [Probing and Conflict Resolution](probing.md)
- [Goodbye Packets](goodbye.md)
- [Known-Answer Suppression](known-answer-suppression.md)
- [Traffic Reduction](traffic-reduction.md)
- [DNS-SD: Enumeration, Subtypes and Resolution](dns-sd.md)
