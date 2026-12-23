# announce_subtypes in service_options

| | |
|---|---|
| **Type** | `bool` |
| **Default** | `true` |
| **One-liner** | Whether to announce sub-type PTR records (e.g., `_printer._sub._http._tcp.local.`) alongside the main PTR record. |

## What

DNS-SD (RFC 6763 §7) supports service subtypes: a service may be discoverable under one or more sub-type names in addition to its primary service type. For example, a printer service could advertise both `_http._tcp.local.` (primary) and `_printer._sub._http._tcp.local.` (sub-type).

With `announce_subtypes = true` (the default), the service server includes PTR records for all configured subtypes during announcement and withdraws them with a goodbye. With `false`, only the primary service type PTR record is announced; subtypes are answered only when directly queried, and a subtype PTR a client cached that way stays cached until its TTL runs out.

Subtypes are configured via the `service_info` structure passed to the service server, not through `service_options` directly.

## Why

Keep `announce_subtypes = true` (the default) when:

- The service uses DNS-SD subtypes and wants them discoverable via unsolicited announcements.
- Clients on the network use subtype-based discovery and may not issue a query before the service's initial announcement window passes.

Set `announce_subtypes = false` when:

- Minimizing announcement packet size is important.

## Danger

- **Many subtypes increase the announcement size.** Each subtype adds one PTR record to every announcement round; the subtype PTRs travel in the same packet as the service records, and a round that outgrows one packet is sent as several packets of at most 1452 bytes each. Keep the total subtype count small.
- Subtype records are always answered in response to direct queries regardless of this flag; `announce_subtypes` controls only unsolicited proactive announcements.
