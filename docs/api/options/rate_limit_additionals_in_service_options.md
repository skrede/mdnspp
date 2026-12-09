# rate_limit_additionals in service_options

| | |
|---|---|
| **Type** | `bool` |
| **Default** | `true` |
| **One-liner** | Whether additional records count toward the one-second multicast limit. |

## What

With `rate_limit_additionals = true` (the default), an additional record that the server multicast within the last second on the interface is left out of a multicast response. The answers of the response are unaffected; a querier that needs the record asks for it and gets it as an answer once its second is up.

With `false`, additional records are added to a multicast response whatever the one-second limit. They still count as multicast: the server records the time it sent them, so a later answer that carries the same record waits until a second has passed since the additional, and the QU routing of RFC 6762 section 5.4 sees them as multicast too.

Answers keep the one-second limit with either value, and unicast responses (QU and legacy unicast) are never limited.

## Why

RFC 6762 section 6 limits how often a responder may multicast a record:

> To protect the network against excessive packet flooding due to software bugs or malicious attack, a Multicast DNS responder MUST NOT (except in the one special case of answering probe queries) multicast a record on a given interface until at least one second has elapsed since the last time that record was multicast on that particular interface.

The section does not single out additional records. The library reads an additional record carried in a multicast response as a multicast record, which is the stricter reading, and keeps it as the default. Under that reading `true` complies with section 6.

With `false` the responder still holds every answer to the limit but no longer holds the additional records to it. A querier then receives the SRV, TXT and address records with a PTR answer even when another querier asked for them less than a second ago, which saves it a follow-up query.

## Danger

- **`false` departs from RFC 6762 section 6 under the reading that an additional record is a multicast record.** Several answers within a second can each carry the same additional record, so that record can be multicast more than once a second, and a stream of queries can make the server repeat it in every response. Use `false` only on a private network where the extra traffic is known to be acceptable.
- With `true`, a querier that relies on the additional records of a response may need a follow-up query when another querier caused the same records to be multicast less than a second before. RFC 6763 section 12 requires a client to cope with that.
