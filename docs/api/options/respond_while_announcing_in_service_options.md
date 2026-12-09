# respond_while_announcing in service_options

| | |
|---|---|
| **Type** | `bool` |
| **Default** | `true` |
| **One-liner** | Whether the server answers queries while it is still announcing, once probing has finished. |

## What

With `respond_while_announcing = true` (the default), the server answers queries as soon as probing has finished, while it sends its announcements, the same way as once it is live: ordinary multicast queries, QU queries, legacy unicast queries, truncated (TC) query sequences, and probes from other hosts for the service's names, which the server defends. `on_query` and `on_tc_continuation` can therefore fire before `on_ready`.

Answers sent while announcing share the per-record one-second multicast limit with the announcements (RFC 6762 §6): a record that an announcement carried less than a second ago is held until its second is up, and an announcement holds a record that an answer carried less than a second before it. No record is multicast twice within a second because an answer and an announcement both carry it.

With `false`, the server is silent to queries until the last announcement is sent and the server is live, as earlier versions of the library behaved. Responses from other hosts are still checked for conflicts while announcing either way.

## Why

RFC 6762 §8.3 does not say whether a responder answers queries while it announces. The library answers, because probing has already verified that the names are unique, and a verified record may be answered. The option keeps the silent window for deployments that depend on it, for example a test setup that counts the packets of the announcement round alone.

Keep the default for most services: a querier that asks during the announcement round gets its answer at once instead of waiting for the next announcement, and a host probing for one of the service's names is defended.

## Danger

- **With `false`, the silent window can be long.** With eight announcements and the default `announce_interval` the server announces for about two minutes (1 + 2 + 4 + ... + 64 s = 127 s), and an `update_service_info()` while announcing starts the round over. Queriers get no answer until the next announcement reaches them.
- **With `false`, a probe for one of the service's names gets no defense while the server announces.** The probing host sees no conflict and may take the name; both hosts then claim it until one of them detects the conflict. This departs from RFC 6762 §8.1, which says a host receiving a probe for a name it is using "SHOULD generate its response to defend that name immediately and send it as quickly as possible"; an announcing server is already using its names.
- With `true`, a busy link sees answers in addition to the announcements during the round. The one-second limit bounds this: no record goes out more than once a second either way.
