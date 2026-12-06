# on_conflict in service_options

| | |
|---|---|
| **Type** | `move_only_function<std::optional<std::string>(const conflict_info &)>` |
| **Default** | `{}` (empty — a conflict permanently fails startup) |
| **RFC** | RFC 6762 §8.1, §8.2.1, §9 |
| **One-liner** | Invoked when a name conflict is detected; returns the replacement name for the contested field, or `std::nullopt` to give up. |

## What

`on_conflict` is fired by the service server whenever a naming conflict is detected — during probing (§8.1) or when a simultaneous-probe tiebreak is lost (§8.2.1). A conflict seen while announcing or live (§9) does not call it at once: the server first returns to probing under the same names, and the callback fires only if that probing meets a conflict.

Signature:

```cpp
std::optional<std::string> on_conflict(const conflict_info &info);
```

`conflict_info` carries:

| Field | Description |
|-------|-------------|
| `name` | The name that was contested, as a `std::string_view` valid only during the call. |
| `owner` | `conflict_owner::service_instance` or `conflict_owner::hostname`. |
| `attempt` | Conflicts so far for this start (0-based). |
| `type` | `conflict_type::name_conflict` or `conflict_type::tiebreak_deferred`. |

Fields are appended to `conflict_info` in future versions; read them by name.

`conflict_type` has two values:

- `conflict_type::name_conflict` — another responder asserted different data for the proposed (or live) unique name. Return a replacement name to re-probe under that name, or `std::nullopt` to give up. What the replacement names depends on `owner`: for `conflict_owner::service_instance` a full instance name (for example `MyApp-2._http._tcp.local.`) that replaces `service_info::service_name`; for `conflict_owner::hostname` a full hostname (for example `myhost-2.local.`) that replaces `service_info::hostname`, leaving the instance name unchanged. When both names are contested by one packet the instance is reported first; the next probe detects a remaining hostname conflict.
- `conflict_type::tiebreak_deferred` — the local probe lost the RFC 6762 §8.2.1 tiebreak comparison against a simultaneous prober on the name `owner` identifies. The return value is ignored; the server re-probes the *same* names after `probe_defer_delay`. The callback fires for observability only.

When `on_conflict` is not set (or returns `std::nullopt`) for a `name_conflict`, the server tears down: `on_ready` fires with `mdns_error::probe_conflict`, the teardown runs, and `on_done` fires with `std::error_code{}`. The library ships the RFC 6762 §9 rename as a ready-made callable (see [Stock rename](#stock-rename)).

A live conflict counts toward the same limit, so a host that keeps sending conflicting records slows the re-probing instead of looping.

For a server in a NIC group the answer applies to every interface, and the callback is asked once per contested name; see [nic_group_options](../nic_group_options.md).

Re-probing after a rename is rate-limited per §8.1: after 15 conflicts within 10 seconds, every probe attempt waits at least 5 seconds.

## Stock rename

```cpp
#include <mdnspp/conflict_rename.h>

mdnspp::service_options opts;
opts.on_conflict = mdnspp::rename_on_conflict;
```

`mdnspp::rename_on_conflict` is also reachable through `mdnspp/service_options.h`. It follows the rename step of §9: an instance name gets the suffix ` (2)` (`MyService._http._tcp.local.` becomes `MyService (2)._http._tcp.local.`) and an existing trailing ` (N)` is incremented to ` (N+1)`; a hostname gets `-2` (`myhost.local.` becomes `myhost-2.local.`) and an existing trailing `-N` is incremented. Only the first label changes. It is kept within 63 bytes without splitting a UTF-8 sequence, and the whole result stays within the 255-byte name limit; the callable returns `std::nullopt` when the suffix does not fit. It ignores `conflict_info::attempt` and always returns a name that `dns_name::parse` accepts. With no `on_conflict` installed, a conflict aborts with `mdns_error::probe_conflict` for both owners.

## Why

Set `on_conflict` when:

- The service should rename itself and stay up rather than fail — install `mdnspp::rename_on_conflict`, or write a policy that appends a device serial number or a counter such as `"MyApp (" + std::to_string(info.attempt + 2) + ")._http._tcp.local."`.
- Conflicts should be logged or surfaced to an operator.
- The `conflict_type` matters — the application may ignore tiebreak deferrals but alert on true name conflicts.

## Danger

- **Blocking inside the callback is unsafe.** The callback runs on the executor thread. Long-running operations (network calls, file I/O, mutex acquisition) block all mDNS processing for the duration.
- **Returning `std::nullopt` permanently stops the server.** `on_ready` completes with `mdns_error::probe_conflict` and `on_done` fires after teardown; the instance cannot be restarted (`async_start` is one-shot) — construct a new server to retry.
- **Infinite conflict loops:** if every returned name is also contested, the callback is invoked repeatedly (throttled by the §8.1 rate limiter). Use `info.attempt` to cap retries and return `std::nullopt` after a threshold.
- **The returned name must be a full name for the contested field**: an instance name such as `"MyApp-2._http._tcp.local."` consistent with `service_info::service_type`, or a hostname such as `"myhost-2.local."`.
- **An unusable returned name is refused.** An empty name, the root name `"."` and an unencodable name (a label over 63 bytes, a name over 255 bytes, an empty label) are never probed or announced. The server reports `mdns_error::invalid_name` through `on_error` with the context `"conflict rename"`, startup completes with `mdns_error::probe_conflict`, and the callback is not asked again.
