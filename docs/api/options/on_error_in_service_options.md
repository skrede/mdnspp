# on_error in service_options

| | |
|---|---|
| **Type** | `move_only_function<void(std::error_code ec, std::string_view context)>` |
| **Default** | `{}` (empty — errors are silently ignored) |
| **One-liner** | Invoked on fire-and-forget send failures and other errors without a completion handler. |

## What

`on_error` receives errors from operations that have no completion handler of their own: probe, announcement, response, and goodbye sends, and the interface lookups that resolve `auto_address`. An invalid address is not among them: address text is converted by `make_ip_address`, which reports the failure to its caller before a `service_info` holds the address.

Signature:

```cpp
void on_error(
    std::error_code  ec,       // the failure
    std::string_view context   // the failure site, e.g. "probe send",
                               // "announcement send", "response send",
                               // "goodbye send"
);
```

A fatal receive error is not reported here: it stops the server and completes `on_ready` (while probing or announcing) and then `on_done` with that error (see [async_start](../service_server.md#async_start)).

The same `error_handler` shape appears on the consumer side as `monitor_options::on_error`, `query_options::on_error`, and `observer_options::on_error`.

## Why

Set `on_error` in any deployment where a silently mute server is unacceptable. A server whose sends consistently fail (interface down, firewall, no route to the group) continues running — probing and timers proceed — but announces nothing; `on_error` is the only place this surfaces.

## Danger

- **Without a handler these errors are invisible.** There is no logging fallback; the send result is discarded.
- **The callback runs on the executor thread.** Do not block inside it.
- **Transient send failures are normal** during interface reconfiguration (DHCP renewal, Wi-Fi roam); treat isolated errors as advisory and patterns of repetition as actionable.
