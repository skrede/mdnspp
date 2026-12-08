# announce_interval in service_options

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | `1000` (1 second) |
| **One-liner** | Delay between successive announcement packets after probing completes; at least one second. |

## What

After the probe phase succeeds, the service sends `announce_count` announcement packets separated by `announce_interval`. For `announce_count = 2` with the default interval, the two announcements are sent 1 second apart.

RFC 6762 §8.3: "The Multicast DNS responder MUST send at least two unsolicited responses, one second apart." The default of 1000 ms is also the minimum the server accepts.

## Why

The default meets RFC 6762 §8.3 and suits most deployments. Increase `announce_interval` when:

- Conserving bandwidth on a congested or low-bandwidth link.
- The application wants to spread announcement traffic over a longer startup window.

A round never multicasts a record that went out less than a second before it, whatever the interval: such a record is held and sent when its second is up (RFC 6762 §6), so a longer interval changes when rounds go out, not how often a record may be multicast.

## Danger

- **Values below one second are rejected.** Both constructors fail with `std::errc::invalid_argument` (thrown as `std::system_error`, or reported through the `std::error_code` overload).
- **A longer interval delays the later announcements.** A querier that missed the first round learns of the service only from a later round or from its own query.
