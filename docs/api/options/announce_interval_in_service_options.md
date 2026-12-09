# announce_interval in service_options

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | `1000` (1 second) |
| **One-liner** | Wait after the first announcement packet; each later wait is twice the previous one. At least one second. |

## What

After the probe phase succeeds, the service sends `announce_count` announcement packets. `announce_interval` is the first wait, after the first announcement, and each later wait is twice the previous one. For `announce_count = 2` with the default interval, the two announcements are sent 1 second apart; for `announce_count = 4` the waits are 1 s, 2 s and 4 s. The announcements of `update_service_info()` follow the same doubling schedule.

RFC 6762 §8.3: "The Multicast DNS responder MUST send at least two unsolicited responses, one second apart. To provide increased robustness against packet loss, a responder MAY send up to eight unsolicited responses, provided that the interval between unsolicited responses increases by at least a factor of two with every response sent." The default of 1000 ms is also the minimum the server accepts; the factor is exactly two.

## Why

The default meets RFC 6762 §8.3 and suits most deployments. Increase `announce_interval` when:

- Conserving bandwidth on a congested or low-bandwidth link.
- The application wants to spread announcement traffic over a longer startup window.

A round never multicasts a record that went out less than a second before it, whatever the interval: such a record is held and sent when its second is up (RFC 6762 §6), so a longer interval changes when rounds go out, not how often a record may be multicast.

## Danger

- **Values below one second are rejected.** Both constructors fail with `std::errc::invalid_argument` (thrown as `std::system_error`, or reported through the `std::error_code` overload).
- **A longer interval delays the later announcements.** A querier that missed the first round learns of the service only from a later round or from its own query. Because the waits double, the interval scales the whole schedule: announcing lasts `announce_interval` times (2^(`announce_count` - 1) - 1).
