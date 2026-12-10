# announce_interval in service_options

| | |
|---|---|
| **Type** | `std::chrono::milliseconds` |
| **Default** | `1000` (1 second) |
| **Range** | One second to one hour. Other values fail construction with `mdns_error::invalid_argument`. |
| **RFC** | RFC 6762 §8.3 |
| **One-liner** | Wait after the first announcement packet; each later wait grows by `announce_growth_factor`. |

## What

After the probe phase succeeds, the service sends `announce_count` announcement packets. `announce_interval` is the first wait, after the first announcement, and each later wait is the previous one times `announce_growth_factor` (doubling by default). For `announce_count = 2` with the default interval, the two announcements are sent 1 second apart; for `announce_count = 4` the default waits are 1 s, 2 s and 4 s. The announcements of `update_service_info()` follow the same schedule.

RFC 6762 §8.3: "The Multicast DNS responder MUST send at least two unsolicited responses, one second apart. To provide increased robustness against packet loss, a responder MAY send up to eight unsolicited responses, provided that the interval between unsolicited responses increases by at least a factor of two with every response sent."

## Why

The default of one second is the RFC's spacing of the first two announcements and suits most deployments.

A round never multicasts a record that went out less than a second before it, whatever the interval: such a record is held and sent when its second is up (RFC 6762 §6). That is why values below one second are rejected: the server would not follow them, as the next round would go out a second after the previous one anyway.

The one-hour upper bound, the limit every interval, delay and wait of the library shares, keeps the longest schedule in range: with `announce_growth_factor = 4.0` and eight announcements the last wait is 4096 times `announce_interval`, which at one hour is still far inside the range of the timer's clock.

## Danger

- **Any value other than one second departs from RFC 6762 §8.3**, which sends the first two announcements "one second apart". Use a longer interval only on a private network where every responder and querier is under your control.
- **Values below one second or above one hour are rejected.** Both constructors fail with `mdns_error::invalid_argument` (thrown as `std::system_error`, or reported through the `std::error_code` overload).
- **A longer interval delays the later announcements.** A querier that missed the first round learns of the service only from a later round or from its own query. The interval scales the whole schedule: with the default doubling, announcing lasts `announce_interval` times (2^(`announce_count` - 1) - 1).
