# announce_growth_factor in service_options

| | |
|---|---|
| **Type** | `double` |
| **Default** | `2.0` |
| **Range** | `1.0` to `4.0`. Other values, NaN and infinity fail construction with `mdns_error::invalid_argument`. |
| **RFC** | RFC 6762 §8.3 |
| **One-liner** | How much each announcement wait grows over the previous one. |

## What

After probing, the service server sends `announce_count` announcements. The first wait, after the first announcement, is `announce_interval`; each later wait is the previous one times `announce_growth_factor`, rounded up to a whole millisecond. With the default of `2.0` the waits double: 1 s, 2 s, 4 s, ... with the default `announce_interval`. With `3.0` they are 1 s, 3 s, 9 s, ...

The announcements that `update_service_info()` sends use the same factor, and so does `inproc_harness::advance_to_live`.

Rounding up keeps every wait at least `announce_growth_factor` times the previous one, so a factor of `2.0` or more keeps the growth the RFC asks for even when the product is not a whole millisecond (`announce_interval = 1001ms` with `2.5` waits 1001 ms, 2503 ms and 6258 ms).

## Why

RFC 6762 §8.3: "The Multicast DNS responder MUST send at least two unsolicited responses, one second apart. To provide increased robustness against packet loss, a responder MAY send up to eight unsolicited responses, provided that the interval between unsolicited responses increases by at least a factor of two with every response sent."

Any factor of `2.0` or more complies. The default doubling is the smallest compliant growth and the right choice for most deployments. A larger factor spreads the later rounds out, so a long announcement series (a high `announce_count`) costs less traffic early on but takes longer to finish.

## Danger

- **Factors from `1.0` to below `2.0` depart from RFC 6762 §8.3**, which requires the interval to grow by at least a factor of two with every announcement. A factor of `1.0` sends the announcements at a constant interval. Use such values only on a private network where every responder and querier is under your control. The one-second multicast limit (RFC 6762 §6) still holds every record of a round for at least a second after it was last multicast.
- **Values outside `1.0` to `4.0`, NaN and infinity are rejected.** Both constructors fail with `mdns_error::invalid_argument` (thrown as `std::system_error`, or reported through the `std::error_code` overload).
- **Large factors make the series long.** With `4.0` and eight announcements the last wait is 4096 times `announce_interval`, and the server reports ready (`on_ready`) only after the last announcement.
