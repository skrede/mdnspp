# tc_wait_max in mdns_options

| Attribute | Value |
|-----------|-------|
| **Type** | `std::chrono::milliseconds` |
| **Default** | `500` ms |
| **Validation** | Must lie between `tc_wait_min` and `tc_wait_cap`, and so at most one hour (3 600 000 ms); otherwise the constructor reports `mdns_error::invalid_argument` |
| **One-liner** | Maximum wait before a truncated query is answered |

## What

`tc_wait_max` defines the upper bound of the random wait applied after receiving a TC-flagged query (RFC 6762 §6). The actual wait is drawn uniformly from `[tc_wait_min, tc_wait_max]` after the first packet and again after each further packet with the TC bit set that the sequence keeps, up to `tc_wait_cap` after the first packet. This jitter desynchronizes multiple responders that simultaneously receive the same TC query so they do not all respond at the same instant.

See `tc_wait_min` for the full description of the TC accumulation mechanism and `tc_wait_cap` for the bound on the total delay.

## Why

RFC 6762 §6 says responders SHOULD delay their responses by a random amount of time selected with uniform random distribution in the range 400-500 ms; the 400-500 ms wait is a recommendation, not a requirement. It provides both a sufficient collection period for continuation packets and a 100 ms spread to randomize response timing across multiple responders. The 100 ms default spread (`tc_wait_max - tc_wait_min`) is calibrated for typical Ethernet and Wi-Fi latencies.

Reasons to increase it:

- **High-latency links** — if continuation packets may arrive more than 400 ms apart, widening the upper bound (e.g., to 750 ms) ensures they are captured.
- **Dense responder environments** — a wider jitter window reduces the chance of response collisions when many nodes respond to the same TC query.

Reasons to reduce it:

- **Latency-sensitive applications** — reducing `tc_wait_max` (while keeping `tc_wait_min` at or below it) shortens the wait before the responder acts, reducing discovery latency on responsive networks.

## Danger

Increasing `tc_wait_max` lengthens known-answer collection but delays responses visible to queriers on the network. A querier that expects a response within 500 ms may time out before a responder with `tc_wait_max = 2000` ms has even started composing its reply.

`tc_wait_max` must always be greater than or equal to `tc_wait_min`, and `tc_wait_cap` must be greater than or equal to `tc_wait_max`. A reversed range is rejected when the object is constructed. The default of `tc_wait_cap` is 2000 ms: a `tc_wait_max` above 2000 ms needs `tc_wait_cap` raised too.

`tc_wait_max` must not exceed one hour (3 600 000 ms), the limit shared by every interval, delay and wait in `mdns_options`. A larger value is rejected when the object is constructed, because each wait is added to the reading of the policy clock and the limit keeps that sum inside the range of a 64-bit nanosecond clock. A wait anywhere near an hour already leaves a querier without an answer.
