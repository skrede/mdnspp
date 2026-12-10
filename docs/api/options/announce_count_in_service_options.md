# announce_count in service_options

| | |
|---|---|
| **Type** | `uint8_t` |
| **Default** | `2` |
| **Range** | `2` to `8` |
| **One-liner** | Number of unsolicited announcement packets sent after probing completes, between two and eight. |

## What

After the probe phase succeeds (no conflicts detected), the service server sends `announce_count` gratuitous announcement packets to inform listeners of its presence. The first wait between announcements is `announce_interval`, and each later wait is the previous one times `announce_growth_factor`: with the defaults (one second, doubling), four announcements go out at 0 s, 1 s, 3 s and 7 s.

RFC 6762 §8.3: "The Multicast DNS responder MUST send at least two unsolicited responses, one second apart. To provide increased robustness against packet loss, a responder MAY send up to eight unsolicited responses, provided that the interval between unsolicited responses increases by at least a factor of two with every response sent." The default of `2` is the minimum; `8` is the maximum.

## Why

Increase `announce_count` when:

- The network has high packet loss and you want to improve the chance that at least one announcement is received.
- Deploying on lossy wireless links where a single announcement may be dropped.

## Danger

- **Values outside 2 to 8 are rejected.** Both constructors fail with `mdns_error::invalid_argument` (thrown as `std::system_error`, or reported through the `std::error_code` overload).
- **More announcements take much longer.** The total duration depends on `announce_growth_factor`. With the default doubling, announcing lasts `announce_interval` times (2^(`announce_count` - 1) - 1): 1 s for two announcements, 7 s for four and 127 s for eight with the default interval. The server reports ready (`on_ready`) only after the last announcement.
- **High values lengthen the startup traffic.** Each round multicasts the full record set; with many services starting together on a dense network, these rounds add up on the multicast group.
