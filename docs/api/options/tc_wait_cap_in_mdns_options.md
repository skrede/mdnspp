# tc_wait_cap in mdns_options

| Attribute | Value |
|-----------|-------|
| **Type** | `std::chrono::milliseconds` |
| **Default** | `2000` ms |
| **Validation** | Must be at least `tc_wait_max` and at most one hour (3 600 000 ms); otherwise the constructor reports `mdns_error::invalid_argument` |
| **One-liner** | Upper bound on how long continuation packets can defer the answer to a truncated query |

## What

`tc_wait_cap` bounds the total delay of a truncated-query sequence. The bound is measured from the first packet of the sequence: the answer is never later than `tc_wait_cap` after it.

RFC 6762 §7.2 asks a responder to extend its delay for every further Known-Answer packet that has the TC bit set:

> If the responder receives additional Known-Answer packets with the TC bit set, it SHOULD extend the delay as necessary to ensure a pause of 400-500 ms after the last such packet before it sends its answer. This opens the potential risk that a continuous stream of Known-Answer packets could, theoretically, prevent a responder from answering indefinitely.

The responder follows this. The first packet starts a wait drawn from `[tc_wait_min, tc_wait_max]`. Each later packet with the TC bit set that the sequence keeps moves the answer to a fresh wait from the same range after that packet, never earlier than the current deadline and never past `tc_wait_cap` from the first packet. A packet the sequence no longer keeps (its packet or known-answer limit is reached) does not extend the delay, and the final packet of a sequence, which has the TC bit clear, never extends it.

That final packet ends the wait at once instead: the sequence is answered with the usual response timing (unique records at once, shared records after the 20-120 ms response delay), so a sequence that is completed in time is never held until its cap.

## Why

RFC 6762 §7.2 sets no upper bound and accepts the risk named above:

> In this (rare) situation, sacrificing speed to preserve reliable network operation is the right trade-off.

The cap is a deliberate departure from §7.2. Without it, any host on the link could send a steady stream of continuation packets and hold a sequence open, and its state with it, for as long as it likes. With the cap the worst case is a delay of `tc_wait_cap` for that source only; the sequence is then answered for the questions and known answers it holds.

The default is a fixed 2000 ms, four times the default of `tc_wait_max`. There is no derived default: `tc_wait_cap` does not follow `tc_wait_max`, so raising `tc_wait_max` above 2000 ms requires raising `tc_wait_cap` as well.

Reasons to increase it:

- **Very long known-answer lists on slow links** — a querier whose continuation packets are spaced a few hundred milliseconds apart needs a larger cap to have the whole sequence considered.

Reasons to reduce it:

- **Latency-sensitive applications** — a lower cap shortens the longest time a truncated query can hold back an answer, at the cost of answering with an incomplete known-answer set when the sequence takes longer.

## Danger

`tc_wait_cap` must be greater than or equal to `tc_wait_max`. A smaller value is rejected when the object is constructed, because the cap would cut every extension short of the sampled wait. A value equal to `tc_wait_max` is valid; it leaves little room for extension, because every wait is cut to the time left until the cap.

`tc_wait_cap` must not exceed one hour (3 600 000 ms), the limit shared by every interval, delay and wait in `mdns_options`. A larger value is rejected when the object is constructed. The cap is never added to a clock reading itself, but it bounds `tc_wait_max`, which is.

A sequence that outlasts the cap is answered with the continuation packets it received up to that point. Packets that arrive after the answer find no pending sequence and are ignored, so the responder may re-announce records the querier already has.
