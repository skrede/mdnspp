#include "mdnspp/endpoint.h"

#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/tc_accumulator.h"

#include <fuzzer/FuzzedDataProvider.h>

#include <span>
#include <chrono>
#include <string>
#include <cstddef>
#include <cstdint>
#include <cstdlib>

namespace {

// Deterministic clock: time advances only when the harness advances it, so
// the deadline and cap logic is reproducible from the fuzz input alone.
struct fuzz_clock
{
    using rep = std::chrono::milliseconds::rep;
    using period = std::chrono::milliseconds::period;
    using duration = std::chrono::milliseconds;
    using time_point = std::chrono::time_point<fuzz_clock>;
    static constexpr bool is_steady = true;

    static time_point now() noexcept { return time_point{duration{current_ms}}; }

    static inline rep current_ms{0};
};

using accumulator = mdnspp::detail::tc_accumulator<fuzz_clock>;

std::chrono::milliseconds fuzzed_cap(FuzzedDataProvider &fdp)
{
    if(fdp.ConsumeBool())
        return std::chrono::milliseconds::max();
    return std::chrono::milliseconds{fdp.ConsumeIntegralInRange<int64_t>(0, 4000)};
}

// The endpoint index range exceeds the pending-source cap, so the drop-oldest path is exercised.
void accumulate_packet(FuzzedDataProvider &fdp, accumulator &acc)
{
    auto idx = fdp.ConsumeIntegralInRange<uint16_t>(0, 127);
    mdnspp::endpoint source{"10.0.0." + std::to_string(idx),
                            static_cast<uint16_t>(5353 + idx)};
    auto wait = std::chrono::milliseconds{
        fdp.ConsumeIntegralInRange<int64_t>(0, 1000)};
    auto packet = fdp.ConsumeBytes<uint8_t>(
        fdp.ConsumeIntegralInRange<size_t>(0, 160));
    auto buf = std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(packet.data()), packet.size());
    auto merged = acc.merge(source, buf);
    if(merged == mdnspp::detail::tc_merge::none)
        acc.open(source, buf, wait);
    else if(merged == mdnspp::detail::tc_merge::retained)
        acc.extend(source, wait, fuzzed_cap(fdp));
}

void check_session(const mdnspp::detail::tc_session &session)
{
    auto query = session.query();
    if(query.size() < 12 || mdnspp::detail::read_u16_be(query.data() + 4) != session.question_count())
        std::abort();
    if(session.question_count() > mdnspp::detail::tc_session::max_questions
       || session.known_answers().size() > mdnspp::detail::tc_session::max_known_answers)
        std::abort();
}

void advance_and_expire(FuzzedDataProvider &fdp, accumulator &acc)
{
    fuzz_clock::current_ms += fdp.ConsumeIntegralInRange<int64_t>(0, 2000);
    for(const auto &[source, session] : acc.take_expired(fuzz_clock::now()))
        check_session(session);
}

void inspect(const accumulator &acc)
{
    (void)acc.next_deadline();
    (void)acc.size();
    (void)acc.empty();
}

void finish_packet(FuzzedDataProvider &fdp, accumulator &acc)
{
    auto idx = fdp.ConsumeIntegralInRange<uint16_t>(0, 127);
    mdnspp::endpoint source{"10.0.0." + std::to_string(idx),
                            static_cast<uint16_t>(5353 + idx)};
    auto packet = fdp.ConsumeBytes<uint8_t>(
        fdp.ConsumeIntegralInRange<size_t>(0, 160));
    auto buf = std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(packet.data()), packet.size());
    auto session = acc.finish(source, buf);
    if(session.has_value())
        check_session(*session);
    if(acc.has_pending(source))
        std::abort();
}

void apply_operation(FuzzedDataProvider &fdp, accumulator &acc)
{
    switch(fdp.ConsumeIntegralInRange<uint8_t>(0, 4))
    {
    case 0:
        accumulate_packet(fdp, acc);
        break;
    case 1:
        advance_and_expire(fdp, acc);
        break;
    case 2:
        inspect(acc);
        break;
    case 3:
        acc.clear();
        break;
    case 4:
        finish_packet(fdp, acc);
        break;
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_clock::current_ms = 0;
    accumulator acc;

    FuzzedDataProvider fdp(data, size);

    // Bound the operation count so large inputs stay fast.
    for(uint32_t op = 0; op < 128 && fdp.remaining_bytes() > 0; ++op)
    {
        apply_operation(fdp, acc);
        if(acc.size() > accumulator::max_pending_sources)
            std::abort();
    }

    return 0;
}
