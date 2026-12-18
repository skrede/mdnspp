#include "tc_accumulate_model.h"

#include "mdnspp/detail/mdns_options_validation.h"

#include <fuzzer/FuzzedDataProvider.h>

#include <span>
#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>

namespace {

using mdnspp::fuzz::drain;
using mdnspp::fuzz::require;
using mdnspp::fuzz::index_of;
using mdnspp::fuzz::check_session;
using mdnspp::fuzz::source_of;
using mdnspp::fuzz::tc_world;
using mdnspp::fuzz::fuzz_clock;
using mdnspp::fuzz::check_deadlines;
using mdnspp::fuzz::check_after_drain;

// The accumulator takes any cap, milliseconds::max() disabling the bound; option validation keeps every wait within
// the limit and within the cap.
std::chrono::milliseconds draw_cap(FuzzedDataProvider &fdp)
{
    switch(fdp.ConsumeIntegralInRange<uint8_t>(0, 2))
    {
    case 0:
        return std::chrono::milliseconds::max();
    case 1:
        return mdnspp::detail::option_duration_limit;
    default:
        return std::chrono::milliseconds{fdp.ConsumeIntegralInRange<int64_t>(0, 4000)};
    }
}

std::chrono::milliseconds draw_wait(FuzzedDataProvider &fdp, std::chrono::milliseconds cap)
{
    auto top = (std::min)(cap, mdnspp::detail::option_duration_limit);
    return std::chrono::milliseconds{fdp.ConsumeIntegralInRange<int64_t>(0, top.count())};
}

// One question for "x.", so the open path is reachable without the fuzzer first finding a valid question.
std::vector<uint8_t> question_packet()
{
    return {0, 0, 2, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 0, 0, 1, 0, 1};
}

std::vector<uint8_t> draw_packet(FuzzedDataProvider &fdp)
{
    if(fdp.ConsumeBool())
        return question_packet();
    return fdp.ConsumeBytes<uint8_t>(fdp.ConsumeIntegralInRange<size_t>(0, 160));
}

std::span<const std::byte> as_bytes(const std::vector<uint8_t> &packet)
{
    return {reinterpret_cast<const std::byte *>(packet.data()), packet.size()};
}

void extend_retained(tc_world &w, const mdnspp::endpoint &source, std::chrono::milliseconds wait)
{
    auto before = w.table.next_deadline();
    w.table.extend(source, wait, w.model.cap());
    w.model.extended(index_of(source), fuzz_clock::now(), wait);
    auto after = w.table.next_deadline();
    require(before.has_value() && after.has_value() && *before <= *after);
}

void accumulate(tc_world &w, uint16_t index, std::chrono::milliseconds wait, const std::vector<uint8_t> &packet)
{
    auto source = source_of(index);
    auto merged = w.table.merge(source, as_bytes(packet));
    require((merged == mdnspp::detail::tc_merge::none) != w.model.pending(index));
    if(merged == mdnspp::detail::tc_merge::retained)
        extend_retained(w, source, wait);
    else if(merged == mdnspp::detail::tc_merge::none && w.table.open(source, as_bytes(packet), wait))
        w.model.opened(index, fuzz_clock::now(), wait);
}

void accumulate_packet(FuzzedDataProvider &fdp, tc_world &w)
{
    auto index = fdp.ConsumeIntegralInRange<uint16_t>(0, 127);
    auto wait = draw_wait(fdp, w.model.cap());
    accumulate(w, index, wait, draw_packet(fdp));
}

// Distinct sources opening within microseconds of each other: the only way to fill the table and reach eviction
// inside the operation bound.
void flood(FuzzedDataProvider &fdp, tc_world &w)
{
    auto start = fdp.ConsumeIntegralInRange<uint16_t>(0, 127);
    auto count = fdp.ConsumeIntegralInRange<uint16_t>(1, 128);
    auto wait = draw_wait(fdp, w.model.cap());
    for(uint16_t i = 0; i < count; ++i)
    {
        accumulate(w, static_cast<uint16_t>((start + i) % 128), wait, question_packet());
        fuzz_clock::current_ns += fdp.ConsumeIntegralInRange<int64_t>(0, 1000);
    }
}

void advance_clock(FuzzedDataProvider &fdp)
{
    const std::chrono::nanoseconds limit = mdnspp::detail::option_duration_limit;
    auto top = fdp.ConsumeBool() ? limit + std::chrono::seconds{1} : std::chrono::nanoseconds{std::chrono::seconds{2}};
    fuzz_clock::current_ns += fdp.ConsumeIntegralInRange<int64_t>(0, top.count());
}

void advance_and_expire(FuzzedDataProvider &fdp, tc_world &w)
{
    advance_clock(fdp);
    drain(w, fuzz_clock::now());
    check_after_drain(w, fuzz_clock::now());
}

void finish_packet(FuzzedDataProvider &fdp, tc_world &w)
{
    auto index = fdp.ConsumeIntegralInRange<uint16_t>(0, 127);
    auto packet = draw_packet(fdp);
    auto session = w.table.finish(source_of(index), as_bytes(packet));
    require(session.has_value() == w.model.pending(index));
    if(session.has_value())
        check_session(*session);
    w.model.removed(index);
}

void apply_operation(FuzzedDataProvider &fdp, tc_world &w)
{
    switch(fdp.ConsumeIntegralInRange<uint8_t>(0, 5))
    {
    case 0:
        accumulate_packet(fdp, w);
        break;
    case 1:
        advance_and_expire(fdp, w);
        break;
    case 2:
        advance_clock(fdp);
        break;
    case 3:
        w.table.clear();
        w.model.cleared();
        break;
    case 4:
        finish_packet(fdp, w);
        break;
    case 5:
        flood(fdp, w);
        break;
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    fuzz_clock::current_ns = fdp.ConsumeIntegralInRange<int64_t>(0, int64_t{1} << 62);
    tc_world w(draw_cap(fdp));

    // Bound the operation count so large inputs stay fast.
    for(uint32_t op = 0; op < 128 && fdp.remaining_bytes() > 0; ++op)
    {
        apply_operation(fdp, w);
        check_deadlines(w);
    }

    drain(w, fuzz_clock::time_point::max());
    require(w.model.empty());
    check_deadlines(w);
    return 0;
}
