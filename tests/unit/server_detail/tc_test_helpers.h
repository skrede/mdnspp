#ifndef HPP_GUARD_MDNSPP_SERVER_DETAIL_TC_TEST_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_DETAIL_TC_TEST_HELPERS_H

#include "support/tc_packets.h"

#include "mdnspp/detail/tc_accumulator.h"

#include "mdnspp/testing/test_clock.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <string_view>

using clock_type = mdnspp::testing::test_clock;
using accumulator_type = mdnspp::detail::tc_accumulator<clock_type>;

struct clock_guard
{
    clock_guard() { clock_type::reset(); }
    ~clock_guard() { clock_type::reset(); }
};

inline mdnspp::endpoint src_n(uint16_t n)
{
    return mdnspp::endpoint{.address = "10.0.0." + std::to_string(n), .port = 5353};
}

inline std::vector<std::byte> question_packet(std::string_view name = "a.local.")
{
    mdnspp::test_support::tc_packet_spec spec{};
    spec.questions = {{name, mdnspp::dns_type::ptr, false}};
    return mdnspp::test_support::build_tc_packet(spec);
}

inline std::vector<mdnspp::endpoint> pending_sources(accumulator_type acc)
{
    std::vector<mdnspp::endpoint> sources;
    for(const auto &[source, session] : acc.take_expired(clock_type::time_point::max()))
        sources.push_back(source);
    return sources;
}

inline bool is_pending(const accumulator_type &acc, const mdnspp::endpoint &source)
{
    auto sources = pending_sources(acc);
    return std::ranges::find(sources, source) != sources.end();
}

#endif
