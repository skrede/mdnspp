#include "fixture.h"

#include "mdnspp/testing/mock_socket.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

using namespace std::chrono_literals;

namespace {

mdnspp::mdns_options split_with_delay(std::chrono::microseconds delay)
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.max_query_payload = 200;
    opts.tc_continuation_delay = delay;
    return opts;
}

std::size_t truncated_queries(const std::vector<mdnspp::testing::sent_packet> &packets)
{
    std::size_t count = 0;
    for(const auto &pkt : packets)
    {
        REQUIRE(pkt.data.size() >= 12);
        const auto flags = std::to_integer<uint8_t>(pkt.data[2]);
        if((flags & 0x80) == 0 && (flags & 0x02) != 0)
            ++count;
    }
    return count;
}

void query_split_ptr(monitor_fixture &f)
{
    f.watch_and_start({"_a._tcp.local"});
    for(int32_t i = 0; i < 10; ++i)
    {
        auto inst = "Service" + std::to_string(i) + "._a._tcp.local";
        f.inject(make_ptr_packet("_a._tcp.local", inst, "hosta.local", "10.0.0.1"));
    }
    f.socket().clear_sent();
    f.mon.query_service_type("_a._tcp.local");
    f.ex.drain_posted();
}

}

TEST_CASE("a sub-millisecond TC continuation delay holds the continuation until the chain timer fires",
          "[monitor][tc]")
{
    monitor_fixture f{mode_options(mdnspp::monitor_mode::observe), split_with_delay(500us)};
    query_split_ptr(f);

    REQUIRE(f.socket().sent_packets().size() == 1);
    CHECK(truncated_queries(f.socket().sent_packets()) == 1);
    CHECK(f.mon.tc_chain_count_for_test() == 1);

    for(int32_t guard = 0; guard < 32 && f.mon.tc_chain_count_for_test() > 0; ++guard)
        f.mon.fire_tc_chains_for_test();
    const auto &sent = f.socket().sent_packets();
    CHECK(sent.size() > 1);
    CHECK(truncated_queries(sent) == sent.size() - 1);
}

TEST_CASE("a zero TC continuation delay sends every packet of the chain at once", "[monitor][tc]")
{
    monitor_fixture f{mode_options(mdnspp::monitor_mode::observe), split_with_delay(0us)};
    query_split_ptr(f);

    const auto &sent = f.socket().sent_packets();
    CHECK(f.mon.tc_chain_count_for_test() == 0);
    CHECK(sent.size() > 1);
    CHECK(truncated_queries(sent) == sent.size() - 1);
}
