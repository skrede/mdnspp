#include "recv_loop/helpers.h"

#include "mdnspp/testing/test_clock.h"

#include <cstdint>

using namespace mdnspp::test_support;

TEST_CASE("recv_loop delivers injected packets")
{
    loop_rig rig;
    auto pkt = make_packet(8);
    rig.sock.enqueue(pkt);
    rig.loop.start();
    REQUIRE(rig.packets.size() == 1);
    REQUIRE(rig.packets[0] == pkt);
}

TEST_CASE("recv_loop silence callback fires on timer fire")
{
    loop_rig rig;
    rig.loop.start();
    rig.timer.fire();
    REQUIRE(rig.silences == 1);
}

TEST_CASE("recv_loop resets silence timer on each packet")
{
    mdnspp::testing::scoped_test_clock clock;
    loop_rig rig;
    rig.loop.start();
    for(int32_t i = 0; i < 2; ++i)
    {
        mdnspp::testing::test_clock::advance(SILENCE_TIMEOUT / 2);
        rig.sock.inject_receive(mdnspp::endpoint{}, make_packet(4));
    }
    rig.timer.fire();
    REQUIRE(rig.silences == 0);
    REQUIRE(rig.timer.last_duration() == SILENCE_TIMEOUT);
    mdnspp::testing::test_clock::advance(SILENCE_TIMEOUT);
    rig.timer.fire();
    REQUIRE(rig.silences == 1);
}
