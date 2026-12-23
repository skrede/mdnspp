#include "recv_loop/helpers.h"

#include "mdnspp/testing/test_clock.h"

#include <chrono>
#include <cstdint>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;
using mdnspp::testing::test_clock;

TEST_CASE("recv_loop keeps its silence wait armed when a relevant packet arrives")
{
    testing::scoped_test_clock clock;
    loop_rig rig;
    rig.loop.start();
    const int32_t cancels = rig.timer.cancel_count();
    rig.sock.inject_receive(endpoint{}, make_packet(4));
    rig.sock.inject_receive(endpoint{}, make_packet(4));
    REQUIRE(rig.packets.size() == 2);
    CHECK(rig.timer.cancel_count() == cancels);
    CHECK(rig.ex.m_posted.empty());
    rig.ex.drain_posted();
    rig.timer.fire();
    CHECK(rig.silences == 1);
    CHECK_FALSE(rig.timer.has_pending());
}

TEST_CASE("recv_loop delivers one silence completion a full silence period after the last relevant packet")
{
    testing::scoped_test_clock clock;
    loop_rig rig;
    rig.loop.start();
    test_clock::advance(200ms);
    rig.sock.inject_receive(endpoint{}, make_packet(4));
    test_clock::advance(200ms);
    rig.sock.inject_receive(endpoint{}, make_packet(4));
    test_clock::advance(100ms);
    rig.ex.drain_posted();
    rig.timer.fire();
    CHECK(rig.silences == 0);
    CHECK(rig.timer.last_duration() == 400ms);
    test_clock::advance(400ms);
    rig.ex.drain_posted();
    rig.timer.fire();
    CHECK(rig.silences == 1);
    rig.ex.drain_posted();
    rig.timer.fire();
    CHECK(rig.silences == 1);
    CHECK_FALSE(rig.timer.has_pending());
}

TEST_CASE("recv_loop ignores the deferred abort of a silence wait a receive backoff replaced")
{
    testing::scoped_test_clock clock;
    loop_rig rig;
    rig.loop.start();
    fail_transiently(rig, std::errc::no_buffer_space);
    fail_transiently(rig, std::errc::no_buffer_space);
    expect_backoff(rig, 10ms);
    REQUIRE(rig.ex.m_posted.size() == 1);
    rig.ex.drain_posted();
    CHECK(rig.silences == 0);
    CHECK(rig.timer.last_duration() == 10ms);
    rig.timer.fire();
    expect_armed(rig);
    CHECK(rig.timer.last_duration() == SILENCE_TIMEOUT);
    rig.ex.drain_posted();
    rig.timer.fire();
    CHECK(rig.silences == 1);
}

TEST_CASE("recv_loop leaves a receive backoff alone when a silence completion expired before it")
{
    testing::scoped_test_clock clock;
    loop_rig rig;
    rig.loop.start();
    test_clock::advance(100ms);
    rig.sock.inject_receive(endpoint{}, make_packet(4));
    test_clock::advance(300ms);
    auto expired = rig.timer.expire();
    REQUIRE(expired);
    fail_transiently(rig, std::errc::no_buffer_space);
    fail_transiently(rig, std::errc::no_buffer_space);
    expired();
    CHECK(rig.silences == 0);
    expect_backoff(rig, 10ms);
    REQUIRE(rig.timer.has_pending());
    rig.timer.fire();
    expect_armed(rig);
    CHECK(rig.timer.last_duration() == 200ms);
    rig.timer.fire();
    CHECK(rig.silences == 1);
}

TEST_CASE("recv_loop stopped during its silence wait never reports silence")
{
    loop_rig rig;
    rig.loop.start();
    rig.loop.stop();
    CHECK_FALSE(rig.timer.has_pending());
    CHECK(rig.ex.m_posted.size() == 1);
    rig.ex.drain_posted();
    rig.timer.fire();
    CHECK(rig.silences == 0);
    CHECK(rig.ex.m_posted.empty());
}
