#include "mdnspp/default/default_timer.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <system_error>

using namespace std::chrono_literals;

namespace {

struct abort_tally
{
    abort_tally()
        : calls{0}
        , ec{}
    {
    }

    int32_t calls;
    std::error_code ec;
};

struct stopping_rig
{
    stopping_rig()
        : ctx{}
        , trigger{ctx}
        , victim{ctx}
        , guard{ctx}
        , tally{}
    {
    }

    void arm(bool stop_first)
    {
        victim.expires_after(1h);
        victim.async_wait([this](std::error_code ec)
        {
            ++tally.calls;
            tally.ec = ec;
            ctx.stop();
        });
        trigger.expires_after(-1ms);
        trigger.async_wait([this, stop_first](std::error_code)
        {
            if(stop_first)
                ctx.stop();
            victim.cancel();
            ctx.stop();
        });
    }

    void run_after_restart()
    {
        guard.expires_after(2s);
        guard.async_wait([this](std::error_code) { ctx.stop(); });
        ctx.restart();
        ctx.run();
        guard.cancel();
    }

    mdnspp::default_context ctx;
    mdnspp::default_timer trigger;
    mdnspp::default_timer victim;
    mdnspp::default_timer guard;
    abort_tally tally;
};

void check_abort_delivered_once_after_restart(bool stop_first)
{
    stopping_rig rig;
    rig.arm(stop_first);
    rig.ctx.run();
    CHECK(rig.tally.calls == 0);

    rig.run_after_restart();
    CHECK(rig.tally.calls == 1);
    CHECK(rig.tally.ec == std::errc::operation_canceled);

    rig.ctx.restart();
    rig.ctx.poll_one();
    CHECK(rig.tally.calls == 1);
}

}

TEST_CASE("an abort queued by a handler that then stops the context is delivered once after restart",
          "[default_timer][context]")
{
    check_abort_delivered_once_after_restart(false);
}

TEST_CASE("an abort queued after the context was stopped inside the handler is delivered once after restart",
          "[default_timer][context]")
{
    check_abort_delivered_once_after_restart(true);
}
