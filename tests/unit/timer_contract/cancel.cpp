#include "timer_contract/rigs.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_template_test_macros.hpp>

#include <system_error>

using timer_contract::completions;
using timer_contract::long_wait;
using timer_contract::short_wait;
using timer_contract::once_aborted;
using timer_contract::once_succeeded;

TEMPLATE_TEST_CASE("cancel completes a pending wait once with operation_canceled through the executor",
                   "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    completions seen;
    rig.timer->expires_after(long_wait);
    rig.timer->async_wait([&seen](std::error_code ec) { seen.push_back(ec); });
    rig.timer->cancel();
    CHECK(seen.empty());
    rig.drain();
    CHECK(once_aborted(seen));
}

TEMPLATE_TEST_CASE("a second cancel completes nothing", "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    completions seen;
    rig.timer->expires_after(long_wait);
    rig.timer->async_wait([&seen](std::error_code ec) { seen.push_back(ec); });
    rig.timer->cancel();
    rig.timer->cancel();
    rig.drain();
    rig.timer->cancel();
    rig.drain();
    CHECK(once_aborted(seen));
}

TEMPLATE_TEST_CASE("cancel after the wait completed completes nothing", "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    completions seen;
    rig.timer->expires_after(short_wait);
    rig.timer->async_wait([&seen](std::error_code ec) { seen.push_back(ec); });
    rig.fire();
    rig.timer->cancel();
    rig.drain();
    CHECK(once_succeeded(seen));
}

TEMPLATE_TEST_CASE("cancel without a pending wait completes nothing and a later wait stays cancelable",
                   "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    completions seen;
    rig.timer->cancel();
    rig.timer->expires_after(long_wait);
    rig.timer->cancel();
    rig.drain();
    rig.timer->async_wait([&seen](std::error_code ec) { seen.push_back(ec); });
    CHECK(seen.empty());
    rig.timer->cancel();
    rig.drain();
    CHECK(once_aborted(seen));
}
