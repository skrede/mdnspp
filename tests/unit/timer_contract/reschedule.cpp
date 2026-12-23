#include "timer_contract/rigs.h"

#include "mdnspp/testing/mock_timer.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_template_test_macros.hpp>

#include <chrono>
#include <system_error>

using namespace std::chrono_literals;
using timer_contract::completions;
using timer_contract::long_wait;
using timer_contract::short_wait;
using timer_contract::once_aborted;
using timer_contract::once_succeeded;

namespace {

template <typename Rig, typename EndWait>
void check_rearm_from_completion(Rig &rig, EndWait end_wait)
{
    auto &timer = *rig.timer;
    completions outer;
    completions inner;
    timer.expires_after(long_wait);
    timer.async_wait(
        [&timer, &outer, &inner](std::error_code ec)
        {
            outer.push_back(ec);
            timer.expires_after(short_wait);
            timer.async_wait([&inner](std::error_code inner_ec) { inner.push_back(inner_ec); });
        });
    end_wait(timer);
    CHECK(outer.empty());
    rig.drain();
    CHECK(once_aborted(outer));
    CHECK(inner.empty());
    rig.fire();
    CHECK(once_succeeded(inner));
}

}

TEMPLATE_TEST_CASE("expires_after completes a pending wait once with operation_canceled through the executor",
                   "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    completions seen;
    rig.timer->expires_after(long_wait);
    rig.timer->async_wait([&seen](std::error_code ec) { seen.push_back(ec); });
    rig.timer->expires_after(long_wait);
    CHECK(seen.empty());
    rig.drain();
    CHECK(once_aborted(seen));
    rig.timer->expires_after(long_wait);
    rig.drain();
    CHECK(seen.size() == 1);
}

TEMPLATE_TEST_CASE("a handler that re-arms from the completion of expires_after leaves its own wait pending",
                   "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    check_rearm_from_completion(rig, [](auto &timer) { timer.expires_after(long_wait); });
}

TEMPLATE_TEST_CASE("a handler that re-arms from the completion of cancel leaves its own wait pending",
                   "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    check_rearm_from_completion(rig, [](auto &timer) { timer.cancel(); });
}

TEST_CASE("an expired mock completion runs with success after a re-arm and is not canceled by it",
          "[timer][contract]")
{
    mdnspp::testing::mock_executor ex;
    mdnspp::testing::mock_timer timer{ex};
    completions first;
    completions second;
    CHECK_FALSE(timer.expire());
    timer.async_wait([&first](std::error_code ec) { first.push_back(ec); });
    auto completion = timer.expire();
    REQUIRE(completion);
    CHECK_FALSE(timer.has_pending());
    timer.expires_after(1ms);
    timer.async_wait([&second](std::error_code ec) { second.push_back(ec); });
    CHECK(first.empty());
    completion();
    CHECK(first == completions{std::error_code{}});
    CHECK(second.empty());
    CHECK(timer.has_pending());
}
