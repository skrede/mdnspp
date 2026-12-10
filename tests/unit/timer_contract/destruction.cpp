#include "timer_contract/rigs.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_template_test_macros.hpp>

#include <memory>
#include <cstdint>
#include <system_error>

using timer_contract::completions;
using timer_contract::long_wait;
using timer_contract::once_aborted;

namespace {

template <typename Rig, typename EndWait>
void check_destroy_from_completion(Rig &rig, EndWait end_wait)
{
    completions seen;
    rig.timer->expires_after(long_wait);
    rig.timer->async_wait(
        [&rig, &seen](std::error_code ec)
        {
            seen.push_back(ec);
            rig.timer.reset();
        });
    end_wait(*rig.timer);
    CHECK(seen.empty());
    rig.drain();
    CHECK(once_aborted(seen));
    CHECK(rig.timer == nullptr);
}

template <typename Rig, typename EndWait>
void check_released_uninvoked(EndWait end_wait)
{
    auto rig = std::make_unique<Rig>();
    bool ran = false;
    auto token = std::make_shared<int32_t>(0);
    const std::weak_ptr<int32_t> watch = token;
    rig->timer->expires_after(long_wait);
    rig->timer->async_wait([&ran, token = std::move(token)](std::error_code) { ran = true; });
    end_wait(rig->timer);
    CHECK_FALSE(watch.expired());
    rig.reset();
    CHECK_FALSE(ran);
    CHECK(watch.expired());
}

}

TEMPLATE_TEST_CASE("a handler may destroy its timer from the completion of expires_after", "[timer][contract]",
                   TIMER_CONTRACT_RIGS)
{
    TestType rig;
    check_destroy_from_completion(rig, [](auto &timer) { timer.expires_after(long_wait); });
}

TEMPLATE_TEST_CASE("a handler may destroy its timer from the completion of cancel", "[timer][contract]",
                   TIMER_CONTRACT_RIGS)
{
    TestType rig;
    check_destroy_from_completion(rig, [](auto &timer) { timer.cancel(); });
}

TEMPLATE_TEST_CASE("destroying a timer completes its pending wait once with operation_canceled through the executor",
                   "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    TestType rig;
    completions seen;
    rig.timer->expires_after(long_wait);
    rig.timer->async_wait([&seen](std::error_code ec) { seen.push_back(ec); });
    rig.timer.reset();
    CHECK(seen.empty());
    rig.drain();
    CHECK(once_aborted(seen));
}

TEMPLATE_TEST_CASE("an aborted completion still queued when its executor is destroyed is released uninvoked",
                   "[timer][contract]", TIMER_CONTRACT_RIGS)
{
    SECTION("ended by expires_after")
    {
        check_released_uninvoked<TestType>([](auto &timer) { timer->expires_after(long_wait); });
    }
    SECTION("ended by cancel")
    {
        check_released_uninvoked<TestType>([](auto &timer) { timer->cancel(); });
    }
    SECTION("ended by destroying the timer")
    {
        check_released_uninvoked<TestType>([](auto &timer) { timer.reset(); });
    }
}
