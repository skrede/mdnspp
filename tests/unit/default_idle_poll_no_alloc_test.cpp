#include "support/alloc_counter.h"

#include "mdnspp/default/default_timer.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <system_error>

using namespace std::chrono_literals;

namespace {

constexpr int32_t idle_polls = 50;

uint64_t allocations_over_idle_polls(mdnspp::default_context &ctx)
{
    ctx.poll_one();
    mdnspp::test_support::reset_allocation_count();
    for(int32_t i = 0; i < idle_polls; ++i)
        ctx.poll_one();
    return mdnspp::test_support::allocation_count();
}

}

TEST_CASE("polling with a distant timer pending allocates nothing", "[default_context][alloc]")
{
    mdnspp::default_context ctx;
    mdnspp::default_timer distant{ctx};
    distant.expires_after(1h);
    distant.async_wait([](std::error_code) {});
    REQUIRE(allocations_over_idle_polls(ctx) == 0);
    distant.cancel();
}

TEST_CASE("an expired timer without a wait beside a distant one allocates nothing", "[default_context][alloc]")
{
    mdnspp::default_context ctx;
    mdnspp::default_timer distant{ctx};
    mdnspp::default_timer idle{ctx};
    distant.expires_after(1h);
    distant.async_wait([](std::error_code) {});
    idle.expires_after(-1ms);
    REQUIRE(allocations_over_idle_polls(ctx) == 0);
    distant.cancel();
}

TEST_CASE("a due timer fires in its pass while a distant timer is registered", "[default_context]")
{
    mdnspp::default_context ctx;
    mdnspp::default_timer distant{ctx};
    mdnspp::default_timer due{ctx};
    bool distant_fired = false;
    bool due_fired = false;
    distant.expires_after(1h);
    distant.async_wait([&](std::error_code) { distant_fired = true; });
    due.expires_after(-1ms);
    due.async_wait([&](std::error_code) { due_fired = true; });
    ctx.poll_one();
    REQUIRE(due_fired);
    REQUIRE_FALSE(distant_fired);
    distant.cancel();
}
