#include "support/construct_or_skip.h"

#include "mdnspp/basic_querier.h"

#include "mdnspp/default/default_policy.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <utility>
#include <system_error>

using namespace std::chrono_literals;

using mdnspp::default_context;
using mdnspp::default_timer;
using mdnspp::test_support::construct_or_skip;

namespace {

using querier = mdnspp::basic_querier<mdnspp::default_policy>;

std::unique_ptr<querier> querying(default_context &ctx, mdnspp::querier_completion_handler on_done)
{
    std::unique_ptr<querier> q;
    construct_or_skip("querier", [&] { q = std::make_unique<querier>(ctx); });
    q->async_query("_http._tcp.local.", mdnspp::dns_type::ptr, std::move(on_done));
    return q;
}

}

TEST_CASE("queued work that owns a running querier is destroyed with its context", "[default_context][teardown]")
{
    bool invoked = false;
    {
        default_context ctx;
        auto q = querying(ctx, [&invoked](std::error_code, auto &&) { invoked = true; });
        ctx.post([q = std::move(q), &invoked] { invoked = true; });
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("the completion of a destroyed querier may own a timer of its context", "[default_context][teardown]")
{
    bool invoked = false;
    {
        default_context ctx;
        auto timer = std::make_unique<default_timer>(ctx);
        timer->expires_after(1h);
        auto q = querying(ctx, [timer = std::move(timer), &invoked](std::error_code, auto &&) { invoked = true; });
        q.reset();
    }
    REQUIRE_FALSE(invoked);
}
