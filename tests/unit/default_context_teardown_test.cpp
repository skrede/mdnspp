#include "support/construct_or_skip.h"

#include "mdnspp/default/default_timer.h"
#include "mdnspp/default/default_socket.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <cstdint>
#include <utility>
#include <system_error>

using namespace std::chrono_literals;

using mdnspp::default_context;
using mdnspp::default_socket;
using mdnspp::default_timer;
using mdnspp::test_support::construct_or_skip;

namespace {

class reposts_when_destroyed
{
public:
    reposts_when_destroyed(default_context &ctx, std::shared_ptr<int32_t> token, bool &invoked)
        : m_ctx{ctx}
        , m_invoked{invoked}
        , m_token{std::move(token)}
    {
    }

    reposts_when_destroyed(reposts_when_destroyed &&) = default;

    ~reposts_when_destroyed()
    {
        if(m_token)
            m_ctx.post([token = std::move(m_token), &invoked = m_invoked] { invoked = true; });
    }

    void operator()() const { m_invoked = true; }

private:
    default_context &m_ctx;
    bool &m_invoked;
    std::shared_ptr<int32_t> m_token;
};

std::unique_ptr<default_timer> armed_timer(default_context &ctx, bool &invoked)
{
    auto timer = std::make_unique<default_timer>(ctx);
    timer->expires_after(1h);
    timer->async_wait([&invoked](std::error_code) { invoked = true; });
    return timer;
}

}

TEST_CASE("queued work that owns an armed timer is destroyed with its context", "[default_context][teardown]")
{
    bool invoked = false;
    {
        default_context ctx;
        ctx.post([timer = armed_timer(ctx, invoked), &invoked] { invoked = true; });
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("queued work that owns a timer never armed is destroyed with its context", "[default_context][teardown]")
{
    bool invoked = false;
    {
        default_context ctx;
        ctx.post([timer = std::make_unique<default_timer>(ctx), &invoked] { invoked = true; });
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("queued work that owns a socket is destroyed with its context", "[default_context][teardown]")
{
    bool invoked = false;
    {
        default_context ctx;
        std::unique_ptr<default_socket> sock;
        construct_or_skip("default_socket", [&] { sock = std::make_unique<default_socket>(ctx); });
        ctx.post([sock = std::move(sock), &invoked] { invoked = true; });
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("the completion of a destroyed timer may own another timer of its context", "[default_context][teardown]")
{
    bool invoked = false;
    {
        default_context ctx;
        std::unique_ptr<default_timer> first = std::make_unique<default_timer>(ctx);
        first->expires_after(1h);
        first->async_wait([second = armed_timer(ctx, invoked), &invoked](std::error_code) { invoked = true; });
        first.reset();
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("work posted while queued work is destroyed is destroyed uninvoked too", "[default_context][teardown]")
{
    bool invoked = false;
    auto token = std::make_shared<int32_t>(0);
    const std::weak_ptr<int32_t> watch = token;
    {
        default_context ctx;
        ctx.post(reposts_when_destroyed{ctx, std::move(token), invoked});
    }
    REQUIRE_FALSE(invoked);
    REQUIRE(watch.expired());
}
