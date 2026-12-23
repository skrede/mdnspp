#include "mdnspp/basic_querier.h"

#include "mdnspp/inproc/inproc_bus.h"
#include "mdnspp/inproc/inproc_timer.h"
#include "mdnspp/inproc/inproc_policy.h"
#include "mdnspp/inproc/inproc_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <cstdint>
#include <utility>
#include <system_error>

using namespace std::chrono_literals;

using mdnspp::inproc_policy;
using mdnspp::inproc::inproc_bus;
using mdnspp::inproc::inproc_timer;
using mdnspp::inproc::inproc_executor;

namespace {

using querier = mdnspp::basic_querier<inproc_policy>;

class reposts_when_destroyed
{
public:
    reposts_when_destroyed(inproc_executor<> &ex, std::shared_ptr<int32_t> token, bool &invoked)
        : m_ex{ex}
        , m_invoked{invoked}
        , m_token{std::move(token)}
    {
    }

    reposts_when_destroyed(reposts_when_destroyed &&) = default;

    ~reposts_when_destroyed()
    {
        if(m_token)
            m_ex.post([token = std::move(m_token), &invoked = m_invoked] { invoked = true; });
    }

    void operator()() const { m_invoked = true; }

private:
    inproc_executor<> &m_ex;
    bool &m_invoked;
    std::shared_ptr<int32_t> m_token;
};

std::unique_ptr<inproc_timer<>> armed_timer(inproc_executor<> &ex, bool &invoked)
{
    auto timer = std::make_unique<inproc_timer<>>(ex);
    timer->expires_after(1h);
    timer->async_wait([&invoked](std::error_code) { invoked = true; });
    return timer;
}

std::unique_ptr<querier> querying(inproc_executor<> &ex, mdnspp::querier_completion_handler on_done)
{
    auto q = std::make_unique<querier>(ex);
    q->async_query("_http._tcp.local.", mdnspp::dns_type::ptr, std::move(on_done));
    return q;
}

}

TEST_CASE("queued work that owns an armed timer is destroyed with its executor", "[inproc_executor][teardown]")
{
    bool invoked = false;
    inproc_bus<> bus;
    {
        inproc_executor<> ex{bus};
        ex.post([timer = armed_timer(ex, invoked), &invoked] { invoked = true; });
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("queued work that owns a running querier is destroyed with its executor", "[inproc_executor][teardown]")
{
    bool invoked = false;
    inproc_bus<> bus;
    {
        inproc_executor<> ex{bus};
        auto q = querying(ex, [&invoked](std::error_code, auto &&) { invoked = true; });
        ex.post([q = std::move(q), &invoked] { invoked = true; });
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("the completion of a destroyed querier may own a timer of its executor", "[inproc_executor][teardown]")
{
    bool invoked = false;
    inproc_bus<> bus;
    {
        inproc_executor<> ex{bus};
        auto q =
            querying(ex, [timer = armed_timer(ex, invoked), &invoked](std::error_code, auto &&) { invoked = true; });
        q.reset();
    }
    REQUIRE_FALSE(invoked);
}

TEST_CASE("queued work already moved out of the ingress is destroyed with its executor", "[inproc_executor][teardown]")
{
    bool invoked = false;
    bool first_ran = false;
    inproc_bus<> bus;
    {
        inproc_executor<> ex{bus};
        ex.post([&first_ran] { first_ran = true; });
        ex.post([timer = armed_timer(ex, invoked), &invoked] { invoked = true; });
        REQUIRE(ex.step());
    }
    REQUIRE(first_ran);
    REQUIRE_FALSE(invoked);
}

TEST_CASE("work posted while queued work is destroyed is destroyed uninvoked too", "[inproc_executor][teardown]")
{
    bool invoked = false;
    auto token = std::make_shared<int32_t>(0);
    const std::weak_ptr<int32_t> watch = token;
    inproc_bus<> bus;
    {
        inproc_executor<> ex{bus};
        ex.post(reposts_when_destroyed{ex, std::move(token), invoked});
    }
    REQUIRE_FALSE(invoked);
    REQUIRE(watch.expired());
}
