#include "querier/helpers.h"

#include "mdnspp/records.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"

#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <vector>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using test_querier = mdnspp::basic_querier<mdnspp::testing::mock_policy>;

struct querier_destroy_rig
{
    querier_destroy_rig()
        : ex{}
        , calls{0}
        , q{std::make_unique<test_querier>(ex, mdnspp::query_options{.silence_timeout = 500ms})}
    {
    }

    void query()
    {
        q->async_query("myhost.local.", mdnspp::dns_type::a,
                       [this](std::error_code, std::vector<mdnspp::mdns_record_variant>)
                       {
                           ++calls;
                           q.reset();
                       });
    }

    void destroy_by_deadline()
    {
        q->deadline_timer_for_test().fire();
        ex.drain_posted();
        REQUIRE(calls == 1);
        REQUIRE_FALSE(q);
    }

    mdnspp::testing::mock_executor ex;
    int32_t calls;
    std::unique_ptr<test_querier> q;
};

}

TEST_CASE("a query destroyed by its deadline completion ignores a silence completion queued in the same pass",
          "[resolver_query_deadline]")
{
    querier_destroy_rig rig;
    rig.query();
    auto queued = rig.q->timer().expire();
    REQUIRE(queued);

    rig.destroy_by_deadline();
    queued();

    CHECK(rig.calls == 1);
}

TEST_CASE("a query destroyed by its deadline completion ignores a receive completion queued in the same pass",
          "[resolver_query_deadline]")
{
    querier_destroy_rig rig;
    rig.query();
    auto &socket = rig.q->socket();
    auto queued = socket.receive_completion(socket.default_metadata(), make_a_response("myhost.local.", 192, 0, 2, 1));
    REQUIRE(queued);

    rig.destroy_by_deadline();
    queued();

    CHECK(rig.calls == 1);
}

TEST_CASE("a query destroyed by its deadline completion ignores a delayed query send queued in the same pass",
          "[resolver_query_deadline]")
{
    querier_destroy_rig rig;
    rig.query();
    auto queued = rig.q->delay_timer().expire();
    REQUIRE(queued);

    rig.destroy_by_deadline();
    queued();

    CHECK(rig.calls == 1);
}
