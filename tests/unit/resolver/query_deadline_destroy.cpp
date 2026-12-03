#include "browse.h"

#include "mdnspp/query_options.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/resolved_service.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <system_error>

namespace {

using namespace mdnspp::test_support;
using namespace browse_support;

struct destroy_rig
{
    destroy_rig()
        : clock_scope{}
        , ex{}
        , calls{0}
        , sd{std::make_unique<test_discovery>(ex, mdnspp::query_options{}, mdnspp::socket_options{}, pinned_delay())}
    {
    }

    void browse()
    {
        sd->async_browse(http, [this](std::error_code, std::vector<mdnspp::resolved_service>)
        {
            ++calls;
            sd.reset();
        });
    }

    void destroy_by_deadline()
    {
        sd->deadline_timer_for_test().fire();
        ex.drain_posted();
        REQUIRE(calls == 1);
        REQUIRE_FALSE(sd);
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mdnspp::testing::mock_executor ex;
    int32_t calls;
    std::unique_ptr<test_discovery> sd;
};

std::vector<std::byte> relevant_packet()
{
    return response_packet({ptr_record(http, instance, 4500)});
}

}

TEST_CASE("a browse destroyed by its deadline completion ignores a silence completion queued in the same pass",
          "[resolver_query_deadline]")
{
    destroy_rig rig;
    rig.browse();
    auto queued = rig.sd->timer().expire();
    REQUIRE(queued);

    rig.destroy_by_deadline();
    queued();

    CHECK(rig.calls == 1);
}

TEST_CASE("a browse destroyed by its deadline completion ignores a receive completion queued in the same pass",
          "[resolver_query_deadline]")
{
    destroy_rig rig;
    rig.browse();
    auto &socket = rig.sd->socket();
    auto queued = socket.receive_completion(socket.default_metadata(), relevant_packet());
    REQUIRE(queued);

    rig.destroy_by_deadline();
    queued();

    CHECK(rig.calls == 1);
}

TEST_CASE("a browse destroyed by its deadline completion ignores a delayed query send queued in the same pass",
          "[resolver_query_deadline]")
{
    destroy_rig rig;
    rig.browse();
    auto queued = rig.sd->delay_timer().expire();
    REQUIRE(queued);

    rig.destroy_by_deadline();
    queued();

    CHECK(rig.calls == 1);
}

TEST_CASE("a browse destroyed by its deadline completion ignores a deferred re-arm queued after transient errors",
          "[resolver_query_deadline]")
{
    destroy_rig rig;
    rig.browse();
    rig.sd->socket().inject_error(std::make_error_code(std::errc::connection_reset));
    rig.sd->socket().inject_error(std::make_error_code(std::errc::connection_reset));
    REQUIRE_FALSE(rig.sd->socket().has_pending_receive());
    auto queued = rig.sd->timer().expire();
    REQUIRE(queued);

    rig.destroy_by_deadline();
    queued();

    CHECK(rig.calls == 1);
}

TEST_CASE("receive_completion is empty without a pending receive", "[resolver_query_deadline]")
{
    destroy_rig rig;
    auto &socket = rig.sd->socket();

    CHECK_FALSE(socket.receive_completion(socket.default_metadata(), relevant_packet()));
}
