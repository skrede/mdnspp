#include "support/sync_wait.h"
#include "support/construct_or_skip.h"

#include "mdnspp/service_info.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/basic_service_server.h"

#include "mdnspp/default/default_policy.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <thread>
#include <utility>
#include <system_error>

using mdnspp::test_support::construct_or_skip;

namespace {

using querier = mdnspp::basic_querier<mdnspp::default_policy>;
using server = mdnspp::basic_service_server<mdnspp::default_policy>;

mdnspp::service_info join_info()
{
    mdnspp::service_info info;
    info.service_name = "JoinDestroy._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "joindestroy.local.";
    info.port = 8080;
    info.addresses = {mdnspp::make_ip_address("192.168.1.10")};
    return info;
}

}

TEST_CASE("started peers are destroyed on the main thread after the run thread joined", "[lifetime][default_policy]")
{
    mdnspp::default_context ctx;
    std::unique_ptr<querier> q;
    std::unique_ptr<server> srv;
    construct_or_skip("default_policy peers", [&]
    {
        q = std::make_unique<querier>(ctx);
        srv = std::make_unique<server>(ctx, join_info());
    });
    q->async_query("_http._tcp.local.", mdnspp::dns_type::ptr, [](std::error_code, auto &&) {});
    srv->async_start();
    std::thread runner{[&ctx] { ctx.run(); }};
    const bool synced = mdnspp::test_support::round_trip([&ctx](auto marker) { ctx.post(std::move(marker)); },
                                                         std::chrono::seconds{5});
    ctx.stop();
    runner.join();
    q.reset();
    srv.reset();
    REQUIRE(synced);
}
