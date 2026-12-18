#include "server/tc_helpers.h"

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_query.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

using test_server = basic_service_server<mock_policy>;
using late_completion = detail::move_only_function<void()>;

struct late_rig
{
    explicit late_rig(service_options opts = {}, mdns_options mdns = {})
        : clock_scope{}
        , ex{}
        , server{
              std::make_unique<test_server>(ex, make_test_info(), std::move(opts), socket_options{}, std::move(mdns))}
    {
    }

    void go_live()
    {
        server->async_start();
        advance_to_live(*server);
    }

    void complete_after_destruction(late_completion late)
    {
        REQUIRE(static_cast<bool>(late));
        server.reset();
        ex.drain_posted();
        late();
        CHECK(server == nullptr);
    }

    scoped_test_clock clock_scope;
    mock_executor ex;
    std::unique_ptr<test_server> server;
};

std::vector<std::byte> winning_probe()
{
    service_info other = make_test_info();
    other.priority = 255;
    return detail::build_probe_query(other);
}

}

TEST_CASE("a first probe completion queued before the server was destroyed does nothing", "[timer][contract][server]")
{
    late_rig rig;
    rig.server->async_start();
    rig.complete_after_destruction(rig.server->timer().expire());
}

TEST_CASE("a wait after a probe queued before the server was destroyed does nothing", "[timer][contract][server]")
{
    late_rig rig;
    rig.server->async_start();
    rig.server->timer().fire();
    rig.complete_after_destruction(rig.server->timer().expire());
}

TEST_CASE("a deferral completion queued before the server was destroyed does nothing", "[timer][contract][server]")
{
    late_rig rig;
    rig.server->async_start();
    rig.server->timer().fire();
    rig.server->socket().inject_receive(endpoint{"192.168.1.99", 5353}, winning_probe());
    rig.complete_after_destruction(rig.server->timer().expire());
}

TEST_CASE("an announcement completion queued before the server was destroyed does nothing", "[timer][contract][server]")
{
    late_rig rig;
    rig.server->async_start();
    for(uint32_t i = 0; i < 4; ++i)
        rig.server->timer().fire();
    rig.complete_after_destruction(rig.server->timer().expire());
}

TEST_CASE("a delayed answer completion queued before the server was destroyed does nothing",
          "[timer][contract][server]")
{
    late_rig rig;
    rig.go_live();
    rig.server->socket().inject_receive(tc_sender(), make_ptr_query("_http._tcp.local."));
    rig.complete_after_destruction(rig.server->delay_timer().expire());
}

TEST_CASE("a truncated query completion queued before the server was destroyed does nothing",
          "[timer][contract][server]")
{
    late_rig rig{{}, fixed_tc_wait()};
    rig.go_live();
    rig.server->socket().inject_receive(
        tc_sender(), test_support::build_tc_packet(asks({{"_http._tcp.local.", dns_type::ptr, false}})));
    rig.complete_after_destruction(rig.server->tc_timer().expire());
}
