#include "server/identity_helpers.h"
#include "server/protocol_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

using names = std::vector<std::string>;
constexpr std::size_t mtu_ceiling = 1452;

struct failing_sends
{
    failing_sends() { mock_socket::set_fail_on_send(true); }
    ~failing_sends() { mock_socket::set_fail_on_send(false); }
};

service_options logging_into(names &reported, service_options opts = {})
{
    opts.on_error = [&reported](std::error_code, std::string_view context) { reported.emplace_back(context); };
    return opts;
}

struct fatal_rig
{
    explicit fatal_rig(service_info info = make_test_service(), service_options opts = {})
        : order{}
        , reported{}
        , f{std::move(info), logging_into(reported, std::move(opts))}
    {
    }

    void start()
    {
        f.start([this](std::error_code ec) { order.emplace_back("ready"); record_into(f.ready)(ec); },
                [this](std::error_code ec) { order.emplace_back("done"); record_into(f.done)(ec); });
    }

    void fail()
    {
        f.server.socket().inject_error(std::make_error_code(std::errc::bad_file_descriptor));
        f.ex.drain_posted();
    }

    names order;
    names reported;
    server_fixture f;
};

void check_ready_then_done_failed(const fatal_rig &rig)
{
    CHECK(rig.order == names{"ready", "done"});
    CHECK(rig.f.ready.ec == std::errc::bad_file_descriptor);
    CHECK(rig.f.done.ec == std::errc::bad_file_descriptor);
    CHECK(rig.reported.empty());
}

}

TEST_CASE("a fatal receive error on a live server says goodbye and completes on_done", "[lifetime][server][fatal]")
{
    fatal_rig rig;
    rig.start();
    advance_to_live(rig.f.server);
    rig.f.clear_sent();
    rig.f.inject(endpoint{"192.168.1.50", 5353}, make_ptr_query("_http._tcp.local."));
    REQUIRE(rig.f.server.delay_timer().has_pending());
    rig.fail();

    CHECK(rig.order == names{"ready", "done"});
    CHECK(rig.f.done.ec == std::errc::bad_file_descriptor);
    CHECK(rig.reported.empty());
    CHECK_FALSE(rig.f.server.delay_timer().has_pending());
    CHECK(count_goodbye_packets(rig.f.sent()) == 1);
    CHECK(rig.f.sent().size() == 1);
}

TEST_CASE("a fatal receive error during startup fails on_ready, then on_done", "[lifetime][server][fatal]")
{
    fatal_rig rig;
    rig.start();
    SECTION("while probing")
    {
        rig.f.fire();
        rig.fail();
        CHECK(count_goodbye_packets(rig.f.sent()) == 0);
    }
    SECTION("while announcing")
    {
        rig.f.finish_probing();
        REQUIRE(rig.order.empty());
        rig.fail();
    }
    check_ready_then_done_failed(rig);
}

TEST_CASE("stop and a fatal receive error complete the server once, first one wins", "[lifetime][server][fatal]")
{
    fatal_rig rig;
    rig.start();
    rig.f.fire();
    SECTION("stop first")
    {
        rig.f.server.stop();
        rig.fail();
        CHECK(rig.f.ready.ec == std::errc::operation_canceled);
        CHECK_FALSE(rig.f.done.ec);
    }
    SECTION("fatal error first")
    {
        rig.fail();
        rig.f.stop();
        check_ready_then_done_failed(rig);
    }
    CHECK(rig.order == names{"ready", "done"});
}

TEST_CASE("a fatal receive error after an oversize probe abort completes nothing more", "[lifetime][server][fatal]")
{
    conflict_log log;
    service_options opts = on_conflict_into(log, std::string{"MyService0123456789._http._tcp.local."});
    opts.max_probe_payload = mtu_ceiling;
    fatal_rig rig{make_probe_sized_service(mtu_ceiling - 7), std::move(opts)};
    rig.start();
    rig.f.hear_after_first_probe(make_conflict_response(make_test_info()));
    rig.f.fire();
    REQUIRE(rig.f.ready.ec == mdns_error::probe_too_large);
    rig.fail();
    CHECK(rig.order == names{"ready", "done"});
    CHECK_FALSE(rig.f.done.ec);
    CHECK(rig.reported.empty());
}

TEST_CASE("a fatal receive error stops a server without handlers and invokes nothing", "[lifetime][server][fatal]")
{
    fatal_rig rig;
    rig.f.go_live();
    rig.fail();
    CHECK(count_goodbye_packets(rig.f.sent()) == 1);
    CHECK(rig.reported.empty());
    CHECK(rig.order.empty());
}

TEST_CASE("a goodbye that cannot be sent is reported and leaves the completion code", "[lifetime][server][fatal]")
{
    fatal_rig rig;
    rig.start();
    advance_to_live(rig.f.server);
    failing_sends sends;
    rig.fail();
    CHECK(rig.reported == names{"goodbye send"});
    CHECK(rig.order == names{"ready", "done"});
    CHECK(rig.f.done.ec == std::errc::bad_file_descriptor);
}
