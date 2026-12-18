#include "discovery/fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <vector>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;
using namespace std::chrono_literals;

namespace {

using test_discovery = basic_service_discovery<mock_policy>;

template <typename Result>
struct counted
{
    counted()
        : calls{0}
        , last{}
    {
    }

    move_only_function<void(std::error_code, std::vector<Result>)> handler()
    {
        return [this](std::error_code ec, std::vector<Result> results)
        {
            ++calls;
            record_into(last)(ec, std::move(results));
        };
    }

    int32_t calls;
    outcome<Result> last;
};

struct completion_rig
{
    completion_rig()
        : ex{}
        , sd{std::make_unique<test_discovery>(ex, query_options{.silence_timeout = 500ms})}
    {
    }

    void destroy_and_drain(const int32_t &pending_calls)
    {
        sd.reset();
        CHECK(pending_calls == 0);
        ex.drain_posted();
    }

    mock_executor ex;
    std::unique_ptr<test_discovery> sd;
};

}

TEST_CASE("destroying a discovery posts its pending discover with the collected records", "[lifetime][discovery]")
{
    completion_rig rig;
    counted<mdns_record_variant> found;
    rig.sd->socket().enqueue(make_ptr_response("_http._tcp.local.", "Svc._http._tcp.local."));
    REQUIRE(rig.sd->async_discover("_http._tcp.local.", found.handler()));

    rig.sd.reset();
    CHECK(found.calls == 0);
    rig.ex.drain_posted();

    CHECK(found.calls == 1);
    CHECK(found.last.ec == std::errc::operation_canceled);
    check_single_ptr(found.last.results, "Svc");
}

TEST_CASE("destroying a discovery posts its pending browse with the aggregated services", "[lifetime][discovery]")
{
    completion_rig rig;
    counted<resolved_service> browsed;
    rig.sd->socket().enqueue(make_full_service_response("MyService._http._tcp.local.", "_http._tcp.local.",
                                                        "myhost.local.", 8080, 192, 168, 1, 1));
    REQUIRE(rig.sd->async_browse("_http._tcp.local.", browsed.handler()));

    rig.sd.reset();
    CHECK(browsed.calls == 0);
    rig.ex.drain_posted();

    CHECK(browsed.calls == 1);
    CHECK(browsed.last.ec == std::errc::operation_canceled);
    REQUIRE(browsed.last.results.size() == 1);
    CHECK(browsed.last.results[0].instance_name == "MyService._http._tcp.local");
    CHECK(browsed.last.results[0].port == 8080);
}

TEST_CASE("destroying a discovery posts its pending enumeration with the collected types", "[lifetime][discovery]")
{
    completion_rig rig;
    counted<service_type_info> types;
    rig.sd->socket().enqueue(make_ptr_response("_services._dns-sd._udp.local.", "_http._tcp.local."));
    rig.sd->async_enumerate_types(types.handler());

    rig.sd.reset();
    CHECK(types.calls == 0);
    rig.ex.drain_posted();

    CHECK(types.calls == 1);
    CHECK(types.last.ec == std::errc::operation_canceled);
    REQUIRE(types.last.results.size() == 1);
    CHECK(types.last.results[0].type_name == "_http");
}

TEST_CASE("a browse rejected while a discover runs still completes after the discovery is destroyed",
          "[lifetime][discovery]")
{
    completion_rig rig;
    counted<mdns_record_variant> found;
    counted<resolved_service> browsed;
    counted<mdns_record_variant> second;
    CHECK(rig.sd->async_discover("_http._tcp.local.", found.handler()));
    CHECK_FALSE(rig.sd->async_browse("_http._tcp.local.", browsed.handler()));
    CHECK_FALSE(rig.sd->async_discover("_ftp._tcp.local.", second.handler()));

    rig.destroy_and_drain(found.calls);

    CHECK(browsed.calls == 1);
    CHECK(browsed.last.ec == std::errc::operation_in_progress);
    CHECK(browsed.last.results.empty());
    CHECK(second.calls == 1);
    CHECK(second.last.ec == std::errc::operation_in_progress);
    CHECK(found.calls == 1);
    CHECK(found.last.ec == std::errc::operation_canceled);
}

TEST_CASE("an enumeration rejected while a browse runs still completes after the discovery is destroyed",
          "[lifetime][discovery]")
{
    completion_rig rig;
    counted<resolved_service> browsed;
    counted<service_type_info> types;
    CHECK(rig.sd->async_browse("_http._tcp.local.", browsed.handler()));
    rig.sd->async_enumerate_types(types.handler());

    rig.destroy_and_drain(browsed.calls);

    CHECK(types.calls == 1);
    CHECK(types.last.ec == std::errc::operation_in_progress);
    CHECK(browsed.calls == 1);
    CHECK(browsed.last.ec == std::errc::operation_canceled);
}

TEST_CASE("a discover after stop and an invalid service type are rejected and complete after destruction",
          "[lifetime][discovery]")
{
    completion_rig rig;
    counted<mdns_record_variant> bad_type;
    counted<mdns_record_variant> bad_subtype;
    counted<resolved_service> after_stop;
    CHECK_FALSE(rig.sd->async_discover("bad..type.", bad_type.handler()));
    rig.sd->async_discover_subtype("_http._tcp.local.", "", bad_subtype.handler());
    rig.sd->stop();
    CHECK_FALSE(rig.sd->async_browse("_http._tcp.local.", after_stop.handler()));

    rig.destroy_and_drain(after_stop.calls);

    CHECK(bad_type.calls == 1);
    CHECK(bad_type.last.ec == std::errc::invalid_argument);
    CHECK(bad_subtype.calls == 1);
    CHECK(bad_subtype.last.ec == std::errc::invalid_argument);
    CHECK(after_stop.calls == 1);
    CHECK(after_stop.last.ec == std::errc::invalid_argument);
}
