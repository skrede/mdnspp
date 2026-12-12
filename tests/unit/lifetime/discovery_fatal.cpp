#include "discovery/fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstdint>
#include <variant>
#include <string_view>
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

struct fatal_rig
{
    fatal_rig()
        : ex{}
        , contexts{}
        , sd{ex, options()}
    {
    }

    void enqueue(std::vector<std::byte> packet) { sd.socket().enqueue(std::move(packet)); }

    void fail(std::errc code) { sd.socket().inject_error(std::make_error_code(code)); }

    void check_ended()
    {
        CHECK(contexts.empty());
        CHECK_FALSE(sd.socket().has_pending_receive());
        CHECK_FALSE(sd.timer().has_pending());
        CHECK_FALSE(sd.delay_timer().has_pending());
        CHECK_FALSE(sd.deadline_timer_for_test().has_pending());
        CHECK_FALSE(sd.follow_up_timer_for_test().has_pending());
    }

    mock_executor ex;
    std::vector<std::string> contexts;
    test_discovery sd;

private:
    query_options options()
    {
        return {.on_error = [this](std::error_code, std::string_view where) { contexts.emplace_back(where); },
                .silence_timeout = 500ms};
    }
};

bool targets(const mdns_record_variant &record, std::string_view label)
{
    return std::get<record_ptr>(record).ptr_name.find(label) != dns_name::npos;
}

}

TEST_CASE("a fatal receive error completes a discover with the error and the records in arrival order",
          "[lifetime][discovery][fatal]")
{
    fatal_rig rig;
    counted<mdns_record_variant> found;
    rig.enqueue(make_ptr_response("_http._tcp.local.", "First._http._tcp.local."));
    rig.enqueue(make_ptr_response("_http._tcp.local.", "Second._http._tcp.local."));
    REQUIRE(rig.sd.async_discover("_http._tcp.local.", found.handler()));
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    CHECK(found.calls == 1);
    CHECK(found.last.ec == std::errc::bad_file_descriptor);
    REQUIRE(found.last.results.size() == 2);
    CHECK(targets(found.last.results[0], "First"));
    CHECK(targets(found.last.results[1], "Second"));
    rig.check_ended();
}

TEST_CASE("a fatal receive error completes a browse with the error and the aggregated service",
          "[lifetime][discovery][fatal]")
{
    fatal_rig rig;
    counted<resolved_service> browsed;
    rig.enqueue(make_full_service_response("MyService._http._tcp.local.", "_http._tcp.local.", "myhost.local.", 8080,
                                           192, 168, 1, 1));
    REQUIRE(rig.sd.async_browse("_http._tcp.local.", browsed.handler()));
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    CHECK(browsed.calls == 1);
    CHECK(browsed.last.ec == std::errc::bad_file_descriptor);
    REQUIRE(browsed.last.results.size() == 1);
    CHECK(browsed.last.results[0].instance_name == "MyService._http._tcp.local");
    CHECK(browsed.last.results[0].port == 8080);
    rig.check_ended();
}

TEST_CASE("a fatal receive error completes an enumeration with the error and the types in arrival order",
          "[lifetime][discovery][fatal]")
{
    fatal_rig rig;
    counted<service_type_info> types;
    rig.enqueue(make_ptr_response("_services._dns-sd._udp.local.", "_http._tcp.local."));
    rig.enqueue(make_ptr_response("_services._dns-sd._udp.local.", "_ipp._tcp.local."));
    rig.sd.async_enumerate_types(types.handler());
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    CHECK(types.calls == 1);
    CHECK(types.last.ec == std::errc::bad_file_descriptor);
    REQUIRE(types.last.results.size() == 2);
    CHECK(types.last.results[0].type_name == "_http");
    CHECK(types.last.results[1].type_name == "_ipp");
    rig.check_ended();
}

TEST_CASE("a fatal receive error before any answer completes a discover with the error and no records",
          "[lifetime][discovery][fatal]")
{
    fatal_rig rig;
    counted<mdns_record_variant> found;
    REQUIRE(rig.sd.async_discover("_http._tcp.local.", found.handler()));
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    CHECK(found.calls == 1);
    CHECK(found.last.ec == std::errc::bad_file_descriptor);
    CHECK(found.last.results.empty());
    rig.check_ended();
}

TEST_CASE("stop and a fatal receive error complete a browse once, first one wins", "[lifetime][discovery][fatal]")
{
    fatal_rig rig;
    counted<resolved_service> browsed;
    REQUIRE(rig.sd.async_browse("_http._tcp.local.", browsed.handler()));
    SECTION("stop first")
    {
        rig.sd.stop();
        rig.fail(std::errc::bad_file_descriptor);
        rig.ex.drain_posted();
        CHECK(browsed.last.ec == std::errc::operation_canceled);
    }
    SECTION("fatal error first")
    {
        rig.fail(std::errc::bad_file_descriptor);
        rig.sd.stop();
        rig.ex.drain_posted();
        CHECK(browsed.last.ec == std::errc::bad_file_descriptor);
    }
    CHECK(browsed.calls == 1);
    CHECK(rig.contexts.empty());
}

TEST_CASE("a fatal receive error ends the silence and deadline waits of a discover", "[lifetime][discovery][fatal]")
{
    fatal_rig rig;
    counted<mdns_record_variant> found;
    REQUIRE(rig.sd.async_discover("_http._tcp.local.", found.handler()));
    auto queued_silence = rig.sd.timer().expire();
    REQUIRE(queued_silence);
    rig.fail(std::errc::bad_file_descriptor);
    rig.ex.drain_posted();

    queued_silence();
    rig.sd.deadline_timer_for_test().fire();
    rig.ex.drain_posted();
    CHECK(found.calls == 1);
    CHECK(found.last.ec == std::errc::bad_file_descriptor);
}
