#include "browse.h"

#include "mdnspp/records.h"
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
#include <utility>
#include <system_error>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace browse_support;

std::vector<std::byte> instance_packet(uint32_t srv_ttl = 4500)
{
    return response_packet({ptr_record(http, instance, 4500),
                            srv_record(instance, host, 80, srv_ttl),
                            txt_record(instance, {{"k", "v"}}, 4500)});
}

std::vector<std::byte> repeated_srv_packet(std::size_t copies)
{
    std::vector<mdns_record_variant> records(copies, srv_record(instance, host, 80, 4500));
    return response_packet(records);
}

struct counting_rig
{
    counting_rig()
        : reported{0}
        , rig{query_options{.on_record = [this](const endpoint &, const mdns_record_variant &) { ++reported; }}}
    {
        rig.browse();
    }

    std::size_t reported;
    browse_rig rig;
};

}

TEST_CASE("a re-announced record is collected and reported once", "[resolver_browse_refresh]")
{
    counting_rig fixture;
    for(std::size_t i = 0; i < 101; ++i)
        fixture.rig.inject(instance_packet());

    CHECK(fixture.rig.sd.results().size() == 3);
    CHECK(fixture.reported == 3);
}

TEST_CASE("re-announcements do not use the browse capacity", "[resolver_browse_refresh]")
{
    browse_rig rig;
    rig.browse();
    for(std::size_t i = 0; i < 50; ++i)
        rig.inject(repeated_srv_packet(100));

    rig.inject(response_packet({ptr_record(http, "Other._http._tcp.local", 4500)}));

    CHECK(rig.sd.results().size() == 2);
}

TEST_CASE("a packet of re-announcements does not restart the silence wait", "[resolver_browse_refresh]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(instance_packet());
    auto restarts = rig.sd.timer().cancel_count();

    rig.inject(instance_packet());

    CHECK(rig.sd.timer().cancel_count() == restarts);
}

TEST_CASE("a goodbye of a collected record is collected once and removes it from the result",
          "[resolver_browse_refresh]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(instance_packet());
    rig.inject(response_packet({ptr_record(http, instance, 0)}));
    rig.fire_silence();

    CHECK(rig.sd.results().size() == 4);
    CHECK(rig.services.empty());
}

TEST_CASE("a repeated goodbye is collected once", "[resolver_browse_refresh]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(instance_packet());
    for(std::size_t i = 0; i < 3; ++i)
        rig.inject(response_packet({ptr_record(http, instance, 0)}));

    CHECK(rig.sd.results().size() == 4);
}

TEST_CASE("a browse result keeps the longest TTL of a re-announced SRV", "[resolver_browse_refresh]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(instance_packet(120));
    rig.inject(instance_packet(4500));
    rig.fire_silence();

    REQUIRE(rig.services.size() == 1);
    CHECK(rig.services[0].wire_ttl == 4500);
}

TEST_CASE("stop during a browse completes the handler with the services in scope", "[resolver_browse_refresh]")
{
    browse_rig rig;
    rig.browse();
    rig.inject(instance_packet());
    rig.sd.stop();
    rig.ex.drain_posted();

    CHECK(rig.ec == std::errc::operation_canceled);
    REQUIRE(rig.services.size() == 1);
    CHECK(rig.services[0].instance_name == instance);
}

TEST_CASE("destroying the discovery during a browse completes the handler with the services in scope",
          "[resolver_browse_refresh]")
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mdnspp::testing::mock_executor ex;
    std::error_code ec;
    std::vector<resolved_service> services;
    auto sd = std::make_unique<test_discovery>(ex, query_options{}, socket_options{}, pinned_delay());
    sd->async_browse(http, [&](std::error_code code, std::vector<resolved_service> found)
    {
        ec = code;
        services = std::move(found);
    });
    sd->socket().inject_receive(sd->socket().default_metadata(), instance_packet());
    ex.drain_posted();

    sd.reset();
    CHECK_FALSE(ec);
    ex.drain_posted();

    CHECK(ec == std::errc::operation_canceled);
    REQUIRE(services.size() == 1);
    CHECK(services[0].instance_name == instance);
}
