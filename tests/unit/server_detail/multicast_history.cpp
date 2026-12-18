#include "helpers.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"

#include "mdnspp/detail/qu_history.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_identity.h"
#include "mdnspp/detail/sibling_records.h"
#include "mdnspp/detail/server_multicast.h"
#include "mdnspp/detail/multicast_history.h"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

using mdnspp::testing::mock_executor;
using mdnspp::testing::mock_policy;
using mdnspp::testing::scoped_test_clock;
using mdnspp::testing::test_clock;

namespace {

using namespace std::chrono_literals;
using history_type = multicast_history<test_clock>;

server_record record_of(std::string_view owner, dns_type type, uint8_t rdata, uint32_t ttl)
{
    return server_record{encode_dns_name(owner).value(), type, {std::byte{rdata}}, ttl, false};
}

server_record srv_record(std::string_view owner = "MyApp._http._tcp.local.")
{
    return record_of(owner, dns_type::srv, 1, 120);
}

test_clock::time_point after(std::chrono::nanoseconds elapsed)
{
    return test_clock::time_point{} + elapsed;
}

struct goodbye_rig
{
    goodbye_rig()
        : clock_scope()
        , ex()
        , socket(ex)
        , group{"224.0.0.251", 5353}
        , mdns()
        , stopped(false)
        , alive(std::make_shared<bool>(true))
        , qu(1s)
        , ctx(ex, make_test_info(), service_options{}, {}, socket, group, mdns, stopped, alive, qu,
              std::make_shared<sibling_records>(), 0)
        , multicast(ctx)
    {
        ctx.announced = identity_records(ctx.info, ctx.opts);
        for(const server_record &record : ctx.announced)
            ctx.multicasts.stamp(record, test_clock::now());
    }

    scoped_test_clock clock_scope;
    mock_executor ex;
    mock_policy::socket_type socket;
    endpoint group;
    mdns_options mdns;
    std::atomic<bool> stopped;
    std::shared_ptr<bool> alive;
    qu_history<test_clock> qu;
    server_context<mock_policy> ctx;
    server_multicast<mock_policy> multicast;
};

}

TEST_CASE("an absent record counts as multicast long ago", "[server_multicast_history]")
{
    history_type history;
    CHECK(history.quarter_ttl_elapsed(srv_record(), after(0s)));
}

TEST_CASE("a stamped record is recent until a quarter of its TTL has passed", "[server_multicast_history]")
{
    history_type history;
    history.stamp(srv_record(), after(0s));

    CHECK_FALSE(history.quarter_ttl_elapsed(srv_record(), after(0s)));
    CHECK_FALSE(history.quarter_ttl_elapsed(srv_record(), after(30s)));
    CHECK(history.quarter_ttl_elapsed(srv_record(), after(30s + 1ms)));
}

TEST_CASE("each record is judged by its own TTL", "[server_multicast_history]")
{
    history_type history;
    const server_record short_lived = record_of("a.local.", dns_type::a, 1, 120);
    const server_record long_lived = record_of("a.local.", dns_type::ptr, 1, 4500);
    history.stamp(short_lived, after(0s));
    history.stamp(long_lived, after(0s));

    CHECK(history.quarter_ttl_elapsed(short_lived, after(40s)));
    CHECK_FALSE(history.quarter_ttl_elapsed(long_lived, after(40s)));
}

TEST_CASE("an erased record is absent again", "[server_multicast_history]")
{
    history_type history;
    history.stamp(srv_record(), after(0s));
    history.erase(srv_record());

    CHECK(history.quarter_ttl_elapsed(srv_record(), after(0s)));
    CHECK(history.size() == 0);
}

TEST_CASE("keys ignore the letter case of the owner and distinguish type and rdata", "[server_multicast_history]")
{
    history_type history;
    history.stamp(srv_record(), after(0s));

    CHECK_FALSE(history.quarter_ttl_elapsed(srv_record("MYAPP._HTTP._TCP.LOCAL."), after(1s)));
    CHECK(history.quarter_ttl_elapsed(record_of("MyApp._http._tcp.local.", dns_type::srv, 2, 120), after(1s)));
    CHECK(history.quarter_ttl_elapsed(record_of("MyApp._http._tcp.local.", dns_type::txt, 1, 120), after(1s)));
}

TEST_CASE("stamping a record again restarts its quarter", "[server_multicast_history]")
{
    history_type history;
    history.stamp(srv_record(), after(0s));
    history.stamp(srv_record(), after(100s));

    CHECK_FALSE(history.quarter_ttl_elapsed(srv_record(), after(120s)));
    CHECK(history.size() == 1);
}

TEST_CASE("prune keeps an entry until it is older than the larger of one second and a quarter of its TTL",
          "[server_multicast_history]")
{
    history_type history;
    history.stamp(record_of("a.local.", dns_type::a, 1, 120), after(0s));
    history.stamp(record_of("b.local.", dns_type::a, 1, 2), after(0s));

    history.prune(after(1s));
    CHECK(history.size() == 2);

    history.prune(after(1s + 1ms));
    CHECK(history.size() == 1);

    history.prune(after(30s));
    CHECK(history.size() == 1);

    history.prune(after(30s + 1ms));
    CHECK(history.size() == 0);
}

TEST_CASE("a goodbye erases the entries of the records it withdraws and no others", "[server_multicast_history]")
{
    goodbye_rig rig;
    const server_record kept = record_of("kept.local.", dns_type::ptr, 1, 4500);
    rig.ctx.multicasts.stamp(kept, test_clock::now());
    REQUIRE(rig.ctx.multicasts.size() == rig.ctx.announced.size() + 1);

    rig.multicast.send_goodbye();

    CHECK(rig.ctx.multicasts.size() == 1);
    CHECK_FALSE(rig.ctx.multicasts.quarter_ttl_elapsed(kept, test_clock::now()));
}

TEST_CASE("an identity change erases the entries of the records it withdraws", "[server_multicast_history]")
{
    goodbye_rig rig;
    const std::size_t before = rig.ctx.multicasts.size();
    service_info next = rig.ctx.info;
    next.service_name = "Other._http._tcp.local.";

    withdraw_vanished(rig.ctx, next);

    CHECK(rig.ctx.multicasts.size() < before);
    for(const server_record &record : rig.ctx.announced)
        CHECK_FALSE(rig.ctx.multicasts.quarter_ttl_elapsed(record, test_clock::now()));
}
