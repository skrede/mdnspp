#include "interest.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

namespace {

using namespace mdnspp::test_support;
using namespace interest_support;
using mdnspp::loss_reason;
using mdnspp::monitor_mode;
using std::chrono::seconds;

void resolve(monitor_fixture &f, uint32_t srv_ttl = 4500)
{
    start_and_query(f);
    f.inject(complete_answer(instance, srv_ttl));
}

}

TEST_CASE("an SRV goodbye ends an interest instance with goodbye after the grace", "[resolver_interest_loss]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    resolve(f);
    REQUIRE(log.found == 1);

    f.inject(response_packet({srv_record(instance, host, 8080, 0)}));
    CHECK(log.lost.names.empty());
    f.tick_expired_after(seconds{2});

    check_single_loss(log.lost, "Svc._http._tcp.local.", loss_reason::goodbye);
    CHECK(f.mon.services().empty());
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("in observe an expiring SRV ends an interest instance with timeout at once", "[resolver_interest_loss]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    resolve(f, 2);
    REQUIRE(log.found == 1);

    f.tick_expired_after(seconds{3});

    check_single_loss(log.lost, "Svc._http._tcp.local.", loss_reason::timeout);
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("a PTR naming an interest instance takes over from the SRV", "[resolver_interest_loss]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    resolve(f);
    REQUIRE(log.found == 1);

    f.inject(response_packet({ptr_record(http, instance, 4500)}));
    CHECK(log.found == 1);
    CHECK(log.lost.names.empty());

    f.inject(response_packet({ptr_record(http, instance, 0)}));
    f.tick_expired_after(seconds{2});

    check_single_loss(log.lost, "Svc._http._tcp.local.", loss_reason::goodbye);
    CHECK(f.mon.services().empty());
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("unwatch of a type that was never watched ends its interest instances", "[resolver_interest_loss]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    resolve(f);
    REQUIRE(log.found == 1);
    REQUIRE(f.mon.interest_count_for_test() == 1);

    f.mon.unwatch(http);
    f.ex.drain_posted();

    check_single_loss(log.lost, "Svc._http._tcp.local.", loss_reason::unwatched);
    CHECK(f.mon.services().empty());
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("an unresolved interest instance is dropped by unwatch of its type", "[resolver_interest_loss]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    start_and_query(f);
    REQUIRE(f.mon.interest_count_for_test() == 1);

    f.mon.unwatch(http);
    f.ex.drain_posted();

    CHECK(log.lost.names.empty());
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("an instance no longer of interest fires nothing for a later SRV", "[resolver_interest_loss]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    resolve(f);
    f.mon.unwatch(http);
    f.ex.drain_posted();
    REQUIRE(log.found == 1);

    f.inject(complete_answer());

    CHECK(log.found == 1);
    CHECK(f.mon.services().empty());
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("an instance already named by a PTR is not lost with its SRV", "[resolver_interest_loss]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    f.watch_and_start({http});
    f.inject(response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 4500),
                              txt_record(instance, {{"k", "v"}}, 4500), a_record(host, "192.0.2.5", 4500)}));
    REQUIRE(log.found == 1);

    f.mon.query_service_instance(instance);
    f.ex.drain_posted();
    f.inject(response_packet({srv_record(instance, host, 8080, 0)}));
    f.tick_expired_after(seconds{2});

    CHECK(log.lost.names.empty());
    CHECK(f.mon.services().empty());
    CHECK(f.mon.interest_count_for_test() == 1);
}
