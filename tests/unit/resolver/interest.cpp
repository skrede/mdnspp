#include "interest.h"

#include "mdnspp/mdns_error.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <system_error>

namespace {

using namespace mdnspp::test_support;
using namespace interest_support;
using mdnspp::dns_type;
using mdnspp::loss_reason;
using mdnspp::monitor_mode;
using std::chrono::milliseconds;
using std::chrono::seconds;

}

TEST_CASE("query_service_instance resolves an instance that no PTR names", "[resolver_interest]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    start_and_query(f);

    f.inject(complete_answer());

    CHECK(log.found == 1);
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].instance_name.str() == "Svc._http._tcp.local.");
    CHECK(f.mon.interest_count_for_test() == 1);
}

TEST_CASE("a cached complete instance is found when query_service_instance is called", "[resolver_interest]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    f.start();
    f.inject(complete_answer());
    CHECK(log.found == 0);

    f.mon.query_service_instance(instance);
    f.ex.drain_posted();

    CHECK(log.found == 1);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("the type is the labels after the first, an escaped dot included", "[resolver_interest]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    const char *name = "Svc\\.Name._http._tcp.local";
    start_and_query(f, name);

    f.inject(complete_answer(name));
    REQUIRE(log.found == 1);

    f.mon.unwatch(http);
    f.ex.drain_posted();

    REQUIRE(log.lost.reasons.size() == 1);
    CHECK(log.lost.reasons[0] == loss_reason::unwatched);
    CHECK(f.mon.services().empty());
}

TEST_CASE("an invalid name never seeds interest", "[resolver_interest]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), no_refresh_options()};
    f.start();
    std::error_code ec;

    f.mon.query_service_instance("Svc", ec);
    f.ex.drain_posted();

    CHECK(ec == mdnspp::mdns_error::invalid_name);
    CHECK(f.mon.interest_count_for_test() == 0);
}

TEST_CASE("in discover an unresolved interest instance is asked for its SRV and TXT", "[resolver_interest]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::discover, log), fixed_delay_options()};
    start_and_query(f);
    f.socket().clear_sent();

    f.fire_after(milliseconds{50});

    REQUIRE(f.socket().sent_packets().size() == 1);
    auto query = decode_query(f.socket().sent_packets()[0].data);
    CHECK(asks(query, instance, dns_type::srv));
    CHECK(asks(query, instance, dns_type::txt));
}

TEST_CASE("in observe query_service_instance sends its query and nothing more", "[resolver_interest]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::observe, log), fixed_delay_options()};
    start_and_query(f);

    REQUIRE(f.socket().sent_packets().size() == 1);
    f.run_scheduler_for(seconds{60});

    CHECK(f.socket().sent_packets().size() == 1);
}
