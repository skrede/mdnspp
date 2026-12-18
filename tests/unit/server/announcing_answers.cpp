#include "tc_helpers.h"
#include "round_driver.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <utility>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

using namespace std::chrono_literals;

namespace {

service_options four_announcements(bool respond = true)
{
    service_options opts;
    opts.announce_count = 4;
    opts.respond_while_announcing = respond;
    return opts;
}

void to_second_announcement(server_fixture &f, round_driver &d)
{
    f.start_recording();
    f.finish_probing();
    d.run_for(1000ms);
}

void ask_ptr(server_fixture &f, round_driver &d)
{
    f.inject(asker(), make_ptr_query("_http._tcp.local."));
    d.settle();
}

bool sent_now(const round_driver &d, dns_type type)
{
    return count_of(d.sent_now(), type) > 0;
}

}

TEST_CASE("a query 1.5 s after an announcement is answered after the response delay",
          "[service_server][announcing][query]")
{
    server_fixture f{make_test_info(), four_announcements(), fixed_tc_wait()};
    round_driver d{f};
    to_second_announcement(f, d);
    test_clock::advance(1500ms);

    ask_ptr(f, d);
    CHECK(d.sent_now().empty());
    d.run_for(20ms);
    CHECK(sent_now(d, dns_type::ptr));
}

TEST_CASE("a query 100 ms after an announcement is answered a second after that announcement",
          "[service_server][announcing][query]")
{
    server_fixture f{make_test_info(), four_announcements(), fixed_tc_wait()};
    round_driver d{f};
    to_second_announcement(f, d);
    test_clock::advance(100ms);

    ask_ptr(f, d);
    d.run_for(900ms);
    CHECK(sent_now(d, dns_type::ptr));
    d.run_for(30s);

    CHECK_FALSE(d.repeats_within_a_second());
    CHECK(f.ready.calls == 1);
}

TEST_CASE("QU and legacy unicast queries while announcing are answered", "[service_server][announcing][query]")
{
    server_fixture f{make_test_info(), four_announcements(), fixed_tc_wait()};
    round_driver d{f};
    to_second_announcement(f, d);
    const endpoint legacy{"192.168.1.51", 40000};

    f.inject(asker(), build_dns_query("_http._tcp.local.", dns_type::ptr, response_mode::unicast));
    f.inject(legacy, make_ptr_query("_http._tcp.local."));

    CHECK(responses_to(f, asker()).size() == 1);
    CHECK(responses_to(f, legacy).size() == 1);
}

TEST_CASE("a truncated query while announcing is answered when its wait ends", "[service_server][announcing][tc]")
{
    tc_calls calls;
    service_options opts = recording_tc_callbacks(calls);
    opts.announce_count = 4;
    server_fixture f{make_test_info(), std::move(opts), fixed_tc_wait()};
    round_driver d{f};
    to_second_announcement(f, d);
    test_clock::advance(100ms);
    f.inject(tc_sender(), build_tc_packet(asks({{"_http._tcp.local.", dns_type::ptr, false}})));
    REQUIRE(f.server.tc_timer().has_pending());

    test_clock::advance(400ms);
    f.server.tc_timer().fire();
    d.settle();
    CHECK(calls.queries.size() == 1);
    d.run_for(500ms);
    CHECK(sent_now(d, dns_type::ptr));
}

TEST_CASE("a probe for the service's names while announcing is defended", "[service_server][announcing][probe]")
{
    server_fixture f{make_test_info(), four_announcements(), fixed_tc_wait()};
    round_driver d{f};
    to_second_announcement(f, d);
    test_clock::advance(500ms);

    f.inject(asker(), build_probe_query(make_test_info(), 120, response_mode::multicast));
    d.settle();

    CHECK(sent_now(d, dns_type::srv));
}

TEST_CASE("respond_while_announcing false answers a query only once live", "[service_server][announcing][query]")
{
    server_fixture f{make_test_info(), four_announcements(false), fixed_tc_wait()};
    round_driver d{f};
    to_second_announcement(f, d);
    test_clock::advance(1500ms);

    ask_ptr(f, d);
    CHECK_FALSE(f.server.delay_timer().has_pending());
    d.run_for(30s);
    check_succeeded(f.ready);
    ask_ptr(f, d);
    d.run_for(20ms);
    CHECK(sent_now(d, dns_type::ptr));
}
