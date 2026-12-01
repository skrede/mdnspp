#include "follow_up.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

namespace {

using namespace mdnspp::test_support;
using namespace follow_up_support;
using mdnspp::dns_type;
using std::chrono::milliseconds;
using std::chrono::seconds;

}

TEST_CASE("a PTR-only instance is asked its SRV and TXT after the first-query delay", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);

    announce_ptr_only(f);
    f.fire_after(milliseconds{49});
    CHECK(f.socket().sent_packets().empty());
    f.fire_after(milliseconds{1});

    auto queries = sent_queries(f);
    REQUIRE(queries.size() == 1);
    CHECK(queries[0].questions.size() == 2);
    CHECK(asks(queries[0], instance, dns_type::srv));
    CHECK(asks(queries[0], instance, dns_type::txt));
}

TEST_CASE("an SRV target without an address is asked for A and AAAA, never the instance name", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);

    f.inject(response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 4500),
                              txt_record(instance, {{"k", "v"}}, 4500)}));
    f.fire_after(milliseconds{50});

    auto queries = sent_queries(f);
    REQUIRE(queries.size() == 1);
    CHECK(queries[0].questions.size() == 2);
    CHECK(asks(queries[0], host, dns_type::a));
    CHECK(asks(queries[0], host, dns_type::aaaa));
    CHECK_FALSE(asks(queries[0], instance, dns_type::a));
}

TEST_CASE("one key is sent four times, one second, two seconds and four seconds apart", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);

    announce_ptr_only(f);
    auto times = send_times(f, seconds{60});

    REQUIRE(times.size() == 4);
    CHECK(times[1] - times[0] >= seconds{1});
    CHECK(times[2] - times[0] >= seconds{3});
    CHECK(times[3] - times[0] >= seconds{7});
}

TEST_CASE("an SRV answer stops the SRV key while the TXT key goes on", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    announce_ptr_only(f);
    f.fire_after(milliseconds{50});
    f.socket().clear_sent();

    f.inject(response_packet({srv_record(instance, host, 8080, 4500), a_record(host, "192.0.2.5", 4500)}));
    f.fire_after(seconds{1});

    auto queries = sent_queries(f);
    REQUIRE(queries.size() == 1);
    CHECK(asks(queries[0], instance, dns_type::txt));
    CHECK_FALSE(asks(queries[0], instance, dns_type::srv));
}

TEST_CASE("observe mode sends no follow-up", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::observe), fixed_delay_options()};
    start_quiet(f);

    announce_ptr_only(f);

    CHECK(send_times(f, seconds{20}).empty());
}

TEST_CASE("ttl_refresh mode sends follow-ups", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::ttl_refresh), fixed_delay_options()};
    start_quiet(f);

    announce_ptr_only(f);

    CHECK(send_times(f, seconds{20}).size() == 4);
}

TEST_CASE("a repeated PTR after exhaustion sends nothing", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    announce_ptr_only(f);
    REQUIRE(send_times(f, seconds{20}).size() == 4);

    announce_ptr_only(f);

    CHECK(send_times(f, seconds{20}).empty());
}

TEST_CASE("an instance whose SRV expired is asked for its SRV while the PTR reconfirm runs", "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    f.inject(response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 3),
                              txt_record(instance, {{"k", "v"}}, 4500), a_record(host, "192.0.2.5", 4500)}));
    REQUIRE(f.mon.services().size() == 1);

    f.run_scheduler_for(seconds{4});

    CHECK(f.mon.services().empty());
    auto queries = sent_queries(f);
    CHECK(std::ranges::any_of(queries, [](const decoded_query &q) { return asks(q, instance, dns_type::srv); }));
}

TEST_CASE("an address answers the follow-up of an instance whose host had none and repeating it changes nothing",
          "[resolver_follow_up]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), fixed_delay_options()};
    start_quiet(f);
    f.inject(response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 4500),
                              txt_record(instance, {{"k", "v"}}, 4500)}));
    REQUIRE(f.mon.follow_up_pending_for_test() > 0);

    f.inject(response_packet({a_record(host, "192.0.2.5", 4500, false)}));
    REQUIRE(f.mon.follow_up_pending_for_test() == 0);
    f.inject(response_packet({a_record(host, "192.0.2.5", 4500, false)}));

    CHECK(f.mon.follow_up_pending_for_test() == 0);
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.5"});
}
