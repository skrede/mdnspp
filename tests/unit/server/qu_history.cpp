#include "enumeration_helpers.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

using namespace std::chrono_literals;

constexpr std::string_view service_type_name = "_http._tcp.local.";
constexpr std::string_view instance_name = "MyService._http._tcp.local.";
constexpr auto quarter_ttl = 30s;
constexpr auto after_live = 1s;

void advance(std::chrono::milliseconds elapsed)
{
    mdnspp::testing::test_clock::advance(elapsed);
}

void ask_qu(server_fixture &f, std::string_view name, dns_type type)
{
    f.inject(asker(), build_dns_query(name, type, response_mode::unicast));
}

void fire_delay(server_fixture &f)
{
    REQUIRE(f.server.delay_timer().has_pending());
    f.server.delay_timer().fire();
}

}

TEST_CASE("a QU query long after the announcement is answered by multicast", "[server_qu_history]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(2000s);

    ask_qu(f, service_type_name, dns_type::ptr);

    CHECK(responses_to(f, asker()).empty());
    fire_delay(f);
    CHECK(responses_to(f, mdns_group()).size() == 1);
}

TEST_CASE("a QU query shortly after the announcement is answered by unicast", "[server_qu_history]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(10s);

    ask_qu(f, service_type_name, dns_type::ptr);

    CHECK_FALSE(f.server.delay_timer().has_pending());
    CHECK(responses_to(f, asker()).size() == 1);
    CHECK(responses_to(f, mdns_group()).empty());
}

TEST_CASE("a QU ANY query is split by the history of each record", "[server_qu_history]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(40s);
    f.inject(asker(), build_dns_query(instance_name, dns_type::srv));
    advance(40s);
    f.clear_sent();

    ask_qu(f, instance_name, dns_type::any);

    const auto unicast = responses_to(f, asker());
    const auto multicast = responses_to(f, mdns_group());
    REQUIRE(unicast.size() == 1);
    REQUIRE(multicast.size() == 1);
    CHECK(contains_record<record_txt>(unicast.front()));
    CHECK_FALSE(contains_record<record_srv>(unicast.front()));
    CHECK(contains_record<record_srv>(multicast.front()));
    CHECK_FALSE(contains_record<record_txt>(multicast.front()));
}

TEST_CASE("a record multicast exactly a quarter of its TTL ago still counts as recent", "[server_qu_history]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(quarter_ttl - after_live);

    ask_qu(f, instance_name, dns_type::srv);

    CHECK(responses_to(f, asker()).size() == 1);
    CHECK(responses_to(f, mdns_group()).empty());
}

TEST_CASE("a record multicast a millisecond more than a quarter of its TTL ago is multicast again",
          "[server_qu_history]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(quarter_ttl - after_live + 1ms);

    ask_qu(f, instance_name, dns_type::srv);

    CHECK(responses_to(f, asker()).empty());
    CHECK(responses_to(f, mdns_group()).size() == 1);
}

TEST_CASE("an announced enumeration PTR follows the quarter of its fallback TTL", "[server_qu_history]")
{
    server_fixture f{make_test_info()};
    live(f);
    advance(10s);

    ask_qu(f, enumeration_name, dns_type::ptr);
    CHECK(responses_to(f, asker()).size() == 1);
    CHECK(responses_to(f, mdns_group()).empty());

    advance(2000s);
    ask_qu(f, enumeration_name, dns_type::ptr);
    fire_delay(f);
    const auto multicast = responses_to(f, mdns_group());
    REQUIRE(multicast.size() == 1);
    CHECK(answers_owner(multicast.front(), enumeration_name));
}

TEST_CASE("an announced subtype PTR is answered by unicast shortly after", "[server_qu_history]")
{
    server_fixture f{with_subtypes({"_printer"}), service_options{.announce_subtypes = true}};
    live(f);
    advance(10s);

    ask_qu(f, printer_name, dns_type::ptr);

    CHECK(responses_to(f, asker()).size() == 1);
    CHECK(responses_to(f, mdns_group()).empty());
}

TEST_CASE("a subtype PTR never multicast is answered by multicast", "[server_qu_history]")
{
    server_fixture f{with_subtypes({"_printer"}), service_options{.announce_subtypes = false}};
    live(f);
    advance(10s);

    ask_qu(f, printer_name, dns_type::ptr);

    CHECK(responses_to(f, asker()).empty());
    fire_delay(f);
    CHECK(responses_to(f, mdns_group()).size() == 1);
}

TEST_CASE("a unicast answer stamps nothing", "[server_qu_history]")
{
    server_fixture f{make_test_info()};
    live(f);

    advance(1000s);
    ask_qu(f, service_type_name, dns_type::ptr);
    advance(10s);
    ask_qu(f, service_type_name, dns_type::ptr);
    CHECK(responses_to(f, asker()).size() == 2);

    advance(190s);
    ask_qu(f, service_type_name, dns_type::ptr);
    CHECK(responses_to(f, asker()).size() == 2);
    fire_delay(f);
    CHECK(responses_to(f, mdns_group()).size() == 1);
}
