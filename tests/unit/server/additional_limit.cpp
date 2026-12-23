#include "rate_limit_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>

using namespace mdnspp;

using namespace std::chrono_literals;

namespace {

std::vector<std::byte> ptr_response_after_srv(server_fixture &f)
{
    live(f);
    ask_srv(f);
    REQUIRE(responses_to(f, mdns_group()).size() == 1);

    advance(300ms);
    f.clear_sent();
    ask(f, "_http._tcp.local.", dns_type::ptr);
    fire_delay(f);

    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    return sent.front();
}

}

TEST_CASE("rate_limit_additionals false adds an additional multicast within the last second",
          "[server_rate_limit][options]")
{
    server_fixture f{make_test_info(), service_options{.rate_limit_additionals = false}};
    const auto packet = ptr_response_after_srv(f);

    CHECK(contains_record<record_ptr>(packet));
    CHECK(contains_record<record_txt>(packet));
    CHECK(contains_record<record_srv>(packet));
    CHECK(contains_record<record_a>(packet));
}

TEST_CASE("rate_limit_additionals false still counts an additional toward a later answer's second",
          "[server_rate_limit][options]")
{
    server_fixture f{make_test_info(), service_options{.rate_limit_additionals = false}};
    ptr_response_after_srv(f);

    advance(500ms);
    f.clear_sent();
    ask_srv(f);
    CHECK(responses_to(f, mdns_group()).empty());
    CHECK(f.server.delay_timer().last_duration() == 500ms);

    advance(500ms);
    fire_delay(f);
    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    CHECK(contains_record<record_srv>(sent.front()));
}

TEST_CASE("rate_limit_additionals false keeps answers to once a second", "[server_rate_limit][options]")
{
    server_fixture f{make_test_info(), service_options{.rate_limit_additionals = false}};
    live(f);
    ask_srv(f);
    REQUIRE(responses_to(f, mdns_group()).size() == 1);

    advance(400ms);
    f.clear_sent();
    ask_srv(f);
    CHECK(responses_to(f, mdns_group()).empty());
    CHECK(f.server.delay_timer().last_duration() == 600ms);

    advance(600ms);
    fire_delay(f);
    const auto sent = responses_to(f, mdns_group());
    REQUIRE(sent.size() == 1);
    CHECK(contains_record<record_srv>(sent.front()));
}

TEST_CASE("by default an additional multicast within the last second is left out", "[server_rate_limit][options]")
{
    server_fixture f{make_test_info()};
    const auto packet = ptr_response_after_srv(f);

    CHECK(contains_record<record_ptr>(packet));
    CHECK(contains_record<record_txt>(packet));
    CHECK_FALSE(contains_record<record_srv>(packet));
    CHECK_FALSE(contains_record<record_a>(packet));
}
