#include "query_helpers.h"
#include "enumeration_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <algorithm>

namespace {

std::vector<std::byte> only_multicast_response(server_fixture &f)
{
    const auto packets = responses_to(f, mdns_group());
    REQUIRE(packets.size() == 1);
    return packets.front();
}

}

TEST_CASE("an enumeration query is answered only after the response delay", "[server_enumeration_path]")
{
    server_fixture f{make_test_info()};
    live(f);

    f.inject(asker(), build_dns_query(enumeration_name, dns_type::ptr));
    CHECK(f.sent().empty());
    REQUIRE(f.server.delay_timer().has_pending());
    f.server.delay_timer().fire();

    const auto ptrs = answered_ptrs(only_multicast_response(f));
    REQUIRE(ptrs.size() == 1);
    CHECK(ptrs.front().name == dns_name{enumeration_name});
    CHECK(ptrs.front().ptr_name == dns_name{"_http._tcp.local."});
}

TEST_CASE("an enumeration query merges into a pending service type answer", "[server_enumeration_path]")
{
    server_fixture f{make_test_info()};
    live(f);

    f.inject(asker(), build_dns_query("_http._tcp.local.", dns_type::ptr));
    f.inject(asker(), build_dns_query(enumeration_name, dns_type::ptr));
    f.server.delay_timer().fire();

    const auto packet = only_multicast_response(f);
    CHECK(answers_owner(packet, "_http._tcp.local."));
    CHECK(answers_owner(packet, enumeration_name));
}

TEST_CASE("an enumeration query with the option off is not answered", "[server_enumeration_path]")
{
    server_fixture f{make_test_info(), service_options{.respond_to_meta_queries = false}};
    live(f);

    f.inject(asker(), build_dns_query(enumeration_name, dns_type::ptr));

    CHECK_FALSE(f.server.delay_timer().has_pending());
    CHECK(f.sent().empty());
}

TEST_CASE("a QU enumeration query is answered by unicast", "[server_enumeration_path]")
{
    server_fixture f{make_test_info()};
    live(f);

    f.inject(asker(), build_dns_query(enumeration_name, dns_type::ptr, response_mode::unicast));

    CHECK_FALSE(f.server.delay_timer().has_pending());
    const auto replies = responses_to(f, asker());
    REQUIRE(replies.size() == 1);
    CHECK(answers_owner(replies.front(), enumeration_name));
}

TEST_CASE("a subtype query is answered after the delay with the instance records", "[server_enumeration_path]")
{
    server_fixture f{with_subtypes({"_printer"})};
    live(f);

    f.inject(asker(), build_dns_query(printer_name, dns_type::ptr));
    CHECK(f.sent().empty());
    f.server.delay_timer().fire();

    const auto packet = only_multicast_response(f);
    CHECK(answers_owner(packet, printer_name));
    CHECK(additional_count<record_srv>(packet) == 1);
    CHECK(additional_count<record_txt>(packet) == 1);
    CHECK(additional_count<record_a>(packet) == 1);
}

TEST_CASE("every subtype question of one query is answered", "[server_enumeration_path]")
{
    server_fixture f{with_subtypes({"_printer", "_scanner"})};
    live(f);

    f.inject(asker(), make_multi_question_query({{printer_name, dns_type::ptr, false},
                                                  {scanner_name, dns_type::ptr, false}}));
    f.server.delay_timer().fire();

    const auto packet = only_multicast_response(f);
    CHECK(answers_owner(packet, printer_name));
    CHECK(answers_owner(packet, scanner_name));
}

TEST_CASE("a QU subtype query is answered by unicast", "[server_enumeration_path]")
{
    server_fixture f{with_subtypes({"_printer"}), service_options{.announce_subtypes = true}};
    live(f);

    f.inject(asker(), build_dns_query(printer_name, dns_type::ptr, response_mode::unicast));

    const auto replies = responses_to(f, asker());
    REQUIRE(replies.size() == 1);
    CHECK(answers_owner(replies.front(), printer_name));
    CHECK(responses_to(f, mdns_group()).empty());
}

TEST_CASE("a subtype label that does not encode matches nothing and sends nothing", "[server_enumeration_path]")
{
    server_fixture f{with_subtypes({std::string(64, 'a')})};
    live(f);

    f.inject(asker(), build_dns_query(".", dns_type::ptr));
    if(f.server.delay_timer().has_pending())
        f.server.delay_timer().fire();

    CHECK(f.sent().empty());
    CHECK(std::ranges::none_of(f.sent(), [](const sent_packet &sp) { return sp.data.empty(); }));
}
