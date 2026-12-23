#include "tc_helpers.h"
#include "enumeration_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::detail;

using mdnspp::test_support::tc_question;

namespace {

constexpr std::string_view type_name = "_http._tcp.local.";
constexpr std::string_view instance_name = "MyService._http._tcp.local.";

std::vector<std::byte> answered(server_fixture &f)
{
    if(f.server.delay_timer().has_pending())
        f.server.delay_timer().fire();
    const auto packets = responses_to(f, mdns_group());
    return packets.empty() ? std::vector<std::byte>{} : packets.front();
}

void ask(server_fixture &f, std::initializer_list<std::string_view> questions,
         std::initializer_list<ptr_answer> answers)
{
    f.inject(asker(), ptr_query(questions, answers));
}

}

TEST_CASE("our enumeration PTR as a known answer suppresses the enumeration answer",
          "[server_enumeration_suppression]")
{
    server_fixture f{make_test_info()};
    live(f);

    ask(f, {enumeration_name}, {{enumeration_name, 4500, type_name}});

    CHECK_FALSE(f.server.delay_timer().has_pending());
    CHECK(f.sent().empty());
}

TEST_CASE("an enumeration known answer below half the TTL does not suppress", "[server_enumeration_suppression]")
{
    server_fixture f{make_test_info()};
    live(f);

    ask(f, {enumeration_name}, {{enumeration_name, 2249, type_name}});

    CHECK(answers_owner(answered(f), enumeration_name));
}

TEST_CASE("an enumeration known answer naming another service type does not suppress",
          "[server_enumeration_suppression]")
{
    server_fixture f{make_test_info()};
    live(f);

    ask(f, {enumeration_name}, {{enumeration_name, 4500, "_ipp._tcp.local."}});

    CHECK(answers_owner(answered(f), enumeration_name));
}

TEST_CASE("an enumeration known answer leaves the service type answer in place", "[server_enumeration_suppression]")
{
    server_fixture f{make_test_info()};
    live(f);

    ask(f, {type_name, enumeration_name}, {{enumeration_name, 4500, type_name}});

    const auto packet = answered(f);
    CHECK(answers_owner(packet, type_name));
    CHECK_FALSE(answers_owner(packet, enumeration_name));
}

TEST_CASE("a subtype known answer suppresses that subtype answer only", "[server_enumeration_suppression]")
{
    server_fixture f{with_subtypes({"_printer", "_scanner"})};
    live(f);

    ask(f, {printer_name, scanner_name}, {{printer_name, 4500, instance_name}});

    const auto packet = answered(f);
    CHECK_FALSE(answers_owner(packet, printer_name));
    CHECK(answers_owner(packet, scanner_name));
}

TEST_CASE("a subtype known answer naming another instance does not suppress", "[server_enumeration_suppression]")
{
    server_fixture f{with_subtypes({"_printer"})};
    live(f);

    ask(f, {printer_name}, {{printer_name, 4500, "Other._http._tcp.local."}});

    CHECK(answers_owner(answered(f), printer_name));
}

TEST_CASE("a known answer for a subtype label we do not have does not suppress", "[server_enumeration_suppression]")
{
    server_fixture f{with_subtypes({"_printer"})};
    live(f);

    ask(f, {printer_name}, {{scanner_name, 4500, instance_name}});

    CHECK(answers_owner(answered(f), printer_name));
}

TEST_CASE("an enumeration known answer in a continuation packet suppresses the answer",
          "[server_enumeration_suppression]")
{
    tc_server s;
    s.inject(asks({tc_question{enumeration_name, dns_type::ptr, false}}));
    auto continuation = asks({});
    continuation.known_answers = {known_ptr(enumeration_name, 4500, "_http._tcp.local.")};
    s.inject(continuation);
    s.fire_tc();
    s.fire_delay();

    CHECK(s.sent().empty());
}

TEST_CASE("a subtype known answer in a continuation packet suppresses the answer",
          "[server_enumeration_suppression]")
{
    tc_server s{with_subtypes({"_printer"})};
    s.inject(asks({tc_question{printer_name, dns_type::ptr, false}}));
    auto continuation = asks({});
    continuation.known_answers = {known_ptr(printer_name, 4500, instance_name)};
    s.inject(continuation);
    s.fire_tc();
    s.fire_delay();

    CHECK(s.sent().empty());
}

TEST_CASE("a continuation known answer below half the TTL does not suppress", "[server_enumeration_suppression]")
{
    tc_server s;
    s.inject(asks({tc_question{enumeration_name, dns_type::ptr, false}}));
    auto continuation = asks({});
    continuation.known_answers = {known_ptr(enumeration_name, 2249, "_http._tcp.local.")};
    s.inject(continuation);
    s.fire_tc();
    s.fire_delay();

    REQUIRE_FALSE(s.sent().empty());
    CHECK(answers_owner(s.sent().front().data, enumeration_name));
}

TEST_CASE("an enumeration PTR another responder multicasts is not sent again", "[server_enumeration_suppression]")
{
    server_fixture f{make_test_info()};
    live(f);

    f.inject(asker(), build_dns_query(enumeration_name, dns_type::ptr));
    f.inject(endpoint{"192.168.1.99", 5353}, peer_response({enumeration_name, 4500, type_name}));

    CHECK(answered(f).empty());
}

TEST_CASE("an enumeration PTR with a lower TTL from another responder does not suppress",
          "[server_enumeration_suppression]")
{
    server_fixture f{make_test_info()};
    live(f);

    f.inject(asker(), build_dns_query(enumeration_name, dns_type::ptr));
    f.inject(endpoint{"192.168.1.99", 5353}, peer_response({enumeration_name, 100, type_name}));

    CHECK(answers_owner(answered(f), enumeration_name));
}

TEST_CASE("a subtype PTR another responder multicasts is not sent again", "[server_enumeration_suppression]")
{
    server_fixture f{with_subtypes({"_printer", "_scanner"})};
    live(f);

    ask(f, {printer_name, scanner_name}, {});
    f.inject(endpoint{"192.168.1.99", 5353}, peer_response({printer_name, 4500, instance_name}));

    const auto packet = answered(f);
    CHECK_FALSE(answers_owner(packet, printer_name));
    CHECK(answers_owner(packet, scanner_name));
}
