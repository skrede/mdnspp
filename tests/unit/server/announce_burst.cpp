#include "fixture.h"
#include "protocol_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>

namespace {

constexpr const char *instance = "MyService._http._tcp.local.";
constexpr const char *host = "myhost.local.";
constexpr const char *service_type = "_http._tcp.local.";
constexpr const char *enumeration = "_services._dns-sd._udp.local.";
constexpr const char *printer = "_printer._sub._http._tcp.local.";
constexpr const char *scanner = "_scanner._sub._http._tcp.local.";

service_options one_round(bool subtypes, bool enumeration_ptr)
{
    service_options opts;
    opts.announce_count = 1;
    opts.announce_subtypes = subtypes;
    opts.respond_to_meta_queries = enumeration_ptr;
    return opts;
}

service_info with_subtypes(std::vector<std::string> labels)
{
    service_info info = make_test_info();
    info.subtypes = std::move(labels);
    return info;
}

void announce_once(server_fixture &f)
{
    f.start();
    f.finish_probing();
}

}

TEST_CASE("an announcement round of a large service is a burst of bounded packets", "[server_announce_burst]")
{
    server_fixture f{make_large_txt_service(1500), one_round(false, false)};
    announce_once(f);
    const auto packets = response_packets(f.sent());

    CHECK(every_packet_bounded(packets));
    REQUIRE(packets.size() >= 2);
    for(const auto &packet : packets)
        CHECK(flags_of(packet) == 0x8400);
    CHECK(count_records<record_ptr>(packets, service_type) == 1);
    CHECK(count_records<record_srv>(packets, instance) == 1);
    CHECK(count_records<record_txt>(packets, instance) == 1);
    CHECK(count_records<record_a>(packets, host) == 1);
    CHECK(count_flushed<record_srv>(packets) == 1);
    CHECK(count_flushed<record_txt>(packets) == 1);
    CHECK(count_flushed<record_a>(packets) == 1);
    CHECK(count_flushed<record_ptr>(packets) == 0);
}

TEST_CASE("a small service announces its subtype and enumeration PTRs in one packet", "[server_announce_burst]")
{
    server_fixture f{with_subtypes({"_printer", "_scanner"}), one_round(true, true)};
    announce_once(f);
    const auto packets = response_packets(f.sent());

    REQUIRE(packets.size() == 1);
    CHECK(count_records<record_ptr>(packets, service_type) == 1);
    CHECK(count_records<record_srv>(packets, instance) == 1);
    CHECK(count_records<record_txt>(packets, instance) == 1);
    CHECK(count_records<record_a>(packets, host) == 1);
    CHECK(count_records<record_ptr>(packets, printer) == 1);
    CHECK(count_records<record_ptr>(packets, scanner) == 1);
    CHECK(count_records<record_ptr>(packets, enumeration) == 1);
    CHECK(ancount_of(packets.front()) == 7);
}

TEST_CASE("a subtype label that does not encode adds no record and no empty datagram", "[server_announce_burst]")
{
    server_fixture f{with_subtypes({"_printer", std::string(70, 'a')}), one_round(true, true)};
    announce_once(f);
    f.stop();

    const auto packets = response_packets(f.sent());
    REQUIRE_FALSE(f.sent().empty());
    for(const auto &sent : f.sent())
        CHECK(sent.data.size() >= 12);
    CHECK(count_records<record_ptr>(packets, printer) == 2);
    CHECK(count_records<record_ptr>(packets, enumeration) == 1);
}
