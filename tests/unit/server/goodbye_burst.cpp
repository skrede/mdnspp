#include "identity_helpers.h"
#include "protocol_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

constexpr const char *instance = "MyService._http._tcp.local.";
constexpr const char *host = "myhost.local.";
constexpr const char *service_type = "_http._tcp.local.";
constexpr const char *enumeration = "_services._dns-sd._udp.local.";

service_options without_enumeration()
{
    service_options opts;
    opts.respond_to_meta_queries = false;
    return opts;
}

service_info renamed_large_service()
{
    service_info info = make_large_txt_service(1500);
    info.service_name = "Renamed._http._tcp.local.";
    return info;
}

bool all_withdrawals(const std::vector<sent_packet> &sent)
{
    return !sent.empty() && std::ranges::all_of(sent, is_withdrawal);
}

void check_identity_withdrawn_once(const std::vector<std::vector<std::byte>> &packets)
{
    CHECK(count_records<record_ptr>(packets, service_type) == 1);
    CHECK(count_records<record_srv>(packets, instance) == 1);
    CHECK(count_records<record_txt>(packets, instance) == 1);
    CHECK(count_flushed<record_srv>(packets) == 0);
    CHECK(count_flushed<record_txt>(packets) == 0);
}

}

TEST_CASE("the stop goodbye of a large service is a burst of bounded packets", "[server_goodbye_burst]")
{
    server_fixture f{make_large_txt_service(1500), without_enumeration()};
    f.go_live();
    f.clear_sent();

    f.stop();
    const auto packets = response_packets(f.sent());

    CHECK(every_packet_bounded(packets));
    REQUIRE(packets.size() >= 2);
    CHECK(all_withdrawals(f.sent()));
    check_identity_withdrawn_once(packets);
    CHECK(count_records<record_a>(packets, host) == 1);
}

TEST_CASE("an identity goodbye of a large service is a burst withdrawing the old records once",
          "[server_goodbye_burst]")
{
    server_fixture f{make_large_txt_service(1500), without_enumeration()};
    f.go_live();
    f.clear_sent();

    f.update(renamed_large_service());
    const auto packets = response_packets(f.sent());

    CHECK(every_packet_bounded(packets));
    REQUIRE(packets.size() >= 2);
    CHECK(all_withdrawals(f.sent()));
    check_identity_withdrawn_once(packets);
    CHECK(count_records<record_a>(packets, host) == 0);
}

TEST_CASE("the stop goodbye of a small service is one packet that leaves the enumeration PTR alone",
          "[server_goodbye_burst]")
{
    service_options opts;
    opts.announce_subtypes = true;
    opts.respond_to_meta_queries = true;
    service_info info = make_test_info();
    info.subtypes = {"_printer"};
    server_fixture f{std::move(info), std::move(opts)};
    f.go_live();
    f.clear_sent();

    f.stop();
    const auto packets = response_packets(f.sent());

    REQUIRE(packets.size() == 1);
    CHECK(all_withdrawals(f.sent()));
    CHECK(ancount_of(packets.front()) == 5);
    CHECK(count_records<record_ptr>(packets, enumeration) == 0);
}

TEST_CASE("a peer's identical TXT suppresses ours when it travels in a later packet of the burst",
          "[server_goodbye_burst]")
{
    const service_info info = make_large_txt_service(1500);
    server_fixture f{info, without_enumeration()};
    f.go_live();
    f.clear_sent();
    const endpoint peer{"192.168.1.50", 5353};

    f.inject(peer, build_dns_query(service_type, dns_type::ptr));
    REQUIRE(f.server.delay_timer().has_pending());
    f.inject(endpoint{"192.168.1.99", 5353}, build_dns_response(info, dns_type::txt, service_options{}));
    f.server.delay_timer().fire();
    const auto packets = response_packets(f.sent());

    CHECK(count_records<record_srv>(packets, instance) == 1);
    CHECK(count_records<record_txt>(packets, instance) == 0);
}
