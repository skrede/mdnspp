#include "probing_fixture.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators_range.hpp>

#include <ranges>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>
#include <algorithm>

namespace {

const endpoint peer{"192.168.1.99", 5353};

bool is_query(const sent_packet &packet)
{
    return (flags_of(packet) & 0x8000) == 0;
}

std::vector<std::byte> last_announcement(server_fixture &f)
{
    auto it = std::ranges::find_if(f.sent() | std::views::reverse, [](const sent_packet &packet)
    {
        return contains_record<record_srv>(packet.data);
    });
    return it->data;
}

void check_own_announcement_ignored(service_info info)
{
    conflict_log log;
    server_fixture f{std::move(info), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();
    auto announcement = last_announcement(f);
    f.clear_sent();
    f.inject(peer, std::move(announcement));
    CHECK_FALSE(log.called);
    CHECK(std::ranges::none_of(f.sent(), is_query));
}

void enqueue_response_then_probe(server_fixture &f, const service_info &theirs)
{
    f.enqueue(build_dns_response(theirs, dns_type::any, {}));
    f.start(record_into(f.ready));
    advance_to_live(f.server);
}

service_info with_address(const std::string &spelling)
{
    auto info = make_test_info();
    if(spelling.find(':') != std::string::npos)
        info.address_ipv6 = spelling;
    else
        info.address_ipv4 = spelling;
    return info;
}

std::vector<std::vector<service_txt>> unusual_txt()
{
    return {
        {service_txt{"", "x"}},
        {service_txt{"a=b", std::nullopt}},
        {service_txt{"k", std::string(300, 'v')}},
        {service_txt{"", std::nullopt}, service_txt{"path", "/api"}},
    };
}

}

TEST_CASE("a looped-back announcement of a non-canonical own address is not a conflict",
          "[service_server][conflict]")
{
    const auto spelling = GENERATE(as<std::string>{}, "192.168.001.010", "2001:DB8::1", "2001:0db8::1",
                                   "fe80:0:0:0:0:0:0:1", "::ffff:192.0.2.1");
    check_own_announcement_ignored(with_address(spelling));
}

TEST_CASE("a looped-back announcement of unusual TXT entries is not a conflict", "[service_server][conflict]")
{
    const auto entries = GENERATE_COPY(from_range(unusual_txt()));
    auto info = make_test_info();
    info.txt_records = entries;
    check_own_announcement_ignored(std::move(info));
}

TEST_CASE("a response identical to our records while probing is not a conflict", "[service_server][conflict]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    enqueue_response_then_probe(f, make_test_info());

    CHECK_FALSE(log.called);
    check_succeeded(f.ready);
}

TEST_CASE("a response with our name and a different port while probing is a conflict",
          "[service_server][conflict]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    enqueue_response_then_probe(f, test_info_on_port(8081));

    CHECK(log.called);
}
