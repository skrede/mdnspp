#include "fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <utility>

using namespace mdnspp;

namespace {

service_info external_info()
{
    service_info info = make_test_info();
    info.addresses.push_back(make_ip_address("fe80::1"));
    info.host_ownership = mdnspp::host_ownership::external;
    return info;
}

std::vector<std::vector<std::byte>> service_responses_sent(server_fixture &f)
{
    std::vector<std::vector<std::byte>> responses;
    for(const auto &packet : f.sent())
    {
        if(packet.data.size() >= 12 && flags_of(packet) == 0x8400 && contains_record<record_srv>(packet.data))
            responses.push_back(packet.data);
    }
    return responses;
}

void check_service_records_only(const std::vector<std::byte> &packet, const service_info &info)
{
    CHECK(contains_record<record_ptr>(packet));
    CHECK(contains_record<record_txt>(packet));
    CHECK(contains_record_where<record_srv>(packet, [&](const record_srv &srv) { return srv.srv_name == info.hostname; }));
    CHECK_FALSE(contains_record<record_a>(packet));
    CHECK_FALSE(contains_record<record_aaaa>(packet));
}

}

TEST_CASE("an external host announces PTR, SRV and TXT without address records", "[service_server][ownership]")
{
    service_info info = external_info();
    server_fixture f{info};
    f.go_live();

    const auto announcements = service_responses_sent(f);
    REQUIRE(announcements.size() == 2);
    for(const auto &packet : announcements)
        check_service_records_only(packet, info);
}

TEST_CASE("a service made from the OS hostname announces without address records", "[service_server][ownership]")
{
    auto made = service_info::make("MyService", "_http._tcp", 8080);
    REQUIRE(made.has_value());
    const service_info info = *made;
    server_fixture f{info};
    f.go_live();

    const auto announcements = service_responses_sent(f);
    REQUIRE(announcements.size() == 2);
    for(const auto &packet : announcements)
        check_service_records_only(packet, info);
}

TEST_CASE("an external host's stop goodbye withdraws no address record", "[service_server][ownership][goodbye]")
{
    service_info info = external_info();
    server_fixture f{info};
    f.go_live();
    f.clear_sent();

    f.stop();

    const auto goodbyes = service_responses_sent(f);
    REQUIRE(goodbyes.size() == 1);
    check_service_records_only(goodbyes.front(), info);
}

TEST_CASE("an owned host still announces its address record", "[service_server][ownership]")
{
    service_info info = make_test_info();
    info.addresses.push_back(make_ip_address("fe80::1"));
    server_fixture f{std::move(info)};
    f.go_live();

    const auto announcements = service_responses_sent(f);
    REQUIRE_FALSE(announcements.empty());
    for(const auto &packet : announcements)
    {
        CHECK(contains_record<record_a>(packet));
        CHECK(contains_record<record_aaaa>(packet));
    }
}
