#include "helpers.h"

#include "mdnspp/endpoint.h"

#include "mdnspp/detail/dns_wire.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/server_record_match.h"

#include "support/service_responses.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators_range.hpp>

#include <span>
#include <string>
#include <vector>
#include <variant>
#include <optional>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

void check_srv_ownership(const service_info &info)
{
    SECTION("identical SRV matches and does not conflict")
    {
        auto srv = make_srv("MyApp._http._tcp.local.", 8080, "myhost.local.");
        CHECK(record_matches_ours(srv, info));
        CHECK_FALSE(record_conflicts_ours(srv, info));
    }

    SECTION("SRV with our name but different rdata conflicts (RFC 6762 section 9)")
    {
        auto srv = make_srv("MyApp._http._tcp.local.", 9999, "otherhost.local.");
        CHECK_FALSE(record_matches_ours(srv, info));
        CHECK(record_conflicts_ours(srv, info));
    }

    SECTION("SRV for a foreign name neither matches nor conflicts")
    {
        auto srv = make_srv("Other._http._tcp.local.", 8080, "myhost.local.");
        CHECK_FALSE(record_matches_ours(srv, info));
        CHECK_FALSE(record_conflicts_ours(srv, info));
    }
}


record_txt announced_txt(const service_info &info)
{
    record_txt parsed;
    auto packet = test_support::build_dns_response(info, dns_type::txt, {});
    walk_dns_frame(std::span<const std::byte>(packet), endpoint{}, [&](mdns_record_variant rv)
    {
        if(auto *txt = std::get_if<record_txt>(&rv))
            parsed = *txt;
    });
    return parsed;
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

TEST_CASE("record_matches_ours and record_conflicts_ours", "[server_known_answer]")
{
    auto info = make_test_info();
    check_srv_ownership(info);

    SECTION("A record at our hostname with different address conflicts")
    {
        CHECK(record_conflicts_ours(make_a("myhost.local.", "10.0.0.99"), info));
    }

    SECTION("PTR records are shared and never conflict")
    {
        CHECK_FALSE(record_conflicts_ours(make_ptr("_http._tcp.local.", "Other._http._tcp.local."), info));
    }
}

TEST_CASE("record_matches_ours compares addresses by their wire bytes", "[server_known_answer]")
{
    auto info = make_test_info();
    info.addresses = {make_ip_address("192.168.1.10"), make_ip_address("2001:DB8::1")};
    record_aaaa same;
    same.name = "myhost.local.";
    same.address_string = "2001:db8::1";
    record_aaaa other = same;
    other.address_string = "2001:db8::2";

    CHECK(record_matches_ours(make_a("myhost.local.", "192.168.1.10"), info));
    CHECK(record_matches_ours(same, info));
    CHECK(record_conflicts_ours(other, info));
    CHECK_FALSE(record_matches_ours(make_a("other.local.", "192.168.1.10"), info));
}

TEST_CASE("record_matches_ours compares TXT entries as our encoded record parses", "[server_known_answer]")
{
    const auto entries = GENERATE_COPY(from_range(unusual_txt()));
    auto info = make_test_info();
    info.txt_records = entries;
    auto announced = announced_txt(info);

    CHECK(record_matches_ours(announced, info));
    CHECK_FALSE(record_conflicts_ours(announced, info));
}
