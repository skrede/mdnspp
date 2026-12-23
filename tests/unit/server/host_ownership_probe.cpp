#include "fixture.h"

#include "mdnspp/detail/server_question_section.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

const endpoint peer{"192.168.1.50", 5353};

service_info external_info(bool with_addresses = true)
{
    service_info info = make_test_info();
    if(with_addresses)
        info.addresses.push_back(make_ip_address("fe80::1"));
    else
        info.addresses.clear();
    info.host_ownership = mdnspp::host_ownership::external;
    return info;
}

std::vector<std::byte> first_probe(server_fixture &f)
{
    f.start();
    f.fire();
    REQUIRE_FALSE(f.sent().empty());
    return f.sent()[0].data;
}

std::vector<std::string> question_names(const std::vector<std::byte> &packet)
{
    std::vector<std::string> names;
    std::size_t offset = 12;
    const std::span<const std::byte> data{packet};
    for(uint16_t i = 0; i < read_u16_be(packet, 4); ++i)
    {
        const auto question = read_question(data, offset);
        REQUIRE(question.has_value());
        names.push_back(read_dns_name(data, question->name_start).value());
    }
    return names;
}

std::size_t responses_after_query(server_fixture &f, const std::string &name, dns_type qtype)
{
    f.go_live();
    f.clear_sent();
    f.inject(peer, build_dns_query(name, qtype));
    f.server.delay_timer().fire();
    return f.sent().size();
}

}

TEST_CASE("an external host probes only its instance name", "[service_server][ownership][probing]")
{
    server_fixture f{external_info()};
    const auto probe = first_probe(f);

    CHECK(read_u16_be(probe, 4) == 1);
    CHECK(question_names(probe) == std::vector<std::string>{"MyService._http._tcp.local."});
    CHECK(read_u16_be(probe, 8) == 2);
    CHECK(contains_record<record_srv>(probe));
    CHECK(contains_record<record_txt>(probe));
    CHECK_FALSE(contains_record<record_a>(probe));
    CHECK_FALSE(contains_record<record_aaaa>(probe));
}

TEST_CASE("an owned host probes its instance and hostname with an address authority record",
          "[service_server][ownership][probing]")
{
    server_fixture f{make_test_info()};
    const auto probe = first_probe(f);

    CHECK(read_u16_be(probe, 4) == 2);
    CHECK(question_names(probe) ==
          std::vector<std::string>{"MyService._http._tcp.local.", "myhost.local."});
    CHECK(contains_record<record_a>(probe));
}

TEST_CASE("an external host sends nothing for a query about its hostname", "[service_server][ownership][query]")
{
    for(const bool with_addresses : {true, false})
    {
        for(const dns_type qtype : {dns_type::a, dns_type::aaaa, dns_type::any, dns_type::txt})
        {
            CAPTURE(with_addresses, static_cast<int>(qtype));
            server_fixture f{external_info(with_addresses)};
            CHECK(responses_after_query(f, "myhost.local.", qtype) == 0);
        }
    }
}

TEST_CASE("an external host's PTR response carries no address record in any section",
          "[service_server][ownership][query]")
{
    server_fixture f{external_info()};
    REQUIRE(responses_after_query(f, "_http._tcp.local.", dns_type::ptr) == 1);

    const auto &response = f.sent()[0].data;
    CHECK(contains_record<record_ptr>(response));
    CHECK_FALSE(contains_record<record_a>(response));
    CHECK_FALSE(contains_record<record_aaaa>(response));
}

TEST_CASE("an owned host answers a query about its hostname", "[service_server][ownership][query]")
{
    server_fixture f{make_test_info()};
    REQUIRE(responses_after_query(f, "myhost.local.", dns_type::a) == 1);
    CHECK(contains_record<record_a>(f.sent()[0].data));
}

TEST_CASE("an external host reports no error about the addresses it does not publish",
          "[service_server][ownership][on_error]")
{
    std::vector<std::error_code> errors;
    service_options opts;
    opts.on_error = [&errors](std::error_code ec, std::string_view) { errors.push_back(ec); };
    service_info info = external_info();
    info.auto_address = true;
    server_fixture f{std::move(info), std::move(opts)};
    f.go_live();

    CHECK(errors.empty());
}
