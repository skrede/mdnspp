#include "fixture.h"
#include "protocol_helpers.h"

#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/response_packet.h"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <utility>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

const endpoint ipv6_group{"ff02::fb", 5353};

service_options with_ceiling(std::size_t ceiling)
{
    service_options opts;
    opts.max_probe_payload = ceiling;
    return opts;
}

std::error_code thrown_error(service_info info, std::size_t ceiling, const endpoint &group)
{
    mock_executor ex;
    try
    {
        basic_service_server<mock_policy> server{ex, std::move(info), with_ceiling(ceiling),
                                                 socket_options{.multicast_group = group}};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

std::error_code reported_error(service_info info, std::size_t ceiling, const endpoint &group)
{
    mock_executor ex;
    std::error_code ec;
    basic_service_server<mock_policy> server{ex, std::move(info), with_ceiling(ceiling),
                                             socket_options{.multicast_group = group}, {}, ec};
    return ec;
}

void check_construction(const service_info &info, std::size_t ceiling, std::error_code expected,
                        const endpoint &group = mdns_group())
{
    CHECK(thrown_error(info, ceiling, group) == expected);
    CHECK(reported_error(info, ceiling, group) == expected);
}

std::error_code too_large()
{
    return make_error_code(mdns_error::probe_too_large);
}

std::error_code invalid()
{
    return make_error_code(mdns_error::invalid_argument);
}

std::error_code invalid_name()
{
    return make_error_code(mdns_error::invalid_name);
}

service_info probe_of(std::size_t bytes)
{
    service_info info = make_probe_sized_service(bytes);
    REQUIRE(probe_payload_size(info) == bytes);
    return info;
}

}

TEST_CASE("max_probe_payload defaults to the response ceiling", "[server_probe_ceiling]")
{
    CHECK(service_options{}.max_probe_payload == response_ceiling_payload);
    CHECK(service_options{}.max_probe_payload == 8952);
}

TEST_CASE("a probe over a lowered ceiling is refused by both constructors", "[server_probe_ceiling]")
{
    check_construction(probe_of(1453), 1452, too_large());
    check_construction(probe_of(1452), 1452, {});
}

TEST_CASE("an IPv4 group allows a ceiling of 8972 and refuses a probe over it", "[server_probe_ceiling]")
{
    check_construction(probe_of(8972), 8972, {});
    check_construction(probe_of(8973), 8972, too_large());
}

TEST_CASE("a ceiling over 8972 on an IPv4 group is invalid", "[server_probe_ceiling]")
{
    check_construction(make_test_info(), 8973, invalid());
}

TEST_CASE("an IPv6 group limits the ceiling to 8952", "[server_probe_ceiling]")
{
    check_construction(make_test_info(), 8972, invalid(), ipv6_group);
    check_construction(make_test_info(), 8953, invalid(), ipv6_group);
    check_construction(probe_of(8952), 8952, {}, ipv6_group);
}

TEST_CASE("a ceiling of zero is invalid", "[server_probe_ceiling]")
{
    check_construction(make_test_info(), 0, invalid());
}

TEST_CASE("the names are checked before the ceiling and the ceiling before the probe size", "[server_probe_ceiling]")
{
    service_info unnamed = make_test_info();
    unnamed.service_name = "";
    check_construction(unnamed, 0, invalid_name());

    const service_info oversize = make_txt_entries_service(50, 200);
    REQUIRE(probe_payload_size(oversize) == 10426);
    check_construction(oversize, 0, invalid());
}
