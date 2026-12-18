#include "fixture.h"
#include "protocol_helpers.h"

#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/response_packet.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <cstddef>
#include <utility>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

std::error_code thrown_error(service_info info)
{
    mock_executor ex;
    try
    {
        basic_service_server<mock_policy> server{ex, std::move(info)};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

std::error_code reported_error(service_info info)
{
    mock_executor ex;
    std::error_code ec;
    basic_service_server<mock_policy> server{ex, std::move(info), {}, {}, {}, ec};
    return ec;
}

void check_rejected(const service_info &info, std::error_code expected)
{
    CHECK(thrown_error(info) == expected);
    CHECK(reported_error(info) == expected);
}

service_info external_host_service()
{
    service_info info = make_test_info();
    info.host_ownership = host_ownership::external;
    return info;
}

}

TEST_CASE("a service whose probe exceeds the packet ceiling is rejected by both constructors", "[server_probe_size]")
{
    const service_info info = make_txt_entries_service(50, 200);
    REQUIRE(probe_payload_size(info) == 10426);

    check_rejected(info, make_error_code(mdns_error::probe_too_large));
}

TEST_CASE("the probe size counts exactly what the probe writes", "[server_probe_size]")
{
    for(const service_info &info : {make_test_info(), make_dual_stack_service(), external_host_service()})
        CHECK(probe_payload_size(info) == build_probe_query(info).size());
}

TEST_CASE("a service whose probe is exactly at the ceiling is accepted and probes with a datagram of that size",
          "[server_probe_size]")
{
    const service_info info = make_probe_sized_service(response_ceiling_payload);
    REQUIRE(probe_payload_size(info) == 8952);
    CHECK_FALSE(thrown_error(info));
    CHECK_FALSE(reported_error(info));

    server_fixture f{info};
    f.start();
    f.fire();

    REQUIRE(f.sent().size() == 1);
    CHECK(f.sent().front().data.size() == 8952);
}

TEST_CASE("a service whose probe is one byte over the ceiling is rejected", "[server_probe_size]")
{
    const service_info info = make_probe_sized_service(response_ceiling_payload + 1);
    REQUIRE(probe_payload_size(info) == 8953);

    check_rejected(info, make_error_code(mdns_error::probe_too_large));
}

TEST_CASE("TXT data over 65535 bytes is rejected instead of probed without its TXT record", "[server_probe_size]")
{
    check_rejected(make_large_txt_service(70000), make_error_code(mdns_error::probe_too_large));
}

TEST_CASE("an empty instance name is reported before an oversize probe", "[server_probe_size]")
{
    service_info info = make_txt_entries_service(50, 200);
    info.service_name = "";

    check_rejected(info, make_error_code(mdns_error::invalid_name));
}

TEST_CASE("probe_too_large belongs to the mdns category and names the probe packet", "[server_probe_size]")
{
    const std::error_code ec = make_error_code(mdns_error::probe_too_large);

    CHECK(std::string{ec.category().name()} == "mdns");
    CHECK(ec.message() == "proposed records do not fit in one probe packet");
}
