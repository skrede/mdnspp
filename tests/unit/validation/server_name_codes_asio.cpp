#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <cstdint>
#include <utility>
#include <system_error>

using namespace mdnspp;
using mdnspp::test_support::construct_or_skip;

namespace {

service_info named(std::string instance)
{
    service_info info;
    info.service_name = std::move(instance) + "._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "codes.local.";
    info.port = 8090;
    info.addresses = {make_ip_address("192.0.2.20")};
    return info;
}

}

TEST_CASE("the asio run adapter completes once with invalid_name when on_ready reports it",
          "[validation_server_name_codes][asio][run]")
{
    asio::io_context io;
    int32_t calls = 0;
    std::error_code result;
    auto handler = [&calls, &result](std::error_code ec)
    {
        ++calls;
        result = ec;
    };
    auto work = asio::make_work_guard(io);
    detail::run_state<decltype(handler), decltype(work)> state{std::move(handler), std::move(work)};

    state.ready(make_error_code(mdns_error::invalid_name));
    state.complete(std::error_code{});
    io.run();

    CHECK(calls == 1);
    CHECK(result == mdns_error::invalid_name);
}

TEST_CASE("an asio server with a 64-octet instance label fails construction with invalid_name",
          "[validation_server_name_codes][asio]")
{
    asio::io_context io;
    construct_or_skip("service_server<asio_policy>", [&io]
    {
        basic_service_server<asio_policy> server{io, named("Codes")};
    });
    std::error_code ec;

    basic_service_server<asio_policy> server{io, named(std::string(64, 'a')), service_options{}, {}, {}, ec};

    CHECK(ec == mdns_error::invalid_name);
}
