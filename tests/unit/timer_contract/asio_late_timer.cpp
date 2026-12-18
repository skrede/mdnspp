#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"

#include "mdnspp/detail/monitor_tc_chains.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <memory>
#include <thread>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <system_error>

using mdnspp::asio_policy;
using mdnspp::test_support::construct_or_skip;
using namespace std::chrono_literals;

namespace {

using server = mdnspp::basic_service_server<asio_policy>;
using chains_type = mdnspp::detail::monitor_tc_chains<asio_policy>;

mdnspp::service_info make_info()
{
    mdnspp::service_info info;
    info.service_name = "LateTimer._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "latetimer.local.";
    info.port = 8093;
    info.addresses = {mdnspp::make_ip_address("192.168.1.93")};
    return info;
}

mdnspp::mdns_options continuation_options()
{
    mdnspp::mdns_options opts;
    opts.tc_continuation_delay = 1ms;
    return opts;
}

struct chain_owner
{
    explicit chain_owner(asio::io_context &io)
        : alive(std::make_shared<bool>(true))
        , stopped(false)
        , opts(continuation_options())
        , sent(0)
        , chains(std::make_unique<chains_type>(io, stopped, alive, opts,
                                               [this](const std::vector<std::byte> &) { ++sent; }))
    {
    }

    void destroy()
    {
        alive.reset();
        chains.reset();
    }

    std::shared_ptr<bool> alive;
    std::atomic<bool> stopped;
    mdnspp::mdns_options opts;
    uint32_t sent;
    std::unique_ptr<chains_type> chains;
};

std::vector<std::vector<std::byte>> truncated_then_last()
{
    std::vector<std::byte> first(12);
    first[2] = std::byte{0x02};
    return {first, std::vector<std::byte>(12)};
}

}

TEST_CASE("an asio server destroyed by an earlier timer of the same pass is not touched", "[asio][timer][server]")
{
    asio::io_context io;
    std::unique_ptr<server> srv;
    construct_or_skip(
        "asio_policy service server", [&]
        { srv = std::make_unique<server>(io, make_info(), mdnspp::service_options{.probe_initial_delay_max = 0ms}); });
    asio::steady_timer destroyer(io);
    destroyer.expires_after(0ms);
    destroyer.async_wait([&](std::error_code) { srv.reset(); });
    srv->async_start();
    std::this_thread::sleep_for(20ms);

    io.run();

    CHECK(srv == nullptr);
}

TEST_CASE("a continuation chain whose owner an earlier timer destroyed sends nothing", "[asio][timer][monitor]")
{
    asio::io_context io;
    chain_owner owner(io);
    asio::steady_timer destroyer(io);
    destroyer.expires_after(0ms);
    destroyer.async_wait([&](std::error_code) { owner.destroy(); });
    REQUIRE(owner.chains->send(truncated_then_last()));
    std::this_thread::sleep_for(20ms);

    io.run();

    CHECK(owner.sent == 1);
}
