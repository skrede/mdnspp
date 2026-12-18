#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"

#include <asio.hpp>
#include <asio/as_tuple.hpp>
#include <asio/co_spawn.hpp>
#include <asio/detached.hpp>
#include <asio/use_awaitable.hpp>

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <memory>
#include <utility>
#include <system_error>

using mdnspp::asio_policy;
using mdnspp::test_support::construct_or_skip;
using namespace std::chrono_literals;

#ifdef ASIO_HAS_CO_AWAIT

namespace {

using server = mdnspp::basic_service_server<asio_policy>;

struct outcome
{
    outcome()
        : completed(false)
        , ec()
    {
    }

    void finish(std::error_code result)
    {
        ec = result;
        completed = true;
    }

    bool completed;
    std::error_code ec;
};

mdnspp::service_info make_info()
{
    mdnspp::service_info info;
    info.service_name = "CoroutineLocal._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "coroutinelocal.local.";
    info.port = 8091;
    info.addresses = {mdnspp::make_ip_address("192.168.1.91")};
    return info;
}

mdnspp::service_info make_rival_info()
{
    mdnspp::service_info info = make_info();
    info.hostname = "rival.local.";
    info.port = 8092;
    info.addresses = {mdnspp::make_ip_address("192.168.1.92")};
    return info;
}

mdnspp::service_options fast_probing()
{
    return mdnspp::service_options{.probe_count = 1, .probe_interval = 10ms, .probe_initial_delay_max = 0ms};
}

mdnspp::service_options slow_probing()
{
    return mdnspp::service_options{.probe_count = 3, .probe_interval = 250ms, .probe_initial_delay_max = 0ms};
}

std::unique_ptr<server> make_server(asio::io_context &io, mdnspp::service_info info, mdnspp::service_options opts)
{
    std::unique_ptr<server> srv;
    construct_or_skip("asio_policy service server",
                      [&] { srv = std::make_unique<server>(io, std::move(info), std::move(opts)); });
    return srv;
}

void stop_after(asio::steady_timer &timer, server &srv)
{
    timer.async_wait([&srv](std::error_code) { srv.stop(); });
}

template <typename Done>
void run_until(asio::io_context &io, Done done)
{
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while(!done() && std::chrono::steady_clock::now() < deadline)
    {
        io.restart();
        io.run_for(20ms);
    }
}

asio::awaitable<void> run_to_completion(std::unique_ptr<server> srv, outcome &out)
{
    auto [ec] = co_await mdnspp::async_run(*srv, asio::as_tuple(asio::use_awaitable));
    out.finish(ec);
}

asio::awaitable<void> start_to_ready(std::unique_ptr<server> srv, outcome &out)
{
    auto [ec] = co_await mdnspp::async_start(*srv, asio::as_tuple(asio::use_awaitable));
    out.finish(ec);
}

}

TEST_CASE("a server local to the awaiting coroutine is destroyed when stop ends its run",
          "[asio][lifetime][server][coroutine]")
{
    asio::io_context io;
    outcome out;
    std::unique_ptr<server> srv = make_server(io, make_info(), fast_probing());
    asio::steady_timer stopper{io, 100ms};
    stop_after(stopper, *srv);
    asio::co_spawn(io, run_to_completion(std::move(srv), out), asio::detached);

    run_until(io, [&out] { return out.completed; });

    REQUIRE(out.completed);
    CHECK_FALSE(out.ec);
}

TEST_CASE("a server local to the awaiting coroutine is destroyed when startup completes",
          "[asio][lifetime][server][coroutine]")
{
    asio::io_context io;
    outcome out;
    asio::co_spawn(io, start_to_ready(make_server(io, make_info(), fast_probing()), out), asio::detached);

    run_until(io, [&out] { return out.completed; });

    REQUIRE(out.completed);
    CHECK_FALSE(out.ec);
}

TEST_CASE("a server local to the awaiting coroutine is destroyed when stop interrupts probing",
          "[asio][lifetime][server][coroutine]")
{
    asio::io_context io;
    outcome out;
    std::unique_ptr<server> srv = make_server(io, make_info(), slow_probing());
    asio::steady_timer stopper{io, 50ms};
    stop_after(stopper, *srv);
    asio::co_spawn(io, start_to_ready(std::move(srv), out), asio::detached);

    run_until(io, [&out] { return out.completed; });

    REQUIRE(out.completed);
    CHECK(out.ec == std::errc::operation_canceled);
}

TEST_CASE("a server local to the awaiting coroutine is destroyed when a probe conflicts",
          "[asio][lifetime][server][coroutine]")
{
    asio::io_context io;
    outcome rival_ready;
    outcome out;
    std::unique_ptr<server> rival = make_server(io, make_rival_info(), fast_probing());
    mdnspp::async_start(*rival, [&rival_ready](std::error_code ec) { rival_ready.finish(ec); });
    run_until(io, [&rival_ready] { return rival_ready.completed; });
    REQUIRE_FALSE(rival_ready.ec);
    asio::co_spawn(io, start_to_ready(make_server(io, make_info(), slow_probing()), out), asio::detached);

    run_until(io, [&out] { return out.completed; });

    REQUIRE(out.completed);
    CHECK(out.ec == mdnspp::mdns_error::probe_conflict);
}

#endif
