#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <future>
#include <memory>
#include <cstdint>
#include <system_error>

using mdnspp::asio_policy;
using mdnspp::test_support::construct_or_skip;
using namespace std::chrono_literals;

namespace {

using server = mdnspp::basic_service_server<asio_policy>;

mdnspp::service_info make_info()
{
    mdnspp::service_info info;
    info.service_name = "LifetimeRun._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "lifetimerun.local.";
    info.port = 8090;
    info.addresses = {mdnspp::make_ip_address("192.168.1.90")};
    return info;
}

std::unique_ptr<server> make_server(asio::io_context &io)
{
    std::unique_ptr<server> srv;
    construct_or_skip("asio_policy service server", [&]
    {
        srv = std::make_unique<server>(io, make_info(), mdnspp::service_options{
            .probe_count = 1, .probe_interval = 10ms, .probe_initial_delay_max = 0ms});
    });
    return srv;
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

struct slot_outcome
{
    slot_outcome()
        : calls{0}
        , ec{}
    {
    }

    auto handler()
    {
        return [this](std::error_code result)
        {
            ++calls;
            ec = result;
        };
    }

    int32_t calls;
    std::error_code ec;
};

}

TEST_CASE("a run future of a destroyed server completes canceled when the context runs", "[asio][lifetime][server]")
{
    asio::io_context io;
    std::unique_ptr<server> srv = make_server(io);
    std::future<void> fut = mdnspp::async_run(*srv, asio::use_future);
    srv.reset();
    io.run();
    REQUIRE(fut.wait_for(0s) == std::future_status::ready);
    try
    {
        fut.get();
        FAIL("the destroyed server reported success");
    }
    catch(const std::system_error &e)
    {
        CHECK(e.code() == std::errc::operation_canceled);
    }
}

TEST_CASE("a run future of a destroyed server is broken when the context is destroyed unrun",
          "[asio][lifetime][server]")
{
    std::future<void> fut;
    {
        asio::io_context io;
        std::unique_ptr<server> srv = make_server(io);
        fut = mdnspp::async_run(*srv, asio::use_future);
        srv.reset();
    }
    REQUIRE(fut.wait_for(0s) == std::future_status::ready);
    try
    {
        fut.get();
        FAIL("the dropped completion delivered a result");
    }
    catch(const std::future_error &e)
    {
        CHECK(e.code() == std::future_errc::broken_promise);
    }
}

TEST_CASE("cancelling a rejected second run leaves the first run serving", "[asio][lifetime][server]")
{
    asio::io_context io;
    std::unique_ptr<server> srv = make_server(io);
    asio::cancellation_signal first_signal;
    asio::cancellation_signal second_signal;
    slot_outcome first;
    slot_outcome second;
    mdnspp::async_run(*srv, asio::bind_cancellation_slot(first_signal.slot(), first.handler()));
    mdnspp::async_run(*srv, asio::bind_cancellation_slot(second_signal.slot(), second.handler()));
    second_signal.emit(asio::cancellation_type::all);
    io.run_for(300ms);
    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 0);

    srv->stop();
    io.restart();
    io.run();
    CHECK(first.calls == 1);
    CHECK_FALSE(first.ec);
}

TEST_CASE("cancelling a rejected second start leaves the first start to reach ready", "[asio][lifetime][server]")
{
    asio::io_context io;
    std::unique_ptr<server> srv = make_server(io);
    asio::cancellation_signal second_signal;
    slot_outcome first;
    slot_outcome second;
    mdnspp::async_start(*srv, first.handler());
    mdnspp::async_start(*srv, asio::bind_cancellation_slot(second_signal.slot(), second.handler()));
    second_signal.emit(asio::cancellation_type::all);
    run_until(io, [&first] { return first.calls > 0; });
    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 1);
    CHECK_FALSE(first.ec);
}
