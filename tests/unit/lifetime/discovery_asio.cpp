#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <future>
#include <memory>
#include <vector>
#include <cstdint>
#include <system_error>

using mdnspp::asio_policy;
using mdnspp::test_support::construct_or_skip;
using namespace std::chrono_literals;

namespace {

using discovery = mdnspp::basic_service_discovery<asio_policy>;
using browse_result = std::vector<mdnspp::resolved_service>;

std::unique_ptr<discovery> make_discovery(asio::io_context &io)
{
    std::unique_ptr<discovery> sd;
    construct_or_skip("asio_policy service discovery",
                      [&] { sd = std::make_unique<discovery>(io, mdnspp::query_options{.silence_timeout = 3s}); });
    return sd;
}

std::future<browse_result> start_future_browse(discovery &sd)
{
    return mdnspp::async_browse(sd, "_nonexistent._tcp.local.", asio::use_future);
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
        return [this](std::error_code result, const auto &)
        {
            ++calls;
            ec = result;
        };
    }

    int32_t calls;
    std::error_code ec;
};

}

TEST_CASE("a future of a destroyed discovery completes canceled when the context runs", "[asio][lifetime][discovery]")
{
    asio::io_context io;
    std::unique_ptr<discovery> sd = make_discovery(io);
    std::future<browse_result> fut = start_future_browse(*sd);
    sd.reset();
    io.run();
    REQUIRE(fut.wait_for(0s) == std::future_status::ready);
    try
    {
        fut.get();
        FAIL("the destroyed browse reported success");
    }
    catch(const std::system_error &e)
    {
        CHECK(e.code() == std::errc::operation_canceled);
    }
}

TEST_CASE("a future of a destroyed discovery is broken when the context is destroyed unrun",
          "[asio][lifetime][discovery]")
{
    std::future<browse_result> fut;
    {
        asio::io_context io;
        std::unique_ptr<discovery> sd = make_discovery(io);
        fut = start_future_browse(*sd);
        sd.reset();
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

TEST_CASE("cancelling a rejected browse leaves the running discover running", "[asio][lifetime][discovery]")
{
    asio::io_context io;
    std::unique_ptr<discovery> sd = make_discovery(io);
    asio::cancellation_signal discover_signal;
    asio::cancellation_signal browse_signal;
    slot_outcome found;
    slot_outcome browsed;
    mdnspp::async_discover(*sd, "_nonexistent._tcp.local.",
                           asio::bind_cancellation_slot(discover_signal.slot(), found.handler()));
    mdnspp::async_browse(*sd, "_other._tcp.local.", asio::bind_cancellation_slot(browse_signal.slot(), browsed.handler()));

    browse_signal.emit(asio::cancellation_type::all);
    io.poll();
    CHECK(browsed.calls == 1);
    CHECK(browsed.ec == std::errc::operation_in_progress);
    CHECK(found.calls == 0);

    discover_signal.emit(asio::cancellation_type::all);
    io.poll();
    CHECK(found.calls == 1);
    CHECK(found.ec == std::errc::operation_canceled);
}
