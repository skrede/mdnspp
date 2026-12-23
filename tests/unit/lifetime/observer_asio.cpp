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

using observer = mdnspp::basic_observer<asio_policy>;

std::unique_ptr<observer> make_observer(asio::io_context &io)
{
    std::unique_ptr<observer> obs;
    construct_or_skip("asio_policy observer", [&] { obs = std::make_unique<observer>(io); });
    return obs;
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

TEST_CASE("a future of a destroyed observer completes canceled when the context runs", "[asio][lifetime][observer]")
{
    asio::io_context io;
    std::unique_ptr<observer> obs = make_observer(io);
    std::future<void> fut = mdnspp::async_observe(*obs, asio::use_future);
    obs.reset();
    io.run();
    REQUIRE(fut.wait_for(0s) == std::future_status::ready);
    try
    {
        fut.get();
        FAIL("the destroyed observer reported success");
    }
    catch(const std::system_error &e)
    {
        CHECK(e.code() == std::errc::operation_canceled);
    }
}

TEST_CASE("a future of a destroyed observer is broken when the context is destroyed unrun",
          "[asio][lifetime][observer]")
{
    std::future<void> fut;
    {
        asio::io_context io;
        std::unique_ptr<observer> obs = make_observer(io);
        fut = mdnspp::async_observe(*obs, asio::use_future);
        obs.reset();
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

TEST_CASE("cancelling a rejected second observe leaves the first observe running", "[asio][lifetime][observer]")
{
    asio::io_context io;
    std::unique_ptr<observer> obs = make_observer(io);
    asio::cancellation_signal first_signal;
    asio::cancellation_signal second_signal;
    slot_outcome first;
    slot_outcome second;
    mdnspp::async_observe(*obs, asio::bind_cancellation_slot(first_signal.slot(), first.handler()));
    mdnspp::async_observe(*obs, asio::bind_cancellation_slot(second_signal.slot(), second.handler()));

    second_signal.emit(asio::cancellation_type::all);
    io.poll();
    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 0);

    first_signal.emit(asio::cancellation_type::all);
    io.poll();
    CHECK(first.calls == 1);
    CHECK(first.ec == std::errc::operation_canceled);
}
