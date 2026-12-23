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

using querier = mdnspp::basic_querier<asio_policy>;
using query_result = std::vector<mdnspp::mdns_record_variant>;

std::unique_ptr<querier> make_querier(asio::io_context &io)
{
    std::unique_ptr<querier> q;
    construct_or_skip("asio_policy querier",
                      [&] { q = std::make_unique<querier>(io, mdnspp::query_options{.silence_timeout = 200ms}); });
    return q;
}

std::future<query_result> start_future_query(querier &q)
{
    return mdnspp::async_query(q, "_nonexistent._tcp.local.", mdnspp::dns_type::ptr, asio::use_future);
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
        return [this](std::error_code result, const query_result &)
        {
            ++calls;
            ec = result;
        };
    }

    int32_t calls;
    std::error_code ec;
};

}

TEST_CASE("a future of a destroyed querier completes canceled when the context runs", "[asio][lifetime][querier]")
{
    asio::io_context io;
    std::unique_ptr<querier> q = make_querier(io);
    std::future<query_result> fut = start_future_query(*q);
    q.reset();
    io.run();
    REQUIRE(fut.wait_for(0s) == std::future_status::ready);
    try
    {
        fut.get();
        FAIL("the destroyed query reported success");
    }
    catch(const std::system_error &e)
    {
        CHECK(e.code() == std::errc::operation_canceled);
    }
}

TEST_CASE("a future of a destroyed querier is broken when the context is destroyed unrun", "[asio][lifetime][querier]")
{
    std::future<query_result> fut;
    {
        asio::io_context io;
        std::unique_ptr<querier> q = make_querier(io);
        fut = start_future_query(*q);
        q.reset();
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

TEST_CASE("cancelling a rejected second query leaves the first query running", "[asio][lifetime][querier]")
{
    asio::io_context io;
    std::unique_ptr<querier> q = make_querier(io);
    asio::cancellation_signal first_signal;
    asio::cancellation_signal second_signal;
    slot_outcome first;
    slot_outcome second;
    mdnspp::async_query(*q, "_nonexistent._tcp.local.", mdnspp::dns_type::ptr,
                        asio::bind_cancellation_slot(first_signal.slot(), first.handler()));
    mdnspp::async_query(*q, "_other._tcp.local.", mdnspp::dns_type::ptr,
                        asio::bind_cancellation_slot(second_signal.slot(), second.handler()));
    second_signal.emit(asio::cancellation_type::all);
    io.run();
    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 1);
    CHECK_FALSE(first.ec);
}
