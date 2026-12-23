#include "support/skip_or_fail.h"
#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"
#include "mdnspp/policy.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/socket_options.h"

#include "mdnspp/asio/asio_socket.h"

#include "mdnspp/asio/detail/asio_error.h"

#include "mdnspp/detail/recv_filter.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <chrono>
#include <memory>
#include <vector>
#include <cstdint>
#include <system_error>

using mdnspp::asio_policy;
using mdnspp::detail::from_asio;
using mdnspp::test_support::skip_or_fail;
using mdnspp::detail::is_fatal_receive_error;
using mdnspp::test_support::construct_or_skip;
using namespace std::chrono_literals;

namespace {

using observer = mdnspp::basic_observer<asio_policy>;
using querier = mdnspp::basic_querier<asio_policy>;

constexpr std::chrono::milliseconds run_bound{2000};

mdnspp::socket_options ephemeral_group_options()
{
    return mdnspp::socket_options{.multicast_group = mdnspp::endpoint{"224.0.0.251", 0}};
}

struct outcome
{
    outcome()
        : calls{0}
        , ec{}
    {
    }

    void record(std::error_code result)
    {
        ++calls;
        ec = result;
    }

    int32_t calls;
    std::error_code ec;
};

void run_until_called(asio::io_context &io, const outcome &seen)
{
    const std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() + run_bound;
    while(seen.calls == 0 && std::chrono::steady_clock::now() < deadline)
    {
        io.restart();
        io.run_one_for(10ms);
    }
    io.restart();
    io.poll();
}

void check_canceled_once(const outcome &seen)
{
    INFO("calls " << seen.calls << ", code " << seen.ec.category().name() << ':' << seen.ec.value());
    CHECK(seen.calls == 1);
    CHECK(seen.ec == std::make_error_code(std::errc::operation_canceled));
}

}

TEST_CASE("asio's abort becomes the generic operation_canceled code and is fatal", "[asio][receive][fatal]")
{
    const std::error_code ec = from_asio(std::error_code{asio::error::operation_aborted});
    CHECK(ec == std::make_error_code(std::errc::operation_canceled));
    CHECK(is_fatal_receive_error(ec));
}

TEST_CASE("asio's bad descriptor becomes the generic bad_file_descriptor code and is fatal", "[asio][receive][fatal]")
{
    const std::error_code ec = from_asio(std::error_code{asio::error::bad_descriptor});
    CHECK(ec == std::make_error_code(std::errc::bad_file_descriptor));
    CHECK(is_fatal_receive_error(ec));
}

TEST_CASE("another asio system error keeps its native value as a system code and stays transient",
          "[asio][receive][fatal]")
{
    const std::error_code native{asio::error::connection_reset};
    const std::error_code ec = from_asio(native);
    CHECK(ec.value() == native.value());
    CHECK(ec.category() == std::system_category());
    CHECK(ec == std::errc::connection_reset);
    CHECK_FALSE(is_fatal_receive_error(ec));
}

TEST_CASE("codes outside asio's system category and the empty code pass unchanged", "[asio][receive][fatal]")
{
    const std::error_code eof{asio::error::eof};
    CHECK(from_asio(eof) == eof);
    CHECK(from_asio(std::error_code{}) == std::error_code{});
    CHECK_FALSE(from_asio(std::error_code{}));
}

TEST_CASE("an aborted pending receive hands the handler the fatal operation_canceled code once",
          "[asio][receive][fatal]")
{
    asio::io_context io;
    std::error_code construct_ec;
    mdnspp::asio_socket socket(io, ephemeral_group_options(), construct_ec);
    if(construct_ec)
        skip_or_fail("asio_socket construction failed: " + construct_ec.message());
    outcome seen;
    socket.async_receive([&seen](std::error_code ec, const mdnspp::recv_metadata &, std::span<std::byte>)
    {
        seen.record(ec);
    });
    io.poll();
    socket.cancel_receive_for_test();
    run_until_called(io, seen);
    check_canceled_once(seen);
    CHECK(is_fatal_receive_error(seen.ec));
}

TEST_CASE("an observer whose pending receive asio aborts completes once with operation_canceled",
          "[asio][receive][fatal]")
{
    asio::io_context io;
    std::unique_ptr<observer> obs;
    construct_or_skip("asio_policy observer", [&]
    {
        obs = std::make_unique<observer>(io, mdnspp::observer_options{}, ephemeral_group_options());
    });
    outcome done;
    REQUIRE(obs->async_observe([&done](std::error_code ec) { done.record(ec); }));
    io.poll();
    obs->socket().cancel_receive_for_test();
    run_until_called(io, done);
    check_canceled_once(done);
}

TEST_CASE("a querier whose pending receive asio aborts completes once with operation_canceled",
          "[asio][receive][fatal]")
{
    asio::io_context io;
    std::unique_ptr<querier> q;
    construct_or_skip("asio_policy querier", [&]
    {
        q = std::make_unique<querier>(io, mdnspp::query_options{.silence_timeout = 30s, .max_duration = 60s},
                                      ephemeral_group_options());
    });
    outcome done;
    REQUIRE(q->async_query("_nonexistent._tcp.local.", mdnspp::dns_type::ptr,
                           [&done](std::error_code ec, std::vector<mdnspp::mdns_record_variant>) { done.record(ec); }));
    io.poll();
    q->socket().cancel_receive_for_test();
    run_until_called(io, done);
    check_canceled_once(done);
}
