#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"
#include "mdnspp/service_info.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <cstdint>
#include <utility>
#include <string_view>
#include <system_error>

using mdnspp::asio_policy;
using mdnspp::test_support::construct_or_skip;

namespace {

using querier = mdnspp::basic_querier<asio_policy>;
using observer = mdnspp::basic_observer<asio_policy>;
using discovery = mdnspp::basic_service_discovery<asio_policy>;
using server = mdnspp::basic_service_server<asio_policy>;

struct emit_probe
{
    asio::io_context io;
    asio::cancellation_signal signal;
    int32_t calls;
    std::error_code ec;

    emit_probe()
        : io{}
        , signal{}
        , calls{0}
        , ec{}
    {
    }

    // Bound to io so that a destroyed peer's completion is queued: on the default system executor it would run
    // inline during destruction and clear the slot before the emit.
    auto handler()
    {
        return asio::bind_executor(io, [this](std::error_code result, auto &&...)
        {
            ec = result;
            ++calls;
        });
    }

    auto token()
    {
        return asio::bind_cancellation_slot(signal.slot(), handler());
    }
};

mdnspp::service_info relay_info()
{
    mdnspp::service_info info;
    info.service_name = "RelayTest._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "relayhost.local.";
    info.port = 8080;
    info.addresses = {mdnspp::make_ip_address("192.168.1.10")};
    return info;
}

template <typename Peer, typename... Args>
std::unique_ptr<Peer> make_peer(emit_probe &probe, Args &&... args)
{
    std::unique_ptr<Peer> peer;
    construct_or_skip("asio_policy peer", [&] { peer = std::make_unique<Peer>(probe.io, std::forward<Args>(args)...); });
    return peer;
}

template <typename Peer, typename Start, typename... Args>
void require_emit_after_destroy_is_inert(Start start, Args &&... args)
{
    emit_probe probe;
    std::unique_ptr<Peer> peer = make_peer<Peer>(probe, std::forward<Args>(args)...);
    start(*peer, probe);
    peer.reset();
    probe.signal.emit(asio::cancellation_type::all);
    probe.io.run();
    REQUIRE(probe.calls == 1);
    REQUIRE(probe.ec == std::errc::operation_canceled);
}

}

TEST_CASE("a cancellation emitted after a querier is destroyed does nothing", "[asio][lifetime][cancellation]")
{
    require_emit_after_destroy_is_inert<querier>([](querier &q, emit_probe &probe)
    {
        mdnspp::async_query(q, "_http._tcp.local.", mdnspp::dns_type::ptr, probe.token());
    });
}

TEST_CASE("a cancellation emitted after an observer is destroyed does nothing", "[asio][lifetime][cancellation]")
{
    require_emit_after_destroy_is_inert<observer>([](observer &obs, emit_probe &probe)
    {
        mdnspp::async_observe(obs, probe.token());
    });
}

TEST_CASE("a cancellation emitted after a discovery is destroyed does nothing", "[asio][lifetime][cancellation]")
{
    require_emit_after_destroy_is_inert<discovery>([](discovery &sd, emit_probe &probe)
    {
        mdnspp::async_discover(sd, "_http._tcp.local.", probe.token());
    });
    require_emit_after_destroy_is_inert<discovery>([](discovery &sd, emit_probe &probe)
    {
        mdnspp::async_browse(sd, "_http._tcp.local.", probe.token());
    });
}

TEST_CASE("a cancellation emitted after a server is destroyed does nothing", "[asio][lifetime][cancellation]")
{
    require_emit_after_destroy_is_inert<server>([](server &srv, emit_probe &probe)
    {
        mdnspp::async_start(srv, probe.token());
    }, relay_info());
    require_emit_after_destroy_is_inert<server>([](server &srv, emit_probe &probe)
    {
        mdnspp::async_run(srv, probe.token());
    }, relay_info());
}

TEST_CASE("a cancellation emitted before destruction stops the querier", "[asio][lifetime][cancellation]")
{
    emit_probe probe;
    std::unique_ptr<querier> q = make_peer<querier>(probe);
    mdnspp::async_query(*q, "_http._tcp.local.", mdnspp::dns_type::ptr, probe.token());
    probe.signal.emit(asio::cancellation_type::all);
    probe.io.run();
    REQUIRE(probe.calls == 1);
    REQUIRE(probe.ec == std::errc::operation_canceled);
}

TEST_CASE("a signal never bound to the operation leaves it running", "[asio][lifetime][cancellation]")
{
    emit_probe probe;
    std::unique_ptr<querier> q = make_peer<querier>(probe);
    mdnspp::async_query(*q, "_http._tcp.local.", mdnspp::dns_type::ptr, probe.handler());
    probe.signal.emit(asio::cancellation_type::all);
    probe.io.poll();
    REQUIRE(probe.calls == 0);
    q.reset();
    probe.signal.emit(asio::cancellation_type::all);
    probe.io.run();
    REQUIRE(probe.calls == 1);
}

TEST_CASE("a relay that outlives its peer ignores a request", "[asio][lifetime][cancellation]")
{
    emit_probe probe;
    std::unique_ptr<querier> q = make_peer<querier>(probe);
    mdnspp::async_query(*q, "_http._tcp.local.", mdnspp::dns_type::ptr, probe.handler());
    std::shared_ptr<mdnspp::detail::stop_relay> relay = q->cancellation_relay();
    q.reset();
    relay->request();
    probe.io.run();
    REQUIRE(probe.calls == 1);
    REQUIRE(probe.ec == std::errc::operation_canceled);
}
