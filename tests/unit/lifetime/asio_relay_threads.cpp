#include "support/construct_or_skip.h"

#include "mdnspp/asio.h"

#include <asio.hpp>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <memory>
#include <thread>
#include <cstdint>
#include <utility>
#include <system_error>

using mdnspp::test_support::construct_or_skip;

namespace {

using querier = mdnspp::basic_querier<mdnspp::asio_policy>;
using observer = mdnspp::basic_observer<mdnspp::asio_policy>;
using discovery = mdnspp::basic_service_discovery<mdnspp::asio_policy>;
using server = mdnspp::basic_service_server<mdnspp::asio_policy>;

constexpr int32_t rounds = 200;

void emit_until(asio::cancellation_signal &signal, std::atomic<bool> &emitting, const std::atomic<bool> &done)
{
    emitting.store(true, std::memory_order_release);
    while(!done.load(std::memory_order_acquire))
        signal.emit(asio::cancellation_type::all);
}

mdnspp::service_info make_info()
{
    mdnspp::service_info info;
    info.service_name = "RelayThreads._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "relaythreads.local.";
    info.port = 8090;
    info.addresses = {mdnspp::make_ip_address("192.168.1.91")};
    return info;
}

template <typename Peer, typename Start, typename... Args>
int32_t emit_while_destroying(Start start, Args &&...args)
{
    asio::io_context io;
    asio::cancellation_signal signal;
    int32_t calls = 0;
    std::unique_ptr<Peer> peer;
    construct_or_skip("asio_policy peer", [&] { peer = std::make_unique<Peer>(io, std::forward<Args>(args)...); });
    auto record = [&calls](std::error_code, auto &&...) { ++calls; };
    start(*peer, asio::bind_cancellation_slot(signal.slot(), asio::bind_executor(io, std::move(record))));
    std::atomic<bool> emitting{false};
    std::atomic<bool> done{false};
    std::thread emitter{[&] { emit_until(signal, emitting, done); }};
    while(!emitting.load(std::memory_order_acquire))
        std::this_thread::yield();
    peer.reset();
    done.store(true, std::memory_order_release);
    emitter.join();
    io.run();
    return calls;
}

}

TEST_CASE("a cancellation emitted while a querier is destroyed completes it once", "[asio][lifetime][cancellation]")
{
    for(int32_t round = 0; round < rounds; ++round)
        REQUIRE(emit_while_destroying<querier>([](querier &q, auto token)
        {
            mdnspp::async_query(q, "_http._tcp.local.", mdnspp::dns_type::ptr, std::move(token));
        }) == 1);
}

TEST_CASE("a cancellation emitted while an observer is destroyed completes it once", "[asio][lifetime][cancellation]")
{
    for(int32_t round = 0; round < rounds; ++round)
        REQUIRE(emit_while_destroying<observer>([](observer &obs, auto token)
        {
            mdnspp::async_observe(obs, std::move(token));
        }) == 1);
}

TEST_CASE("a cancellation emitted while a discovery is destroyed completes it once", "[asio][lifetime][cancellation]")
{
    for(int32_t round = 0; round < rounds; ++round)
        REQUIRE(emit_while_destroying<discovery>([](discovery &sd, auto token)
        {
            mdnspp::async_discover(sd, "_http._tcp.local.", std::move(token));
        }) == 1);
}

TEST_CASE("a cancellation emitted while a server is destroyed completes its start once",
          "[asio][lifetime][cancellation]")
{
    for(int32_t round = 0; round < rounds; ++round)
        REQUIRE(emit_while_destroying<server>([](server &srv, auto token)
        {
            mdnspp::async_start(srv, std::move(token));
        }, make_info()) == 1);
}
