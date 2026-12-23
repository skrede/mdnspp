#include "support/skip_or_fail.h"
#include "support/alloc_counter.h"

#include "mdnspp/socket_options.h"

#include "mdnspp/detail/recv_loop.h"
#include "mdnspp/detail/native_socket.h"

#include "mdnspp/default/default_policy.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <system_error>

namespace {

uint16_t bound_port(mdnspp::detail::native_socket_t fd)
{
    sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    ::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len);
    return ntohs(addr.sin_port);
}

mdnspp::socket_options loopback_opts()
{
    mdnspp::socket_options opts;
    opts.multicast_group = mdnspp::endpoint{"224.0.0.251", 0};
    return opts;
}

struct default_loop_rig
{
    mdnspp::default_context ctx;
    std::error_code receiver_ec;
    std::error_code sender_ec;
    mdnspp::default_socket receiver;
    mdnspp::default_socket sender;
    mdnspp::default_timer timer;
    mdnspp::endpoint dest;
    uint64_t delivered;
    mdnspp::detail::recv_loop<mdnspp::default_policy> loop;

    default_loop_rig()
        : ctx{}
        , receiver_ec{}
        , sender_ec{}
        , receiver(ctx, loopback_opts(), receiver_ec)
        , sender(ctx, loopback_opts(), sender_ec)
        , timer(ctx)
        , dest{"127.0.0.1", receiver_ec ? uint16_t{0} : bound_port(receiver.native_handle())}
        , delivered(0)
        , loop(receiver, timer, std::chrono::seconds(60),
               [this](const mdnspp::recv_metadata &, std::span<std::byte>) -> bool
               {
                   ++delivered;
                   return true;
               },
               [] {})
    {
        if(const std::error_code ec = receiver_ec ? receiver_ec : sender_ec)
            mdnspp::test_support::skip_or_fail("default_socket construction failed: " + ec.message());
        loop.start();
    }

    void cycle(std::span<const std::byte> packet)
    {
        const uint64_t target = delivered + 1;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        sender.send(dest, packet);
        while(delivered < target && std::chrono::steady_clock::now() < deadline)
            ctx.poll_one();
    }
};

}

TEST_CASE("steady-state receive through the receive loop over the default policy allocates nothing",
          "[recv_loop][alloc][default_socket]")
{
    default_loop_rig rig;
    const std::vector<std::byte> packet(200, std::byte{0x5A});
    rig.cycle(packet);
    mdnspp::test_support::reset_allocation_count();
    for(int32_t i = 0; i < 50; ++i)
        rig.cycle(packet);
    const uint64_t count = mdnspp::test_support::allocation_count();
    CHECK(rig.delivered == 51);
    REQUIRE(count == 0);
}
