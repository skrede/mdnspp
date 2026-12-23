#include "helpers.h"

#include "support/service_responses.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>

#include <vector>

using namespace mdnspp;

namespace {

std::vector<std::byte> service_response(bool truncated)
{
    const auto info = make_service("TcPeer._http._tcp.local.", "_http._tcp.local.", "tcpeer.local.", 9400);
    auto packet = test_support::build_dns_response(info, dns_type::ptr, service_options{});
    if(truncated)
        packet[2] = static_cast<std::byte>(std::to_integer<uint8_t>(packet[2]) | 0x02u);
    return packet;
}

struct tc_response_fixture
{
    inproc_harness h;
    int32_t found;
    int32_t ptrs;
    inproc_monitor monitor;
    inproc_observer observer;

    tc_response_fixture()
        : h{}
        , found{0}
        , ptrs{0}
        , monitor{h.make_monitor(count_found(found), {}, fast_scheduler_opts())}
        , observer{h.make_observer(count_service_ptrs(ptrs))}
    {
        monitor.watch("_http._tcp.local.");
        monitor.async_start();
        observer.async_observe();
        h.executor.drain();
    }
};

}

// RFC 6762 section 18.5: the TC bit "MUST be ignored on reception" of a multicast response.
TEST_CASE("A response with the TC bit set is processed like one without it", "[inproc][rfc]")
{
    const bool truncated = GENERATE(false, true);
    INFO("TC bit " << truncated);
    tc_response_fixture f;

    const auto packet = service_response(truncated);
    inject(f.h, std::span<const std::byte>(packet));
    f.h.executor.drain();

    CHECK(f.ptrs == 1);
    CHECK(f.found == 1);
}
