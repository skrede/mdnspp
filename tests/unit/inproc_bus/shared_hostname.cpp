#include "inproc_bus/helpers.h"

#include "mdnspp/callback_types.h"
#include "mdnspp/service_options.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <cstdint>
#include <utility>
#include <optional>
#include <string_view>
#include <system_error>

namespace {

struct outcome
{
    bool conflicted = false;
    std::optional<std::error_code> ready;
};

service_options recording_conflicts(outcome &out)
{
    service_options opts;
    opts.on_conflict = [&out](std::string_view, uint32_t, conflict_type) -> std::optional<std::string>
    {
        out.conflicted = true;
        return std::nullopt;
    };
    return opts;
}

void run_two_servers_on_one_host(outcome &first, outcome &second, std::string_view second_address)
{
    inproc_harness h;
    auto a = h.make_server(make_service("A._http._tcp.local.", "_http._tcp.local.", "shared.local.", 8080,
                                        "192.168.1.1"), recording_conflicts(first));
    auto b = h.make_server(make_service("B._http._tcp.local.", "_http._tcp.local.", "shared.local.", 9090,
                                        second_address), recording_conflicts(second));
    a.async_start([&first](std::error_code ec) { first.ready = ec; });
    b.async_start([&second](std::error_code ec) { second.ready = ec; });

    for(int32_t i = 0; i < 20; ++i)
        h.advance(250ms);
}

}

TEST_CASE("two servers sharing a hostname and its address both go live", "[inproc][discovery]")
{
    outcome first;
    outcome second;
    run_two_servers_on_one_host(first, second, "192.168.1.1");

    CHECK_FALSE(first.conflicted);
    CHECK_FALSE(second.conflicted);
    REQUIRE(first.ready.has_value());
    REQUIRE(second.ready.has_value());
    CHECK_FALSE(*first.ready);
    CHECK_FALSE(*second.ready);
}

TEST_CASE("a server sharing a hostname with a different address conflicts", "[inproc][discovery]")
{
    // The probes tie-break on their records and the lower set, here server A's, loses (RFC 6762 section 8.2.1).
    outcome first;
    outcome second;
    run_two_servers_on_one_host(first, second, "192.168.1.2");

    CHECK(first.conflicted);
    CHECK_FALSE(second.conflicted);
}
