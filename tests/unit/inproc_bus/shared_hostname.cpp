#include "inproc_bus/helpers.h"

#include "mdnspp/callback_types.h"
#include "mdnspp/service_options.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <variant>
#include <optional>
#include <algorithm>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

struct outcome
{
    bool conflicted;
    std::optional<std::error_code> ready;

    outcome()
        : conflicted(false)
        , ready()
    {
    }
};

service_options recording_conflicts(outcome &out)
{
    service_options opts;
    opts.on_conflict = [&out](const conflict_info &) -> std::optional<std::string>
    {
        out.conflicted = true;
        return std::nullopt;
    };
    return opts;
}

service_info on_shared_host(std::string_view name, uint16_t port, std::string_view address,
                            mdnspp::host_ownership ownership)
{
    service_info info = make_service(name, "_http._tcp.local.", "shared.local.", port, address);
    info.host_ownership = ownership;
    return info;
}

service_options renaming_the_hostname(outcome &out)
{
    service_options opts;
    opts.on_conflict = [&out](const conflict_info &info) -> std::optional<std::string>
    {
        if(info.owner != conflict_owner::hostname)
            return std::nullopt;
        out.conflicted = true;
        return "b-host.local.";
    };
    return opts;
}

void run_two_servers_on_one_host(outcome &first, outcome &second, service_info a_info, service_info b_info,
                                 observer_options watch = {})
{
    inproc_harness h;
    live_observer obs{h, std::move(watch)};
    auto a = h.make_server(std::move(a_info), recording_conflicts(first));
    auto b = h.make_server(std::move(b_info), recording_conflicts(second));
    a.async_start([&first](std::error_code ec) { first.ready = ec; });
    b.async_start([&second](std::error_code ec) { second.ready = ec; });

    for(int32_t i = 0; i < 20; ++i)
        h.advance(250ms);
}

void run_two_owned_servers(outcome &first, outcome &second, std::string_view second_address)
{
    run_two_servers_on_one_host(first, second,
                                on_shared_host("A._http._tcp.local.", 8080, "192.168.1.1", host_ownership::owned),
                                on_shared_host("B._http._tcp.local.", 9090, second_address, host_ownership::owned));
}

void check_both_live(const outcome &first, const outcome &second)
{
    CHECK_FALSE(first.conflicted);
    CHECK_FALSE(second.conflicted);
    REQUIRE(first.ready.has_value());
    REQUIRE(second.ready.has_value());
    CHECK_FALSE(*first.ready);
    CHECK_FALSE(*second.ready);
}

void run_with_second_renaming_its_hostname(outcome &first, outcome &second, std::vector<mdns_record_variant> &seen)
{
    inproc_harness h;
    live_observer obs{h, record_sink(seen)};
    auto a = h.make_server(on_shared_host("A._http._tcp.local.", 8080, "192.168.1.9", host_ownership::owned),
                           recording_conflicts(first));
    auto b = h.make_server(on_shared_host("B._http._tcp.local.", 9090, "192.168.1.2", host_ownership::owned),
                           renaming_the_hostname(second));
    a.async_start([&first](std::error_code ec) { first.ready = ec; });
    b.async_start([&second](std::error_code ec) { second.ready = ec; });
    for(int32_t i = 0; i < 40; ++i)
        h.advance(250ms);
}

bool announces_renamed_host(const std::vector<mdns_record_variant> &seen)
{
    return std::ranges::any_of(seen, [](const mdns_record_variant &rec)
    {
        const auto *srv = std::get_if<record_srv>(&rec);
        return srv && srv->name == "B._http._tcp.local." && srv->srv_name == "b-host.local.";
    });
}
}

TEST_CASE("two servers sharing a hostname and its address both go live", "[inproc][discovery]")
{
    outcome first;
    outcome second;
    run_two_owned_servers(first, second, "192.168.1.1");

    check_both_live(first, second);
}

TEST_CASE("a server sharing a hostname with a different address conflicts", "[inproc][discovery]")
{
    // The probes tie-break on their records and the lower set, here server A's, loses (RFC 6762 section 8.2.1).
    outcome first;
    outcome second;
    run_two_owned_servers(first, second, "192.168.1.2");

    CHECK(first.conflicted);
    CHECK_FALSE(second.conflicted);
}

TEST_CASE("two external servers sharing a hostname both go live", "[inproc][discovery]")
{
    outcome first;
    outcome second;
    run_two_servers_on_one_host(first, second,
        on_shared_host("A._http._tcp.local.", 8080, "192.168.1.1", host_ownership::external),
        on_shared_host("B._http._tcp.local.", 9090, "192.168.1.2", host_ownership::external));

    check_both_live(first, second);
}

TEST_CASE("an owned and an external server sharing a hostname both go live and only the owner publishes addresses",
          "[inproc][discovery]")
{
    outcome first;
    outcome second;
    std::vector<mdns_record_variant> seen;
    run_two_servers_on_one_host(first, second,
        on_shared_host("A._http._tcp.local.", 8080, "192.168.1.1", host_ownership::owned),
        on_shared_host("B._http._tcp.local.", 9090, "192.168.1.2", host_ownership::external),
        record_sink(seen));

    check_both_live(first, second);
    REQUIRE(holds_record<record_a>(seen));
    for(const auto &rec : seen)
    {
        if(const auto *a = std::get_if<record_a>(&rec))
            CHECK(a->address_string == "192.168.1.1");
    }
}

TEST_CASE("a server whose hostname conflicts goes live under the hostname its callback returns",
          "[inproc][discovery]")
{
    outcome first;
    outcome second;
    std::vector<mdns_record_variant> seen;
    run_with_second_renaming_its_hostname(first, second, seen);

    CHECK(second.conflicted);
    CHECK_FALSE(first.conflicted);
    REQUIRE(first.ready.has_value());
    REQUIRE(second.ready.has_value());
    CHECK_FALSE(*first.ready);
    CHECK_FALSE(*second.ready);
    CHECK(announces_renamed_host(seen));
}
