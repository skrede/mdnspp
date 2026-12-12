#include "inproc_bus/helpers.h"

#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"

#include "mdnspp/detail/ip_address_ops.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

constexpr std::size_t address_count = 120;

service_info many_address_service()
{
    service_info info = make_service("Many._http._tcp.local.", "_http._tcp.local.", "many.local.", 8080);
    for(std::size_t i = 1; i <= address_count; ++i)
    {
        ip_address address = make_ip_address("2001:db8::");
        address.bytes[15] = static_cast<std::byte>(i);
        info.addresses.push_back(address);
    }
    return info;
}

cache_options roomy_cache()
{
    cache_options opts;
    opts.max_entries_per_rrset = 2 * address_count;
    return opts;
}

std::vector<std::string> sorted(std::vector<std::string> texts)
{
    std::ranges::sort(texts);
    return texts;
}

std::vector<std::string> expected_texts()
{
    std::vector<std::string> texts;
    for(const ip_address &address : many_address_service().addresses)
    {
        if(address.family == address_family::ipv6)
            texts.push_back(detail::format_ip_address(address));
    }
    return sorted(std::move(texts));
}

std::vector<std::string> cached_ipv6(const inproc_monitor &monitor)
{
    const std::vector<resolved_service> services = monitor.services();
    REQUIRE(services.size() == 1);
    return sorted(services.front().ipv6_addresses);
}

std::size_t answered_aaaa(const std::vector<mdns_record_variant> &records)
{
    return static_cast<std::size_t>(std::ranges::count_if(records, [](const mdns_record_variant &rv)
    {
        return std::holds_alternative<record_aaaa>(rv);
    }));
}

void ignore_results(std::error_code, std::vector<mdns_record_variant>)
{
}

struct announced_service
{
    announced_service()
        : h{}
        , server{h.make_server(many_address_service())}
        , watcher{h, "_http._tcp.local.", discover_opts(), fast_scheduler_opts(), roomy_cache()}
    {
        server.async_start();
        h.advance_to_live(server);
        h.advance(past_multicast_limit);
    }

    inproc_harness h;
    inproc_server server;
    live_monitor watcher;
};

}

TEST_CASE("a monitor caches all 120 addresses of an announcement burst", "[inproc][all_addresses]")
{
    announced_service s;
    CHECK(cached_ipv6(s.watcher.monitor) == expected_texts());
}

TEST_CASE("a later answer burst evicts none of the 120 cached addresses", "[inproc][all_addresses]")
{
    announced_service s;
    s.h.advance(2000ms);
    auto querier = s.h.make_querier(query_options{.silence_timeout = 10s});
    querier.async_query("many.local.", dns_type::aaaa, ignore_results);
    s.h.advance(200ms);
    CHECK(answered_aaaa(querier.results()) == address_count);
    s.h.advance(3000ms);
    CHECK(cached_ipv6(s.watcher.monitor) == expected_texts());
}
