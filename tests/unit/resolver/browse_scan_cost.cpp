#include "browse.h"

#include "mdnspp/records.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace browse_support;

constexpr std::size_t packet_size = 50;

std::string numbered(std::size_t i)
{
    return "I" + std::to_string(i) + "._http._tcp.local";
}

void collect_ptrs(browse_rig &rig, std::size_t count)
{
    for(std::size_t first = 0; first < count; first += packet_size)
    {
        std::vector<mdns_record_variant> records;
        for(std::size_t i = first; i < std::min(first + packet_size, count); ++i)
            records.push_back(ptr_record(http, numbered(i), 4500));
        rig.inject(response_packet(records));
    }
}

std::size_t reads_of(browse_rig &rig, std::vector<mdns_record_variant> records)
{
    auto before = rig.sd.browse_reads_for_test();
    rig.inject(response_packet(records));
    return rig.sd.browse_reads_for_test() - before;
}

template <typename Make>
std::size_t reads_after_ptrs(std::size_t count, Make make)
{
    browse_rig rig;
    rig.browse();
    collect_ptrs(rig, count);
    return reads_of(rig, {make(count)});
}

void collect_srvs(browse_rig &rig, std::size_t count)
{
    for(std::size_t first = 0; first < count; first += packet_size)
    {
        std::vector<mdns_record_variant> records;
        for(std::size_t i = first; i < std::min(first + packet_size, count); ++i)
            records.push_back(srv_record(numbered(i), host, 80, 4500));
        rig.inject(response_packet(records));
    }
}

std::size_t reads_of_fifth_presence_change(std::size_t bound)
{
    browse_rig rig;
    rig.browse();
    collect_srvs(rig, bound);
    for(const char *address : {"192.0.2.1", "192.0.2.2"})
    {
        rig.inject(response_packet({a_record(host, address, 4500)}));
        rig.inject(response_packet({a_record(host, address, 0)}));
    }
    auto reads = reads_of(rig, {a_record(host, "192.0.2.3", 4500)});

    rig.fire_silence();
    REQUIRE(rig.services.size() == bound);
    CHECK(std::ranges::all_of(rig.services, [](const resolved_service &service)
                              { return service.ipv4_addresses == std::vector<std::string>{"192.0.2.3"}; }));
    return reads;
}

}

TEST_CASE("an SRV of an instance no PTR names reads as few records with 1000 PTRs collected as with 100",
          "[resolver_browse_scan_cost]")
{
    auto other = [](std::size_t) { return srv_record("Other._ipp._tcp.local", "other.local", 631, 4500); };

    auto small_reads = reads_after_ptrs(100, other);
    auto large_reads = reads_after_ptrs(1000, other);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= 8);
}

TEST_CASE("a repeated PTR reads as few records with 1000 PTRs collected as with 100", "[resolver_browse_scan_cost]")
{
    auto repeated = [](std::size_t count) { return ptr_record(http, numbered(count - 1), 4500); };

    auto small_reads = reads_after_ptrs(100, repeated);
    auto large_reads = reads_after_ptrs(1000, repeated);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= 8);
}

TEST_CASE("a PTR goodbye reads as few records with 1000 PTRs collected as with 100", "[resolver_browse_scan_cost]")
{
    auto goodbye = [](std::size_t count) { return ptr_record(http, numbered(count - 1), 0); };

    auto small_reads = reads_after_ptrs(100, goodbye);
    auto large_reads = reads_after_ptrs(1000, goodbye);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= 8);
}

TEST_CASE("address presence changes past the limit read as few records with 500 instances bound to the host as with 100",
          "[resolver_browse_scan_cost]")
{
    auto small_reads = reads_of_fifth_presence_change(100);
    auto large_reads = reads_of_fifth_presence_change(500);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= 32);
}
