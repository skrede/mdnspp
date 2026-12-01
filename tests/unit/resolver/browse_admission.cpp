#include "browse.h"

#include "mdnspp/records.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace browse_support;

constexpr std::size_t record_cap = 4096;

std::string numbered(std::size_t i)
{
    return "I" + std::to_string(i) + "._http._tcp.local";
}

std::vector<std::byte> srv_packet(std::size_t first, std::size_t count, const std::string &target)
{
    std::vector<mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
        records.push_back(srv_record(numbered(i), target, 80, 4500));
    return response_packet(records);
}

std::vector<std::byte> triples_packet(std::size_t first, std::size_t count)
{
    std::vector<mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
    {
        records.push_back(ptr_record(http, numbered(i), 4500));
        records.push_back(srv_record(numbered(i), "h" + std::to_string(i) + ".local", 80, 4500));
        records.push_back(txt_record(numbered(i), {{"k", "v"}}, 4500));
    }
    return response_packet(records);
}

std::size_t reads_for_one_txt(std::size_t instances)
{
    browse_rig rig;
    rig.browse();
    for(std::size_t first = 0; first < instances; first += 30)
        rig.inject(triples_packet(first, std::min<std::size_t>(30, instances - first)));
    REQUIRE(rig.sd.results().size() == 3 * instances);

    auto before = rig.sd.browse_reads_for_test();
    rig.inject(response_packet({txt_record(numbered(0), {{"k", "other"}}, 4500)}));
    return rig.sd.browse_reads_for_test() - before;
}

std::size_t reads_for_address(browse_rig &rig, const char *address)
{
    auto before = rig.sd.browse_reads_for_test();
    rig.inject(response_packet({a_record(host, address, 4500)}));
    return rig.sd.browse_reads_for_test() - before;
}

const char *const subtype = "_printer._sub._http._tcp.local.";

std::size_t collected_after_goodbye_and_answer(bool goodbye)
{
    browse_rig rig;
    rig.browse(subtype);
    rig.inject(response_packet({ptr_record(subtype, instance, 4500)}));
    if(goodbye)
        rig.inject(response_packet({ptr_record(subtype, instance, 0)}));
    rig.inject(response_packet({srv_record(instance, host, 8080, 4500)}));
    return rig.sd.results().size();
}

}

TEST_CASE("a relevant packet's unrelated records are not collected", "[resolver_browse_admission]")
{
    std::size_t reported = 0;
    browse_rig rig{
        query_options{.on_record = [&reported](const endpoint &, const mdns_record_variant &) { ++reported; }}};
    rig.browse();

    std::vector<mdns_record_variant> records{ptr_record(http, instance, 4500)};
    for(std::size_t i = 0; i < 50; ++i)
        records.push_back(a_record("other" + std::to_string(i) + ".local", "192.0.2.9", 4500));
    rig.inject(response_packet(records));

    CHECK(rig.sd.results().size() == 1);
    CHECK(reported == 1);
}

TEST_CASE("a browse stops collecting at its record cap", "[resolver_browse_admission]")
{
    browse_rig rig;
    rig.browse();
    for(std::size_t first = 0; first < 6000; first += 100)
        rig.inject(srv_packet(first, 100, host));
    CHECK(rig.sd.results().size() == record_cap);

    auto restarts = rig.sd.timer().cancel_count();
    rig.inject(srv_packet(6000, 10, host));

    CHECK(rig.sd.results().size() == record_cap);
    CHECK(rig.sd.timer().cancel_count() == restarts);
}

TEST_CASE("an address of a host only another type's SRV targets is not collected", "[resolver_browse_admission]")
{
    browse_rig rig;
    rig.browse();

    rig.inject(response_packet({ptr_record(http, instance, 4500),
                                srv_record("Other._ipp._tcp.local", "other.local", 631, 4500),
                                a_record("other.local", "192.0.2.9", 4500)}));

    CHECK(rig.sd.results().size() == 1);
}

TEST_CASE("a relevant packet reads as few records with 3000 records collected as with 1000",
          "[resolver_browse_admission]")
{
    auto small = reads_for_one_txt(334);
    auto large = reads_for_one_txt(1000);

    CHECK(small == large);
    CHECK(large <= 32);
}

TEST_CASE("an address flood for a host many in-scope SRVs target reads the same per packet after the first",
          "[resolver_browse_admission]")
{
    browse_rig rig;
    rig.browse();
    for(std::size_t first = 0; first < 2000; first += 100)
        rig.inject(srv_packet(first, 100, host));

    reads_for_address(rig, "192.0.2.1");
    auto second = reads_for_address(rig, "192.0.2.2");
    auto third = reads_for_address(rig, "192.0.2.3");
    rig.fire_silence();

    CHECK(second == third);
    CHECK(third <= 32);
    REQUIRE(rig.services.size() == 2000);
    CHECK(std::ranges::all_of(rig.services, [](const resolved_service &service)
                              { return service.hostname == host && service.ipv4_addresses.size() == 3; }));
}

TEST_CASE("a pending question's answer is admitted and a stale one is not", "[resolver_browse_admission]")
{
    CHECK(collected_after_goodbye_and_answer(false) == 2);
    CHECK(collected_after_goodbye_and_answer(true) == 2);
}
