#include "evict_helpers.h"

#include "mdnspp/detail/record_cache_access.h"

#include <string>
#include <vector>
#include <cstddef>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

endpoint origin_at(std::size_t index)
{
    return endpoint{.address = "origin" + std::to_string(index), .port = 5353};
}

void insert_named(record_cache<clock_type> &cache, const std::string &name, const endpoint &origin)
{
    cache.insert(make_a_record(name, "10.0.0.1", 120), origin);
}

std::vector<std::string> addresses_in_order(const record_cache<clock_type> &cache, const endpoint &origin)
{
    std::vector<std::string> addresses;
    for(const auto &entry : access::eviction_order_for_test(cache, origin.address))
        addresses.push_back(address_of(entry));
    return addresses;
}

std::size_t visits_of_insert(record_cache<clock_type> &cache, const std::string &name, const endpoint &origin)
{
    auto before = access::eviction_visits(cache);
    insert_named(cache, name, origin);
    return access::eviction_visits(cache) - before;
}

std::size_t visits_at_origin_cap(std::size_t others)
{
    constexpr std::size_t cap = 16;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100000, cap));
    for(std::size_t index = 0; index < others; ++index)
        insert_named(cache, "other" + std::to_string(index) + ".local.", origin_at(1 + index / 15));
    for(std::size_t index = 0; index < cap; ++index)
        insert_named(cache, "own" + std::to_string(index) + ".local.", origin_at(0));
    auto visits = visits_of_insert(cache, "overflow.local.", origin_at(0));
    CHECK(log.evicted.size() == 1);
    return visits;
}

std::size_t visits_at_total_cap(std::size_t origins)
{
    eviction_log log;
    record_cache<clock_type> cache(capped(log, origins, origins));
    for(std::size_t index = 0; index < origins; ++index)
        insert_named(cache, "host" + std::to_string(index) + ".local.", origin_at(index));
    auto visits = visits_of_insert(cache, "newcomer.local.", origin_at(origins));
    CHECK(log.evicted.size() == 1);
    return visits;
}

}

TEST_CASE("an eviction at the per-origin cap examines as few records with 3000 records of other origins as with 1000",
          "[record_cache][eviction][cost]")
{
    clock_guard cg;
    auto small = visits_at_origin_cap(1000);
    auto large = visits_at_origin_cap(3000);
    CHECK(small == large);
    CHECK(large <= 4);
}

TEST_CASE("an eviction at the total cap examines as few origins with 3000 origins as with 1000",
          "[record_cache][eviction][cost]")
{
    clock_guard cg;
    auto small = visits_at_total_cap(1000);
    auto large = visits_at_total_cap(3000);
    CHECK(small == large);
    CHECK(large <= 4);
}

TEST_CASE("a refreshed record moves behind the other records of its origin", "[record_cache][eviction][order]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    for(const char *address : {"10.0.0.1", "10.0.0.2", "10.0.0.3"})
        insert_a(cache, address, 120, origin_a());
    insert_a(cache, "10.0.0.1", 120, origin_a());
    CHECK(addresses_in_order(cache, origin_a()) == std::vector<std::string>{"10.0.0.2", "10.0.0.3", "10.0.0.1"});

    insert_a(cache, "10.0.0.4", 120, origin_a());
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");
}

TEST_CASE("a goodbye moves a record to the front of its origin's order", "[record_cache][eviction][order]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    for(const char *address : {"10.0.0.1", "10.0.0.2", "10.0.0.3"})
        insert_a(cache, address, 120, origin_a());
    insert_a(cache, "10.0.0.3", 0, origin_a());
    CHECK(addresses_in_order(cache, origin_a()).front() == "10.0.0.3");

    insert_a(cache, "10.0.0.4", 120, origin_a());
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.3");
}

TEST_CASE("a cache-flush mark moves a record to the front of its origin's order", "[record_cache][eviction][order]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    clock_type::advance(2s);
    cache.insert(make_a_record("myhost.local.", "10.0.0.2", 120, dns_class::in, true), origin_a());
    cache.insert(make_a_record("other.local.", "10.0.0.3", 60), origin_a());
    CHECK(addresses_in_order(cache, origin_a()).front() == "10.0.0.1");

    insert_a(cache, "10.0.0.4", 120, origin_a());
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.1");
}

TEST_CASE("a refresh from another origin moves the record to that origin's order", "[record_cache][eviction][order]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.0.2", 120, origin_a());
    insert_a(cache, "10.0.0.1", 120, origin_b());

    CHECK(addresses_in_order(cache, origin_a()) == std::vector<std::string>{"10.0.0.2"});
    CHECK(addresses_in_order(cache, origin_b()) == std::vector<std::string>{"10.0.0.1"});
}

TEST_CASE("an eviction removes the record from the order and the ranking", "[record_cache][eviction][order]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 2, 2));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.0.2", 60, origin_a());
    insert_a(cache, "10.0.1.1", 120, origin_b());

    REQUIRE(log.evicted.size() == 1);
    CHECK(addresses_in_order(cache, origin_a()) == std::vector<std::string>{"10.0.0.1"});
    CHECK(addresses_in_order(cache, origin_b()) == std::vector<std::string>{"10.0.1.1"});
}
