#include "evict_helpers.h"

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("an origin at its cap evicts its soonest-expiring record", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.0.2", 60, origin_a());
    insert_a(cache, "10.0.0.3", 90, origin_a());
    insert_a(cache, "10.0.0.4", 120, origin_a());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");
    CHECK(log.expired.empty());
    CHECK(held_by(cache, origin_a()) == 3);
    CHECK(cache.find("myhost.local.", dns_type::a).size() == 3);
}

TEST_CASE("the insert that reaches the per-origin cap evicts nothing", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.0.2", 60, origin_a());
    insert_a(cache, "10.0.0.3", 90, origin_a());

    CHECK(log.evict_calls == 0);
    CHECK(held_by(cache, origin_a()) == 3);
}

TEST_CASE("a refresh at the per-origin cap evicts nothing", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.0.2", 60, origin_a());
    insert_a(cache, "10.0.0.3", 90, origin_a());
    insert_a(cache, "10.0.0.2", 60, origin_a());

    CHECK(log.evict_calls == 0);
    CHECK(held_by(cache, origin_a()) == 3);
}

TEST_CASE("an origin at its cap leaves the records of other origins alone", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    insert_a(cache, "10.0.1.1", 30, origin_b());
    for(const char *address : {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"})
        insert_a(cache, address, 120, origin_a());

    CHECK(held_by(cache, origin_a()) == 3);
    CHECK(held_by(cache, origin_b()) == 1);
    CHECK(log.evict_calls == 2);
    for(const auto &entry : log.evicted)
        CHECK(entry.origin.address == origin_a().address);
}

TEST_CASE("equal deadlines evict the record inserted earlier", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 2));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.0.2", 120, origin_a());
    insert_a(cache, "10.0.0.3", 120, origin_a());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.1");
}

TEST_CASE("a record past its deadline but not swept is evicted first", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 2));
    insert_a(cache, "10.0.0.1", 100, origin_a());
    insert_a(cache, "10.0.0.2", 10, origin_a());

    clock_type::advance(20s);
    insert_a(cache, "10.0.0.3", 100, origin_a());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");
    CHECK(log.expired.empty());
}

TEST_CASE("a refresh moving a record to an origin at its cap evicts from that origin", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 2));
    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.1.1", 100, origin_b());
    insert_a(cache, "10.0.1.2", 60, origin_b());

    insert_a(cache, "10.0.0.1", 120, origin_b());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.1.2");
    CHECK(held_by(cache, origin_a()) == 0);
    CHECK(held_by(cache, origin_b()) == 2);
}

TEST_CASE("a flood from one origin never displaces another origin", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 30, 10));
    for(int32_t i = 0; i < 5; ++i)
        insert_a(cache, "10.0.1." + std::to_string(i), 120, origin_b());

    for(int32_t i = 0; i < 50; ++i)
        insert_a(cache, "10.0.0." + std::to_string(i), 120, origin_a());

    CHECK(held_by(cache, origin_a()) == 10);
    CHECK(held_by(cache, origin_b()) == 5);
}
