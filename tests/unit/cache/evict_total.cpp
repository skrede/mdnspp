#include "evict_helpers.h"

using namespace mdnspp;

TEST_CASE("the total cap evicts from the origin holding the most records", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 4, 4));

    insert_a(cache, "10.0.0.1", 100, origin_a());
    insert_a(cache, "10.0.0.2", 50, origin_a());
    insert_a(cache, "10.0.0.3", 80, origin_a());
    insert_a(cache, "10.0.1.1", 20, origin_b());
    CHECK(log.evict_calls == 0);

    insert_a(cache, "10.0.2.1", 120, origin_c());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");
    CHECK(cache.snapshot().size() == 4);
}

TEST_CASE("equal origin counts at the total cap evict from the inserting origin when it is among them",
          "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 4, 4));
    insert_a(cache, "10.0.0.1", 100, origin_a());
    insert_a(cache, "10.0.0.2", 90, origin_a());
    insert_a(cache, "10.0.1.1", 100, origin_b());
    insert_a(cache, "10.0.1.2", 80, origin_b());

    insert_a(cache, "10.0.1.3", 120, origin_b());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.1.2");
}

TEST_CASE("equal origin counts at the total cap evict from the smallest address otherwise",
          "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 4, 4));
    insert_a(cache, "10.0.0.1", 100, origin_b());
    insert_a(cache, "10.0.0.2", 90, origin_b());
    insert_a(cache, "10.0.1.1", 100, origin_a());
    insert_a(cache, "10.0.1.2", 80, origin_a());

    insert_a(cache, "10.0.2.1", 120, origin_c());

    REQUIRE(log.evicted.size() == 1);
    CHECK(log.evicted[0].origin.address == origin_a().address);
    CHECK(address_of(log.evicted[0]) == "10.0.1.2");
}

TEST_CASE("the insert that reaches the total cap evicts nothing and the next evicts one", "[record_cache][eviction]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 3, 3));

    insert_a(cache, "10.0.0.1", 120, origin_a());
    insert_a(cache, "10.0.1.1", 120, origin_b());
    insert_a(cache, "10.0.2.1", 120, origin_c());
    CHECK(log.evict_calls == 0);

    insert_a(cache, "10.0.0.2", 120, origin_a());
    CHECK(log.evict_calls == 1);
    CHECK(cache.snapshot().size() == 3);
}
