#include "helpers.h"

using namespace mdnspp;

namespace {

record_a stored_a(uint32_t ttl, std::string sender, bool flush = false)
{
    return record_a{
        .name = "myhost.local.",
        .ttl = ttl,
        .rclass = dns_class::in,
        .sender_address = std::move(sender),
        .cache_flush = flush,
        .address_string = "192.168.1.50",
    };
}

}

TEST_CASE("a refresh replaces the stored record data", "[record_cache][refresh]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(stored_a(120, "192.0.2.1"), origin_a());
    cache.insert(stored_a(300, "192.0.2.2"), origin_b());

    auto results = cache.find("myhost.local.", dns_type::a);
    REQUIRE(results.size() == 1);
    const auto &stored = std::get<record_a>(results[0].record);
    CHECK(stored.ttl == 300);
    CHECK(stored.sender_address == "192.0.2.2");
    CHECK(results[0].wire_ttl == 300);
    CHECK(results[0].origin == origin_b());
}

TEST_CASE("a refresh replaces the cache-flush flag of the stored record", "[record_cache][refresh]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(stored_a(120, "192.0.2.1"), origin_a());
    cache.insert(stored_a(120, "192.0.2.1", true), origin_a());

    auto flagged = cache.find("myhost.local.", dns_type::a);
    REQUIRE(flagged.size() == 1);
    CHECK(flagged[0].cache_flush);
    CHECK(std::get<record_a>(flagged[0].record).cache_flush);

    cache.insert(stored_a(120, "192.0.2.1"), origin_a());

    auto cleared = cache.find("myhost.local.", dns_type::a);
    REQUIRE(cleared.size() == 1);
    CHECK_FALSE(cleared[0].cache_flush);
    CHECK_FALSE(std::get<record_a>(cleared[0].record).cache_flush);
}
