#include "evict_helpers.h"

#include "mdnspp/detail/record_cache_access.h"

#include <memory>
#include <algorithm>

using namespace mdnspp;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

struct pin_probe
{
    std::vector<std::string> asked;
    std::size_t depth;
    std::size_t deepest;

    pin_probe()
        : asked()
        , depth(0)
        , deepest(0)
    {
    }
};

dns_name name_of(const mdns_record_variant &rec)
{
    return std::get<record_a>(rec).name;
}

void pin_name(record_cache<clock_type> &cache, const std::string &pinned, pin_probe &probe)
{
    access::set_pinned(cache, [&probe, pinned](const mdns_record_variant &rec) {
        ++probe.depth;
        probe.deepest = std::max(probe.deepest, probe.depth);
        probe.asked.push_back(std::string(std::string_view(name_of(rec))));
        --probe.depth;
        return name_of(rec) == dns_name(pinned);
    });
}

cache_options reentrant_options(const std::unique_ptr<record_cache<clock_type>> &cache, std::size_t &sees_inserted)
{
    return cache_options{
        .on_evicted = [&](std::vector<cache_entry>) {
            (void)cache->snapshot();
            if(!cache->find("last.local.", dns_type::a).empty())
                ++sees_inserted;
        },
        .max_entries = 100,
        .max_entries_per_origin = 3,
    };
}

void fill_three(record_cache<clock_type> &cache, uint32_t keep_ttl)
{
    cache.insert(make_a_record("keep.local.", "10.0.0.1", keep_ttl), origin_a());
    cache.insert(make_a_record("other.local.", "10.0.0.2", 60), origin_a());
    cache.insert(make_a_record("other2.local.", "10.0.0.3", 90), origin_a());
}

}

TEST_CASE("eviction takes an unpinned record before a pinned one", "[record_cache][eviction][pinned]")
{
    clock_guard cg;
    eviction_log log;
    pin_probe probe;
    record_cache<clock_type> cache(capped(log, 100, 3));
    pin_name(cache, "keep.local.", probe);

    fill_three(cache, 10);
    cache.insert(make_a_record("fourth.local.", "10.0.0.4", 120), origin_a());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");
    CHECK(cache.find("keep.local.", dns_type::a).size() == 1);
}

TEST_CASE("when only pinned records remain the soonest pinned record is evicted", "[record_cache][eviction][pinned]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));
    access::set_pinned(cache, [](const mdns_record_variant &) { return true; });

    fill_three(cache, 10);
    cache.insert(make_a_record("fourth.local.", "10.0.0.4", 120), origin_a());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.1");
}

TEST_CASE("a cache without a pinned predicate evicts by policy alone", "[record_cache][eviction][pinned]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(capped(log, 100, 3));

    fill_three(cache, 10);
    cache.insert(make_a_record("fourth.local.", "10.0.0.4", 120), origin_a());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.1");
}

TEST_CASE("the pinned predicate is asked about candidates in eviction order until one is unpinned",
          "[record_cache][eviction][pinned]")
{
    clock_guard cg;
    eviction_log log;
    pin_probe probe;
    record_cache<clock_type> cache(capped(log, 100, 3));
    pin_name(cache, "keep.local.", probe);

    fill_three(cache, 10);
    cache.insert(make_a_record("fourth.local.", "10.0.0.4", 120), origin_a());

    CHECK(probe.asked == std::vector<std::string>{"keep.local.", "other.local."});
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");
}

TEST_CASE("the pinned predicate runs once at a time and the callbacks after it may use the cache",
          "[record_cache][eviction][pinned]")
{
    clock_guard cg;
    pin_probe probe;
    std::size_t sees_inserted = 0;
    std::unique_ptr<record_cache<clock_type>> cache;
    cache = std::make_unique<record_cache<clock_type>>(reentrant_options(cache, sees_inserted));
    pin_name(*cache, "keep.local.", probe);

    fill_three(*cache, 10);
    for(std::size_t i = 0; i < 5; ++i)
        cache->insert(make_a_record("last.local.", "10.0.1." + std::to_string(i), 120), origin_a());

    CHECK(probe.deepest == 1);
    CHECK(sees_inserted == 5);
    CHECK(cache->snapshot().size() == 3);
}
