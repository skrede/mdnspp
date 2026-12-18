#include "helpers.h"

#include <memory>
#include <string>
#include <cstddef>
#include <algorithm>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

std::chrono::nanoseconds remaining_of(const record_cache<clock_type> &cache, const std::string &address)
{
    auto results = cache.find("myhost.local.", dns_type::a);
    auto it = std::ranges::find_if(results, [&](const cache_entry &entry) {
        return std::get<record_a>(entry.record).address_string == address;
    });
    return it->ttl_remaining;
}

}

TEST_CASE("the flush deadline is one second whatever goodbye_grace is", "[record_cache][cache_flush]")
{
    clock_guard cg;
    record_cache<clock_type> cache(cache_options{.goodbye_grace = std::chrono::seconds(3)});

    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), origin_a());
    clock_type::advance(2s);
    cache.insert(make_a_record("myhost.local.", "192.168.1.60", 120, dns_class::in, true), origin_b());

    CHECK(remaining_of(cache, "192.168.1.50") == 1s);

    clock_type::advance(1s);
    auto expired = cache.erase_expired();
    REQUIRE(expired.size() == 1);
    CHECK(std::get<record_a>(expired[0].record).address_string == "192.168.1.50");
}

TEST_CASE("a flush with the largest goodbye_grace still expires the flushed record after one second",
          "[record_cache][cache_flush]")
{
    clock_guard cg;
    record_cache<clock_type> cache(cache_options{.goodbye_grace = std::chrono::seconds::max()});

    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), origin_a());
    clock_type::advance(2s);
    cache.insert(make_a_record("myhost.local.", "192.168.1.60", 120, dns_class::in, true), origin_b());

    clock_type::advance(1s);
    CHECK(cache.erase_expired().size() == 1);
}

TEST_CASE("a record aged exactly one second is spared and one nanosecond more is marked",
          "[record_cache][cache_flush]")
{
    clock_guard cg;
    std::vector<cache_entry> flushed;
    record_cache<clock_type> cache(cache_options{
        .on_cache_flush = [&](const cache_entry &, std::vector<cache_entry> affected) { flushed = std::move(affected); },
    });

    cache.insert(make_a_record("myhost.local.", "192.0.2.1", 120), origin_a());
    clock_type::advance(1ns);
    cache.insert(make_a_record("myhost.local.", "192.0.2.2", 120), origin_a());
    clock_type::advance(1s);
    cache.insert(make_a_record("myhost.local.", "192.0.2.3", 120, dns_class::in, true), origin_b());

    REQUIRE(flushed.size() == 1);
    CHECK(std::get<record_a>(flushed[0].record).address_string == "192.0.2.1");
    CHECK(remaining_of(cache, "192.0.2.2") > 1s);
}

TEST_CASE("the cache-flush bit on a PTR record marks nothing", "[record_cache][cache_flush]")
{
    clock_guard cg;
    bool called = false;
    record_cache<clock_type> cache(flag_cache_flush(called));
    auto flagged = make_ptr_record("_http._tcp.local.", "b._http._tcp.local.");
    flagged.cache_flush = true;

    cache.insert(make_ptr_record("_http._tcp.local.", "a._http._tcp.local."), origin_a());
    clock_type::advance(2s);
    cache.insert(std::move(flagged), origin_b());

    CHECK_FALSE(called);
    for(const auto &entry : cache.find("_http._tcp.local.", dns_type::ptr))
        CHECK(entry.ttl_remaining >= 118s);
}

TEST_CASE("on_cache_flush runs unlocked so the callback can read the cache", "[record_cache][cache_flush]")
{
    clock_guard cg;
    std::size_t seen = 0;
    std::unique_ptr<record_cache<clock_type>> cache;
    cache = std::make_unique<record_cache<clock_type>>(cache_options{
        .on_cache_flush = [&](const cache_entry &, std::vector<cache_entry>) {
            seen = cache->find("myhost.local.", dns_type::a).size();
        },
    });

    cache->insert(make_a_record("myhost.local.", "192.0.2.1", 120), origin_a());
    clock_type::advance(2s);
    cache->insert(make_a_record("myhost.local.", "192.0.2.2", 120, dns_class::in, true), origin_b());

    CHECK(seen == 2);
}

TEST_CASE("cache-flush does not affect entries with different name or type", "[record_cache][cache_flush]")
{
    clock_guard cg;
    record_cache<clock_type> cache;

    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), origin_a());
    cache.insert(make_ptr_record("myhost.local.", "service._tcp.local."), origin_a());
    cache.insert(make_a_record("other.local.", "10.0.0.1", 120), origin_a());

    clock_type::advance(2s);
    cache.insert(make_a_record("myhost.local.", "192.168.1.60", 120, dns_class::in, true), origin_b());

    clock_type::advance(1s);
    auto expired = cache.erase_expired();

    CHECK(expired.size() == 1);
    CHECK(std::get<record_a>(expired[0].record).address_string == "192.168.1.50");
    CHECK(cache.find("myhost.local.", dns_type::ptr).size() == 1);
    CHECK(cache.find("other.local.", dns_type::a).size() == 1);
}

TEST_CASE("records received within the last second are exempt from cache-flush", "[record_cache][cache_flush]")
{
    clock_guard cg;
    record_cache<clock_type> cache;

    // RFC 6762 section 10.2 marks only records received more than one second ago
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), origin_a());
    clock_type::advance(500ms);
    cache.insert(make_a_record("myhost.local.", "192.168.1.60", 120, dns_class::in, true), origin_b());

    clock_type::advance(5s);
    auto expired = cache.erase_expired();

    CHECK(expired.empty());
    CHECK(cache.find("myhost.local.", dns_type::a).size() == 2);
}

TEST_CASE("on_cache_flush is not fired for exempt young records", "[record_cache][cache_flush]")
{
    clock_guard cg;
    bool called = false;
    record_cache<clock_type> cache(flag_cache_flush(called));

    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), origin_a());
    // No advance: the existing record is younger than one second
    cache.insert(make_a_record("myhost.local.", "192.168.1.60", 120, dns_class::in, true), origin_b());

    CHECK_FALSE(called);
}

TEST_CASE("a flush never lengthens a record with less than a second left", "[record_cache][cache_flush]")
{
    clock_guard cg;
    bool called = false;
    record_cache<clock_type> cache(flag_cache_flush(called));

    cache.insert(make_a_record("myhost.local.", "192.0.2.1", 3), origin_a());
    clock_type::advance(2500ms);
    cache.insert(make_a_record("myhost.local.", "192.0.2.2", 120, dns_class::in, true), origin_b());

    CHECK_FALSE(called);
    CHECK(remaining_of(cache, "192.0.2.1") == 500ms);
}

TEST_CASE("a record already marked is not reported or moved by a second flush", "[record_cache][cache_flush]")
{
    clock_guard cg;
    int32_t calls = 0;
    record_cache<clock_type> cache(cache_options{
        .on_cache_flush = [&](const cache_entry &, std::vector<cache_entry>) { ++calls; },
    });

    cache.insert(make_a_record("myhost.local.", "192.0.2.1", 120), origin_a());
    clock_type::advance(2s);
    cache.insert(make_a_record("myhost.local.", "192.0.2.2", 120, dns_class::in, true), origin_b());
    clock_type::advance(300ms);
    cache.insert(make_a_record("myhost.local.", "192.0.2.3", 120, dns_class::in, true), origin_c());

    CHECK(calls == 1);
    clock_type::advance(700ms);
    auto expired = cache.erase_expired();
    REQUIRE(expired.size() == 1);
    CHECK(std::get<record_a>(expired[0].record).address_string == "192.0.2.1");
}
