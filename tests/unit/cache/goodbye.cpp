#include "helpers.h"

#include <cstdint>

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("a goodbye never extends the remaining lifetime of a cached record", "[record_cache][goodbye]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 3), test_origin());

    clock_type::advance(2500ms);
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 0), test_origin());

    auto results = cache.find("myhost.local.", dns_type::a);
    REQUIRE(results.size() == 1);
    CHECK(results[0].ttl_remaining <= 500ms);
    CHECK(results[0].goodbye);
}

TEST_CASE("a goodbye shortens a long-lived record to the grace period", "[record_cache][goodbye]")
{
    clock_guard cg;
    std::vector<cache_entry> callback_entries;
    record_cache<clock_type> cache(record_expired_into(callback_entries));
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), test_origin());
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 0), test_origin());

    auto results = cache.find("myhost.local.", dns_type::a);
    REQUIRE(results.size() == 1);
    CHECK(results[0].ttl_remaining == 1s);
    CHECK(results[0].wire_ttl == 120);
    CHECK(results[0].goodbye);

    clock_type::advance(500ms);
    CHECK(cache.erase_expired().empty());

    clock_type::advance(500ms);
    CHECK(cache.erase_expired().size() == 1);
    CHECK(callback_entries.size() == 1);
    CHECK(cache.find("myhost.local.", dns_type::a).empty());
}

TEST_CASE("a second goodbye never lengthens the first", "[record_cache][goodbye]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), test_origin());
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 0), test_origin());

    clock_type::advance(600ms);
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 0), test_origin());

    auto results = cache.find("myhost.local.", dns_type::a);
    REQUIRE(results.size() == 1);
    CHECK(results[0].ttl_remaining <= 400ms);
    CHECK(results[0].goodbye);
}

TEST_CASE("a goodbye for a record that is not cached creates no entry", "[record_cache][goodbye]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 0), test_origin());

    CHECK(cache.find("myhost.local.", dns_type::a).empty());
    CHECK(cache.snapshot().empty());
}

TEST_CASE("a goodbye with other rdata leaves the cached record untouched", "[record_cache][goodbye]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_a_record("myhost.local.", "192.0.2.1", 120), test_origin());
    cache.insert(make_a_record("myhost.local.", "192.0.2.2", 0), test_origin());

    auto results = cache.find("myhost.local.", dns_type::a);
    REQUIRE(results.size() == 1);
    CHECK(results[0].ttl_remaining == 120s);
    CHECK_FALSE(results[0].goodbye);
}

TEST_CASE("a goodbye with the cache-flush bit flushes no other record of its key", "[record_cache][goodbye]")
{
    clock_guard cg;
    bool flushed = false;
    record_cache<clock_type> cache(flag_cache_flush(flushed));
    cache.insert(make_a_record("myhost.local.", "192.0.2.1", 120), origin_b());
    cache.insert(make_a_record("myhost.local.", "192.0.2.2", 120), origin_a());

    clock_type::advance(2s);
    cache.insert(make_a_record("myhost.local.", "192.0.2.2", 0, dns_class::in, true), origin_a());

    CHECK_FALSE(flushed);
    int32_t untouched = 0;
    for(const auto &entry : cache.find("myhost.local.", dns_type::a))
    {
        if(std::get<record_a>(entry.record).address_string != "192.0.2.1")
            continue;
        ++untouched;
        CHECK(entry.ttl_remaining >= 117s);
        CHECK_FALSE(entry.goodbye);
    }
    CHECK(untouched == 1);
}

TEST_CASE("a positive announcement after a goodbye rescues the record", "[record_cache][goodbye]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), test_origin());
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 0), test_origin());

    clock_type::advance(500ms);
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), test_origin());

    auto results = cache.find("myhost.local.", dns_type::a);
    REQUIRE(results.size() == 1);
    CHECK(results[0].ttl_remaining == 120s);
    CHECK_FALSE(results[0].goodbye);

    clock_type::advance(2s);
    CHECK(cache.erase_expired().empty());
}

TEST_CASE("a goodbye_grace beyond the clock range neither overflows nor extends", "[record_cache][goodbye]")
{
    clock_guard cg;
    constexpr auto huge = std::chrono::seconds::max();
    record_cache<clock_type> cache(cache_options{.goodbye_grace = huge});
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 120), test_origin());
    cache.insert(make_a_record("myhost.local.", "192.168.1.50", 0), test_origin());

    auto results = cache.find("myhost.local.", dns_type::a);
    REQUIRE(results.size() == 1);
    CHECK(results[0].ttl_remaining <= 120s);
    CHECK(results[0].goodbye);
}
