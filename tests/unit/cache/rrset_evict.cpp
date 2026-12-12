#include "evict_helpers.h"

#include "monitor/helpers.h"

#include "mdnspp/detail/record_cache_access.h"

#include <string>
#include <cstddef>
#include <variant>
#include <system_error>

using namespace mdnspp;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

const std::error_code invalid = std::make_error_code(std::errc::invalid_argument);

cache_options rrset_capped(eviction_log &log, std::size_t rrset, std::size_t per_origin = 1024)
{
    auto opts = capped(log, 4096, per_origin);
    opts.max_entries_per_rrset = rrset;
    return opts;
}

std::size_t held_addresses(const record_cache<clock_type> &cache)
{
    return cache.find("myhost.local.", dns_type::a).size();
}

bool holds(const record_cache<clock_type> &cache, const std::string &address)
{
    for(const auto &entry : cache.find("myhost.local.", dns_type::a))
    {
        if(address_of(entry) == address)
            return true;
    }
    return false;
}

void pin_address(record_cache<clock_type> &cache, const std::string &address)
{
    access::set_pinned(cache, [address](const mdns_record_variant &rec)
    {
        return std::get<record_a>(rec).address_string == address;
    });
}

cache_options zero_rrset()
{
    return cache_options{.max_entries_per_rrset = 0};
}

}

TEST_CASE("a full set gives up a record of the origin that holds most of it", "[record_cache][rrset_evict]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(rrset_capped(log, 4));
    for(uint32_t i = 1; i <= 3; ++i)
        insert_a(cache, "10.0.0." + std::to_string(i), 100 + i, origin_a());
    insert_a(cache, "10.0.1.1", 50, origin_b());

    insert_a(cache, "10.0.0.4", 104, origin_a());
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.1");

    insert_a(cache, "10.0.1.2", 150, origin_b());
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");
    CHECK(holds(cache, "10.0.1.1"));
    CHECK(held_addresses(cache) == 4);
}

TEST_CASE("with equal counts the inserting origin gives up its own soonest-expiring record",
          "[record_cache][rrset_evict]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(rrset_capped(log, 4));
    insert_a(cache, "10.0.0.1", 10, origin_a());
    insert_a(cache, "10.0.0.2", 11, origin_a());
    insert_a(cache, "10.0.1.1", 100, origin_b());
    insert_a(cache, "10.0.1.2", 101, origin_b());

    insert_a(cache, "10.0.1.3", 102, origin_b());

    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.1.1");
}

TEST_CASE("a pinned record of a full set is given up only when every candidate is pinned",
          "[record_cache][rrset_evict]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> unpinned_exists(rrset_capped(log, 3));
    pin_address(unpinned_exists, "10.0.0.1");
    for(uint32_t i = 1; i <= 3; ++i)
        insert_a(unpinned_exists, "10.0.0." + std::to_string(i), 10 * i, origin_a());

    insert_a(unpinned_exists, "10.0.0.4", 40, origin_a());
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.2");

    record_cache<clock_type> all_pinned(rrset_capped(log, 3));
    access::set_pinned(all_pinned, [](const mdns_record_variant &) { return true; });
    for(uint32_t i = 1; i <= 3; ++i)
        insert_a(all_pinned, "10.0.0." + std::to_string(i), 10 * i, origin_a());

    insert_a(all_pinned, "10.0.0.4", 40, origin_a());
    REQUIRE(log.evicted.size() == 1);
    CHECK(address_of(log.evicted[0]) == "10.0.0.1");
}

TEST_CASE("an origin at its cap that inserts into a full set evicts two records", "[record_cache][rrset_evict]")
{
    clock_guard cg;
    eviction_log log;
    record_cache<clock_type> cache(rrset_capped(log, 3, 4));
    insert_a(cache, "10.0.0.1", 100, origin_a());
    insert_a(cache, "10.0.0.2", 101, origin_a());
    insert_a(cache, "10.0.1.1", 200, origin_b());
    for(uint32_t i = 0; i < 3; ++i)
        cache.insert(make_a_record("other" + std::to_string(i) + ".local.", "10.0.2." + std::to_string(i), 300 + i),
                     origin_b());
    REQUIRE(log.evict_calls == 0);

    insert_a(cache, "10.0.1.2", 400, origin_b());

    REQUIRE(log.evict_calls == 1);
    REQUIRE(log.evicted.size() == 2);
    CHECK(address_of(log.evicted[0]) == "10.0.0.1");
    CHECK(address_of(log.evicted[1]) == "10.0.1.1");
    CHECK(held_by(cache, origin_b()) == 4);
}

TEST_CASE("a zero cap per record set is rejected and clamped to 32", "[record_cache][rrset_evict][validate]")
{
    clock_guard cg;
    mock_executor ex;
    std::error_code ec;

    CHECK_THROWS_AS(record_cache<clock_type>(zero_rrset()), std::system_error);
    CHECK_THROWS_AS(test_monitor(ex, {}, {}, {}, zero_rrset()), std::system_error);
    test_monitor mon{ex, mdnspp::monitor_options{}, mdnspp::socket_options{}, mdnspp::mdns_options{}, zero_rrset(), ec};
    CHECK(ec == invalid);

    ec.clear();
    record_cache<clock_type> cache(zero_rrset(), ec);
    CHECK(ec == invalid);
    for(uint32_t i = 0; i < 40; ++i)
        insert_a(cache, "10.0.0." + std::to_string(i), 120, origin_a());
    CHECK(held_addresses(cache) == 32);
}
