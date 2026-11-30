#include "helpers.h"

#include "mdnspp/detail/record_cache_access.h"

#include <algorithm>

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

const mdnspp::detail::cached_record &with_address(const std::vector<mdnspp::detail::cached_record> &found,
                                                  const std::string &address)
{
    return *std::ranges::find_if(found, [&](const mdnspp::detail::cached_record &cached) {
        return std::get<record_a>(cached.entry.record).address_string == address;
    });
}

}

TEST_CASE("lookup reports the flush mark of an aged entry and clears it on a refresh", "[record_cache][access]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_a_record("host.local.", "192.0.2.1"), origin_a());
    clock_type::advance(2s);
    cache.insert(make_a_record("host.local.", "192.0.2.2", 120, dns_class::in, true), origin_b());

    auto marked = access::lookup(cache, "host.local.", dns_type::a);
    CHECK(with_address(marked, "192.0.2.1").flush_pending);
    CHECK_FALSE(with_address(marked, "192.0.2.2").flush_pending);

    cache.insert(make_a_record("host.local.", "192.0.2.1"), origin_a());
    CHECK_FALSE(with_address(access::lookup(cache, "host.local.", dns_type::a), "192.0.2.1").flush_pending);
}

TEST_CASE("lookup reports strictly increasing generations and a refresh takes a new one", "[record_cache][access]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    for (auto address : {"192.0.2.1", "192.0.2.2", "192.0.2.3"})
        cache.insert(make_a_record("host.local.", address), origin_a());

    auto first = access::lookup(cache, "host.local.", dns_type::a);
    auto g1 = with_address(first, "192.0.2.1").generation;
    auto g2 = with_address(first, "192.0.2.2").generation;
    auto g3 = with_address(first, "192.0.2.3").generation;
    CHECK(g1 < g2);
    CHECK(g2 < g3);

    cache.insert(make_a_record("host.local.", "192.0.2.1"), origin_a());
    CHECK(with_address(access::lookup(cache, "host.local.", dns_type::a), "192.0.2.1").generation > g3);
}

TEST_CASE("lookup defaults to class IN and keeps the class in the key", "[record_cache][access]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_a_record("host.local.", "192.0.2.1"), origin_a());
    cache.insert(make_a_record("host.local.", "192.0.2.2", 120, static_cast<dns_class>(2u)), origin_a());

    auto found = access::lookup(cache, "host.local.", dns_type::a);
    REQUIRE(found.size() == 1);
    CHECK(std::get<record_a>(found[0].entry.record).address_string == "192.0.2.1");
    CHECK(access::lookup(cache, "host.local.", dns_type::a, static_cast<dns_class>(2u)).size() == 1);
}
