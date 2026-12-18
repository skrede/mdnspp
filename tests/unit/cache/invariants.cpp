#include "target_scan.h"

#include <map>
#include <random>
#include <string>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <optional>
#include <algorithm>

using namespace mdnspp;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

constexpr std::size_t total_cap = 12;
constexpr std::size_t origin_cap = 5;
constexpr std::size_t operation_count = 2000;
constexpr std::chrono::seconds grace{1};

class invariant_driver
{
public:
    explicit invariant_driver(uint32_t seed)
        : m_rng(seed)
        , m_cache(cache_options{.goodbye_grace = grace, .max_entries = total_cap, .max_entries_per_origin = origin_cap})
    {
    }

    void run(uint32_t seed)
    {
        for(std::size_t index = 0; index < operation_count; ++index)
        {
            INFO("seed " << seed << " operation " << index);
            step();
            check_bounds();
            check_targets();
            check_order();
        }
    }

private:
    std::mt19937 m_rng;
    record_cache<clock_type> m_cache;

    int32_t draw(int32_t low, int32_t high)
    {
        return std::uniform_int_distribution<int32_t>(low, high)(m_rng);
    }

    endpoint pick_origin()
    {
        return endpoint{.address = "192.0.2." + std::to_string(draw(1, 4)), .port = 5353};
    }

    std::string pick_name()
    {
        return "host" + std::to_string(draw(0, 5)) + ".local.";
    }

    std::string pick_address()
    {
        return "10.0.0." + std::to_string(draw(1, 4));
    }

    uint32_t pick_ttl()
    {
        constexpr uint32_t ttls[] = {1, 2, 5, 120};
        return ttls[draw(0, 3)];
    }

    void step()
    {
        int32_t roll = draw(0, 99);
        if(roll < 40)
            insert_positive();
        else if(roll < 60)
            insert_link();
        else if(roll < 75)
            insert_goodbye();
        else if(roll < 90)
            clock_type::advance(std::chrono::milliseconds(draw(0, 1500)));
        else
            m_cache.erase_expired();
    }

    void insert_link()
    {
        auto owner = "owner" + std::to_string(draw(0, 3)) + "._tcp.local.";
        auto target = "target" + std::to_string(draw(0, 3)) + ".local.";
        auto ttl = draw(0, 9) == 0 ? 0u : pick_ttl();
        auto port = static_cast<uint16_t>(draw(80, 81));
        m_cache.insert(draw(0, 1) == 1 ? mdns_record_variant{make_ptr_record(owner, target, ttl)}
                                       : mdns_record_variant{make_srv(owner, target, port, ttl)}, pick_origin());
    }

    void check_targets()
    {
        for(int32_t index = 0; index < 4; ++index)
        {
            dns_name target("target" + std::to_string(index) + ".local.");
            for(auto type : {dns_type::ptr, dns_type::srv})
            {
                auto indexed = access::owners_targeting(m_cache, target, type);
                std::ranges::sort(indexed);
                CHECK(indexed == scan_owners(m_cache, target, type));
            }
        }
    }

    void check_order()
    {
        auto entries = m_cache.snapshot();
        for(int32_t index = 1; index <= 4; ++index)
        {
            auto address = "192.0.2." + std::to_string(index);
            auto ordered = access::eviction_order_for_test(m_cache, address);
            auto held = std::ranges::count_if(entries, [&](const auto &e) { return e.origin.address == address; });
            CHECK(ordered.size() == static_cast<std::size_t>(held));
            for(const auto &entry : ordered)
            {
                CHECK(entry.origin.address == address);
                CHECK(std::ranges::count(entries, entry.record, &cache_entry::record) == 1);
            }
            CHECK(std::ranges::is_sorted(ordered, {}, &cache_entry::ttl_remaining));
        }
    }

    std::optional<cache_entry> cached(const std::string &name, const std::string &address)
    {
        for(const auto &entry : m_cache.snapshot())
        {
            const auto *a = std::get_if<record_a>(&entry.record);
            if(a && a->name == dns_name(name) && a->address_string == address)
                return entry;
        }
        return std::nullopt;
    }

    void insert_positive()
    {
        auto name = pick_name();
        auto address = pick_address();
        auto ttl = pick_ttl();
        m_cache.insert(make_a_record(name, address, ttl, dns_class::in, draw(0, 1) == 1), pick_origin());

        auto stored = cached(name, address);
        REQUIRE(stored.has_value());
        CHECK(stored->ttl_remaining == std::chrono::seconds(ttl));
    }

    void insert_goodbye()
    {
        auto name = pick_name();
        auto address = pick_address();
        auto before = cached(name, address);
        auto size_before = m_cache.snapshot().size();
        m_cache.insert(make_a_record(name, address, 0), pick_origin());

        auto after = cached(name, address);
        if(!before)
        {
            CHECK_FALSE(after.has_value());
            CHECK(m_cache.snapshot().size() == size_before);
            return;
        }
        REQUIRE(after.has_value());
        CHECK(after->ttl_remaining <= before->ttl_remaining);
        CHECK(after->ttl_remaining <= grace);
    }

    void check_bounds()
    {
        auto entries = m_cache.snapshot();
        std::map<std::string, std::size_t> per_origin;
        for(const auto &entry : entries)
            ++per_origin[entry.origin.address];

        CHECK(entries.size() <= total_cap);
        for(const auto &[address, count] : per_origin)
            CHECK(count <= origin_cap);
    }
};

}

TEST_CASE("cache caps, goodbye and insert rules hold over seeded random operation sequences",
          "[record_cache][invariants]")
{
    clock_guard cg;
    for(uint32_t seed = 1; seed <= 8; ++seed)
    {
        clock_type::reset();
        invariant_driver driver(seed);
        driver.run(seed);
    }
}
