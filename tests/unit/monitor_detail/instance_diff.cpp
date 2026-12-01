#include "mdnspp/detail/instance_diff.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <compare>
#include <cstddef>
#include <optional>
#include <algorithm>

using namespace mdnspp;
using namespace std::chrono_literals;
using mdnspp::detail::instance_change;
using changes = std::vector<instance_change>;

namespace {

constexpr auto added = update_event::added;
constexpr auto removed = update_event::removed;

struct counted
{
    static inline std::size_t comparisons = 0;

    std::size_t value;

    bool operator==(const counted &other) const { return ++comparisons, value == other.value; }

    std::strong_ordering operator<=>(const counted &other) const
    {
        ++comparisons;
        return value <=> other.value;
    }
};

std::vector<counted> sorted_values(std::size_t count)
{
    std::vector<counted> values(count);
    for(std::size_t i = 0; i < count; ++i)
        values[i].value = i;
    return values;
}

resolved_service base_service()
{
    resolved_service svc;
    svc.instance_name = "Svc._http._tcp.local.";
    svc.hostname = "host.local.";
    svc.port = 80;
    svc.txt_entries = {{"a", "1"}, {"b", "2"}};
    svc.ipv4_addresses = {"192.0.2.1"};
    svc.ipv6_addresses = {"2001:db8::1"};
    svc.ttl_remaining = 100s;
    svc.wire_ttl = 120;
    return svc;
}

}

TEST_CASE("equal states and states differing only in lifetime or interface give no change", "[monitor_diff]")
{
    auto before = base_service();
    auto after = base_service();
    CHECK(detail::diff_instance(before, after).empty());

    after.ttl_remaining = 5s;
    after.wire_ttl = 4500;
    after.source_interface.name = "eth1";
    CHECK(detail::diff_instance(before, after).empty());
}

TEST_CASE("a changed port or hostname removes then adds the SRV", "[monitor_diff]")
{
    auto before = base_service();
    auto moved = base_service();
    moved.port = 8080;
    auto renamed = base_service();
    renamed.hostname = "other.local.";

    changes expected{{removed, dns_type::srv}, {added, dns_type::srv}};
    CHECK(detail::diff_instance(before, moved) == expected);
    CHECK(detail::diff_instance(before, renamed) == expected);
}

TEST_CASE("a changed priority or weight alone removes then adds the SRV", "[monitor_diff]")
{
    auto before = base_service();
    auto reprioritized = base_service();
    reprioritized.priority = 2;
    auto reweighted = base_service();
    reweighted.weight = 5;

    changes expected{{removed, dns_type::srv}, {added, dns_type::srv}};
    CHECK(detail::diff_instance(before, reprioritized) == expected);
    CHECK(detail::diff_instance(before, reweighted) == expected);
}

TEST_CASE("a replaced address gives removed then added and a new family gives added only", "[monitor_diff]")
{
    auto before = base_service();
    auto replaced = base_service();
    replaced.ipv4_addresses = {"192.0.2.2"};
    auto extended = base_service();
    extended.ipv6_addresses.push_back("2001:db8::2");

    CHECK(detail::diff_instance(before, replaced) == changes{{removed, dns_type::a}, {added, dns_type::a}});
    CHECK(detail::diff_instance(before, extended) == changes{{added, dns_type::aaaa}});
}

TEST_CASE("address lists in sorted order compare as sets", "[monitor_diff]")
{
    auto before = base_service();
    before.ipv4_addresses = {"192.0.2.1", "192.0.2.2"};
    auto after = base_service();
    after.ipv4_addresses = {"192.0.2.2", "192.0.2.1"};
    std::ranges::sort(after.ipv4_addresses);

    CHECK(detail::diff_instance(before, after).empty());
}

TEST_CASE("address lists are compared in linear time", "[monitor_diff]")
{
    auto from = sorted_values(256);
    counted::comparisons = 0;

    CHECK_FALSE(detail::lacks_any(from, sorted_values(256)));
    CHECK(counted::comparisons <= 1024);
}

TEST_CASE("a changed TXT record lists removed txt then added txt", "[monitor_diff]")
{
    auto before = base_service();
    auto added_key = base_service();
    added_key.txt_entries.push_back({"c", std::nullopt});
    auto changed = base_service();
    changed.txt_entries[1].value = "9";

    changes expected{{removed, dns_type::txt}, {added, dns_type::txt}};
    CHECK(detail::diff_instance(before, added_key) == expected);
    CHECK(detail::diff_instance(before, changed) == expected);
}

TEST_CASE("a TXT key dropped in a new record lists removed then added txt", "[monitor_diff]")
{
    auto before = base_service();
    auto dropped = base_service();
    dropped.txt_entries = {{"a", "1"}};

    CHECK(detail::diff_instance(before, dropped) == changes{{removed, dns_type::txt}, {added, dns_type::txt}});
}

TEST_CASE("a TXT record that appears is only added and one that disappears is only removed", "[monitor_diff]")
{
    auto filled = base_service();
    auto empty = base_service();
    empty.txt_entries.clear();

    CHECK(detail::diff_instance(empty, filled) == changes{{added, dns_type::txt}});
    CHECK(detail::diff_instance(filled, empty) == changes{{removed, dns_type::txt}});
}

TEST_CASE("every change at once lists all removals before all additions in a fixed type order", "[monitor_diff]")
{
    auto before = base_service();
    auto after = base_service();
    after.port = 8080;
    after.txt_entries = {{"c", "3"}};
    after.ipv4_addresses = {"192.0.2.2"};
    after.ipv6_addresses = {"2001:db8::2"};

    changes expected{{removed, dns_type::srv}, {removed, dns_type::txt}, {removed, dns_type::a},
                     {removed, dns_type::aaaa}, {added, dns_type::srv}, {added, dns_type::txt},
                     {added, dns_type::a}, {added, dns_type::aaaa}};
    CHECK(detail::diff_instance(before, after) == expected);
}
