#include "follow_up.h"

#include "monitor_detail/reconcile_rig.h"

#include <catch2/catch_test_macros.hpp>

#include <map>
#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using namespace mdnspp::test_support;
using packet_records = std::vector<mdnspp::mdns_record_variant>;
using event_log = std::map<std::string, std::vector<std::string>>;

constexpr const char *http = "_http._tcp.local";
constexpr const char *shared = "shared.local";
constexpr std::size_t bound_per_address = 3;

std::string address_text(std::size_t index)
{
    return "192.0.2." + std::to_string(index + 1);
}

struct fan_out_rig
{
    fan_out_rig(std::size_t instances, std::size_t addresses)
        : count(instances)
        , log()
        , f{logging(log), no_refresh_options(), roomy_cache()}
    {
        f.watch_and_start({http});
        for(std::size_t first = 0; first < count; first += 25)
            f.inject(response_packet(targeting(first, std::min<std::size_t>(25, count - first))));
        packet_records known;
        for(std::size_t i = 0; i < addresses; ++i)
            known.push_back(a_record(shared, address_text(i), 4500, false));
        f.inject(response_packet(known));
        REQUIRE(f.mon.services().size() == count);
        log.clear();
    }

    std::size_t reads_of(const packet_records &packet)
    {
        std::size_t before = f.mon.cache_reads_for_test();
        f.inject(response_packet(packet));
        return f.mon.cache_reads_for_test() - before;
    }

    std::size_t count;
    event_log log;
    monitor_fixture f;

private:
    static mdnspp::monitor_options logging(event_log &log)
    {
        mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
        opts.on_found = [&log](const mdnspp::resolved_service &svc) { log[svc.instance_name.str()].push_back("found"); };
        opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event event, mdnspp::dns_type type)
        {
            std::string verb = event == mdnspp::update_event::added ? "added " : "removed ";
            log[svc.instance_name.str()].push_back(verb + (type == mdnspp::dns_type::a ? "a" : "aaaa"));
        };
        return opts;
    }

    static mdnspp::cache_options roomy_cache()
    {
        return mdnspp::cache_options{.max_entries = 100000, .max_entries_per_origin = 100000};
    }

    static packet_records targeting(std::size_t first, std::size_t batch_size)
    {
        packet_records batch;
        for(std::size_t i = first; i < first + batch_size; ++i)
        {
            std::string name = "Inst-" + std::to_string(i) + "._http._tcp.local";
            batch.push_back(ptr_record(http, name, 4500));
            batch.push_back(srv_record(name, shared, 8080, 4500));
        }
        return batch;
    }
};

bool lists_only(const fan_out_rig &rig, const std::string &address)
{
    auto services = rig.f.mon.services();
    return std::ranges::all_of(services, [&](const mdnspp::resolved_service &svc) {
        return svc.ipv4_addresses == std::vector<std::string>{address};
    });
}

bool every_instance_logged(const fan_out_rig &rig, const std::vector<std::string> &expected)
{
    return rig.log.size() == rig.count && std::ranges::all_of(rig.log, [&](const auto &entry) {
        return entry.second == expected;
    });
}

std::size_t reads_of_new_address(std::size_t instances, std::size_t addresses)
{
    fan_out_rig rig{instances, addresses};
    std::size_t reads = rig.reads_of({a_record(shared, "192.0.2.200", 4500, false)});
    CHECK(every_instance_logged(rig, {"added a"}));
    return reads;
}

}

TEST_CASE("a repeated address of a host 100 listed instances target reads as few cached records as with 10",
          "[resolver_fan_out_cost]")
{
    fan_out_rig small_rig{10, 8};
    fan_out_rig large_rig{100, 8};
    auto repeated = packet_records{a_record(shared, address_text(0), 4500, false)};

    std::size_t small_reads = small_rig.reads_of(repeated);
    std::size_t large_reads = large_rig.reads_of(repeated);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= 8 * bound_per_address);
    CHECK(small_rig.log.empty());
    CHECK(large_rig.log.empty());
}

TEST_CASE("a repeated address of a listed instance publishes no new snapshot", "[resolver_fan_out_cost]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance());
    auto before = rig.rec.snapshot();

    rig.receive({make_a_record("host.local.", "192.0.2.10")});

    CHECK(rig.rec.snapshot() == before);
}

TEST_CASE("a new address reads the host's addresses once whatever the number of instances", "[resolver_fan_out_cost]")
{
    std::size_t small_growth = reads_of_new_address(10, 16) - reads_of_new_address(10, 4);
    std::size_t large_growth = reads_of_new_address(100, 16) - reads_of_new_address(100, 4);

    CHECK(small_growth == large_growth);
}

TEST_CASE("a new address of a shared host updates every instance that targets it", "[resolver_fan_out_cost]")
{
    fan_out_rig rig{10, 2};

    rig.f.inject(response_packet({a_record(shared, "192.0.2.200", 4500, false)}));

    CHECK(every_instance_logged(rig, {"added a"}));
    auto services = rig.f.mon.services();
    CHECK(std::ranges::all_of(services, [](const mdnspp::resolved_service &svc) {
        return svc.ipv4_addresses.size() == 3;
    }));
}

TEST_CASE("an address that supersedes the host's addresses through the cache-flush bit updates every instance",
          "[resolver_fan_out_cost]")
{
    fan_out_rig rig{10, 1};
    test_clock::advance(std::chrono::seconds{2});

    rig.f.inject(response_packet({a_record(shared, "192.0.2.200", 4500, true)}));

    CHECK(every_instance_logged(rig, {"removed a", "added a"}));
    CHECK(lists_only(rig, "192.0.2.200"));
}

TEST_CASE("an address that arrives before its SRV completes the instance when the SRV arrives",
          "[resolver_fan_out_cost]")
{
    monitor_fixture f{follow_up_support::with_mode(mdnspp::monitor_mode::observe), no_refresh_options()};
    f.watch_and_start({http});
    f.inject(response_packet({ptr_record(http, "Early._http._tcp.local", 4500), a_record(shared, "192.0.2.5", 4500)}));
    REQUIRE(f.mon.services().empty());

    f.inject(response_packet({srv_record("Early._http._tcp.local", shared, 8080, 4500)}));

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.5"});
}
