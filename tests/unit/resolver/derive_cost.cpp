#include "cost_rig.h"

#include "monitor_detail/reconcile_rig.h"

#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/record_cache_access.h"

#include <string>
#include <vector>
#include <cstddef>

using namespace mdnspp::test_support;

using namespace mdnspp;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

constexpr std::size_t bound = 16;

const dns_name derived_name{"Svc._http._tcp.local."};

struct counting_cache
{
    explicit counting_cache(std::size_t txt_variants)
        : txt_reads(0)
    {
        cache.insert(make_srv(derived_name.str(), "host.local.", 80), test_origin());
        cache.insert(make_a_record("host.local.", "192.0.2.10"), test_origin());
        for(std::size_t i = 0; i < txt_variants; ++i)
            cache.insert(make_txt(derived_name.str(), {{"k", std::to_string(i)}}), test_origin());
    }

    std::vector<mdnspp::detail::cached_record> find(const dns_name &name, dns_type type)
    {
        if(name == derived_name && type == dns_type::txt)
            ++txt_reads;
        return access::lookup(cache, name, type);
    }

    record_cache<clock_type> cache;
    std::size_t txt_reads;
};

std::size_t txt_reads_of_derivation(std::size_t txt_variants)
{
    counting_cache counted{txt_variants};
    auto find = [&counted](const dns_name &name, dns_type type) { return counted.find(name, type); };
    auto derived = mdnspp::detail::derive_instance("_http._tcp.local.", derived_name, find);
    CHECK(derived.txt_present);
    return counted.txt_reads;
}

std::size_t reads_of_touch(std::size_t cached)
{
    return cost_rig{cached}.reads_of({srv_record(alpha, "alpha.local", 8080, 4500)});
}

struct watch_rig
{
    explicit watch_rig(std::size_t instances)
        : count(instances)
        , found(0)
        , f{counting_found(found), no_refresh_options(), roomy_cache()}
    {
        f.start();
        for(std::size_t first = 0; first < count; first += 8)
            f.inject(response_packet(complete(first, std::min<std::size_t>(8, count - first))));
    }

    std::size_t reads_per_instance()
    {
        std::size_t before = f.mon.cache_reads_for_test();
        f.mon.watch(http);
        f.ex.drain_posted();
        CHECK(found == count);
        return (f.mon.cache_reads_for_test() - before) / count;
    }

    std::size_t count;
    std::size_t found;
    monitor_fixture f;

private:
    static mdnspp::monitor_options counting_found(std::size_t &found)
    {
        mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
        opts.on_found = [&found](const mdnspp::resolved_service &) { ++found; };
        return opts;
    }

    static mdnspp::cache_options roomy_cache()
    {
        return mdnspp::cache_options{.max_entries = 100000, .max_entries_per_origin = 100000};
    }

    static packet_records complete(std::size_t first, std::size_t batch_size)
    {
        packet_records batch;
        for(std::size_t i = first; i < first + batch_size; ++i)
        {
            std::string name = "Inst-" + std::to_string(i) + "._http._tcp.local";
            std::string host = "host-" + std::to_string(i) + ".local";
            batch.push_back(ptr_record(http, name, 4500));
            batch.push_back(srv_record(name, host, 8080, 4500));
            batch.push_back(a_record(host, "192.0.2.10", 4500));
        }
        return batch;
    }
};
}

TEST_CASE("a derivation reads an instance's TXT records once", "[resolver_derive_cost]")
{
    clock_guard cg;

    CHECK(txt_reads_of_derivation(3) == 1);
    CHECK(txt_reads_of_derivation(30) == 1);
}

TEST_CASE("resolving an instance reads its TXT records once", "[resolver_derive_cost]")
{
    clock_guard cg;
    counting_cache counted{30};
    auto find = [&counted](const dns_name &name, dns_type type) { return counted.find(name, type); };

    auto resolved = mdnspp::detail::resolve_instance(derived_name, find);

    CHECK(resolved.txt_present);
    CHECK(counted.txt_reads == 1);
}

TEST_CASE("touching a listed instance reads as few cached records with 1000 PTRs of its type cached as with 100",
          "[resolver_derive_cost]")
{
    std::size_t small_reads = reads_of_touch(100);
    std::size_t large_reads = reads_of_touch(1000);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= bound);
}

TEST_CASE("watching a type reads as few cached records per instance with 200 instances cached as with 100",
          "[resolver_derive_cost]")
{
    std::size_t small_reads = watch_rig{100}.reads_per_instance();
    std::size_t large_reads = watch_rig{200}.reads_per_instance();

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= bound);
}

TEST_CASE("an unchanged reconcile does not publish a new snapshot", "[resolver_derive_cost]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance());
    auto before = rig.rec.snapshot();

    rig.receive({make_txt("Other._ipp._tcp.local.", {{"k", "v"}})});

    CHECK(rig.rec.snapshot() == before);
}

TEST_CASE("a changed reconcile publishes a new snapshot", "[resolver_derive_cost]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance(8080));
    auto before = rig.rec.snapshot();

    rig.receive({make_srv(instance_name, "host.local.", 7070)});

    CHECK(rig.rec.snapshot() != before);
    REQUIRE(rig.rec.services().size() == 1);
    CHECK(rig.rec.services()[0].port == 7070);
}
