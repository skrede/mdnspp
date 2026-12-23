#include "target_scan.h"

#include "mdnspp/detail/record_cache_targets.h"

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

void insert_srv(record_cache<clock_type> &cache, const char *owner, const char *target, uint16_t port,
                uint32_t ttl = 120, bool flush = false)
{
    auto srv = make_srv(owner, target, port, ttl);
    srv.cache_flush = flush;
    cache.insert(std::move(srv), origin_a());
}

}

TEST_CASE("the index counts each record naming a target and forgets an owner with its last record",
          "[record_cache][targets]")
{
    mdnspp::detail::record_target_index index;
    auto first = mdns_record_variant{make_srv("inst.local.", "host.local.", 80)};
    auto second = mdns_record_variant{make_srv("inst.local.", "host.local.", 81)};
    index.note_added(first);
    index.note_added(second);
    index.note_added(mdns_record_variant{make_a_record("host.local.", "192.0.2.1")});
    CHECK(index.size() == 2);
    CHECK(index.owners("HOST.local", dns_type::srv) == std::vector<dns_name>{"inst.local."});
    CHECK(index.owners("host.local.", dns_type::ptr).empty());

    index.note_removed(first);
    CHECK(index.owners("host.local.", dns_type::srv).size() == 1);
    index.note_removed(second);
    CHECK(index.owners("host.local.", dns_type::srv).empty());
    CHECK(index.size() == 0);
}

TEST_CASE("owners_targeting reports PTR and SRV owners and each owner once", "[record_cache][targets]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_ptr_record("_http._tcp.local.", "inst._http._tcp.local."), origin_a());
    cache.insert(make_ptr_record("_sub._http._tcp.local.", "inst._http._tcp.local."), origin_b());
    insert_srv(cache, "inst._http._tcp.local.", "host.local.", 80);
    insert_srv(cache, "inst._http._tcp.local.", "host.local.", 81);

    CHECK(indexed_owners(cache, "inst._http._tcp.local.", dns_type::ptr).size() == 2);
    CHECK(indexed_owners(cache, "host.local.", dns_type::srv).size() == 1);
    CHECK(indexed_owners(cache, "host.local.", dns_type::ptr).empty());
    for(auto target : {"inst._http._tcp.local.", "host.local.", "other.local."})
        check_index_matches_scan(cache, target);

    auto removed = access::remove(cache, make_srv("inst._http._tcp.local.", "host.local.", 80));
    REQUIRE(removed.size() == 1);
    CHECK(indexed_owners(cache, "host.local.", dns_type::srv).size() == 1);
    check_index_matches_scan(cache, "host.local.");

    access::remove(cache, make_srv("inst._http._tcp.local.", "host.local.", 81));
    CHECK(indexed_owners(cache, "host.local.", dns_type::srv).empty());
    check_index_matches_scan(cache, "host.local.");
}

TEST_CASE("a refresh in another case spelling leaves one owner", "[record_cache][targets]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_ptr_record("_http._tcp.local.", "Inst._http._tcp.local."), origin_a());
    cache.insert(make_ptr_record("_HTTP._tcp.local.", "INST._http._tcp.local."), origin_a());

    CHECK(indexed_owners(cache, "inst._http._tcp.local.", dns_type::ptr).size() == 1);
    check_index_matches_scan(cache, "inst._http._tcp.local.");
}

TEST_CASE("a goodbye past its grace and the expiry that follows drop the owner", "[record_cache][targets]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_ptr_record("_http._tcp.local.", "inst._http._tcp.local."), origin_a());
    cache.insert(make_ptr_record("_http._tcp.local.", "inst._http._tcp.local.", 0), origin_a());
    clock_type::advance(2s);
    check_index_matches_scan(cache, "inst._http._tcp.local.");

    cache.erase_expired();
    CHECK(indexed_owners(cache, "inst._http._tcp.local.", dns_type::ptr).empty());
    check_index_matches_scan(cache, "inst._http._tcp.local.");
}

TEST_CASE("a flush-bit supersession past one second moves the owner to the new target", "[record_cache][targets]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    insert_srv(cache, "inst._http._tcp.local.", "old.local.", 80);
    clock_type::advance(2s);
    insert_srv(cache, "inst._http._tcp.local.", "new.local.", 80, 120, true);
    check_index_matches_scan(cache, "old.local.");

    clock_type::advance(2s);
    cache.erase_expired();
    CHECK(indexed_owners(cache, "old.local.", dns_type::srv).empty());
    CHECK(indexed_owners(cache, "new.local.", dns_type::srv).size() == 1);
    check_index_matches_scan(cache, "old.local.");
    check_index_matches_scan(cache, "new.local.");
}

TEST_CASE("an eviction at the per-origin cap drops the evicted record's target", "[record_cache][targets]")
{
    clock_guard cg;
    record_cache<clock_type> cache(cache_options{.max_entries_per_origin = 2});
    cache.insert(make_ptr_record("a._tcp.local.", "one.local.", 120), origin_a());
    cache.insert(make_ptr_record("b._tcp.local.", "two.local.", 60), origin_a());
    cache.insert(make_ptr_record("c._tcp.local.", "three.local.", 90), origin_a());

    CHECK(indexed_owners(cache, "two.local.", dns_type::ptr).empty());
    CHECK(indexed_owners(cache, "three.local.", dns_type::ptr).size() == 1);
    for(auto target : {"one.local.", "two.local.", "three.local."})
        check_index_matches_scan(cache, target);
}
