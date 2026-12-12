#include "helpers.h"

#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/record_cache_access.h"

#include <string>
#include <vector>
#include <cstddef>

using namespace mdnspp;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

const dns_name instance{"Svc._http._tcp.local."};
const dns_name host{"h.local."};

struct counting_cache
{
    counting_cache()
        : evicted(0)
        , cache(cache_options{.on_evicted = [this](std::vector<cache_entry> entries) { evicted += entries.size(); }})
    {
    }

    std::size_t evicted;
    record_cache<clock_type> cache;
};

std::string v4(std::size_t i)
{
    return "10.0." + std::to_string(i / 250) + "." + std::to_string(i % 250);
}

std::string v6(std::size_t i)
{
    return "2001:db8::" + std::to_string(i + 1);
}

std::size_t txt_records_read(std::size_t variants)
{
    counting_cache counted;
    for(std::size_t i = 0; i < variants; ++i)
        counted.cache.insert(make_txt(instance.str(), {{"k", std::to_string(i)}}), test_origin());
    std::size_t reads = 0;
    auto find = [&](const dns_name &name, dns_type type)
    {
        auto found = access::lookup(counted.cache, name, type);
        if(type == dns_type::txt)
            reads += found.size();
        return found;
    };
    mdnspp::detail::resolve_instance(instance, find);
    return reads;
}

mdnspp::detail::address_lists lists_after(std::size_t announced)
{
    counting_cache counted;
    for(std::size_t i = 0; i < announced; ++i)
    {
        counted.cache.insert(make_a_record(host.str(), v4(i)), test_origin());
        counted.cache.insert(make_aaaa(host.str(), v6(i)), test_origin());
    }
    auto find = [&](const dns_name &name, dns_type type) { return access::lookup(counted.cache, name, type); };
    return mdnspp::detail::address_lists_of(host, find);
}

}

TEST_CASE("an address set holds at most 32 records", "[record_cache][rrset_cap]")
{
    clock_guard cg;
    counting_cache counted;
    CHECK(cache_options{}.max_entries_per_rrset == 32);

    for(std::size_t i = 0; i < 40; ++i)
        counted.cache.insert(make_a_record(host.str(), v4(i)), test_origin());

    CHECK(counted.cache.find(host, dns_type::a).size() == 32);
    CHECK(counted.evicted == 8);
}

TEST_CASE("a TXT set holds at most 32 variants", "[record_cache][rrset_cap]")
{
    clock_guard cg;
    counting_cache counted;

    for(std::size_t i = 0; i < 100; ++i)
        counted.cache.insert(make_txt(instance.str(), {{"k", std::to_string(i)}}), test_origin());

    CHECK(counted.cache.find(instance, dns_type::txt).size() == 32);
    CHECK(counted.evicted == 68);
}

TEST_CASE("a derivation reads as many TXT variants with 1000 announced as with 100", "[record_cache][rrset_cap]")
{
    clock_guard cg;

    CHECK(txt_records_read(100) == 32);
    CHECK(txt_records_read(1000) == 32);
}

TEST_CASE("a host's address lists hold at most 32 addresses per family", "[record_cache][rrset_cap]")
{
    clock_guard cg;

    for(std::size_t announced : std::vector<std::size_t>{100, 1000})
    {
        auto lists = lists_after(announced);
        CHECK(lists.ipv4.size() == 32);
        CHECK(lists.ipv6.size() == 32);
    }
}

TEST_CASE("a service type's PTR set is not capped per set", "[record_cache][rrset_cap]")
{
    clock_guard cg;
    counting_cache counted;
    const dns_name type{"_http._tcp.local."};

    for(std::size_t i = 0; i < 100; ++i)
    {
        auto target = "Inst-" + std::to_string(i) + "._http._tcp.local.";
        counted.cache.insert(make_ptr_record(type.str(), target), test_origin());
    }

    CHECK(counted.cache.find(type, dns_type::ptr).size() == 100);
    CHECK(counted.evicted == 0);
}
