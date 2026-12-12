#include "cache/helpers.h"

#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/record_cache_access.h"

#include <algorithm>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using access = mdnspp::detail::record_cache_access<clock_type>;

mdnspp::detail::derived_instance derive(const record_cache<clock_type> &cache)
{
    auto find = [&cache](const dns_name &name, dns_type type) { return access::lookup(cache, name, type); };
    return mdnspp::detail::derive_instance("_http._tcp.local.", "Svc._http._tcp.local.", find);
}

using records = std::vector<mdns_record_variant>;

mdnspp::detail::derived_instance derive_inserted(const records &list)
{
    record_cache<clock_type> cache;
    for(const auto &rec : list)
        cache.insert(rec, test_origin());
    return derive(cache);
}

void check_anchor(records srvs, const std::string &host, uint16_t port)
{
    auto forward = derive_inserted(srvs);
    std::ranges::reverse(srvs);
    auto backward = derive_inserted(srvs);

    REQUIRE(forward.service.has_value());
    REQUIRE(backward.service.has_value());
    CHECK(forward.service->hostname == host);
    CHECK(backward.service->hostname == host);
    CHECK(forward.service->port == port);
    CHECK(backward.service->port == port);
}

}

TEST_CASE("a cached PTR, SRV and A record derive a resolved instance", "[monitor_derive]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_ptr_record("_http._tcp.local.", "Svc._http._tcp.local."), test_origin());
    cache.insert(make_srv("Svc._http._tcp.local.", "host.local.", 8080), test_origin());
    cache.insert(make_a_record("host.local.", "192.0.2.10"), test_origin());

    auto derived = derive(cache);

    CHECK(derived.ptr_present);
    REQUIRE(derived.service.has_value());
    CHECK(derived.service->instance_name == "Svc._http._tcp.local.");
    CHECK(derived.service->hostname == "host.local.");
    CHECK(derived.service->port == 8080);
    CHECK(derived.service->ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(derived.service->wire_ttl == 120);
    CHECK(derived.service->ttl_remaining == 120s);
}

TEST_CASE("a PTR alone is present without a service", "[monitor_derive]")
{
    clock_guard cg;
    auto derived = derive_inserted({make_ptr_record("_http._tcp.local.", "Svc._http._tcp.local.")});

    CHECK(derived.ptr_present);
    CHECK_FALSE(derived.service.has_value());
}

TEST_CASE("an SRV alone gives a service without a present PTR", "[monitor_derive]")
{
    clock_guard cg;
    auto derived = derive_inserted({make_srv("Svc._http._tcp.local.", "host.local.", 80)});

    CHECK_FALSE(derived.ptr_present);
    CHECK(derived.service.has_value());
}

TEST_CASE("a PTR that received a goodbye still counts as present", "[monitor_derive]")
{
    clock_guard cg;
    auto derived = derive_inserted({
        make_ptr_record("_http._tcp.local.", "Svc._http._tcp.local."),
        make_ptr_record("_http._tcp.local.", "Svc._http._tcp.local.", 0),
    });

    CHECK(derived.ptr_present);
}

TEST_CASE("the SRV anchor prefers the lower priority in either insertion order", "[monitor_derive]")
{
    clock_guard cg;
    check_anchor({make_srv("Svc._http._tcp.local.", "a.local.", 80, 120, 1, 99),
                  make_srv("Svc._http._tcp.local.", "b.local.", 80, 120, 0, 1)}, "b.local.", 80);
}

TEST_CASE("the SRV anchor prefers the higher weight at equal priority", "[monitor_derive]")
{
    clock_guard cg;
    check_anchor({make_srv("Svc._http._tcp.local.", "a.local.", 80, 120, 0, 5),
                  make_srv("Svc._http._tcp.local.", "b.local.", 80, 120, 0, 10)}, "b.local.", 80);
}

TEST_CASE("the SRV anchor prefers the lower target at equal priority and weight", "[monitor_derive]")
{
    clock_guard cg;
    check_anchor({make_srv("Svc._http._tcp.local.", "b.local.", 80, 120, 0, 5),
                  make_srv("Svc._http._tcp.local.", "a.local.", 8080, 120, 0, 5)}, "a.local.", 8080);
}

TEST_CASE("the SRV anchor prefers the lower port for the same target", "[monitor_derive]")
{
    clock_guard cg;
    check_anchor({make_srv("Svc._http._tcp.local.", "a.local.", 8080),
                  make_srv("Svc._http._tcp.local.", "a.local.", 80)}, "a.local.", 80);
}

TEST_CASE("addresses of the anchor target are sorted, unique and exclude other hosts", "[monitor_derive]")
{
    clock_guard cg;
    records list{make_srv("Svc._http._tcp.local.", "host.local.", 80),
                 make_a_record("host.local.", "192.0.2.20"), make_a_record("host.local.", "192.0.2.10"),
                 make_a_record("host.local.", "192.0.2.20"), make_a_record("other.local.", "192.0.2.99"),
                 make_aaaa("host.local.", "2001:db8::2"), make_aaaa("host.local.", "2001:db8::1")};
    auto forward = derive_inserted(list);
    std::ranges::reverse(list);
    auto backward = derive_inserted(list);

    for(const auto &derived : {forward, backward})
    {
        CHECK(derived.service->ipv4_addresses == std::vector<std::string>{"192.0.2.10", "192.0.2.20"});
        CHECK(derived.service->ipv6_addresses == std::vector<std::string>{"2001:db8::1", "2001:db8::2"});
    }
}

TEST_CASE("duplicate addresses in a lookup result are listed once", "[monitor_derive]")
{
    auto find = [](const dns_name &name, dns_type type) {
        std::vector<mdnspp::detail::cached_record> found;
        if(type == dns_type::srv)
            found.push_back({cache_entry{.record = make_srv(name.str(), "host.local.", 80), .origin = test_origin()}});
        if(type == dns_type::a)
            found.assign(2, {cache_entry{.record = make_a_record("host.local.", "192.0.2.10"), .origin = test_origin()}});
        return found;
    };
    auto derived = mdnspp::detail::derive_instance("_http._tcp.local.", "Svc._http._tcp.local.", find);

    REQUIRE(derived.service.has_value());
    CHECK(derived.service->ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
}

TEST_CASE("the TXT record first in content order is used whole", "[monitor_derive]")
{
    clock_guard cg;
    records list{make_srv("Svc._http._tcp.local.", "host.local.", 80),
                 make_txt("Svc._http._tcp.local.", {{"a", "9"}, {"c", "3"}}),
                 make_txt("Svc._http._tcp.local.", {{"a", "1"}, {"b", "2"}, {"b", "7"}})};
    auto forward = derive_inserted(list);
    std::ranges::reverse(list);
    auto backward = derive_inserted(list);

    std::vector<service_txt> expected{{"a", "1"}, {"b", "2"}};
    CHECK(forward.service->txt_entries == expected);
    CHECK(backward.service->txt_entries == expected);
}

TEST_CASE("an entry past its deadline is still derived until it is swept", "[monitor_derive]")
{
    clock_guard cg;
    record_cache<clock_type> cache;
    cache.insert(make_ptr_record("_http._tcp.local.", "Svc._http._tcp.local."), test_origin());
    cache.insert(make_srv("Svc._http._tcp.local.", "host.local.", 80), test_origin());
    clock_type::advance(1000s);

    auto derived = derive(cache);

    CHECK(derived.ptr_present);
    REQUIRE(derived.service.has_value());
    CHECK(derived.service->hostname == "host.local.");
}
