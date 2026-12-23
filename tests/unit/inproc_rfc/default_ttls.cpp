#include "helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <map>
#include <variant>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

struct ttl_by_type
{
    std::map<dns_type, uint32_t> seen;

    void note(const mdns_record_variant &rec)
    {
        std::visit([this](const auto &r) { seen[r.rtype] = r.ttl; }, rec);
    }
};

observer_options record_ttls(ttl_by_type &ttls)
{
    observer_options opts;
    opts.on_record = [&ttls](const endpoint &, const mdns_record_variant &rec) { ttls.note(rec); };
    return opts;
}

service_info dual_stack_service()
{
    auto info = make_service("TtlServer._http._tcp.local.", "_http._tcp.local.", "ttlserver.local.", 9500);
    info.addresses.push_back(make_ip_address("2001:db8::1"));
    return info;
}

}

// RFC 6762 section 10: 120 seconds for records with a host name as their name or in their rdata, 75 minutes for
// the others.
TEST_CASE("A default service announces the recommended record TTLs", "[inproc][rfc]")
{
    inproc_harness h;
    ttl_by_type ttls;
    auto observer = h.make_observer(record_ttls(ttls));
    live_server live{h, dual_stack_service(), service_options{}, fast_response_opts()};

    observer.async_observe();
    h.executor.drain();

    CHECK(ttls.seen[dns_type::ptr] == 4500);
    CHECK(ttls.seen[dns_type::txt] == 4500);
    CHECK(ttls.seen[dns_type::srv] == 120);
    CHECK(ttls.seen[dns_type::a] == 120);
    CHECK(ttls.seen[dns_type::aaaa] == 120);
}

TEST_CASE("The service options default every TTL to the recommended value", "[inproc][rfc]")
{
    const service_options opts;

    CHECK(opts.ptr_ttl == 4500s);
    CHECK(opts.txt_ttl == 4500s);
    CHECK(opts.fallback_record_ttl == 4500s);
    CHECK(opts.srv_ttl == 120s);
    CHECK(opts.a_ttl == 120s);
    CHECK(opts.aaaa_ttl == 120s);
    CHECK(opts.probe_authority_ttl == 120s);
}
