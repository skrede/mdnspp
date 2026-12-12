#include "cache/helpers.h"

#include "mdnspp/detail/service_view.h"

#include <string>
#include <vector>

using namespace mdnspp;

namespace {

using mdnspp::detail::cached_record;

cached_record srv_entry(uint16_t port, bool flush_pending)
{
    cache_entry entry{.record = make_srv("Svc._http._tcp.local.", "host.local.", port), .origin = test_origin()};
    return cached_record{entry, flush_pending};
}

mdnspp::detail::derived_instance derive_from(const std::vector<cached_record> &srvs)
{
    auto find = [&srvs](const dns_name &, dns_type type) {
        return type == dns_type::srv ? srvs : std::vector<cached_record>{};
    };
    return mdnspp::detail::derive_instance("_http._tcp.local.", "Svc._http._tcp.local.", find);
}

}

TEST_CASE("an SRV awaiting a flush is ignored while an unmarked SRV is cached", "[monitor_derive]")
{
    auto derived = derive_from({srv_entry(8080, true), srv_entry(9090, false)});

    REQUIRE(derived.service.has_value());
    CHECK(derived.service->port == 9090);
}

TEST_CASE("SRV records that all await a flush are kept and the anchor rule applies", "[monitor_derive]")
{
    auto derived = derive_from({srv_entry(9090, true), srv_entry(8080, true)});

    REQUIRE(derived.service.has_value());
    CHECK(derived.service->port == 8080);
}
