#include "fixture.h"
#include "nsec_wire.h"
#include "query_helpers.h"
#include "protocol_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::string_view instance_name = "MyService._http._tcp.local.";
constexpr std::string_view host_name = "myhost.local.";

endpoint legacy_peer()
{
    return endpoint{"10.0.0.1", 40000};
}

dns_type mx()
{
    return static_cast<dns_type>(15);
}

std::vector<std::byte> reply_to_legacy(server_fixture &f)
{
    std::vector<std::vector<std::byte>> found;
    for(const auto &sp : f.sent())
    {
        if(sp.dest == legacy_peer())
            found.push_back(sp.data);
    }
    REQUIRE(found.size() == 1);
    return found.front();
}

}

TEST_CASE("a legacy query answered only by an NSEC gets a reply holding it", "[server_nsec_legacy]")
{
    server_fixture f{make_test_info()};
    f.go_live();
    f.clear_sent();

    f.inject(legacy_peer(), build_dns_query(host_name, dns_type::aaaa));
    const auto reply = reply_to_legacy(f);

    const auto nsecs = nsecs_in(reply);
    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().bitmap == std::vector<uint8_t>{0x40});
    CHECK(nsecs.front().ttl == 10);
    CHECK(nsecs.front().rclass == 0x0001);
    CHECK(read_u16_be(reply, 4) == 1);
}

TEST_CASE("a legacy NSEC TTL is the smaller of its own and the legacy cap", "[server_nsec_legacy]")
{
    service_options opts;
    opts.srv_ttl = std::chrono::seconds{5};
    server_fixture f{make_test_info(), std::move(opts)};
    f.go_live();
    f.clear_sent();

    f.inject(legacy_peer(), build_dns_query(instance_name, mx()));
    const auto nsecs = nsecs_in(reply_to_legacy(f));

    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().ttl == 5);
}

TEST_CASE("a legacy ANY query with an extra absent type gets SRV, TXT and the instance NSEC",
          "[server_nsec_legacy]")
{
    server_fixture f{make_test_info()};
    f.go_live();
    f.clear_sent();

    f.inject(legacy_peer(), make_multi_question_query({{instance_name, dns_type::any, false},
                                                        {instance_name, mx(), false}}));
    const auto reply = reply_to_legacy(f);

    CHECK(contains_record<record_srv>(reply));
    CHECK(contains_record<record_txt>(reply));
    const auto nsecs = nsecs_in(reply);
    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().bitmap == instance_bitmap());
}
