#include "fixture.h"
#include "nsec_wire.h"
#include "protocol_helpers.h"

#include "mdnspp/detail/sibling_records.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <vector>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

constexpr std::string_view host_name = "myhost.local.";

dns_type mx()
{
    return static_cast<dns_type>(15);
}

endpoint peer()
{
    return endpoint{"192.168.1.50", 5353};
}

struct member_server
{
    explicit member_server(service_info info)
        : ex{}
        , server{ex, std::move(info), service_options{}, {}, mdns_options{},
                 std::make_shared<sibling_records>(), 0}
    {
        server.async_start();
        advance_to_live(server);
        server.socket().clear_sent();
    }

    void ask(std::string_view name, dns_type type)
    {
        server.socket().inject_receive(peer(), build_dns_query(name, type));
    }

    mock_executor ex;
    basic_service_server<mock_policy> server;
};

}

TEST_CASE("a group member holding one family sends no hostname NSEC", "[server_nsec_rules]")
{
    member_server m{make_test_info()};

    SECTION("for the missing family")
    {
        m.ask(host_name, dns_type::aaaa);
        CHECK(response_packets(m.server.socket().sent_packets()).empty());
    }

    SECTION("for an absent type")
    {
        m.ask(host_name, mx());
        CHECK(response_packets(m.server.socket().sent_packets()).empty());
    }
}

TEST_CASE("a group member holding both families sends the hostname NSEC", "[server_nsec_rules]")
{
    member_server m{make_dual_stack_service()};

    m.ask(host_name, mx());

    const auto nsecs = nsecs_sent(m.server.socket().sent_packets());
    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().bitmap == dual_stack_bitmap());
}
