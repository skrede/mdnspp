#include "fixture.h"
#include "nsec_wire.h"
#include "query_helpers.h"
#include "protocol_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstdint>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::string_view instance_name = "MyService._http._tcp.local.";
constexpr std::string_view host_name = "myhost.local.";
constexpr std::string_view type_name = "_http._tcp.local.";

dns_type mx()
{
    return static_cast<dns_type>(15);
}

dns_type hinfo()
{
    return static_cast<dns_type>(13);
}

endpoint peer()
{
    return endpoint{"192.168.1.50", 5353};
}

std::vector<nsec_view> nsecs_after(server_fixture &f, std::string_view name, dns_type type)
{
    f.go_live();
    f.clear_sent();
    f.inject(peer(), build_dns_query(name, type));
    return nsecs_sent(f.sent());
}

uint32_t instance_nsec_ttl(service_options opts)
{
    server_fixture f{make_test_info(), std::move(opts)};
    const auto nsecs = nsecs_after(f, instance_name, mx());
    REQUIRE(nsecs.size() == 1);
    return nsecs.front().ttl;
}

}

TEST_CASE("an MX question on the instance name gets an NSEC listing only TXT and SRV", "[server_nsec_rules]")
{
    server_fixture f{make_test_info()};

    const auto nsecs = nsecs_after(f, instance_name, mx());

    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().bitmap == instance_bitmap());
    CHECK(nsecs.front().rclass == 0x0001);
}

TEST_CASE("the instance name NSEC carries the smaller of the SRV and TXT TTLs", "[server_nsec_rules]")
{
    SECTION("defaults give 120 seconds")
    {
        CHECK(instance_nsec_ttl(service_options{}) == 120);
    }

    SECTION("a shorter SRV TTL is used")
    {
        service_options opts;
        opts.srv_ttl = std::chrono::seconds{30};
        CHECK(instance_nsec_ttl(std::move(opts)) == 30);
    }

    SECTION("a shorter TXT TTL is used")
    {
        service_options opts;
        opts.txt_ttl = std::chrono::seconds{20};
        CHECK(instance_nsec_ttl(std::move(opts)) == 20);
    }
}

TEST_CASE("the hostname NSEC lists A and AAAA with the smaller address TTL", "[server_nsec_rules]")
{
    service_options opts;
    opts.a_ttl = std::chrono::seconds{60};
    opts.aaaa_ttl = std::chrono::seconds{90};
    server_fixture f{make_dual_stack_service(), std::move(opts)};

    const auto nsecs = nsecs_after(f, host_name, mx());

    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().bitmap == dual_stack_bitmap());
    CHECK(nsecs.front().ttl == 60);
}

TEST_CASE("the hostname NSEC of an IPv4-only host takes the A TTL", "[server_nsec_rules]")
{
    service_options opts;
    opts.a_ttl = std::chrono::seconds{45};
    server_fixture f{make_test_info(), std::move(opts)};

    const auto nsecs = nsecs_after(f, host_name, mx());

    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().bitmap == std::vector<uint8_t>{0x40});
    CHECK(nsecs.front().ttl == 45);
}

TEST_CASE("two absent types on one name yield one NSEC", "[server_nsec_rules]")
{
    server_fixture f{make_test_info()};
    f.go_live();
    f.clear_sent();

    f.inject(peer(), make_multi_question_query({{instance_name, mx(), false}, {instance_name, hinfo(), false}}));

    CHECK(nsecs_sent(f.sent()).size() == 1);
}

TEST_CASE("a host without an address record sends no hostname NSEC", "[server_nsec_rules]")
{
    service_info info = make_test_info();
    info.addresses.clear();
    server_fixture f{std::move(info)};

    CHECK(nsecs_after(f, host_name, mx()).empty());
}

TEST_CASE("a question for another type on the service type gets no response", "[server_nsec_rules]")
{
    server_fixture f{make_test_info()};
    f.go_live();
    f.clear_sent();

    f.inject(peer(), build_dns_query(type_name, dns_type::txt));

    CHECK(response_packets(f.sent()).empty());
}

TEST_CASE("a standalone IPv4-only server denies the missing family with an NSEC listing A", "[server_nsec_rules]")
{
    server_fixture f{make_test_info()};

    const auto nsecs = nsecs_after(f, host_name, dns_type::aaaa);

    REQUIRE(nsecs.size() == 1);
    CHECK(nsecs.front().bitmap == std::vector<uint8_t>{0x40});
}
