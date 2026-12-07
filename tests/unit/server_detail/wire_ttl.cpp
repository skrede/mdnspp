#include "helpers.h"
#include "response_helpers.h"

#include "mdnspp/service_options.h"

#include "mdnspp/detail/dns_response.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>

namespace {

constexpr uint32_t rfc2181_max_ttl = 2147483647u;

std::chrono::seconds above_uint32(int64_t extra)
{
    return std::chrono::seconds{(int64_t{1} << 32) + extra};
}

uint32_t built_ptr_ttl(const response_header_options &hdr, std::chrono::seconds ptr_ttl)
{
    service_options opts;
    opts.ptr_ttl = ptr_ttl;
    auto packed = build_answer_packets(make_test_info(), answer_plan{.ptr = true}, opts, hdr);
    REQUIRE_FALSE(packed.packets.empty());
    auto rrs = collect_rrs(packed.packets.front());
    const parsed_rr *ptr = find_rr(rrs, dns_type::ptr);
    REQUIRE(ptr != nullptr);
    return ptr->ttl;
}

}

TEST_CASE("make_response_ttls clamps a TTL above 32 bits before the legacy unicast cap", "[server_wire_ttl]")
{
    service_options opts;
    opts.ptr_ttl = above_uint32(5);

    CHECK(make_response_ttls(opts, UINT32_MAX).ptr == rfc2181_max_ttl);
    CHECK(make_response_ttls(opts, 10).ptr == 10);
}

TEST_CASE("make_response_ttls sends a TTL with the top bit set as 2^31 - 1", "[server_wire_ttl]")
{
    service_options opts;
    opts.srv_ttl = std::chrono::seconds{int64_t{rfc2181_max_ttl} + 2};

    CHECK(make_response_ttls(opts, UINT32_MAX).srv == rfc2181_max_ttl);
}

TEST_CASE("a built answer packet clamps a TTL above 32 bits before its cap", "[server_wire_ttl]")
{
    response_header_options uncapped;
    response_header_options capped;
    capped.ttl_cap = 10;

    CHECK(built_ptr_ttl(uncapped, above_uint32(5)) == rfc2181_max_ttl);
    CHECK(built_ptr_ttl(capped, above_uint32(5)) == 10);
}

TEST_CASE("make_ka_thresholds derives a threshold from the clamped TTL", "[server_wire_ttl]")
{
    service_options opts;
    opts.ptr_ttl = above_uint32(5);

    auto th = make_ka_thresholds(opts, 0.5);
    CHECK(th.ptr == static_cast<uint32_t>(static_cast<double>(rfc2181_max_ttl) * 0.5));
}
