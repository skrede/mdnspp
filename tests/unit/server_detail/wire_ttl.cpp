#include "helpers.h"
#include "response_helpers.h"

#include "mdnspp/service_options.h"

#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr uint32_t rfc2181_max_ttl = 2147483647u;

std::chrono::seconds above_uint32(int64_t extra)
{
    return std::chrono::seconds{(int64_t{1} << 32) + extra};
}

uint32_t record_ttl(const service_options &opts, dns_type type)
{
    auto records = service_records(make_test_info(), opts);
    auto record = std::ranges::find(records, type, &server_record::rtype);
    REQUIRE(record != records.end());
    return record->ttl;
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

TEST_CASE("service_records clamps a TTL above 32 bits before the legacy unicast cap", "[server_wire_ttl]")
{
    service_options opts;
    opts.ptr_ttl = above_uint32(5);

    CHECK(record_ttl(opts, dns_type::ptr) == rfc2181_max_ttl);
    CHECK(wire_ttl(opts.ptr_ttl, 10) == 10);
}

TEST_CASE("service_records sends a TTL with the top bit set as 2^31 - 1", "[server_wire_ttl]")
{
    service_options opts;
    opts.srv_ttl = std::chrono::seconds{int64_t{rfc2181_max_ttl} + 2};

    CHECK(record_ttl(opts, dns_type::srv) == rfc2181_max_ttl);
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
