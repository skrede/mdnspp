#include "helpers.h"
#include "response_helpers.h"

#include "mdnspp/service_options.h"

#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

TEST_CASE("pending_response merges plans", "[server_response_aggregation]")
{
    pending_response pr;
    CHECK_FALSE(pr.armed);

    answer_plan p1;
    p1.ptr = true;
    pr.merge(p1);
    CHECK(pr.armed);
    CHECK(pr.plan.ptr);

    answer_plan p2;
    p2.srv = true;
    p2.nsec_hostname = true;
    pr.merge(p2);
    CHECK(pr.plan.ptr);
    CHECK(pr.plan.srv);
    CHECK(pr.plan.nsec_hostname);

    pr.reset();
    CHECK_FALSE(pr.armed);
    CHECK(pr.plan.empty());
}

TEST_CASE("apply_suppression clears suppressed record types but never NSEC", "[server_response_aggregation]")
{
    answer_plan plan;
    plan.ptr = true;
    plan.srv = true;
    plan.nsec_hostname = true;

    suppression_mask mask{.ptr = true};
    apply_suppression(plan, mask);

    CHECK_FALSE(plan.ptr);
    CHECK(plan.srv);
    CHECK(plan.nsec_hostname);
}

TEST_CASE("min_planned_ttl and qu_requires_multicast", "[server_response_aggregation][qu]")
{
    service_options opts;
    opts.ptr_ttl = std::chrono::seconds{4500};
    opts.srv_ttl = std::chrono::seconds{120};

    answer_plan plan;
    plan.ptr = true;
    plan.srv = true;
    CHECK(min_planned_ttl(plan, opts) == std::chrono::seconds{120});

    using tp = std::chrono::steady_clock::time_point;
    tp epoch{};

    // Multicast 10 s ago with a 120 s TTL: within the last quarter (30 s) -> unicast OK.
    CHECK_FALSE(qu_requires_multicast(epoch, epoch + std::chrono::seconds{10}, std::chrono::seconds{120}));

    // Multicast 31 s ago: outside the quarter -> must multicast (RFC 6762 section 5.4).
    CHECK(qu_requires_multicast(epoch, epoch + std::chrono::seconds{31}, std::chrono::seconds{120}));
}

namespace {

std::vector<std::byte> only_packet(const answer_plan &plan, const service_options &opts)
{
    auto packed = build_answer_packets(make_subtype_test_info(), plan, opts);
    REQUIRE(packed.packets.size() == 1);
    return packed.packets.front();
}

}

TEST_CASE("an enumeration plan builds one PTR answer", "[server_response_aggregation]")
{
    answer_plan plan;
    plan.meta = true;
    auto response = only_packet(plan, service_options{});

    CHECK(read_u16_be(response.data() + 2) == 0x8400);
    CHECK(read_u16_be(response.data() + 6) == 1);
    CHECK(read_u16_be(response.data() + 10) == 0);
}

TEST_CASE("a subtype plan builds one PTR answer and the instance records as additionals",
          "[server_response_aggregation]")
{
    answer_plan plan;
    plan.add_subtype("_printer");
    auto response = only_packet(plan, service_options{});

    CHECK(read_u16_be(response.data() + 2) == 0x8400);
    CHECK(read_u16_be(response.data() + 6) == 1);
    CHECK(read_u16_be(response.data() + 10) >= 2);
}

TEST_CASE("enumeration and subtype answers use the fallback record TTL", "[server_response_aggregation]")
{
    service_options opts;
    opts.fallback_record_ttl = std::chrono::seconds{600};
    answer_plan plan;
    plan.meta = true;
    plan.add_subtype("_printer");

    auto rrs = collect_rrs(only_packet(plan, opts));
    REQUIRE(rrs.size() >= 2);
    CHECK(rrs[0].ttl == 600);
    CHECK(rrs[1].ttl == 600);
    CHECK(min_planned_ttl(plan, opts) == std::chrono::seconds{600});
}

TEST_CASE("merging plans unions the subtype labels without duplicates", "[server_response_aggregation]")
{
    answer_plan first;
    first.add_subtype("_printer");
    answer_plan second;
    second.meta = true;
    second.add_subtype("_printer");
    second.add_subtype("_scanner");

    first.merge(second);

    CHECK(first.meta);
    CHECK(first.subtypes == std::vector<std::string>{"_printer", "_scanner"});
    CHECK(first.has_shared());
}
