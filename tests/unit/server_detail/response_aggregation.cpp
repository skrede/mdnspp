#include "helpers.h"
#include "response_helpers.h"

#include "mdnspp/service_options.h"

#include "mdnspp/testing/test_clock.h"

#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/server_pending.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

using namespace mdnspp;
using namespace mdnspp::detail;

TEST_CASE("pending_response merges plans", "[server_response_aggregation]")
{
    pending_response<mdnspp::testing::test_clock> pr;
    CHECK_FALSE(pr.armed);

    answer_plan p1;
    p1.ptr = true;
    pr.merge(p1, false);
    pr.open_window(pr.window_due);
    CHECK(pr.armed);
    CHECK(pr.plan.ptr);

    answer_plan p2;
    p2.srv = true;
    p2.nsec_hostname = true;
    pr.merge(p2, false);
    CHECK(pr.plan.ptr);
    CHECK(pr.plan.srv);
    CHECK(pr.plan.nsec_hostname);

    pr.reset();
    CHECK_FALSE(pr.armed);
    CHECK(pr.plan.empty());
}

TEST_CASE("pending_response marks only the record sets a probe asked for", "[server_response_aggregation]")
{
    pending_response<mdnspp::testing::test_clock> pr;
    pr.merge(answer_plan{.srv = true}, true);
    pr.merge(answer_plan{.ptr = true}, false);
    pr.hold(pr.close_window(), false);
    pr.hold(answer_plan{.txt = true}, false);

    CHECK(pr.held == answer_plan{.ptr = true, .srv = true, .txt = true});
    CHECK(pr.held_probe == answer_plan{.srv = true});

    pr.reset();
    CHECK(pr.held.empty());
    CHECK(pr.held_probe.empty());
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
