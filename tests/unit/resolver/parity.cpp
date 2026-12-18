#include "parity.h"

#include "support/permutations.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>

namespace {

using namespace mdnspp::test_support;
using namespace parity;

constexpr const char *alpha = "Alpha._http._tcp.local";
constexpr const char *beta = "Beta._http._tcp.local";

mdnspp::record_srv ranked(mdnspp::record_srv srv, uint16_t priority, uint16_t weight)
{
    srv.priority = priority;
    srv.weight = weight;
    srv.cache_flush = false;
    return srv;
}

void check_every_order(const records &set, shape how, std::size_t instances)
{
    std::size_t index = 0;
    std::vector<mdnspp::resolved_service> first;
    std::vector<std::string> first_log;

    for_each_order(set, [&](const records &order)
    {
        auto expected = complete_subset(mdnspp::aggregate(order));
        auto actual = run_monitor(order, how);
        CAPTURE(index, order_text(order));
        REQUIRE(expected.size() == instances);
        CHECK(same_parity(actual.services, expected));
        if(index == 0)
        {
            first = actual.services;
            first_log = actual.log;
        }
        CHECK(same_parity(actual.services, first));
        if(how == shape::one_packet)
            CHECK(actual.log == first_log);
        ++index;
    });
}

void check_both_shapes(const records &set, std::size_t instances)
{
    check_every_order(set, shape::one_packet, instances);
    check_every_order(set, shape::per_record, instances);
}

}

TEST_CASE("one complete instance matches aggregate in every order within and across packets",
          "[resolver_parity]")
{
    check_both_shapes({ptr_record(type, alpha, 4500), srv_record(alpha, "host.local", 80, 120),
                       txt_record(alpha, {{"a", "1"}, {"b", "2"}}, 4500), a_record("host.local", "192.0.2.10", 120),
                       aaaa_record("host.local", "2001:db8::10", 120)}, 1);
}

TEST_CASE("two SRVs of one instance match aggregate in every order within and across packets",
          "[resolver_parity]")
{
    check_both_shapes({ptr_record(type, alpha, 4500), ranked(srv_record(alpha, "host-a.local", 80, 120), 0, 0),
                       ranked(srv_record(alpha, "host-b.local", 81, 120), 1, 5),
                       txt_record(alpha, {{"k", "v"}}, 4500), a_record("host-a.local", "192.0.2.1", 120),
                       a_record("host-b.local", "192.0.2.2", 120)}, 1);
}

TEST_CASE("two TXT variants of one instance match aggregate in every order within and across packets",
          "[resolver_parity]")
{
    check_both_shapes({ptr_record(type, alpha, 4500), srv_record(alpha, "host.local", 80, 120),
                       a_record("host.local", "192.0.2.10", 120),
                       txt_record(alpha, {{"a", "9"}, {"c", "3"}}, 4500, false),
                       txt_record(alpha, {{"a", "1"}, {"b", "2"}}, 4500, false)}, 1);
}

TEST_CASE("two instances sharing a host match aggregate in every order within and across packets",
          "[resolver_parity]")
{
    check_both_shapes({ptr_record(type, beta, 4500), ptr_record(type, alpha, 4500),
                       srv_record(beta, "shared.local", 81, 120), srv_record(alpha, "shared.local", 80, 120),
                       a_record("shared.local", "192.0.2.10", 120), aaaa_record("shared.local", "2001:db8::10", 120),
                       txt_record(beta, {{"k", "v"}}, 4500)}, 2);
}

TEST_CASE("case variants of instance and host names match aggregate in every order within and across packets",
          "[resolver_parity]")
{
    check_both_shapes({ptr_record(type, "Svc._http._tcp.local", 4500),
                       srv_record("SVC._HTTP._TCP.local", "Host.local", 80, 120),
                       txt_record("svc._http._tcp.local", {{"k", "v"}}, 4500),
                       a_record("HOST.LOCAL", "192.0.2.10", 120)}, 1);
}
