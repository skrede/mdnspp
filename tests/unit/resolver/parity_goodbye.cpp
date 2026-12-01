#include "parity.h"

#include "support/permutations.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>

namespace {

using namespace mdnspp::test_support;
using namespace parity;
using std::chrono::seconds;

constexpr const char *alpha = "Alpha._http._tcp.local";

template <typename Record>
Record goodbye(Record record)
{
    record.ttl = 0;
    return record;
}

records ptr_goodbye_set()
{
    return {ptr_record(type, alpha, 4500), goodbye(ptr_record(type, alpha, 4500)),
            srv_record(alpha, "host.local", 80, 120), a_record("host.local", "192.0.2.10", 120)};
}

records srv_goodbye_set()
{
    return {ptr_record(type, alpha, 4500), srv_record(alpha, "host.local", 80, 120),
            goodbye(srv_record(alpha, "host.local", 80, 120)), a_record("host.local", "192.0.2.10", 120)};
}

template <typename Record>
bool goodbye_comes_first(const records &order)
{
    auto position = [&](bool zero_ttl)
    {
        return std::ranges::find_if(order, [&](const mdnspp::mdns_record_variant &rec) {
            const auto *r = std::get_if<Record>(&rec);
            return r && (r->ttl == 0) == zero_ttl;
        }) - order.begin();
    };
    return position(true) < position(false);
}

template <typename Record>
void check_one_packet(const records &set)
{
    std::size_t index = 0;
    for_each_order(set, [&](const records &order)
    {
        auto expected = complete_subset(mdnspp::aggregate(order));
        auto actual = run_monitor(order, shape::one_packet, seconds{2});
        CAPTURE(index, order_text(order));
        CHECK(same_parity(actual.services, expected));
        ++index;
    });
}

template <typename Record>
void check_per_record(const records &set)
{
    std::size_t index = 0;
    for_each_order(set, [&](const records &order)
    {
        auto actual = run_monitor(order, shape::per_record, seconds{2});
        CAPTURE(index, order_text(order));
        CHECK(actual.services.size() == (goodbye_comes_first<Record>(order) ? 1 : 0));
        ++index;
    });
}

}

TEST_CASE("a PTR goodbye within one packet of its record matches aggregate in every order",
          "[resolver_parity_goodbye]")
{
    check_one_packet<mdnspp::record_ptr>(ptr_goodbye_set());
}

TEST_CASE("an SRV goodbye within one packet of its record matches aggregate in every order",
          "[resolver_parity_goodbye]")
{
    check_one_packet<mdnspp::record_srv>(srv_goodbye_set());
}

TEST_CASE("across packets a PTR goodbye ends the instance only after its record (arrival time)",
          "[resolver_parity_goodbye]")
{
    check_per_record<mdnspp::record_ptr>(ptr_goodbye_set());
}

TEST_CASE("across packets an SRV goodbye ends the instance only after its record (arrival time)",
          "[resolver_parity_goodbye]")
{
    check_per_record<mdnspp::record_srv>(srv_goodbye_set());
}
