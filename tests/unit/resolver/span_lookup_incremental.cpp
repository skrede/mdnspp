#include "browse.h"

#include "support/permutations.h"
#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include "mdnspp/detail/span_lookup.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;
using mdnspp::detail::span_lookup;

const char *const type = "_http._tcp.local";
const char *const alpha = "Alpha._http._tcp.local";
const char *const beta = "Beta._http._tcp.local";
const char *const gamma = "Gamma._http._tcp.local";

template <typename Record>
Record goodbye(Record record)
{
    record.ttl = 0;
    return record;
}

std::vector<mdns_record_variant> records()
{
    return {ptr_record(type, beta, 4500), goodbye(ptr_record(type, beta, 4500)),
            srv_record(alpha, "alpha.local", 80, 120), srv_record(beta, "beta.local", 81, 120),
            srv_record(gamma, "gamma.local", 82, 120), goodbye(srv_record(gamma, "gamma.local", 82, 120))};
}

std::vector<std::string> held_by(const span_lookup &lookup)
{
    std::vector<std::string> held;
    for(const char *name : {type, alpha, beta, gamma})
    {
        for(const auto &cached : lookup.find(name, dns_type::ptr))
            held.push_back("ptr " + std::string(name) + " " + std::get<record_ptr>(cached.entry.record).ptr_name.str());
        for(const auto &cached : lookup.find(name, dns_type::srv))
            held.push_back("srv " + std::string(name) + " " + std::to_string(std::get<record_srv>(cached.entry.record).port));
    }
    std::ranges::sort(held);
    return held;
}

const std::vector<std::string> expected_held{"srv Alpha._http._tcp.local 80", "srv Beta._http._tcp.local 81"};
const std::vector<dns_name> expected_instances{dns_name{alpha}};

void check_expected(const span_lookup &lookup)
{
    CHECK(held_by(lookup) == expected_held);
    CHECK(lookup.instances() == expected_instances);
    CHECK_FALSE(lookup.names(type, beta));
    CHECK(lookup.has(alpha, dns_type::srv));
    CHECK_FALSE(lookup.has(gamma, dns_type::srv));
}

span_lookup built_from(const std::vector<mdns_record_variant> &order)
{
    span_lookup lookup;
    for(const auto &rec : order)
        lookup.add(rec);
    return lookup;
}

}

TEST_CASE("a span lookup built from the span gives the expected results", "[resolver_span_lookup]")
{
    auto set = records();
    span_lookup lookup{std::span<const mdns_record_variant>(set)};

    CHECK(held_by(lookup) == expected_held);
    CHECK(lookup.instances() == expected_instances);
}

TEST_CASE("a span lookup built record by record gives the same results in every order", "[resolver_span_lookup]")
{
    std::size_t orders = 0;
    for_each_order(records(), [&orders](const std::vector<mdns_record_variant> &order) {
        check_expected(built_from(order));
        ++orders;
    });

    CHECK(orders == 720);
}

TEST_CASE("a goodbye removes its record whichever of the two is added first", "[resolver_span_lookup]")
{
    auto positive = srv_record(alpha, "alpha.local", 80, 120);

    span_lookup positive_first;
    positive_first.add(positive);
    positive_first.add(goodbye(positive));
    span_lookup goodbye_first;
    goodbye_first.add(goodbye(positive));
    goodbye_first.add(positive);

    CHECK(positive_first.find(alpha, dns_type::srv).empty());
    CHECK(goodbye_first.find(alpha, dns_type::srv).empty());
}

TEST_CASE("a PTR goodbye keeps its instance out of the listing whichever of the two comes first",
          "[resolver_span_lookup]")
{
    auto ptr = ptr_record(type, alpha, 4500);
    auto srv = srv_record(alpha, "alpha.local", 80, 120);

    span_lookup srv_first;
    srv_first.add(srv);
    srv_first.add(goodbye(ptr));
    span_lookup goodbye_first;
    goodbye_first.add(goodbye(ptr));
    goodbye_first.add(srv);

    CHECK(srv_first.instances().empty());
    CHECK(goodbye_first.instances().empty());
}

TEST_CASE("names and has answer by key", "[resolver_span_lookup]")
{
    auto lookup = built_from({ptr_record(type, alpha, 4500), srv_record(alpha, "alpha.local", 80, 120)});

    CHECK(lookup.names(type, alpha));
    CHECK_FALSE(lookup.names(type, beta));
    CHECK_FALSE(lookup.names(alpha, alpha));
    CHECK(lookup.has(alpha, dns_type::srv));
    CHECK(lookup.has(type, dns_type::ptr));
    CHECK_FALSE(lookup.has(alpha, dns_type::txt));
    CHECK_FALSE(lookup.has(beta, dns_type::srv));
}

TEST_CASE("a span lookup keys a record by name, type, data and class and ignores ASCII case in names",
          "[resolver_span_lookup]")
{
    auto srv = srv_record(alpha, "alpha.local", 80, 120);
    auto upper = srv_record("ALPHA._http._tcp.local", "alpha.local", 80, 120);
    auto internet = ptr_record(type, alpha, 4500);
    internet.rclass = dns_class::in;

    span_lookup lookup;
    CHECK(lookup.add(srv));
    CHECK_FALSE(lookup.add(upper));
    CHECK(lookup.add(internet));
    CHECK(lookup.add(ptr_record(type, alpha, 4500)));
    CHECK(lookup.names(type, alpha));
    CHECK(lookup.add(goodbye(upper)));
    CHECK_FALSE(lookup.add(goodbye(srv)));
    CHECK_FALSE(lookup.add(srv));
    CHECK(lookup.find(type, dns_type::ptr).size() == 2);
    CHECK(lookup.find(alpha, dns_type::srv).empty());
}

TEST_CASE("a span lookup counts the records it ingests and returns", "[resolver_span_lookup]")
{
    auto lookup = built_from({ptr_record(type, alpha, 4500), srv_record(alpha, "alpha.local", 80, 120),
                              a_record("alpha.local", "192.0.2.10", 120)});
    CHECK(lookup.reads() == 3);

    lookup.find(alpha, dns_type::srv);
    CHECK(lookup.reads() == 4);
    lookup.instances();
    CHECK(lookup.reads() == 5);
    lookup.names(type, alpha);
    CHECK(lookup.reads() == 6);
    lookup.has(alpha, dns_type::srv);
    CHECK(lookup.reads() == 7);
}

TEST_CASE("a browse counts the records its planning reads", "[resolver_span_lookup]")
{
    using namespace browse_support;
    browse_rig rig;
    rig.browse();
    CHECK(rig.sd.browse_reads_for_test() == 0);

    rig.inject(response_packet({ptr_record(http, instance, 4500), srv_record(instance, host, 8080, 4500),
                                txt_record(instance, {{"k", "v"}}, 4500)}));
    auto first = rig.sd.browse_reads_for_test();
    CHECK(first > 0);

    rig.inject(response_packet({a_record(host, "192.0.2.5", 4500)}));
    CHECK(rig.sd.browse_reads_for_test() > first);
}
