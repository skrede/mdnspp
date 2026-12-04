#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include "mdnspp/detail/browse_index.h"

#include <catch2/catch_test_macros.hpp>

#include <set>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;
using mdnspp::detail::browse_index;
using mdnspp::detail::question_counts;
using mdnspp::detail::question_key;
using mdnspp::detail::collected_origin_share;
using mdnspp::detail::collected_record_capacity;

const char *const type = "_http._tcp.local";
const char *const subtype = "_printer._sub._http._tcp.local";
const char *const alpha = "Alpha._http._tcp.local";
const char *const other = "Other._ipp._tcp.local";
const char *const host = "alpha.local";

struct admission
{
    std::vector<mdns_record_variant> admitted;
    std::set<dns_name> touched;
};

admission admit(browse_index &index, std::vector<mdns_record_variant> batch, const question_counts &pending = {},
                const std::string &origin = {})
{
    admission result;
    result.admitted = index.admit(std::move(batch), origin, pending, result.touched);
    return result;
}

std::vector<mdns_record_variant> distinct_srvs(std::size_t first, std::size_t count)
{
    std::vector<mdns_record_variant> batch;
    for(std::size_t i = first; i < first + count; ++i)
        batch.push_back(srv_record("I" + std::to_string(i) + "._http._tcp.local", host, 80, 120));
    return batch;
}

browse_index index_of(const char *name)
{
    browse_index index;
    index.reset(dns_name{name});
    return index;
}

template <typename Record>
Record goodbye(Record record)
{
    record.ttl = 0;
    return record;
}

}

TEST_CASE("the index admits a packet's SRV through the packet's own PTR and its address through that SRV",
          "[resolver_browse_index]")
{
    auto index = index_of(subtype);

    auto result = admit(index,
                        {a_record(host, "192.0.2.5", 120), srv_record(alpha, host, 80, 120),
                         ptr_record(subtype, alpha, 4500), srv_record(other, "other.local", 631, 120)});

    REQUIRE(result.admitted.size() == 3);
    CHECK(std::holds_alternative<record_a>(result.admitted[0]));
    CHECK(std::holds_alternative<record_srv>(result.admitted[1]));
    CHECK(std::holds_alternative<record_ptr>(result.admitted[2]));
    CHECK(index.in_scope(dns_name{alpha}));
}

TEST_CASE("the index admits a share of one origin and a total over all origins", "[resolver_browse_index]")
{
    auto index = index_of(type);

    auto first = admit(index, distinct_srvs(0, collected_origin_share + 5), {}, "one");
    CHECK(first.admitted.size() == collected_origin_share);
    CHECK(admit(index, {srv_record(alpha, host, 80, 120)}, {}, "one").admitted.empty());

    for(std::size_t origin = 1; origin < collected_record_capacity / collected_origin_share; ++origin)
        admit(index, distinct_srvs(origin * 2000, collected_origin_share), {}, std::to_string(origin));
    CHECK(admit(index, {srv_record(alpha, host, 80, 120)}, {}, "late").admitted.empty());
}

TEST_CASE("the index ignores a record of another type's instance", "[resolver_browse_index]")
{
    auto index = index_of(type);

    auto result = admit(index,
                        {srv_record(other, "other.local", 631, 120), txt_record(other, {{"k", "v"}}, 120),
                         a_record("other.local", "192.0.2.9", 120)});

    CHECK(result.admitted.empty());
    CHECK(result.touched.empty());
    CHECK_FALSE(index.in_scope(dns_name{other}));
}

TEST_CASE("the index admits the answer to a pending question of another name", "[resolver_browse_index]")
{
    auto index = index_of(type);
    question_counts pending{{question_key{dns_name{other}, dns_type::srv}, 1}};

    CHECK(admit(index, {srv_record(other, "other.local", 631, 120)}, pending).admitted.size() == 1);
    CHECK(admit(index, {txt_record(other, {{"k", "v"}}, 120)}, pending).admitted.empty());
}

TEST_CASE("the index reports the instances a record bears on", "[resolver_browse_index]")
{
    auto index = index_of(type);
    const std::set<dns_name> alpha_only{dns_name{alpha}};

    CHECK(admit(index, {srv_record(alpha, host, 80, 120)}).touched == alpha_only);
    CHECK(admit(index, {a_record(host, "192.0.2.5", 120)}).touched == alpha_only);

    auto second = admit(index, {a_record(host, "192.0.2.6", 120)});
    CHECK(second.admitted.size() == 1);
    CHECK(second.touched.empty());

    CHECK(admit(index, {goodbye(a_record(host, "192.0.2.5", 120))}).touched.empty());
    CHECK(admit(index, {goodbye(a_record(host, "192.0.2.6", 120))}).touched == alpha_only);
}
