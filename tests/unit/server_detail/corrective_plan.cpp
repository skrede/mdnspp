#include "helpers.h"

#include "mdnspp/detail/server_corrective.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstdint>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

using namespace std::chrono_literals;

namespace {

constexpr std::string_view instance = "MyApp._http._tcp.local.";
constexpr std::string_view enumeration_owner = "_services._dns-sd._udp.local.";

service_info corrected_info()
{
    service_info info = make_subtype_test_info();
    info.txt_records = {service_txt{"path", "/api"}};
    return info;
}

template <typename Record>
Record in_class(Record record)
{
    record.rclass = dns_class::in;
    return record;
}

answer_plan plan_for(const mdns_record_variant &rec, const service_options &opts = {},
                     const service_info &info = corrected_info())
{
    const std::vector<mdns_record_variant> records{rec};
    return corrective_plan(records, info, opts);
}

record_srv our_srv(uint32_t ttl)
{
    return in_class(make_srv(instance, 8080, "myhost.local.", ttl));
}

record_txt txt_of(std::string value, uint32_t ttl)
{
    record_txt txt;
    txt.name = instance;
    txt.ttl = ttl;
    txt.entries = {service_txt{"path", std::move(value)}};
    return in_class(txt);
}

service_options srv_ttl_of(std::chrono::seconds ttl)
{
    service_options opts;
    opts.srv_ttl = ttl;
    return opts;
}

}

TEST_CASE("with our TTL of 120 an SRV seen with 59 is corrected and one with 60 is not", "[server_corrective]")
{
    CHECK(plan_for(our_srv(59)).srv);
    CHECK_FALSE(plan_for(our_srv(60)).srv);
}

TEST_CASE("with our odd TTL of 121 an SRV seen with 60 is corrected and one with 61 is not", "[server_corrective]")
{
    CHECK(plan_for(our_srv(60), srv_ttl_of(121s)).srv);
    CHECK_FALSE(plan_for(our_srv(61), srv_ttl_of(121s)).srv);
}

TEST_CASE("a record seen with TTL 0 is never corrected", "[server_corrective]")
{
    CHECK(plan_for(our_srv(0)).empty());
    CHECK(plan_for(in_class(make_ptr("_http._tcp.local.", instance, 0))).empty());
}

TEST_CASE("a record whose data or class differs from ours is not corrected", "[server_corrective]")
{
    CHECK(plan_for(in_class(make_ptr("_http._tcp.local.", "Other._http._tcp.local.", 10))).empty());
    CHECK(plan_for(in_class(make_srv(instance, 9090, "myhost.local.", 10))).empty());
    CHECK(plan_for(txt_of("/other", 10)).empty());
    record_srv chaos = our_srv(10);
    chaos.rclass = static_cast<dns_class>(3);
    CHECK(plan_for(chaos).empty());
}

TEST_CASE("each of our records seen with a short TTL marks its own entry", "[server_corrective]")
{
    CHECK(plan_for(txt_of("/api", 10)).txt);
    CHECK(plan_for(in_class(make_a("myhost.local.", "192.168.1.10", 10))).a);
    const answer_plan type_ptr = plan_for(in_class(make_ptr("_http._tcp.local.", instance, 10)));
    CHECK(type_ptr.ptr);
    CHECK_FALSE(type_ptr.meta);
    const answer_plan enumeration = plan_for(in_class(make_ptr(enumeration_owner, "_http._tcp.local.", 10)));
    CHECK(enumeration.meta);
    CHECK_FALSE(enumeration.ptr);
    const answer_plan subtype = plan_for(in_class(make_ptr("_printer._sub._http._tcp.local.", instance, 10)));
    CHECK(subtype.subtypes == std::vector<std::string>{"_printer"});
    CHECK_FALSE(subtype.ptr);
}

TEST_CASE("the enumeration PTR is held to the fallback TTL and the service-type PTR to its own", "[server_corrective]")
{
    service_options opts;
    opts.fallback_record_ttl = 100s;
    CHECK(plan_for(in_class(make_ptr("_http._tcp.local.", instance, 60)), opts).ptr);
    CHECK(plan_for(in_class(make_ptr(enumeration_owner, "_http._tcp.local.", 50)), opts).empty());
    CHECK(plan_for(in_class(make_ptr(enumeration_owner, "_http._tcp.local.", 49)), opts).meta);
}

TEST_CASE("an external host's service does not correct an address record with our hostname and address",
          "[server_corrective]")
{
    service_info info = corrected_info();
    info.host_ownership = mdnspp::host_ownership::external;
    CHECK(plan_for(in_class(make_a("myhost.local.", "192.168.1.10", 10)), {}, info).empty());
}

TEST_CASE("only the records of a response with a short TTL are marked", "[server_corrective]")
{
    const std::vector<mdns_record_variant> records{our_srv(10), txt_of("/api", 4500)};
    const answer_plan plan = corrective_plan(records, corrected_info(), {});
    CHECK(plan.srv);
    CHECK_FALSE(plan.txt);
}
