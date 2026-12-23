#include "tc_helpers.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <string_view>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

using mdnspp::test_support::tc_question;
using mdnspp::test_support::tc_packet_spec;

namespace {

using flushed_address = std::pair<std::string, bool>;

const std::vector<flushed_address> both_flushed{{"192.0.2.10", true}, {"192.0.2.11", true}};

service_info service_with(std::initializer_list<std::string_view> texts)
{
    service_info info = make_test_info();
    info.addresses.clear();
    for(const std::string_view text : texts)
        info.addresses.push_back(make_ip_address(text));
    return info;
}

record_a known_a(std::string_view address)
{
    record_a a;
    a.name = "myhost.local.";
    a.ttl = 120;
    a.rclass = dns_class::in;
    a.address_string = std::string(address);
    return a;
}

tc_packet_spec query(std::initializer_list<tc_question> questions, std::initializer_list<std::string_view> known,
                     bool truncated)
{
    tc_packet_spec spec = asks(questions);
    spec.truncated = truncated;
    for(const std::string_view address : known)
        spec.known_answers.push_back(known_a(address));
    return spec;
}

tc_packet_spec a_query(std::initializer_list<std::string_view> known, bool truncated = false)
{
    return query({tc_question{"myhost.local.", dns_type::a, false}}, known, truncated);
}

std::vector<flushed_address> answered_a(const std::vector<sent_packet> &sent)
{
    std::vector<flushed_address> answers;
    for(const auto &packet : sent)
    {
        const std::vector<mdns_record_variant> records = parse_response(packet.data);
        for(std::size_t i = 0; i < records.size() && i < read_u16_be(packet.data, 6); ++i)
        {
            if(const auto *a = std::get_if<record_a>(&records[i]))
                answers.emplace_back(a->address_string, a->cache_flush);
        }
    }
    return answers;
}

std::vector<flushed_address> answered_after_peer(std::initializer_list<std::string_view> peer_addresses)
{
    tc_server s{service_with({"192.0.2.10", "192.0.2.11"})};
    s.inject(query({tc_question{"_http._tcp.local.", dns_type::ptr, false},
                    tc_question{"myhost.local.", dns_type::a, false}}, {}, false));
    s.f.inject(endpoint{"192.0.2.99", 5353},
               build_dns_response(service_with(peer_addresses), dns_type::a, service_options{}));
    s.fire_delay();
    return answered_a(s.sent());
}

}

TEST_CASE("one of two IPv4 addresses known sends both A records with the cache-flush bit",
          "[service_server][known_answer][addresses]")
{
    tc_server s{service_with({"192.0.2.10", "192.0.2.11"})};
    s.inject(a_query({"192.0.2.10"}));
    s.fire_delay();
    CHECK(answered_a(s.sent()) == both_flushed);
}

TEST_CASE("both IPv4 addresses known suppress the A answer", "[service_server][known_answer][addresses]")
{
    tc_server s{service_with({"192.0.2.10", "192.0.2.11"})};
    s.inject(a_query({"192.0.2.10", "192.0.2.11"}));
    s.fire_delay();
    CHECK(answered_a(s.sent()).empty());
}

TEST_CASE("a truncated query suppresses the A records once its continuation brings the second",
          "[service_server][known_answer][addresses][tc]")
{
    tc_server s{service_with({"192.0.2.10", "192.0.2.11"})};
    s.inject(a_query({"192.0.2.10"}, true));
    s.inject(query({}, {"192.0.2.11"}, false));
    s.fire_tc();
    s.fire_delay();
    CHECK(answered_a(s.sent()).empty());
}

TEST_CASE("a truncated query knowing one of two addresses gets both A records",
          "[service_server][known_answer][addresses][tc]")
{
    tc_server s{service_with({"192.0.2.10", "192.0.2.11"})};
    s.inject(a_query({"192.0.2.10"}, true));
    s.fire_tc();
    s.fire_delay();
    CHECK(answered_a(s.sent()) == both_flushed);
}

TEST_CASE("a peer answer holding one of two A records during the delay leaves both in ours",
          "[service_server][duplicate-suppression][addresses]")
{
    CHECK(answered_after_peer({"192.0.2.10"}) == both_flushed);
}

TEST_CASE("a peer answer holding both A records during the delay drops them from ours",
          "[service_server][duplicate-suppression][addresses]")
{
    CHECK(answered_after_peer({"192.0.2.10", "192.0.2.11"}).empty());
}
