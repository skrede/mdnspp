#include "fixture.h"
#include "protocol_helpers.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"

#include "mdnspp/detail/dns_query.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>
#include <string_view>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

struct address_sections
{
    std::vector<std::string> answers;
    std::vector<std::string> additionals;
};

service_info service_with(std::initializer_list<std::string_view> texts)
{
    service_info info = make_test_info();
    info.addresses.clear();
    for(const std::string_view text : texts)
        info.addresses.push_back(make_ip_address(text));
    return info;
}

std::string address_text(const mdns_record_variant &record)
{
    if(const auto *a = std::get_if<record_a>(&record))
        return a->address_string;
    if(const auto *aaaa = std::get_if<record_aaaa>(&record))
        return aaaa->address_string;
    return {};
}

void append_sections(address_sections &out, const std::vector<std::byte> &packet)
{
    const std::vector<mdns_record_variant> records = parse_response(packet);
    for(std::size_t i = 0; i < records.size(); ++i)
    {
        if(std::string text = address_text(records[i]); !text.empty())
            (i < ancount_of(packet) ? out.answers : out.additionals).push_back(std::move(text));
    }
}

address_sections answered(const service_info &info, std::string_view qname, dns_type qtype)
{
    server_fixture f{info};
    f.go_live();
    f.clear_sent();
    f.inject(endpoint{"192.168.1.50", 5353}, build_dns_query(qname, qtype));
    address_sections out;
    for(const auto &packet : response_packets(f.sent()))
        append_sections(out, packet);
    return out;
}

std::vector<std::string> sorted(std::vector<std::string> texts)
{
    std::ranges::sort(texts);
    return texts;
}

std::size_t proposed_a_records(const service_info &info)
{
    return static_cast<std::size_t>(std::ranges::count(build_proposed_records(info), dns_type::a,
                                                       &proposed_record::rtype));
}

}

TEST_CASE("every configured address of both families is answered", "[server][address_invariant]")
{
    const service_info info = service_with({"192.0.2.10", "192.0.2.11", "2001:db8::1", "2001:db8::2"});

    const address_sections a = answered(info, "myhost.local.", dns_type::a);
    CHECK(a.answers == std::vector<std::string>{"192.0.2.10", "192.0.2.11"});
    CHECK(a.additionals == std::vector<std::string>{"2001:db8::1", "2001:db8::2"});

    const address_sections aaaa = answered(info, "myhost.local.", dns_type::aaaa);
    CHECK(aaaa.answers == std::vector<std::string>{"2001:db8::1", "2001:db8::2"});
    CHECK(aaaa.additionals == std::vector<std::string>{"192.0.2.10", "192.0.2.11"});

    const address_sections srv = answered(info, "MyService._http._tcp.local.", dns_type::srv);
    CHECK(srv.answers.empty());
    CHECK(sorted(srv.additionals)
          == std::vector<std::string>{"192.0.2.10", "192.0.2.11", "2001:db8::1", "2001:db8::2"});
}

TEST_CASE("a configured address listed twice is answered once at its first position", "[server][address_invariant]")
{
    const service_info info = service_with({"192.0.2.11", "192.0.2.10", "192.0.2.11"});

    CHECK(answered(info, "myhost.local.", dns_type::a).answers
          == std::vector<std::string>{"192.0.2.11", "192.0.2.10"});
    CHECK(answered(info, "myhost.local.", dns_type::any).answers
          == std::vector<std::string>{"192.0.2.11", "192.0.2.10"});
}

TEST_CASE("a configured address listed twice is proposed once in a probe", "[server][address_invariant]")
{
    CHECK(proposed_a_records(service_with({"192.0.2.11", "192.0.2.10", "192.0.2.11"})) == 2);
    CHECK(proposed_a_records(service_with({"192.0.2.10", "192.0.2.11"})) == 2);
}
