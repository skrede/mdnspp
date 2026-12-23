#include "helpers.h"

#include "mdnspp/detail/server_known_answer.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <vector>
#include <cstddef>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

const std::vector<std::byte> no_rdata;
const std::vector<std::byte> txt_rdata{std::byte{0}};

suppression_mask parse_answers(std::initializer_list<answer_spec> answers)
{
    std::size_t offset;
    auto pkt = build_answer_packet(answers, offset);
    return parse_known_answers(std::span(pkt), offset, make_test_info());
}

std::vector<std::byte> label_then_pointer_to_type()
{
    std::vector<std::byte> rdata{std::byte{5}};
    for(char c : {'M', 'y', 'A', 'p', 'p'})
        rdata.push_back(static_cast<std::byte>(c));
    rdata.push_back(std::byte{0xC0});
    rdata.push_back(std::byte{12});
    return rdata;
}

}

TEST_CASE("a known-answer section without answers suppresses nothing", "[known-answer-bounds]")
{
    auto mask = parse_answers({});

    CHECK_FALSE(mask.ptr);
    CHECK_FALSE(mask.srv);
    CHECK_FALSE(mask.a);
    CHECK_FALSE(mask.aaaa);
    CHECK_FALSE(mask.txt);
}

TEST_CASE("a PTR known answer with empty rdata does not take the next record's owner as its target",
          "[known-answer-bounds]")
{
    CHECK_FALSE(parse_answers({{"_http._tcp.local.", dns_type::ptr, 4500, no_rdata},
                               {"MyApp._http._tcp.local.", dns_type::txt, 4500, txt_rdata}}).ptr);
}

TEST_CASE("a PTR known answer holding only the root label never suppresses", "[known-answer-bounds]")
{
    CHECK_FALSE(parse_answers({{"_http._tcp.local.", dns_type::ptr, 4500, txt_rdata},
                               {"MyApp._http._tcp.local.", dns_type::txt, 4500, txt_rdata}}).ptr);
}

TEST_CASE("an SRV known answer without a target does not take the next record's owner as its target",
          "[known-answer-bounds]")
{
    auto bare = srv_rdata(0, 0, 8080, ".");
    bare.resize(6);

    CHECK_FALSE(parse_answers({{"MyApp._http._tcp.local.", dns_type::srv, 4500, bare},
                               {"myhost.local.", dns_type::a, 4500, a_rdata("192.168.1.10")}}).srv);
}

TEST_CASE("a PTR target compressed to an earlier name in the packet still suppresses", "[known-answer-bounds]")
{
    CHECK(parse_answers({{"_http._tcp.local.", dns_type::ptr, 4500, label_then_pointer_to_type()}}).ptr);
}

TEST_CASE("a PTR target differing from the instance name only in letter case still suppresses",
          "[known-answer-bounds]")
{
    CHECK(parse_answers({{"_http._tcp.local.", dns_type::ptr, 4500, wire_name("MYAPP._HTTP._TCP.LOCAL.")}}).ptr);
}
