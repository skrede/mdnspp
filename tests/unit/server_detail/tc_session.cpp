#include "helpers.h"

#include "support/tc_packets.h"

#include "mdnspp/detail/tc_session.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>

using namespace mdnspp;
using namespace mdnspp::detail;

using mdnspp::test_support::tc_question;
using mdnspp::test_support::tc_packet_spec;
using mdnspp::test_support::build_tc_packet;

namespace {

record_ptr known_ptr()
{
    record_ptr ptr;
    ptr.name = "_http._tcp.local.";
    ptr.ptr_name = "MyApp._http._tcp.local.";
    ptr.ttl = 4500;
    ptr.rclass = dns_class::in;
    return ptr;
}

std::vector<std::byte> questions_packet(std::vector<tc_question> questions)
{
    tc_packet_spec spec{};
    spec.questions = std::move(questions);
    return build_tc_packet(spec);
}

std::vector<std::byte> answers_packet(bool in_additional = false, uint16_t rclass = 1)
{
    tc_packet_spec spec{};
    spec.known_answers = {known_ptr()};
    spec.answers_in_additional = in_additional;
    spec.answer_class = rclass;
    return build_tc_packet(spec);
}

query_match_result match_session(const tc_session &session)
{
    return match_queries(session.query(), make_test_info(), service_options{});
}

std::vector<std::byte> pointer_packet()
{
    auto packet = questions_packet({{"_http._tcp.local.", dns_type::ptr, false}});
    packet[5] = std::byte{2};
    auto second = mdnspp::test_support::bytes({5, 'M', 'y', 'A', 'p', 'p', 0xC0, 0x0C, 0x00, 0x21, 0x00, 0x01});
    packet.insert(packet.end(), second.begin(), second.end());
    return packet;
}

}

TEST_CASE("a session keeps the QU bit of a question as received", "[server_tc_session]")
{
    tc_session session;
    session.add(questions_packet({{"MyApp._http._tcp.local.", dns_type::srv, true}}));

    auto result = match_session(session);
    CHECK(session.question_count() == 1);
    CHECK(result.accumulated_qtype == dns_type::srv);
    CHECK(result.mode == response_mode::unicast);
}

TEST_CASE("a later multicast question widens the match and makes it multicast", "[server_tc_session]")
{
    tc_session session;
    session.add(questions_packet({{"MyApp._http._tcp.local.", dns_type::srv, true}}));
    session.add(questions_packet({{"MyApp._http._tcp.local.", dns_type::txt, false}}));

    auto result = match_session(session);
    CHECK(session.question_count() == 2);
    CHECK(result.accumulated_qtype == dns_type::any);
    CHECK(result.mode == response_mode::multicast);
}

TEST_CASE("a question named by a compression pointer is stored uncompressed and matches", "[server_tc_session]")
{
    tc_session session;
    session.add(pointer_packet());

    auto result = match_session(session);
    CHECK(session.question_count() == 2);
    CHECK(result.matched.size() == 2);
}

TEST_CASE("only Answer section class IN records are kept as known answers", "[server_tc_session]")
{
    tc_session session;
    session.add(answers_packet());
    session.add(answers_packet(true));
    session.add(answers_packet(false, 3));

    CHECK(session.known_answers().size() == 1);
}

TEST_CASE("continuations count the packets after the first", "[server_tc_session]")
{
    tc_session session;
    CHECK(session.continuations() == 0);

    session.add(questions_packet({{"MyApp._http._tcp.local.", dns_type::srv, false}}));
    CHECK(session.continuations() == 0);

    session.add(questions_packet({{"myhost.local.", dns_type::a, false}}));
    session.add(questions_packet({}));
    CHECK(session.continuations() == 2);
}

TEST_CASE("a packet cut inside its second question keeps the first", "[server_tc_session]")
{
    auto packet = questions_packet({{"MyApp._http._tcp.local.", dns_type::srv, false},
                                    {"myhost.local.", dns_type::a, false}});
    packet.resize(packet.size() - 6);

    tc_session session;
    session.add(packet);
    CHECK(session.question_count() == 1);
    CHECK(session.query().size() == 12 + 24 + 4);
}

TEST_CASE("a packet without questions adds none", "[server_tc_session]")
{
    tc_session session;
    session.add(answers_packet());

    CHECK(session.question_count() == 0);
    CHECK(session.query().size() == 12);
}
