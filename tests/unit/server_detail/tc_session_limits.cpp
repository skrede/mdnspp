#include "support/tc_packets.h"

#include "mdnspp/detail/tc_session.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>

using namespace mdnspp;
using mdnspp::test_support::tc_question;
using mdnspp::test_support::tc_packet_spec;
using mdnspp::test_support::build_tc_packet;
using mdnspp::test_support::filler_records;

namespace {

std::vector<std::byte> records_packet(std::size_t first, std::size_t count)
{
    tc_packet_spec spec{};
    spec.known_answers = filler_records(first, count);
    return build_tc_packet(spec);
}

std::vector<std::byte> numbered_questions_packet(std::size_t first, std::size_t count)
{
    std::vector<std::string> names;
    for(std::size_t i = first; i < first + count; ++i)
        names.push_back("q" + std::to_string(i) + ".local.");

    tc_packet_spec spec{};
    for(const auto &name : names)
        spec.questions.push_back(tc_question{name, dns_type::a, false});
    return build_tc_packet(spec);
}

}

TEST_CASE("the 16th packet keeps its question and the 17th does not", "[server_tc_session]")
{
    detail::tc_session session;
    for(std::size_t i = 0; i < 16; ++i)
        session.add(numbered_questions_packet(i, 1));
    CHECK(session.question_count() == 16);

    session.add(numbered_questions_packet(16, 1));
    CHECK(session.question_count() == 16);
    CHECK(session.continuations() == 16);
}

TEST_CASE("the 256th known answer is kept and the 257th is not", "[server_tc_session]")
{
    detail::tc_session session;
    for(std::size_t i = 0; i < 3; ++i)
        session.add(records_packet(i * 83, 83));
    CHECK(session.known_answers().size() == 249);

    session.add(records_packet(249, 11));
    CHECK(session.known_answers().size() == 256);

    session.add(records_packet(260, 3));
    CHECK(session.known_answers().size() == 256);
}

TEST_CASE("the 64th question of a packet is kept and the 65th is not", "[server_tc_session]")
{
    detail::tc_session session;
    session.add(numbered_questions_packet(0, 65));

    CHECK(session.question_count() == 64);
}

TEST_CASE("add reports whether the packet was retained", "[server_tc_session]")
{
    detail::tc_session packets;
    for(std::size_t i = 0; i < 16; ++i)
        CHECK(packets.add(numbered_questions_packet(i, 1)));
    CHECK(packets.full());
    CHECK_FALSE(packets.add(numbered_questions_packet(16, 1)));

    detail::tc_session records;
    CHECK(records.add(records_packet(0, 255)));
    CHECK_FALSE(records.full());
    CHECK(records.add(records_packet(255, 5)));
    CHECK(records.full());
    CHECK_FALSE(records.add(records_packet(260, 1)));
}
