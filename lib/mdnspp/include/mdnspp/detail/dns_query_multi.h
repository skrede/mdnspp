#ifndef HPP_GUARD_MDNSPP_DETAIL_DNS_QUERY_MULTI_H
#define HPP_GUARD_MDNSPP_DETAIL_DNS_QUERY_MULTI_H

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/dns_query_tc.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>

namespace mdnspp::detail {

struct query_question
{
    dns_name name;
    dns_type type;
    std::vector<mdns_record_variant> known_answers;
};

struct question_batch
{
    std::vector<std::byte> questions;
    std::vector<mdns_record_variant> known_answers;
    uint16_t count;
};

inline bool batch_fits(const question_batch &batch, std::size_t name_size, std::size_t max_payload)
{
    return 12 + batch.questions.size() + name_size + 4 <= max_payload;
}

// A batch always takes at least one question, so a payload smaller than one question cannot loop forever.
inline std::vector<question_batch> pack_questions(const std::vector<query_question> &questions,
                                                  std::size_t max_payload)
{
    std::vector<question_batch> batches;
    for(const auto &question : questions)
    {
        auto encoded = encode_dns_name(question.name.str());
        if(!encoded.has_value())
            continue;
        if(batches.empty() || !batch_fits(batches.back(), encoded->size(), max_payload))
            batches.push_back({{}, {}, 0});
        auto &batch = batches.back();
        append_question(batch.questions, *encoded, question.type, 0x0001);
        batch.known_answers.insert(batch.known_answers.end(), question.known_answers.begin(),
                                   question.known_answers.end());
        ++batch.count;
    }
    return batches;
}

// RFC 6762 section 5.3: "Combining multiple questions into a single message is purely an efficiency optimization and
// has no other semantic significance." Each packet carries the known answers of its questions, continued as in
// RFC 6762 section 7.2.
inline std::vector<std::vector<std::byte>> build_multi_query(const std::vector<query_question> &questions,
                                                             std::size_t max_payload)
{
    std::vector<std::vector<std::byte>> packets;
    for(const auto &batch : pack_questions(questions, max_payload))
    {
        std::vector<std::byte> first;
        append_query_header(first, batch.count, 0);
        first.insert(first.end(), batch.questions.begin(), batch.questions.end());
        append_known_answer_packets(packets, std::move(first), batch.known_answers, max_payload);
    }
    return packets;
}

}

#endif
