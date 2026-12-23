#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONDER_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONDER_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/server_nsec.h"
#include "mdnspp/detail/policy_clock.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_qu_split.h"
#include "mdnspp/detail/server_multicast.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_query_match.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_question_section.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include "mdnspp/policy.h"
#include "mdnspp/endpoint.h"

#include <span>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace mdnspp::detail {

template <policy_like P>
class server_responder
{
public:
    server_responder(server_context<P> &ctx, server_multicast<P> &multicast)
        : m_ctx(ctx)
        , m_multicast(multicast)
    {
    }

    void answer(const endpoint &sender, std::span<const std::byte> cdata)
    {
        // RFC 6762 section 6.7: legacy unicast detection, against the configured multicast port in place of 5353.
        if(m_ctx.opts.respond_to_legacy_unicast && sender.port != m_ctx.multicast_port())
        {
            answer_legacy_unicast(sender, cdata);
            return;
        }

        auto qmr = match_queries(cdata, m_ctx.info, m_ctx.opts);
        auto suppression = known_answer_suppression(qmr, cdata);
        respond(sender, qmr, suppression);
    }

    void respond(const endpoint &sender, const query_match_result &qmr, const suppression_mask &suppression)
    {
        if(!has_match(qmr))
            return;

        if(m_ctx.opts.on_query && qmr.any_matched)
            m_ctx.opts.on_query(sender, qmr.accumulated_qtype, qmr.mode);

        send_answers(qmr, suppression, sender);
    }

private:
    server_context<P> &m_ctx;
    server_multicast<P> &m_multicast;

    suppression_mask known_answer_suppression(const query_match_result &qmr, std::span<const std::byte> cdata)
    {
        suppression_mask suppression;
        if(m_ctx.opts.suppress_known_answers && has_match(qmr))
        {
            auto th = make_ka_thresholds(m_ctx.opts, m_ctx.mdns_opts.ka_suppression_fraction);
            suppression = parse_known_answers(cdata, qmr.offset_after_questions, m_ctx.info, th);
        }
        return suppression;
    }

    void send_answers(const query_match_result &qmr, const suppression_mask &suppression, const endpoint &sender)
    {
        auto plan = plan_answers(qmr, m_ctx.info);
        drop_group_hostname_nsec(plan, m_ctx.info, m_ctx.siblings.in_group());
        if(m_ctx.opts.suppress_known_answers)
            apply_suppression(plan, suppression);
        if(qmr.mode == response_mode::unicast)
            plan = answer_recent_by_unicast(plan, sender, qmr.probe);
        if(plan.empty())
            return;

        // RFC 6762 section 6: responses carrying only unique, probe-verified records may go immediately;
        // shared records (PTR) take the 20-120 ms random delay, as does anything merged into a pending window.
        if(!m_multicast.pending() && !plan.has_shared())
        {
            m_multicast.emit_or_defer(plan, qmr.probe);
            return;
        }
        m_multicast.schedule(plan, qmr.probe);
    }

    // RFC 6762 section 5.4: the RRsets multicast within the last quarter of their TTL go to the querier; the rest
    // is returned for the multicast path. "In the case of answering a probe question (Section 8.1) with the
    // unicast-response bit set, the responder should always generate the requested unicast response".
    answer_plan answer_recent_by_unicast(const answer_plan &plan, const endpoint &sender, bool probe)
    {
        const qu_split split = probe ? qu_split{plan, answer_plan{}}
                                     : split_by_history(plan, m_ctx.multicasts, policy_clock_t<P>::now(), m_ctx.info,
                                                        m_ctx.opts);
        if(!split.recent.empty())
            send_packets(build_answer_packets(m_ctx.info, split.recent, m_ctx.opts), sender, "response send");
        return split.rest;
    }

    void send_packets(const packed_response &response, const endpoint &sender, std::string_view context)
    {
        for(const auto &packet : response.packets)
            m_ctx.send_to(response_mode::unicast, sender, packet, context);
        m_ctx.report_oversize(response.oversize);
    }

    // RFC 6762 section 6.7: the response repeats the query ID and the whole question section ("MUST repeat"), so a
    // query whose questions cannot all be repeated gets no reply; it never sets cache-flush and caps TTLs.
    void answer_legacy_unicast(const endpoint &sender, std::span<const std::byte> cdata)
    {
        auto qmr = match_queries(cdata, m_ctx.info, m_ctx.opts);
        if(!has_match(qmr))
            return;

        auto plan = plan_answers(qmr, m_ctx.info);
        drop_group_hostname_nsec(plan, m_ctx.info, m_ctx.siblings.in_group());
        if(plan.empty())
            return;

        auto [questions, qdcount] = rebuild_question_section(cdata);
        if(qdcount == 0)
            return;

        response_header_options hdr;
        hdr.id = qmr.query_id;
        hdr.cache_flush = false;
        hdr.ttl_cap = wire_ttl(m_ctx.mdns_opts.legacy_unicast_ttl);
        hdr.questions = std::span<const std::byte>(questions);
        hdr.qdcount = qdcount;

        send_packets(build_answer_packets(m_ctx.info, plan, m_ctx.opts, hdr, true), sender,
                     "legacy unicast response");
    }
};

}

#endif
