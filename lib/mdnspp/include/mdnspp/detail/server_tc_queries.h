#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_TC_QUERIES_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_TC_QUERIES_H

#include "mdnspp/detail/policy_clock.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/tc_accumulator.h"
#include "mdnspp/detail/server_responder.h"
#include "mdnspp/detail/server_query_match.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_probe_announce.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"

#include <span>
#include <chrono>
#include <random>
#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <system_error>

namespace mdnspp::detail {

// RFC 6762 section 7.2: the questions and known answers of truncated queries accumulate per source until that
// source's deadline. One timer is armed for the earliest deadline; every source due when it fires is drained
// and answered like an immediate query, then the timer is re-armed for the next one.
template <policy_like P>
class server_tc_queries
{
    using clock_type = policy_clock_t<P>;

public:
    server_tc_queries(server_context<P> &ctx, server_responder<P> &responder)
        : m_armed(false)
        , m_ctx(ctx)
        , m_responder(responder)
        , m_deadline()
        , m_accumulator()
    {
    }

    void on_truncated(const endpoint &sender, std::span<const std::byte> cdata)
    {
        auto merged = m_accumulator.merge(sender, cdata);
        if(merged == tc_merge::none)
            m_accumulator.open(sender, cdata, sample_wait());
        else if(merged == tc_merge::retained)
            m_accumulator.extend(sender, sample_wait(), m_ctx.mdns_opts.tc_wait_cap);
        arm();
    }

    bool finish(const endpoint &sender, std::span<const std::byte> cdata)
    {
        auto session = m_accumulator.finish(sender, cdata);
        if(!session.has_value())
            return false;
        arm();
        answer(sender, *session);
        return true;
    }

    void clear()
    {
        m_ctx.tc_timer.cancel();
        m_accumulator.clear();
        m_armed = false;
    }

private:
    bool m_armed;
    server_context<P> &m_ctx;
    server_responder<P> &m_responder;
    clock_type::time_point m_deadline;
    tc_accumulator<clock_type> m_accumulator;

    std::chrono::milliseconds sample_wait()
    {
        std::uniform_int_distribution<std::chrono::milliseconds::rep> dist(m_ctx.mdns_opts.tc_wait_min.count(),
                                                                           m_ctx.mdns_opts.tc_wait_max.count());
        return std::chrono::milliseconds(dist(m_ctx.rng));
    }

    std::chrono::milliseconds delay_until(clock_type::time_point due) const
    {
        auto now = clock_type::now();
        return due > now ? std::chrono::ceil<std::chrono::milliseconds>(due - now) : std::chrono::milliseconds::zero();
    }

    void arm()
    {
        auto next = m_accumulator.next_deadline();
        if(!next.has_value())
        {
            if(m_armed)
                m_ctx.tc_timer.cancel();
            m_armed = false;
            return;
        }
        if(m_armed && *next == m_deadline)
            return;

        m_armed = true;
        m_deadline = *next;
        m_ctx.tc_timer.expires_after(delay_until(*next));
        m_ctx.tc_timer.async_wait([this, due = *next](std::error_code ec)
        {
            if(ec || m_ctx.stopped())
                return;
            on_expired(due);
        });
    }

    // Coarse timers may fire marginally before the stored deadline, so everything due at the armed deadline is
    // drained. The handler carries that deadline itself: a completion queued before the timer was re-armed for a
    // later deadline must not drain the later sequences early.
    void on_expired(clock_type::time_point due)
    {
        m_armed = false;
        if(m_ctx.pa_state.state != server_state::live)
        {
            clear();
            return;
        }

        for(const auto &[sender, session] : m_accumulator.take_expired((std::max)(clock_type::now(), due)))
        {
            if(m_ctx.stopped() || m_ctx.pa_state.state != server_state::live)
                break;
            answer(sender, session);
        }

        arm();
    }

    void answer(const endpoint &sender, const tc_session &session)
    {
        auto qmr = match_queries(session.query(), m_ctx.info, m_ctx.opts);

        // Pairs with on_query, which respond() reports only for a matched record question.
        if(qmr.any_matched && m_ctx.opts.on_tc_continuation)
            m_ctx.opts.on_tc_continuation(sender, session.continuations());
        m_responder.respond(sender, qmr, suppression(qmr, session));
    }

    suppression_mask suppression(const query_match_result &qmr, const tc_session &session) const
    {
        if(!m_ctx.opts.suppress_known_answers || !qmr.any_matched)
            return suppression_mask{};

        auto th = make_ka_thresholds(m_ctx.opts, m_ctx.mdns_opts.tc_suppression_fraction);
        return suppress_from_records(session.known_answers(), m_ctx.info, th);
    }
};

}

#endif
