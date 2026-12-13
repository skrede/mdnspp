#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_MULTICAST_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_MULTICAST_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/policy_clock.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_pending.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/server_identity.h"
#include "mdnspp/detail/server_rate_split.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_duplicate_plan.h"
#include "mdnspp/detail/server_probe_announce.h"
#include "mdnspp/detail/server_response_aggregation.h"
#include "mdnspp/detail/duplicate_answer_suppression.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <chrono>
#include <random>
#include <vector>
#include <cstdint>
#include <utility>
#include <variant>
#include <optional>
#include <algorithm>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P>
class server_multicast
{
    using time_point = typename policy_clock_t<P>::time_point;

public:
    explicit server_multicast(server_context<P> &ctx)
        : m_ctx(ctx)
        , m_pending()
        , m_suppression()
    {
    }

    bool pending() const noexcept { return m_pending.armed; }

    void reset()
    {
        m_pending.reset();
        m_suppression.reset();
    }

    void drop_pending() { m_pending.reset(); }

    // RFC 6762 section 7.4: answers another responder multicasts during the delay window are recorded.
    void observe(const std::vector<mdns_record_variant> &records)
    {
        if(!m_pending.armed)
            return;
        for(const auto &rec : records)
        {
            uint32_t observed_ttl = std::visit([](const auto &r) { return r.ttl; }, rec);
            m_suppression.observe(rec, observed_ttl);
        }
    }

    void schedule(const answer_plan &plan, bool probe)
    {
        m_pending.merge(plan, probe);
        if(m_pending.armed)
            return;

        std::uniform_int_distribution<std::chrono::milliseconds::rep> dist(m_ctx.mdns_opts.response_delay_min.count(),
                                                                           m_ctx.mdns_opts.response_delay_max.count());
        m_pending.open_window(policy_clock_t<P>::now() + std::chrono::milliseconds(dist(m_ctx.rng)));
        flush_held();
    }

    // RFC 6762 section 6: a record is not multicast again on an interface within a second, so what is not yet
    // eligible stays held and goes out, in one burst per instant, when it is.
    void emit_or_defer(const answer_plan &plan, bool probe, std::string_view context = "response send")
    {
        m_pending.hold(plan, probe);
        flush_held(context);
    }

    // RFC 6762 section 6: an additional record counts toward the one-second limit unless rate_limit_additionals is
    // false; either way it is recorded as multicast.
    void send_plan(const answer_plan &plan, std::string_view context = "response send")
    {
        const time_point now = policy_clock_t<P>::now();
        const auto may_multicast = [&](const server_record &record)
        {
            if(!m_ctx.opts.rate_limit_additionals)
                return true;
            const std::optional<time_point> at = m_ctx.multicasts.eligible_at(record, false);
            return !at || *at <= now;
        };
        send_burst(build_answer_packets(m_ctx.info, plan, m_ctx.opts, {}, false, may_multicast), context);
    }

    void send_burst(const packed_response &burst, std::string_view context)
    {
        for(const auto &packet : burst.packets)
            m_ctx.send_to(response_mode::multicast, {}, packet, context);
        const auto now = policy_clock_t<P>::now();
        m_ctx.multicasts.prune(now);
        for(const server_record &record : burst.placed)
            m_ctx.multicasts.stamp(record, now);
        m_ctx.report_oversize(burst.oversize);
    }

    // RFC 6762 section 10.1: withdraws the records of the last announcement, which peers may still cache; nothing
    // when nothing was announced.
    void send_goodbye()
    {
        if(!m_ctx.opts.send_goodbye)
            return;
        send_withdrawal(m_ctx, m_ctx.announced, "goodbye send");
    }

private:
    server_context<P> &m_ctx;
    pending_response<policy_clock_t<P>> m_pending;
    duplicate_suppression_state m_suppression;

    void on_delay_timer()
    {
        const server_state state = m_ctx.pa_state.state;
        if(m_ctx.stopped() || (state != server_state::live && state != server_state::announcing))
            return;
        if(m_pending.window_elapsed(policy_clock_t<P>::now()))
            release_window();
        flush_held();
    }

    void release_window()
    {
        answer_plan plan = m_pending.close_window();
        apply_duplicate_suppression(m_ctx, m_suppression, plan);
        m_suppression.reset();
        m_pending.hold(plan, false);
    }

    void flush_held(std::string_view context = "response send")
    {
        const time_point now = policy_clock_t<P>::now();
        const rate_split<time_point> split = split_by_eligibility(m_pending.held, m_ctx.multicasts, now,
                                                                  m_pending.held_probe, m_ctx.info, m_ctx.opts);
        m_pending.retain(split.limited, split.limited_probe);
        if(!split.ready.empty())
            send_plan(split.ready, context);
        arm_delay_timer(now, split.due);
    }

    void arm_delay_timer(time_point now, std::optional<time_point> held_due)
    {
        const std::optional<time_point> due = m_pending.next_due(held_due);
        if(!due)
            return;

        const auto wait = (std::max)(*due - now, typename time_point::duration{});
        m_ctx.delay_timer.expires_after(std::chrono::ceil<std::chrono::milliseconds>(wait));
        m_ctx.delay_timer.async_wait(
            [this](std::error_code ec)
            {
                if(!ec)
                    on_delay_timer();
            });
    }
};

}

#endif
