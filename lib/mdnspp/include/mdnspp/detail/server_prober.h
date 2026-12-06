#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_PROBER_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_PROBER_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_announcer.h"
#include "mdnspp/detail/server_conflicts.h"
#include "mdnspp/detail/server_multicast.h"
#include "mdnspp/detail/server_tc_queries.h"
#include "mdnspp/detail/server_probe_announce.h"
#include "mdnspp/detail/server_conflict_resolver.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"

#include <span>
#include <chrono>
#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <system_error>

namespace mdnspp::detail {

// Probing and conflict handling of RFC 6762 sections 8.1, 8.2 and 9 on the response timer. abort_cb reports
// a permanent startup failure.
template <policy_like P>
class server_prober
{
    using clock_type = std::chrono::steady_clock;

public:
    using abort_callback = move_only_function<void(std::error_code)>;

    server_prober(server_context<P> &ctx, server_multicast<P> &multicast, server_tc_queries<P> &tc,
                  server_announcer<P> &announcer, abort_callback abort_cb)
        : m_ctx(ctx)
        , m_abort_cb(std::move(abort_cb))
        , m_tc(tc)
        , m_announcer(announcer)
        , m_multicast(multicast)
        , m_rate_limiter()
        , m_await_first_probe(false)
        , m_screened_conflict(false)
    {
    }

    void start_probing()
    {
        m_screened_conflict = false;
        begin_probing(m_ctx.pa_state);
        m_ctx.siblings.publish(m_ctx.info);
        m_multicast.reset();
        m_tc.clear();
        m_ctx.response_timer.expires_after(first_probe_delay());
        m_ctx.response_timer.async_wait([this](std::error_code ec)
        {
            if(ec || m_ctx.pa_state.state != server_state::probing) return;
            if(m_ctx.stopped()) return;
            send_probe();
        });
    }

    void on_probing_packet(std::span<const std::byte> data)
    {
        // RFC 6762 section 8.1: a response received before the first probe of a round answers nothing.
        if(m_await_first_probe && data.size() >= 12 && (read_u16_be(data.data() + 2) & 0x8000) != 0)
            return;
        const probe_outcome outcome = classify_probing_packet(data, m_ctx.info, m_ctx.siblings, m_ctx.own_history);
        switch(outcome.verdict)
        {
        case probe_verdict::conflict:
            handle_conflict(outcome.owner, conflict_type::name_conflict);
            break;
        case probe_verdict::deferred:
            begin_probing(m_ctx.pa_state);
            handle_conflict(outcome.owner, conflict_type::tiebreak_deferred);
            break;
        case probe_verdict::none:
            break;
        }
    }

    // RFC 6762 section 9: a conflict while announcing or live resets the server to probing under the same
    // names; only a conflict that probing then finds is resolved. Returns whether the records held a conflict.
    bool screen(const std::vector<mdns_record_variant> &records)
    {
        if(!live_conflict(records, m_ctx.info, m_ctx.siblings, m_ctx.own_history).has_value())
            return false;
        m_ctx.response_timer.cancel();
        m_rate_limiter.record_conflict();
        m_await_first_probe = true;
        start_probing();
        m_screened_conflict = true;
        return true;
    }

private:
    server_context<P> &m_ctx;
    abort_callback m_abort_cb;
    server_tc_queries<P> &m_tc;
    server_announcer<P> &m_announcer;
    server_multicast<P> &m_multicast;
    probe_rate_limiter<clock_type> m_rate_limiter;
    bool m_await_first_probe;
    bool m_screened_conflict;

    // RFC 6762 section 8.1: a random delay in [0, probe_initial_delay_max] before the first probe; after
    // 15 conflicts within 10 s every probe attempt waits at least 5 s instead.
    std::chrono::milliseconds first_probe_delay()
    {
        if(m_rate_limiter.throttled())
            return std::chrono::duration_cast<std::chrono::milliseconds>(probe_rate_limiter<clock_type>::probe_delay);
        std::uniform_int_distribution<std::chrono::milliseconds::rep> dist(
            0, m_ctx.opts.probe_initial_delay_max.count());
        return std::chrono::milliseconds(dist(m_ctx.rng));
    }

    void send_probe()
    {
        if(m_ctx.pa_state.state != server_state::probing) return;
        if(m_ctx.stopped()) return;

        // RFC 6762 section 8.1 asks for QU probes, but the per-NIC servers of a group share the port and a unicast
        // defense reaches only one of them, so group members ask for multicast defenses (section 15.1).
        const response_mode mode = m_ctx.siblings.in_group() ? response_mode::multicast : response_mode::unicast;
        auto probe = build_probe_query(m_ctx.info, wire_ttl(m_ctx.opts.probe_authority_ttl), mode);
        if(probe.empty())
        {
            // An unencodable name (label over 63 or name over 255 bytes) can never be announced.
            m_abort_cb(std::make_error_code(std::errc::invalid_argument));
            return;
        }

        m_ctx.send_to(response_mode::multicast, {}, probe, "probe send");
        m_ctx.history().record_sent(probe);
        m_await_first_probe = false;
        schedule_after_probe(advance_probe(m_ctx.pa_state, m_ctx.opts.probe_count));
    }

    void schedule_after_probe(bool more)
    {
        m_ctx.response_timer.expires_after(m_ctx.opts.probe_interval);
        m_ctx.response_timer.async_wait([this, more](std::error_code wait_ec)
        {
            if(wait_ec || m_ctx.pa_state.state != server_state::probing) return;
            if(m_ctx.stopped()) return;
            if(more)
                send_probe();
            else
                m_announcer.start();
        });
    }

    void handle_conflict(conflict_owner owner, conflict_type type)
    {
        m_ctx.response_timer.cancel();
        if(type == conflict_type::tiebreak_deferred)
        {
            notify_deferred(m_ctx, owner);
            if(!m_ctx.stopped())
                defer_and_reprobe();
            return;
        }
        // A screened live conflict was counted when it reset the server to probing.
        if(!std::exchange(m_screened_conflict, false))
            m_rate_limiter.record_conflict();
        const rename_result result = ask_rename(m_ctx, owner);
        if(result == rename_result::invalid)
            m_ctx.report_error(make_error_code(mdns_error::invalid_name), "conflict rename");
        if(result == rename_result::renamed)
            start_probing();
        else if(result != rename_result::stopped)
            m_abort_cb(mdns_error::probe_conflict);
    }

    void defer_and_reprobe()
    {
        m_ctx.response_timer.expires_after(m_ctx.opts.probe_defer_delay);
        m_ctx.response_timer.async_wait([this](std::error_code ec)
        {
            if(ec || m_ctx.stopped()) return;
            start_probing();
        });
    }
};

}

#endif
