#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_ANNOUNCER_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_ANNOUNCER_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/server_identity.h"
#include "mdnspp/detail/server_multicast.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_probe_announce.h"

#include "mdnspp/policy.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <system_error>

namespace mdnspp::detail {

inline answer_plan announcement_plan(const service_info &info, const service_options &opts)
{
    return answer_plan{.ptr = true, .srv = true, .txt = true, .a = true, .aaaa = true,
                       .meta = opts.respond_to_meta_queries,
                       .subtypes = opts.announce_subtypes ? info.subtypes : std::vector<std::string>{}};
}

// The announcement bursts of RFC 6762 sections 8.3 and 8.4 on the response timer. live_cb follows the
// last announcement after probing.
template <policy_like P>
class server_announcer
{
    using send_function = void (server_announcer::*)();

public:
    using live_callback = move_only_function<void()>;

    server_announcer(server_context<P> &ctx, server_multicast<P> &multicast, live_callback live_cb)
        : m_round(0)
        , m_ctx(ctx)
        , m_live_cb(std::move(live_cb))
        , m_multicast(multicast)
    {
    }

    void start()
    {
        ++m_round;
        begin_announcing(m_ctx.pa_state);
        send_announce();
    }

    // RFC 6762 section 8.4: "the host MUST repeat the Announcing step described above to update neighboring caches."
    void announce_update()
    {
        ++m_round;
        if(m_ctx.pa_state.state == server_state::announcing)
        {
            begin_announcing(m_ctx.pa_state);
            send_announce();
            return;
        }
        m_ctx.pa_state.announce_count = 0;
        send_update_announce();
    }

private:
    uint32_t m_round;
    server_context<P> &m_ctx;
    live_callback m_live_cb;
    server_multicast<P> &m_multicast;

    void send_announce()
    {
        if(m_ctx.pa_state.state != server_state::announcing) return;
        if(m_ctx.stopped()) return;

        send_announcement();
        if(!advance_announce(m_ctx.pa_state, m_ctx.opts.announce_count))
        {
            m_ctx.pa_state.state = server_state::live;
            m_live_cb();
            return;
        }
        arm_next(&server_announcer::send_announce);
    }

    void send_update_announce()
    {
        if(m_ctx.stopped()) return;
        if(m_ctx.pa_state.state != server_state::live) return;

        send_announcement();
        if(advance_announce(m_ctx.pa_state, m_ctx.opts.announce_count))
            arm_next(&server_announcer::send_update_announce);
    }

    // A completion queued before a re-arm still reports success, so the round it was armed in tells it apart.
    void arm_next(send_function send)
    {
        const service_options &opts = m_ctx.opts;
        m_ctx.response_timer.expires_after(
            announce_wait(opts.announce_interval, opts.announce_growth_factor, m_ctx.pa_state.announce_count));
        m_ctx.response_timer.async_wait([this, send, round = m_round](std::error_code ec)
        {
            if(ec || round != m_round) return;
            (this->*send)();
        });
    }

    void send_announcement()
    {
        // Held like any multicast: "until at least one second has elapsed" (RFC 6762 section 6).
        m_multicast.emit_or_defer(announcement_plan(m_ctx.info, m_ctx.opts), false, "announcement send");
        std::vector<server_record> identity = identity_records(m_ctx.info, m_ctx.opts);
        if(identity.empty())
            return;
        m_ctx.own_history.record(m_ctx.info);
        m_ctx.announced = std::move(identity);
    }
};

}

#endif
