#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_ANNOUNCER_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_ANNOUNCER_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/server_identity.h"
#include "mdnspp/detail/server_multicast.h"
#include "mdnspp/detail/server_probe_announce.h"

#include "mdnspp/policy.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <vector>
#include <utility>
#include <system_error>

namespace mdnspp::detail {

// The announcement bursts of RFC 6762 sections 8.3 and 8.4 on the response timer. live_cb follows the
// last announcement after probing.
inline std::vector<server_record> announcement_records(const service_info &info, const service_options &opts)
{
    std::vector<server_record> records = identity_records(info, opts);
    if(opts.respond_to_meta_queries)
        add_enumeration_record(records, info, opts);
    return records;
}

template <policy_like P>
class server_announcer
{
public:
    using live_callback = move_only_function<void()>;

    server_announcer(server_context<P> &ctx, server_multicast<P> &multicast, live_callback live_cb)
        : m_ctx(ctx)
        , m_live_cb(std::move(live_cb))
        , m_multicast(multicast)
    {
    }

    void start()
    {
        begin_announcing(m_ctx.pa_state);
        send_announce();
    }

    void announce_update()
    {
        m_ctx.pa_state.announce_count = 0;
        send_update_announce();
    }

private:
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
        m_ctx.response_timer.expires_after(m_ctx.opts.announce_interval);
        m_ctx.response_timer.async_wait([this](std::error_code ec)
        {
            if(ec || m_ctx.pa_state.state != server_state::announcing) return;
            if(m_ctx.stopped()) return;
            send_announce();
        });
    }

    void send_update_announce()
    {
        if(m_ctx.stopped()) return;
        if(m_ctx.pa_state.state != server_state::live) return;

        send_announcement();
        if(!advance_announce(m_ctx.pa_state, m_ctx.opts.announce_count))
            return;
        m_ctx.response_timer.expires_after(m_ctx.opts.announce_interval);
        m_ctx.response_timer.async_wait([this](std::error_code ec)
        {
            if(ec || m_ctx.stopped()) return;
            if(m_ctx.pa_state.state != server_state::live) return;
            send_update_announce();
        });
    }

    void send_announcement()
    {
        m_ctx.validate_addresses();
        const std::vector<server_record> records = announcement_records(m_ctx.info, m_ctx.opts);
        const packed_response burst = pack_burst(records, {}, response_header_options{});
        for(const auto &packet : burst.packets)
            m_multicast.send_stamped(packet, "announcement send");
        m_ctx.report_oversize(burst.oversize);
        std::vector<server_record> identity = identity_records(m_ctx.info, m_ctx.opts);
        if(identity.empty())
            return;
        m_ctx.own_history.record(m_ctx.info);
        m_ctx.announced = std::move(identity);
    }
};

}

#endif
