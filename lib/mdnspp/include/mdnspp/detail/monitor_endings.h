#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_ENDINGS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_ENDINGS_H

#include "mdnspp/detail/monitor_events.h"
#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_published.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/monitor_options.h"

#include <vector>
#include <utility>

namespace mdnspp::detail {

// RFC 6762 section 10.4: an SRV that no answer confirmed ends the instance, which is reported lost by timeout.
template <typename FollowUps, typename Forget>
void lose_unconfirmed(monitor_published &published, monitor_interest &interest, FollowUps &follow_ups,
                      Forget &forget_cb, std::vector<monitor_event> &events, const dns_name &instance)
{
    if(auto gone = published.erase(instance))
        queue_lost(events, std::move(gone->last_known), loss_reason::timeout);
    interest.erase(instance);
    follow_ups.forget(instance);
    forget_cb(instance);
}

}

#endif
