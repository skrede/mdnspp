#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_CONFLICT_RESOLVER_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_CONFLICT_RESOLVER_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_identity.h"

#include "mdnspp/policy.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"
#include "mdnspp/conflict_info.h"

#include <string>
#include <cstdint>
#include <utility>
#include <optional>

namespace mdnspp::detail {

enum class rename_result : uint8_t
{
    declined,
    invalid,
    renamed,
    stopped,
};

inline conflict_info describe_conflict(const service_info &info, conflict_owner owner, uint32_t attempt,
                                       conflict_type type)
{
    const dns_name &name = owner == conflict_owner::hostname ? info.hostname : info.service_name;
    return conflict_info{name.str(), owner, attempt, type};
}

// An empty parse is the root name, which is never a usable rename.
inline rename_result apply_rename(service_info &info, conflict_owner owner, std::optional<std::string> renamed)
{
    if(!renamed.has_value())
        return rename_result::declined;
    auto parsed = dns_name::parse(*renamed);
    if(!parsed.has_value() || parsed->empty())
        return rename_result::invalid;
    (owner == conflict_owner::hostname ? info.hostname : info.service_name) = std::move(*parsed);
    return rename_result::renamed;
}

template <policy_like P>
rename_result ask_rename(server_context<P> &ctx, conflict_owner owner)
{
    if(!ctx.opts.on_conflict)
        return rename_result::declined;
    auto renamed = ctx.opts.on_conflict(
        describe_conflict(ctx.info, owner, ctx.pa_state.conflict_attempt, conflict_type::name_conflict));
    if(ctx.stopped())
        return rename_result::stopped;
    service_info next = ctx.info;
    const rename_result result = apply_rename(next, owner, std::move(renamed));
    if(result == rename_result::renamed)
    {
        withdraw_vanished(ctx, next);
        ctx.info = std::move(next);
        ++ctx.pa_state.conflict_attempt;
    }
    return result;
}

template <policy_like P>
void notify_deferred(server_context<P> &ctx, conflict_owner owner)
{
    if(!ctx.opts.on_conflict)
        return;
    (void)ctx.opts.on_conflict(
        describe_conflict(ctx.info, owner, ctx.pa_state.conflict_attempt, conflict_type::tiebreak_deferred));
}

}

#endif
