#undef NDEBUG

#include "compat/executor_layout.h"

#include "mdnspp/default/default_timer.h"

namespace mdnspp::test_support {

executor_layout debug_layout()
{
    return {sizeof(detail::executor_claim), alignof(detail::executor_claim),
            sizeof(detail::executor_owner), alignof(detail::executor_owner),
            sizeof(default_context), alignof(default_context)};
}

std::unique_ptr<default_context> make_context_debug()
{
    return std::make_unique<default_context>();
}

bool poll_in_debug(default_context &context)
{
    bool ran = false;
    context.post([&ran] { ran = true; });
    context.poll_one();
    return ran;
}

}
