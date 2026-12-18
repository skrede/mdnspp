#ifndef NDEBUG
#define NDEBUG
#endif

#include "compat/executor_layout.h"

#include "mdnspp/default/default_timer.h"

namespace mdnspp::test_support {

executor_layout release_layout()
{
    return {sizeof(detail::executor_claim), alignof(detail::executor_claim),
            sizeof(detail::executor_owner), alignof(detail::executor_owner),
            sizeof(default_context), alignof(default_context)};
}

bool run_in_release(default_context &context)
{
    bool ran = false;
    context.post(
        [&context, &ran]
        {
            ran = true;
            context.stop();
        });
    context.run();
    return ran;
}

}
