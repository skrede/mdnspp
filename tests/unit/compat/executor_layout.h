#ifndef HPP_GUARD_MDNSPP_COMPAT_EXECUTOR_LAYOUT_H
#define HPP_GUARD_MDNSPP_COMPAT_EXECUTOR_LAYOUT_H

#include <memory>
#include <cstddef>

namespace mdnspp {

class default_context;

}

namespace mdnspp::test_support {

struct executor_layout
{
    std::size_t claim_size;
    std::size_t claim_align;
    std::size_t owner_size;
    std::size_t owner_align;
    std::size_t context_size;
    std::size_t context_align;
};

executor_layout debug_layout();

executor_layout release_layout();

std::unique_ptr<default_context> make_context_debug();

bool poll_in_debug(default_context &context);

bool run_in_release(default_context &context);

}

#endif
