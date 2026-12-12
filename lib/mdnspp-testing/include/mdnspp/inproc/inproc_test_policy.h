#ifndef HPP_GUARD_MDNSPP_INPROC_INPROC_TEST_POLICY_H
#define HPP_GUARD_MDNSPP_INPROC_INPROC_TEST_POLICY_H

#include "mdnspp/inproc/inproc_policy.h"

#include "mdnspp/policy.h"

#include "mdnspp/testing/test_clock.h"

namespace mdnspp {

using inproc_test_policy = inproc::inproc_policy<testing::test_clock>;

}

static_assert(mdnspp::policy_like<mdnspp::inproc_test_policy>,
    "inproc_policy<test_clock> must satisfy policy_like — check socket/timer constructors");

#endif
