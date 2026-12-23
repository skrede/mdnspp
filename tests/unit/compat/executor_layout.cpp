#include "compat/executor_layout.h"

#include "mdnspp/default/default_timer.h"

#include <catch2/catch_test_macros.hpp>

using namespace mdnspp::test_support;

TEST_CASE("debug and release translation units agree on the executor claim", "[compat]")
{
    const executor_layout debug = debug_layout();
    const executor_layout release = release_layout();
    REQUIRE(release.claim_size == debug.claim_size);
    REQUIRE(release.claim_align == debug.claim_align);
}

TEST_CASE("debug and release translation units agree on the executor owner", "[compat]")
{
    const executor_layout debug = debug_layout();
    const executor_layout release = release_layout();
    REQUIRE(release.owner_size == debug.owner_size);
    REQUIRE(release.owner_align == debug.owner_align);
}

TEST_CASE("debug and release translation units agree on the default context", "[compat]")
{
    const executor_layout debug = debug_layout();
    const executor_layout release = release_layout();
    REQUIRE(release.context_size == debug.context_size);
    REQUIRE(release.context_align == debug.context_align);
}

TEST_CASE("a context built and polled in a debug unit is run by a release unit", "[compat]")
{
    auto context = make_context_debug();
    REQUIRE(poll_in_debug(*context));
    REQUIRE(run_in_release(*context));
}
