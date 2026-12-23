#include "fixture.h"

#include "mdnspp/mdns_error.h"

#include "mdnspp/detail/dynamic_nic_group.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <system_error>

using namespace mdnspp;

namespace {

using dynamic_group = basic_dynamic_nic_group<inproc_test_policy>;

group_options invalid_options(group_fixture &f)
{
    group_options opts = f.make_grp_opts();
    opts.mdns_opts.ka_suppression_fraction = 1.5;
    return opts;
}

template <typename Construct>
void require_invalid_mdns_options(Construct construct)
{
    try
    {
        construct();
        FAIL("expected std::system_error");
    }
    catch(const std::system_error &e)
    {
        REQUIRE(e.code() == make_error_code(mdns_error::invalid_argument));
    }
}

}

TEST_CASE("nic_group: invalid mdns_options are rejected at construction", "[nic_group][options]")
{
    group_fixture f;

    SECTION("monitor group")
    {
        require_invalid_mdns_options([&] { monitor_group grp{f.executor, invalid_options(f), {}}; });
    }
    SECTION("server group")
    {
        require_invalid_mdns_options([&] { server_group grp{f.executor, invalid_options(f), {}}; });
    }
    SECTION("observer group")
    {
        require_invalid_mdns_options([&] { observer_group grp{f.executor, invalid_options(f), {}}; });
    }
    SECTION("dynamic group")
    {
        require_invalid_mdns_options([&] { dynamic_group grp{f.executor, invalid_options(f)}; });
    }
}
