#include "mdnspp/service_options.h"

#include "mdnspp/detail/nic_group_server_callbacks.h"

#include <catch2/catch_test_macros.hpp>

TEST_CASE("clone_service_options copies respond_while_announcing", "[nic_group][options]")
{
    mdnspp::service_options opts;
    opts.respond_while_announcing = false;

    const mdnspp::service_options clone = mdnspp::detail::clone_service_options(opts);

    CHECK_FALSE(clone.respond_while_announcing);
}

TEST_CASE("clone_service_options copies rate_limit_additionals", "[nic_group][options]")
{
    mdnspp::service_options opts;
    opts.rate_limit_additionals = false;

    const mdnspp::service_options clone = mdnspp::detail::clone_service_options(opts);

    CHECK_FALSE(clone.rate_limit_additionals);
}

TEST_CASE("clone_service_options copies max_probe_payload", "[nic_group][options]")
{
    mdnspp::service_options opts;
    opts.max_probe_payload = 1452;

    const mdnspp::service_options clone = mdnspp::detail::clone_service_options(opts);

    CHECK(clone.max_probe_payload == 1452);
}

TEST_CASE("clone_service_options copies announce_growth_factor", "[nic_group][options]")
{
    mdnspp::service_options opts;
    opts.announce_growth_factor = 3.0;

    const mdnspp::service_options clone = mdnspp::detail::clone_service_options(opts);

    CHECK(clone.announce_growth_factor == 3.0);
}
