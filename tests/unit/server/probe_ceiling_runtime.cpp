#include "identity_helpers.h"
#include "protocol_helpers.h"

#include "mdnspp/detail/dns_query.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

using error_list = std::vector<std::pair<std::error_code, std::string>>;

constexpr std::size_t mtu_ceiling = 1452;
constexpr std::string_view longer_name = "MyService0123456789._http._tcp.local.";

service_options logging_errors(service_options opts, error_list &errors)
{
    opts.on_error = [&errors](std::error_code ec, std::string_view context) { errors.emplace_back(ec, context); };
    return opts;
}

service_options with_ceiling(service_options opts, std::size_t ceiling)
{
    opts.max_probe_payload = ceiling;
    return opts;
}

service_info probe_of(std::size_t bytes)
{
    service_info info = make_probe_sized_service(bytes);
    REQUIRE(probe_payload_size(info) == bytes);
    return info;
}

void conflict_while_probing(server_fixture &f, conflict_log &log)
{
    f.start_recording();
    f.hear_after_first_probe(make_conflict_response(make_test_info()));
    REQUIRE(log.called);
}

}

TEST_CASE("an update whose probe exceeds the configured ceiling is refused", "[server_probe_ceiling][update]")
{
    error_list errors;
    server_fixture f{make_test_info(), logging_errors(with_ceiling({}, mtu_ceiling), errors)};
    f.go_live();
    f.clear_sent();

    f.update(probe_of(mtu_ceiling + 1));

    REQUIRE(errors.size() == 1);
    CHECK(errors.front().first == mdns_error::probe_too_large);
    CHECK(errors.front().second == "update_service_info");
    CHECK(f.sent().empty());
    f.stop();
    CHECK(has_rr(f.sent().back(), dns_type::srv, "MyService._http._tcp.local."));
}

TEST_CASE("the same update under the default ceiling is announced", "[server_probe_ceiling][update]")
{
    error_list errors;
    server_fixture f{make_test_info(), logging_errors({}, errors)};
    f.go_live();
    f.clear_sent();

    f.update(probe_of(mtu_ceiling + 1));

    CHECK(errors.empty());
    CHECK_FALSE(f.sent().empty());
}

TEST_CASE("a rename that grows the probe past the configured ceiling stops the server unsent",
          "[server_probe_ceiling][probe]")
{
    conflict_log log;
    server_fixture f{probe_of(mtu_ceiling - 7),
                     with_ceiling(on_conflict_into(log, std::string{longer_name}), mtu_ceiling)};
    conflict_while_probing(f, log);

    f.fire();

    CHECK(f.sent().empty());
    check_failed_with(f.ready, mdns_error::probe_too_large);
    check_succeeded(f.done);
}

TEST_CASE("the same rename under the default ceiling is probed", "[server_probe_ceiling][probe]")
{
    conflict_log log;
    server_fixture f{probe_of(mtu_ceiling - 7), on_conflict_into(log, std::string{longer_name})};
    conflict_while_probing(f, log);

    f.fire();

    REQUIRE(f.sent().size() == 1);
    CHECK(f.sent().front().data.size() > mtu_ceiling);
    CHECK_FALSE(f.ready.fired);
}
