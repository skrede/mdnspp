#include "identity_helpers.h"
#include "protocol_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <utility>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

struct error_log
{
    error_log()
        : codes{}
        , contexts{}
    {
    }

    std::vector<std::error_code> codes;
    std::vector<std::string> contexts;
};

service_options logging_errors(error_log &log)
{
    service_options opts;
    opts.on_error = [&log](std::error_code ec, std::string_view context)
    {
        log.codes.push_back(ec);
        log.contexts.emplace_back(context);
    };
    return opts;
}

void check_refused(service_info bad, std::error_code expected = make_error_code(mdns_error::invalid_name))
{
    error_log log;
    server_fixture f{make_test_info(), logging_errors(log)};
    f.go_live();
    f.clear_sent();

    f.update(std::move(bad));

    REQUIRE(log.codes.size() == 1);
    CHECK(log.codes.front() == expected);
    CHECK(log.contexts.front() == "update_service_info");
    CHECK(f.sent().empty());
    f.stop();
    CHECK(has_rr(f.sent().back(), dns_type::srv, "MyService._http._tcp.local."));
}

}

TEST_CASE("an update with an empty instance is refused", "[service_server][update][validation]")
{
    service_info bad = make_test_info();
    bad.service_name = "";
    check_refused(std::move(bad));
}

TEST_CASE("an update with an empty service type is refused", "[service_server][update][validation]")
{
    service_info bad = make_test_info();
    bad.service_type = "";
    check_refused(std::move(bad));
}

TEST_CASE("an update with a root hostname is refused", "[service_server][update][validation]")
{
    service_info bad = make_test_info();
    bad.hostname = ".";
    check_refused(std::move(bad));
}

TEST_CASE("an update whose probe would not fit one packet is refused", "[service_server][update][validation]")
{
    check_refused(make_txt_entries_service(50, 200), make_error_code(mdns_error::probe_too_large));
}
