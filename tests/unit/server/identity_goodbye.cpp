#include "identity_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <utility>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

const char *old_name = "MyService._http._tcp.local.";

void check_old_name_withdrawn(const sent_packet &packet)
{
    CHECK(is_withdrawal(packet));
    CHECK(has_rr_for(packet, dns_type::ptr, "_http._tcp.local.", old_name));
    CHECK(has_rr(packet, dns_type::srv, old_name));
    CHECK(has_rr(packet, dns_type::txt, old_name));
    CHECK_FALSE(names_anything_with(packet, "Renamed"));
    CHECK_FALSE(names_anything_with(packet, "_services"));
}

void check_withdrawn_then_probed(server_fixture &f)
{
    REQUIRE(f.sent().size() == 1);
    check_old_name_withdrawn(f.sent().front());
    f.fire();
    REQUIRE(f.sent().size() == 2);
    CHECK(is_probe_for(f.sent().back(), "Renamed"));
}

}

TEST_CASE("a renaming update withdraws the old PTR, SRV and TXT before probing the new name",
          "[service_server][update][goodbye]")
{
    server_fixture f;
    f.go_live();
    f.clear_sent();

    f.update(renamed_info());

    check_withdrawn_then_probed(f);
}

TEST_CASE("identity goodbyes are sent with send_goodbye off", "[service_server][update][goodbye]")
{
    service_options opts;
    opts.send_goodbye = false;
    server_fixture f{make_test_info(), std::move(opts)};
    f.go_live();
    f.clear_sent();

    f.update(renamed_info());

    check_withdrawn_then_probed(f);
}

TEST_CASE("a port-only update sends no goodbye and no probe", "[service_server][update][goodbye]")
{
    server_fixture f;
    f.go_live();
    f.clear_sent();

    f.update(test_info_on_port(9090));

    REQUIRE_FALSE(f.sent().empty());
    CHECK(withdrawal_count(f.sent()) == 0);
    CHECK_FALSE(any_probe(f.sent()));
}

TEST_CASE("a TXT-only update sends no goodbye", "[service_server][update][goodbye]")
{
    server_fixture f;
    f.go_live();
    f.clear_sent();
    service_info changed = make_test_info();
    changed.txt_records = {service_txt{"version", "2"}};

    f.update(std::move(changed));

    REQUIRE_FALSE(f.sent().empty());
    CHECK(withdrawal_count(f.sent()) == 0);
    CHECK_FALSE(any_probe(f.sent()));
}

TEST_CASE("an update during the first probing sends no goodbye", "[service_server][update][goodbye]")
{
    server_fixture f;
    f.start();
    f.fire();
    f.clear_sent();

    f.update(renamed_info());

    CHECK(f.sent().empty());
    f.fire();
    REQUIRE(f.sent().size() == 1);
    CHECK(is_probe_for(f.sent().front(), "Renamed"));
}

TEST_CASE("an external service's renaming update withdraws no address record",
          "[service_server][update][goodbye][host-ownership]")
{
    service_info external = make_test_info();
    external.addresses.clear();
    external.host_ownership = mdnspp::host_ownership::external;
    service_info renamed = renamed_info();
    renamed.addresses.clear();
    renamed.host_ownership = mdnspp::host_ownership::external;
    server_fixture f{external};
    f.go_live();
    f.clear_sent();

    f.update(std::move(renamed));
    advance_to_live(f.server);

    REQUIRE_FALSE(f.sent().empty());
    CHECK(withdrawal_count(f.sent()) == 1);
    CHECK_FALSE(any_address_record(f.sent()));
}

TEST_CASE("a second update before the first identity announced withdraws nothing",
          "[service_server][update][goodbye]")
{
    server_fixture f;
    f.go_live();
    f.update(renamed_info());
    f.clear_sent();
    service_info third = make_test_info();
    third.service_name = "Third._http._tcp.local.";

    f.update(std::move(third));

    CHECK(f.sent().empty());
}

TEST_CASE("an accepted rename after a re-probe conflict withdraws the old name first",
          "[service_server][conflict][goodbye]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();
    f.inject(endpoint{"192.168.1.99", 5353}, make_conflict_response(make_test_info()));
    f.fire();
    f.clear_sent();

    f.inject(endpoint{"192.168.1.99", 5353}, make_conflict_response(make_test_info()));

    REQUIRE(log.called);
    REQUIRE(f.sent().size() == 1);
    CHECK(is_withdrawal(f.sent().front()));
    CHECK(has_rr_for(f.sent().front(), dns_type::ptr, "_http._tcp.local.", old_name));
    f.fire();
    CHECK(is_probe_for(f.sent().back(), "Renamed"));
}

TEST_CASE("a rename accepted during the first probing withdraws nothing", "[service_server][conflict][goodbye]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.start();
    f.hear_after_first_probe(make_conflict_response(make_test_info()));
    f.fire();

    REQUIRE(log.called);
    CHECK(withdrawal_count(f.sent()) == 0);
}
