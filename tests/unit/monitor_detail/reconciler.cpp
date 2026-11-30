#include "monitor_detail/reconcile_rig.h"

namespace {

using lines = std::vector<std::string>;

std::string found_line() { return "found " + instance_name; }

}

TEST_CASE("one packet of PTR, SRV and A records reconciles into on_found and a published service",
          "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);

    rig.receive(full_instance());

    REQUIRE(rig.log == lines{found_line()});
    auto services = rig.rec.services();
    REQUIRE(services.size() == 1);
    CHECK(services[0].instance_name == instance_name);
    CHECK(services[0].port == 8080);
    CHECK(services[0].hostname == "host.local.");
    CHECK(services[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
}

TEST_CASE("a PTR, SRV and TXT without an address fire nothing until an A arrives", "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);

    rig.receive({make_ptr_record(service_type, instance_name), make_srv(instance_name, "host.local.", 8080),
                 make_txt(instance_name, {service_txt{"k", "v"}})});
    CHECK(rig.log.empty());
    CHECK(rig.rec.services().empty());

    rig.receive({make_a_record("host.local.", "192.0.2.10")});
    CHECK(rig.log == lines{found_line()});
    CHECK(rig.rec.services().size() == 1);
}

TEST_CASE("records of an instance under an unwatched service type fire nothing", "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch("_ipp._tcp.local.");

    rig.receive(full_instance());

    CHECK(rig.log.empty());
    CHECK_FALSE(rig.rec.tracks(instance_name));
    CHECK(rig.rec.services().empty());
}

TEST_CASE("a zero-TTL PTR swept after the grace period fires one on_lost with reason goodbye",
          "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance());

    rig.receive({make_ptr_record(service_type, instance_name, 0)});
    rig.advance_and_sweep(1s);

    REQUIRE(rig.log == lines{found_line(), "lost goodbye " + instance_name});
    CHECK(rig.rec.services().empty());
    CHECK_FALSE(rig.rec.tracks(instance_name));
}

TEST_CASE("a PTR that expires beside a longer-lived SRV fires one on_lost with reason timeout",
          "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name, 2), make_srv(instance_name, "host.local.", 8080),
                 make_a_record("host.local.", "192.0.2.10")});

    rig.advance_and_sweep(2s);

    CHECK(rig.log == lines{found_line(), "lost timeout " + instance_name});
    CHECK(rig.rec.services().empty());
}

TEST_CASE("services read inside a callback already reflects the change", "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);

    rig.receive(full_instance());
    rig.receive({make_ptr_record(service_type, instance_name, 0)});
    rig.advance_and_sweep(1s);

    REQUIRE(rig.log.size() == 2);
    CHECK(rig.visible_at_event == std::vector<std::size_t>{1, 0});
}

TEST_CASE("drop_type fires on_lost with reason unwatched after publishing, and forgets the refresh schedule",
          "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive(full_instance());

    rig.rec.drop_type(service_type);

    CHECK(rig.log == lines{found_line(), "lost unwatched " + instance_name});
    CHECK(rig.visible_at_event == std::vector<std::size_t>{1, 0});
    CHECK(rig.rec.services().empty());
    CHECK(rig.forgets == lines{instance_name});
}

TEST_CASE("an instance that never resolved forgets its refresh schedule when its PTR expires",
          "[monitor_reconciler]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name, 5), make_srv(instance_name, "host.local.", 8080, 4500)});
    CHECK(rig.refreshes == lines{instance_name + " 4500"});
    CHECK(rig.forgets.empty());

    rig.advance_and_sweep(6s);

    CHECK(rig.forgets == lines{instance_name});
    CHECK(rig.log.empty());
}
