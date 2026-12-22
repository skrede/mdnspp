#include "monitor_detail/reconcile_rig.h"

#include <chrono>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

void lose_srv(reconcile_rig &rig)
{
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name, 4500), make_srv(instance_name, "host.local.", 8080, 2),
                 make_a_record("host.local.", "192.0.2.10")});
    rig.advance_and_sweep(3s);
}

}

TEST_CASE("reconfirm floor: a PTR reconfirm waits a second after the last PTR query of its type", "[monitor_reconfirm]")
{
    reconcile_rig rig;
    lose_srv(rig);
    rig.schedule.ptr_refresh().note_query(service_type, clock_type::now());

    rig.reconfirm.on_sweep(rig.alive);
    CHECK(rig.queries.empty());

    clock_type::advance(1s);
    rig.reconfirm.on_sweep(rig.alive);
    CHECK(rig.queries.size() == 1);
}

TEST_CASE("reconfirm floor: a PTR reconfirm query arms the floor of its type", "[monitor_reconfirm]")
{
    reconcile_rig rig;
    lose_srv(rig);

    rig.reconfirm.on_sweep(rig.alive);

    REQUIRE(rig.queries.size() == 1);
    CHECK(rig.schedule.ptr_refresh().floor_of(service_type) == clock_type::now() + 1s);
}
