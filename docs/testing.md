# Test Landscape

mdnspp has four test categories: unit tests, integration tests, fuzz tests,
and compile tests. This page describes what each category validates and how to
run it.

## Unit tests

**Location:** `tests/unit/`
**Framework:** [Catch2](https://github.com/catchorg/Catch2) 3.3 or newer (a
system install older than that is rejected at configure time)
**Policy:** `mock_policy` (no real sockets or timers)

Unit tests exercise individual components in isolation. `mock_policy` replaces
real network I/O with controllable in-process fakes:

- `mock_socket` — exposes `sent_packets()` for inspection and accepts manually
  enqueued inbound packets (`enqueue`, `inject_receive`). A packet given without
  metadata carries `default_metadata()`: sender port equal to the configured
  group port (empty sender address), destination equal to the group address,
  TTL 255 and interface index 0, so it looks like ordinary multicast traffic. A
  packet given with a sender endpoint keeps the other defaults, and a packet
  given with a full `recv_metadata` carries it unchanged. `interface_index()`
  reports the configured `socket_options::interface_index` (0 when unset), so a
  peer over a mock configured with an index applies the interface rule to
  multicast whose `recv_ifindex` differs.
  `receive_completion(meta, packet)` takes the pending receive as a completion
  with success that the test runs later, the receive counterpart of
  `mock_timer::expire()`: a backend that posts completions has queued the
  receive before the handler's owner is destroyed or the socket is closed, and
  the completion still runs afterwards. It returns an empty callable when no
  receive is pending.
- `mock_timer` — built from a `mock_executor` (it has no default constructor)
  and supports manual `fire()` and `cancel()` for deterministic timer control.
  `fire()` completes the pending wait with success at once; `expires_after`,
  `cancel` and destruction post its `operation_canceled` completion through the
  executor, so a test calls `drain_posted()` before it observes the abort.
  `expire()` hands out the pending wait as a success completion
  that the test runs later; a following `expires_after` or `cancel` cannot
  reach it, as a backend that posts completions delivers one queued before a
  re-arm.
- `mock_executor` — holds a posted-work deque that drains with
  `drain_posted()`. Posting is thread-safe (a mutex guards the deque) and each
  function runs outside the lock (lifetime_mock_executor_post_test).

`mock_policy` declares `mdnspp::testing::test_clock` as its `clock_type`, so the
deadlines and windows a peer takes from its policy clock (truncated-query
deadlines, the recent-QU window, the on-link refresh, a monitor's default
clock) follow `test_clock::advance`. The clock is one process-wide timeline, so
each test case holds a `mdnspp::testing::scoped_test_clock`: it resets the clock
on entry and on exit. Declare it before the peers it times, so they are built
after the opening reset and destroyed before the closing one.

Unit tests cover:

- DNS wire format encoding and decoding (tests/unit/dns_wire/:
  dns_wire_*_test; dns_test; tests/unit/parse/: parse_*_test, including
  parse_bounds_test, which crosses offsets and lengths near the buffer size and
  `SIZE_MAX` for every record parser)
- DNS name normalization, validation and comparison (tests/unit/dns_name/:
  dns_name_*_test)
- DNS-SD service type parsing (service_type_test; dns_wire_service_type_test;
  tests/unit/validation/: validation_service_type_grammar_test, which pins the
  RFC 6763 §7 label rules, the §7.1 subtype form and the enumeration filter,
  and validation_service_info_make_test, which pins the same rules through
  `service_info::make()`)
- Construction failure code for invalid options in both constructor forms of
  every peer (tests/unit/validation/: validation_peer_option_codes_test)
- Range of every `mdns_options` field: NaN, infinity, the bounds of each
  fraction and the one-hour limit of every interval, delay and wait
  (tests/unit/validation/: validation_mdns_options_limits_test)
- Range of every `service_options` wait and of `legacy_unicast_ttl`: the
  one-hour limit, the lower bounds and the announce growth factor
  (tests/unit/validation/: validation_service_options_limits_test)
- Server name and option failure codes: `mdns_error::invalid_name` for
  names at construction, start and update, `mdns_error::invalid_argument`
  for options, and the asio run adapter completing on the name code
  (tests/unit/validation/: validation_server_name_codes_test,
  validation_server_name_codes_asio_test)
- Conversions of option values: the query backoff saturating at
  `max_interval` for the largest accepted multiplier, and a first-query delay
  above 2^31 - 1 ms drawn without truncation (tests/unit/validation/:
  validation_numeric_conversions_test)
- Record and service description construction (records_test,
  service_info_test, service_info_make_test, mdns_util_test)
- State machine correctness: probe/announce/live/stopped lifecycle, query
  matching and response construction (tests/unit/server_detail/:
  server_probe_announce_test, server_probe_rate_limit_test,
  server_tiebreak_test, server_query_match_test,
  server_question_section_test; tests/unit/server/: server_*_test, among them
  server_probe_mode_test for the probe questions of grouped and standalone servers)
- Cache operations: TTL expiry, refresh, goodbye retention, cache-flush marking
  from any sender, the size caps and capacity eviction, and invariants over
  seeded random operation sequences and every insertion order of a flush burst
  (tests/unit/cache/: cache_*_test; ttl_refresh_test); the index of the names
  that cached records point to, kept in step through refreshes, goodbyes,
  expiry, cache-flush supersession and eviction (cache_target_index_test); the
  cap on the records of one name and type, 32 by default, and which record a
  full set gives up (cache_rrset_cap_test, cache_rrset_evict_test); and the
  eviction order that keeps an eviction from walking the records of other
  origins, pinned by what an eviction examines with 1000 and with 3000 records
  held and by the order's moves on refresh, goodbye and cache-flush
  (cache_evict_cost_test)
- Known-answer suppression and record ownership (tests/unit/server_detail/:
  server_known_answer_test, server_known_answer_bounds_test,
  server_record_match_test; tests/unit/server/: server_known_answer_rdata_test,
  and server_known_answer_all_test, which pins that a hundred known answers in
  one query, or our PTR in the last packet of a truncated sequence, still
  suppress our answer)
- Known-answer cap of an outgoing query (tests/unit/monitor/:
  monitor_known_answer_cap_test for the cap of max_known_answers after the
  half-TTL filter, the highest remaining TTLs kept, ties in input order, and the
  capped PTR and instance queries on the wire; monitor_queries_test for the
  split of a query at the 1452-byte default; monitor_tc_round_up_test for a
  sub-millisecond `tc_continuation_delay` rounded up to one millisecond and a
  zero delay sending every continuation at once)
- Truncated-query handling of the service server (server_query_tc_test, and the
  server_tc_*_test family in tests/unit/server/ and tests/unit/server_detail/)
- Query deduplication and response aggregation (tests/unit/server_detail/:
  server_response_aggregation_test, server_answer_plan_test,
  server_answer_response_test; duplicate_answer_suppression_test)
- Response size and header counts (tests/unit/server_detail/: server_response_packer_test,
  server_response_packer_additional_test, server_response_packer_single_test, which
  pin the packet boundaries at 1452 and 8952 bytes, whole record sets, left-out
  additionals and the single-packet legacy reply; tests/unit/server/:
  server_response_split_test for multicast, QU and legacy replies to a large TXT
  record and the oversize report, which a legacy reply reaches when its repeated
  questions leave too little room for the TXT record, server_record_counts_test for
  header counts that equal the records a packet holds, also for the largest TXT
  record whose probe fits)
- Probe size (tests/unit/server/: server_probe_size_test for the probe measured as
  written, a service rejected by both constructors when its probe exceeds 8952 bytes
  of DNS payload or its TXT data 65535 bytes, a probe of exactly 8952 bytes sent, and
  the error code's category and message; server_probe_size_rename_test for a rename
  that grows the probe past the limit stopping the server unsent, reported through
  on_ready while probing and through on_error once live, and a rename that still fits;
  server_probe_ceiling_test for the max_probe_payload default, a lowered ceiling refusing
  a larger probe at construction, the 8972-byte limit on an IPv4 group and the
  8952-byte limit on an IPv6 group, a ceiling of 0 or over the limit rejected, and the
  order names, ceiling, probe size; server_probe_ceiling_runtime_test for an update and a
  conflict rename refused against a lowered ceiling and accepted under the default)
- Announcements and goodbyes as bounded bursts (tests/unit/server/:
  server_announce_burst_test for the records of an announcement round, large and small,
  with the subtype and enumeration PTRs; server_goodbye_burst_test for the stop and
  identity goodbyes of a large service and duplicate answer suppression across the
  packets of a burst)
- Address records delivered together (tests/unit/server/: server_additionals_test for
  the other address family as an additional of a lone A or AAAA answer in multicast,
  QU and legacy replies, no repeated address set, and no address record for an
  external host)
- Negative responses (tests/unit/server/: server_nsec_rules_test for the instance
  and hostname NSEC bitmaps without the NSEC bit, their TTLs, one NSEC per name, no
  NSEC for the shared service type and none from a group member that would deny an
  address family; server_nsec_legacy_test for NSEC records in legacy unicast
  replies)
- Enumeration and subtype answers (tests/unit/server/: server_enumeration_path_test
  for the delay, the merge with a pending answer, the QU route, the additionals of a
  subtype answer, every subtype question answered and a server refusing a subtype
  label that does not encode; server_enumeration_legacy_test for legacy unicast replies to
  enumeration and subtype queries; server_enumeration_suppression_test for known
  answers and another responder's multicast of the enumeration and subtype PTRs,
  direct and through TC continuations; tests/unit/server_detail/:
  server_known_answer_enumeration_test for the known-answer matching of both owners)
- QU routing by the per-record multicast history (tests/unit/server/:
  server_qu_history_test for the unicast or multicast route by quarter of each
  record's own TTL, the split of one query, the boundary, the enumeration and subtype
  PTRs and unicast answers that stamp nothing; tests/unit/server_detail/:
  server_multicast_history_test for the history's keys, boundary, pruning and the
  erase on goodbye)
- Multicast rate limit (tests/unit/server/: server_rate_limit_test for the
  delay of a repeated answer, the one-second boundary and the exempt goodbye and
  unicast answers; server_rate_limit_split_test for mixed responses split by RRset,
  one burst per instant, additionals left out, and the delayed answers discarded on
  stop and on a conflict; server_additional_limit_test for rate_limit_additionals:
  additionals added whatever the limit when it is false, still counted toward a later
  answer's second, answers still limited, and the default that leaves them out;
  server_rate_limit_probe_test for the 250 ms probe floor
  and the unicast answer to a probe's QU question; server_probe_floor_scope_test for
  the floor reaching only the record sets the probe asks for while an update or a PTR
  answer joining the probe defense keeps the one-second limit; tests/unit/server_detail/:
  server_rate_limit_eligibility_test for the eligibility time, the split of a plan and
  the probe floor applied per RRset;
  tests/unit/server/: server_announce_limit_test for announcement rounds that hold
  records multicast within the last second, release them at their second also while
  announcing, and never delay a goodbye; server_announce_interval_test for the
  one-second minimum announce_interval; server_announce_schedule_test for the
  waits that double after each announcement, after probing and after an update;
  server_announce_growth_test for waits that grow by announce_growth_factor,
  rounded up to a whole millisecond, after probing and after an update;
  server_announce_bounds_test for the announce_growth_factor range of 1.0 to 4.0,
  the announce_interval range of one second to one hour and the longest
  schedule those bounds allow;
  server_announce_count_test for the announce_count range of 2 to 8;
  server_announce_update_test for an update while announcing that goes out at once
  and starts a fresh round, the one-second limit on that round, and timer completions
  left over from an earlier round; server_announcing_answers_test for ordinary, QU,
  legacy unicast and truncated queries and probes answered while announcing, the
  one-second limit they share with the announcements, and respond_while_announcing)
- Corrective multicast (tests/unit/server/: server_corrective_test for the
  delayed re-announcement of a record another responder repeats with less than
  half its TTL, the exact-half and goodbye guards, the server's own goodbye
  coming back, the one-second limit and the merge with a pending answer;
  tests/unit/server_detail/: server_corrective_plan_test for the TTL boundary at
  even and odd TTLs, the per-type TTLs, differing rdata or class and an external
  host's address)
- Outgoing TTL limits (tests/unit/server_detail/: server_wire_ttl_test)
- Service monitor and discovery aggregation (tests/unit/monitor/:
  monitor_*_test, covering PTR-based loss, SRV removal and return, flush
  replacement, packet-order permutations, the one-second expiry sweep,
  eviction holds and reconfirm; a user callback that destroys the monitor in
  the middle of a batch, a sweep tick, a cache callback or an error report
  (monitor_destroy_in_callback_test, monitor_destroy_in_sweep_test,
  monitor_destroy_in_cache_callback_test, monitor_destroy_in_error_test); the
  renewal of PTR records (monitor_ptr_refresh_test: a host that answers every
  query stays listed past the lifetimes of its PTR and SRV records in ttl_refresh
  and discover mode, and a silent host is asked at each threshold and lost by
  timeout at its PTR expiry; monitor_ptr_refresh_schedule_test: the fire points of
  make_refresh_schedule with jitter, the grouping of instances due within a second,
  the half-lifetime floor of an early point and the unwatched and observe cases of
  the schedule; monitor_ptr_refresh_scope_test: no query in observe mode, without
  thresholds or for an unwatched type, only the due type asked for, queries at
  least a second apart for fifty unanswered PTRs, and unwatch and a goodbye ending
  the refresh; monitor_ptr_refresh_renewal_test: an answered refresh resetting the
  schedule, an instance that lost only its SRV keeping its refresh, the known
  answers of a refresh query, and the refresh the reconciler starts and ends for a
  PTR; monitor_ptr_refresh_cached_test: a type watched again, or first watched
  after its PTR was heard, refreshed from the arrival of the cached PTR, one query
  at once for a PTR past its last threshold, and none for a withdrawn PTR or in
  observe mode; monitor_ptr_refresh_floor_test: refresh queries a second apart
  for PTRs with two-second TTLs, after a quick rewatch and after a discovery
  query of the type, a discovery query a second after a refresh, and a refresh
  a second after a reconfirmation query; monitor_srv_refresh_floor_test: one
  query a second at most for an SRV with a four-second TTL, and one query for
  the fire points a late wakeup passed; monitor_srv_refresh_cached_test: the same for the cached SRV of
  an instance of a type watched again or first watched late, and an answered
  refresh keeping such an instance listed with no update); the
  detail-tier monitor_*_test targets under
  tests/unit/monitor_detail/ cover the instance derivation, the diff and the
  reconciler, among them monitor_reconfirm_floor_test, which pins that a PTR
  reconfirmation query waits for and arms the PTR floor of its type, and
  monitor_snapshot_publish_test, which pins that a
  re-announcement renewing only a lifetime publishes no new snapshot and that
  an instance that is not listed, announced again, publishes nothing;
  tests/unit/discovery/: discovery_*_test;
  tests/unit/service_aggregation/: service_aggregation_test,
  service_aggregation_correlation_test)
- Resolver behavior: the `resolver_*_test` family in tests/unit/resolver/, registered
  by tests/unit/resolver_tests.cmake. It pins that the monitor, `aggregate()` and
  browse derive the same service from the same records. Parity permutations run
  every arrival order of a record set through the monitor and `aggregate()`
  (resolver_parity_test, resolver_parity_goodbye_test, resolver_aggregate_order_test,
  resolver_aggregate_goodbye_test); the cache-all rule and watch-time derivation
  (resolver_cache_all_test); the anchor SRV, priority and weight
  (resolver_priority_weight_test), retargets and the visibility rule
  (resolver_retarget_test), and the event payloads (resolver_payloads_test); TXT
  derivation and the overrunning string (resolver_txt_test, resolver_txt_overrun_test);
  the content of instance and refresh queries with known answers and truncated
  continuations (resolver_instance_query_test, resolver_instance_packets_test);
  follow-up queries, their timing and their caps (resolver_follow_up_test,
  resolver_follow_up_caps_test); explicit instance tracking with its loss,
  reconfirm and silent give-up (resolver_interest_test, resolver_interest_loss_test,
  resolver_interest_reconfirm_test, resolver_interest_give_up_test), and the TTL
  refresh queries such an instance gets (resolver_interest_refresh_test); hiding an
  instance that loses its SRV or its last address and showing it again, with the
  removed and added events of every record type (resolver_hide_show_test); the
  bound on per-instance state after every way an instance ends
  (resolver_state_bound_test); the cost of handling one packet or deriving one
  instance, counted in cached records read and independent of how many instances
  are cached (resolver_monitor_cost_test, resolver_derive_cost_test); a span lookup built
  record by record giving the same results as one built at once, in every order
  (resolver_span_lookup_test); the default record TTLs of hand-built records
  (resolver_default_ttl_test);
  name validation in the monitor, the groups and discovery (resolver_validation_test,
  resolver_validation_queries_test, resolver_nic_validation_test); browse
  follow-ups, scope and bounds (resolver_browse_follow_up_test,
  resolver_browse_scope_test, resolver_browse_bounds_test), the index that admits
  only the records bearing on the browsed type (resolver_browse_index_test),
  admission and its cost per packet (resolver_browse_admission_test); the cost of
  a record, a goodbye or an address change in a browse that has collected many
  records, and the limit on address presence changes per host
  (resolver_browse_scan_cost_test); a record collected once whatever the number
  of copies, and the browse result derived from the collected records at
  completion, stop and destruction (resolver_browse_refresh_test); the bound on
  the records one sender may place in a browse (resolver_browse_origin_cap_test),
  in a discovery operation (resolver_collect_caps_test), in a query
  (resolver_collect_caps_querier_test) and in a type enumeration
  (resolver_enumerate_types_test, which also pins the case-insensitive list of
  types); the share of the live follow-up questions one sender may hold in the
  monitor and in a browse (resolver_follow_up_share_test); the cost of a
  repeated address record of a host many instances target, and the updates a new
  address makes (resolver_fan_out_cost_test); and the deadline that ends a
  discovery operation or a query even while relevant
  responses keep arriving (resolver_query_deadline_test for service discovery and
  browse, resolver_query_deadline_querier_test for the querier), the limit of 365
  days on `max_duration` and `silence_timeout` (resolver_query_deadline_limits_test),
  and a completion handler that destroys the discovery or the querier while work
  queued in the same pass still runs (resolver_query_deadline_destroy_test,
  resolver_query_deadline_destroy_querier_test), an `on_record` that destroys a
  discovery, a browse or a querier, and a send error handler that destroys a
  browse or a querier (resolver_callback_destroy_test,
  resolver_callback_destroy_querier_test)
- Observer raw packet delivery (tests/unit/observer/: observer_*_test)
- Querier query construction and result delivery (tests/unit/querier/:
  querier_*_test; query_backoff_test)
- mDNS option validation shared by every peer, strictly increasing refresh
  thresholds included (mdns_options_validation_test), and the service server
  constructor rejections (tests/unit/server/: server_validation_test)
- The raw address type: multicast classification, equality, prefix matching
  and text round trips (ip_address_test); make_ip_address, its accepted and
  rejected texts, the rejected IPv6 zone and the codes of both overloads
  (ip_address_parse_test); ip_address_lenient_platform_test, built on Linux
  only, links an `inet_pton` of its own that accepts zero-padded octets as
  macOS does, and shows that addresses, endpoint addresses, multicast groups
  and encoded IPv6 records still reject them while the unpadded forms parse.
  The replacement is not sound on Windows, where the function is imported from
  a DLL, or on macOS, where system functions bind through two-level
  namespaces; the real macOS function is covered by ip_address_parse_test in
  the macOS job
- Host address records from a list of addresses (tests/unit/server_detail/:
  server_address_records_test for one A or AAAA record per address in input
  order with the TTL of its family, own-address matching of received records and
  known answers against every address, one proposed probe record per address, and
  an address text that does not parse rejected before it can be configured)
- The address list of service_info (tests/unit/server/: server_address_field_test
  for both families kept in order and answered exactly, auto_address set when a
  family is missing, no address for an external host or with advertise_addresses
  false, and auto-resolution filling only the missing family after the configured
  addresses)
- Every address on the wire (tests/unit/server/): server_address_invariant_test
  for every configured address of both families answered to A, AAAA and SRV
  queries and an address listed twice answered and proposed once;
  server_address_suppression_test for known-answer, truncated-query and
  duplicate-answer suppression of the A records only when both of two addresses
  are known; server_address_burst_test for 120 AAAA records spread over bounded
  consecutive packets with the cache-flush bit on each, and left out whole as
  additionals; and inproc_bus_all_addresses_test (tests/unit/inproc_bus/) for a
  monitor that caches all 120 addresses from the announcements and keeps them
  through a later answer burst
- Endpoint, sender address text and socket option handling (endpoint_test,
  sockaddr_text_test, socket_options_test, socket_options_validation_test)
- Interface enumeration and binding resolution (enumerate_interfaces_test,
  interface_addresses_test, interface_resolve_test, interface_resolve_address_test)
- The egress interface lookup on the host: the source address the operating
  system chooses for the mDNS group belongs to an enumerated interface
  (egress_interface_test); and the advertised-address rule for bound, pinned
  and unbound servers, every address of a missing family sorted and once each
  (advertised_addresses_test)
- Receive-loop lifecycle, delivery, error propagation and stop behavior
  (tests/unit/recv_loop/: recv_loop_*_test); a relevant packet moves the
  silence deadline without ending the armed wait, a wait that ends before the
  moved deadline resumes for the rest, and neither the deferred abort of a wait
  a receive backoff replaced nor a completion that expired before the backoff
  disturbs it (recv_loop_deferred_abort_test); steady-state receive through the
  loop over the default policy allocates nothing (recv_loop_no_alloc_test)
- Receive ancillary data: TTL, hop limit, arrival interface and destination
  address, including truncated control data (recv_ancillary_test,
  recv_ancillary_bounds_test, recv_ancillary_destination_test; the WSAMSG
  parser on Windows, recv_ancillary_windows_test)
- Receive metadata of the test-double sockets: the mock socket's default and
  explicit metadata (mock_receive_metadata_test) and the destination of
  in-process multicast and unicast deliveries (inproc_bus_destination_test)
- The inbound packet gate every peer type applies: OPCODE and RCODE rules,
  packets shorter than a DNS header, the source port rule for responses with
  its in-process exemption, the receive TTL rule, which applies to
  responses only, the local-link test of responses and direct unicast
  queries with its rate-limited interface snapshot, the interface rule
  that keeps a bound peer to multicast from its own interface, and the window
  that admits a unicast response only for a recent QU question, with its
  bounded question history (tests/unit/gate/: gate_*_test)
- The receive contract every socket honors: one completion per arm, ordering,
  and close semantics (tests/unit/receive_contract/: receive_contract_*_test)
- Default event loop: socket registry, timer dispatch, poll errors, re-entrant
  polling from a receive handler and the handler's data across nested polls,
  wakeup descriptor, construction failures and cross-thread posting
  (socket_registry_test, default_timer_test, default_timer_dispatch_test,
  default_poll_errors_test, default_reentrant_poll_test,
  default_nested_receive_test, wakeup_fd_test, default_context_construct_test,
  post_queue_seam_test, post_stress_test; post_queue_seam_test also pins that
  `restart()` keeps work posted before it; default_idle_poll_no_alloc_test
  counts the allocations of polls with nothing due and is not built under
  ThreadSanitizer; default_context_teardown_test destroys a context with queued
  work that owns timers, sockets or peers of it, including work that is posted
  while the queue is being destroyed; default_context_teardown_query_test does
  the same with a running querier, sends one query on the real multicast group
  and carries the ctest label `multicast_probe`)
- Multi-NIC orchestration: group instance lifecycle, dynamic builder, and
  interface monitoring (tests/unit/nic_group/: nic_group_server_test (grouped servers probe
  without the unicast-response bit in each family),
  nic_group_monitor_test, nic_group_options_test, nic_group_mdns_options_test (each group
  constructor rejects invalid mdns_opts), nic_group_clone_options_test (the
  service options the group copies to its servers), nic_group_dynamic_test,
  nic_group_siblings_test; nic_monitor_test), the instances of a started group built only when
  the executor runs, never after a stop or destruction that came first (nic_group_start_contract_test),
  a second monitor start opening no second backend or poll (nic_monitor_start_test), the interfaces that appeared
  or vanished before the first start or between a stop and a restart reported once the executor runs and nothing
  reported when nothing changed (nic_monitor_refresh_test), a group building the instances of such an interface once
  (nic_group_late_interface_test), one instance set per address
  family per NIC and the two-argument socket options factory
  (nic_group_families_test), the multicast group and interface the default
  factory gives each family (nic_group_default_options_test), the IPv4 and IPv6 servers of dual-stack NICs going
  live side by side with both addresses (nic_group_family_siblings_test),
  construction failures, factory family mismatches and the group's mdns_options
  reaching its servers (nic_group_errors_test), an interface whose monitor, server or observer
  socket fails removed and reported once with the context "receive" while the other interface
  keeps running (nic_group_member_fatal_test), several members of one interface failing
  together reported once, the interface built again when the NIC monitor lists it again, and
  no report after stop or destruction (nic_group_member_fatal_slots_test), a default-policy group on an
  IPv6-only loopback (nic_group_default_ipv6_test), a group started after a
  server went live finding it by querying on the test clock
  (nic_group_active_query_test), services united across families and NICs
  (nic_group_union_test), found, updated and lost fired once per NIC across
  families (nic_group_family_events_test, nic_group_family_union_test), the state a
  united removed or updated event carries (nic_group_family_union_diff_test), a
  failed first enumeration followed by a good one (nic_monitor_baseline_test),
  what counts as an interface change (nic_monitor_diff_test), and the Linux
  netlink drain over a scripted receive call, ending at the first ENOBUFS
  (nic_monitor_netlink_test, Linux only)
- Multicast capability validation (validate_multicast_test)
- Encrypt component (tests/unit/encrypt/): AEAD encrypt/decrypt and tamper
  detection (encrypt_aead_*_test), replay window, per-sender and per-session
  bounds (encrypt_replay_*_test), epoch-based key rotation and grace periods
  (encrypt_key_rotation_*_test), socket framing and cleartext detection modes
  (encrypt_socket_*_test), receive-side rejection, cleartext handling and
  re-arming (encrypt_receive_*_test, including encrypt_receive_rearm_test),
  policy/trait conformance (encrypt_policy_test, encrypt_policy_trait_test),
  the inner socket's interface index forwarded
  (encrypt_socket_interface_index_test), every asio completion-token function
  over encrypted peers including a wrong key (encrypt_asio_adapters_test), and
  an encrypted server and querier on the in-process bus (encrypt_inproc_peers_test)
- Encrypt allocation windows: steady-state send and receive allocate nothing
  over the mock socket and over the default socket on IPv4 and IPv6, and no
  more than a plain asio receive loop over the asio socket on IPv4 and IPv6;
  filling the receive metadata allocates nothing (encrypt_no_alloc_test; not
  built under `-fsanitize=thread`)
- policy_like concept conformance for all built-in policies
  (concept_conformance_test, inproc_conformance_test, asio_conformance_test;
  in-process bus multicast, unicast and loopback-disabled delivery:
  inproc_conformance_bus_test;
  tests/unit/default_conformance/: default_conformance_construct_test,
  default_conformance_send_receive_test, default_conformance_lifecycle_test,
  default_conformance_ipv6_interface_test)
- Receive metadata on real sockets, built and run on Linux, macOS and Windows
  for the default and the asio socket: a self-sent loopback unicast datagram
  reports TTL 255, the loopback interface index and the loopback destination
  (default_conformance_receive_metadata_unicast_test); a looped multicast
  datagram on the lowest-index up, non-loopback interface with an address of
  the family reports the group as destination, that interface's index and a
  TTL (default_conformance_receive_metadata_multicast_test); an IPv6 socket
  receives IPv6 but not IPv4 datagrams sent to its port
  (default_conformance_v6_only_test); the asio twins are
  asio_receive_metadata_test and asio_receive_v6_only_test
  (tests/unit/asio_receive/). Without such an interface the multicast cases
  skip, and fail under `MDNSPP_REQUIRE_NETWORK`; a labeled target whose cases
  all skip is reported by ctest as skipped (`SKIP_RETURN_CODE` 4). The label is set per ctest
  target: `default_conformance_receive_metadata_multicast_test`,
  `default_context_teardown_query_test`,
  `encrypt_asio_adapters_test`, `lifetime_server_coroutine_test` and the whole
  of `asio_receive_metadata_test`, which also holds the asio loopback unicast
  and TTL cases, carry the ctest label `multicast_probe`. The macOS workflow
  runs the labeled targets in a separate step as root (Apple TN3179, local
  network privacy denies multicast to unprivileged processes) and every other
  target unprivileged
- Test-double sockets: the error_code constructors and send of the mock and
  in-process sockets, the throwing forms that wrap them, and the mock socket's
  failure injection reaching both (mock_socket_error_code_test,
  inproc_socket_error_code_test)
- In-process executor threading: posts from several threads each run once and
  in posting order per thread, and `stop()` from another thread ends `run()`
  (inproc_executor_post_test); an executor destroyed with queued work that owns
  timers, a running querier or a destroyed querier's completion destroys it
  uninvoked, also work posted during that destruction
  (inproc_executor_teardown_test)
- In-process bus reentrancy: a receive handler that opens sockets, destroys
  another socket or closes its own during a multicast delivery
  (inproc_bus_reentrancy_test)
- In-process harness: `advance_to_live` brings servers with one, three and five
  probes live, and servers with four announcements at the default and at an
  `announce_growth_factor` of 3.0; a drain that never settles (a timer re-armed
  at zero delay, a callable that keeps posting itself) reports
  `mdns_error::timeout` instead of hanging (inproc_harness_test)
- Timer contract over the default, in-process, mock and asio timers, one suite
  for all four (rigs in `timer_contract/rigs.h` and `timer_contract/asio_rig.h`;
  the asio rig only when asio is enabled):
  `expires_after`, `cancel` and destruction complete a pending wait once with
  `operation_canceled` through the executor, never before they return; a second
  cancel or a cancel without a pending wait completes nothing; a handler may
  re-arm or destroy its timer from that completion; a completion still queued
  when its executor is destroyed is released uninvoked
  (timer_contract_reschedule_test, timer_contract_cancel_test,
  timer_contract_destruction_test). A `mock_timer` completion handed out by
  `expire()` still runs with success after a re-arm
  (timer_contract_reschedule_test). An in-process server destroyed with its
  response delay pending is not touched by the delay timer's completion
  (timer_contract_server_delay_destroy_test). A completion that a backend
  queued with success before a server was destroyed does nothing at each of
  the server's six timer sites (timer_contract_server_late_timer_test), and
  over asio the same holds for a server and for a monitor's continuation chain
  destroyed by an earlier timer of the same pass
  (timer_contract_asio_late_timer_test)
- asio backend: IPv6 interface binding (asio_ipv6_interface_test), peer
  destruction with a pending receive (asio_peer_destroy_test), completion
  tokens (tests/unit/asio_token/: asio_token_*_test), and the translation of
  asio's receive and timer codes to standard codes, with an asio-aborted
  receive completing the socket handler, an observer and a querier with
  `operation_canceled` (asio_receive_fatal_test)
- asio socket send and construction errors: a send after `close()` reports
  `bad_file_descriptor` in the generic category, a send to an IPv6 destination
  from an IPv4 socket and a construction on a port held by another socket
  report system category codes (for the construction `address_in_use`, or
  `permission_denied` on Windows), and the throwing overloads throw the same
  codes (asio_socket_errors_test)
- Peer lifetime (tests/unit/lifetime/): an asio cancellation emitted after the
  querier, observer, discovery (discover and browse) or server (start and run)
  was destroyed does nothing, one emitted before stops the peer, and a signal
  never bound to the operation leaves it running (lifetime_asio_relay_test);
  a thread emitting while the main thread destroys a querier or an observer,
  200 rounds, completes each operation once (lifetime_asio_relay_threads_test,
  also run under `-fsanitize=thread`); a started querier and server destroyed
  on the main thread after the run thread joined (default policy,
  lifetime_join_destroy_test); a destroyed querier posts its pending
  completion with the collected records, and a rejected query's completion
  still runs after the querier is destroyed (lifetime_querier_completion_test);
  a fatal receive error completes the query once with the error and the
  records in arrival order, whether it comes before or after `stop()`, and
  ends its waits (lifetime_querier_fatal_test); an `asio::use_future` query
  completes canceled when the context runs after destruction and reports
  `broken_promise` when the context is destroyed unrun, and cancelling a
  rejected second query leaves the first running
  (lifetime_querier_asio_test); a destroyed observer posts its pending
  completion, a rejected observe's completion still runs after the observer
  is destroyed, and a fatal receive error completes the observation once
  with the error, and `observer_options` has no error hook
  (lifetime_observer_completion_test);
  the same for the monitor's `on_done`, whose fatal receive error also
  cancels the query scheduler (lifetime_monitor_completion_test); an
  `asio::use_future` observation reports `broken_promise` when the context is
  destroyed unrun, and cancelling a rejected second observe leaves the first
  running (lifetime_observer_asio_test); a destroyed discovery posts its
  pending discover, browse or enumeration with the records, services or types
  collected so far, and every rejected call (overlap, after `stop()`, invalid
  service type or subtype label) still completes after destruction
  (lifetime_discovery_completion_test); a fatal receive error completes a
  discover, browse or enumeration once with the error and the payload in
  arrival or aggregation order, also before any answer and in either order
  with `stop()`, and ends its waits (lifetime_discovery_fatal_test); an
  `asio::use_future` browse completes canceled when the context runs after
  destruction and reports `broken_promise` when the context is destroyed
  unrun, and cancelling a rejected browse leaves the running discover running
  (lifetime_discovery_asio_test); a destroyed server posts its pending
  `on_ready` and then `on_done` with `operation_canceled`, a rejected start
  (overlap, after `stop()`) completes `on_ready` and then `on_done` with the
  rejection code in one posted completion, also after destruction,
  `async_start` reports whether it started, and taking the pending completions
  finishes the lifecycle before they run (lifetime_server_completion_test); an
  `asio::use_future` run completes canceled when the context runs after
  destruction and reports `broken_promise` when the context is destroyed
  unrun, and cancelling a rejected second run or start leaves the first
  running (lifetime_server_asio_test); a fatal receive error stops the server
  as `stop()` would, goodbye included, and completes `on_ready` (while probing
  or announcing) and then `on_done` once with the error, never through
  `on_error`, in either order with `stop()`, not after an oversize-probe stop,
  and only stops a server started without handlers
  (lifetime_server_fatal_test); a server may be destroyed by its `on_ready`
  or `on_done` handler on a stop, a fatal receive error, a probe conflict and
  once live, and still completes `on_done` exactly once
  (lifetime_server_destroy_in_handler_test), including as a local of the
  coroutine that awaits `async_run` or `async_start`
  (lifetime_server_coroutine_test); a querier, observer, monitor or discovery
  (browse and type enumeration) stopped after its operation ran, and an
  observer ended by a fatal receive error, reject a new start with
  `std::errc::invalid_argument`, while a querier whose query completed
  without a stop rejects one with `std::errc::operation_in_progress`
  (lifetime_start_after_stop_test)
- Cross-thread server stop/update races (tests/unit/asio_tsan/:
  asio_tsan_server_test, asio_tsan_updates_test; exercised under
  `-fsanitize=thread` in the CI `sanitize (tsan)` job)
- C++20/C++23 compatibility shims: `expected` and `move_only_function` surface
  and storage, and ODR agreement between the two standards (tests/unit/compat/:
  expected_surface_test and its C++23 build, move_only_function_test,
  compat_odr_test); agreement of the executor types between a translation
  unit built with `NDEBUG` and one built without it, and a context created
  by one and run by the other (executor_layout_test)
- Fuzz harness input decoding (fuzz_input_test)

Some targets depend on the platform or build options:
default_poll_errors_test, default_reentrant_poll_test,
default_nested_receive_test, wakeup_fd_test, default_context_construct_test,
recv_ancillary_bounds_test and recv_ancillary_destination_test are not built
on Windows, and recv_ancillary_windows_test is built on Windows only; the
`asio_*` targets, lifetime_asio_relay_test, lifetime_asio_relay_threads_test,
lifetime_querier_asio_test, lifetime_observer_asio_test,
lifetime_discovery_asio_test, lifetime_server_asio_test,
lifetime_server_coroutine_test and receive_contract_asio_test require
`MDNSPP_ENABLE_ASIO_POLICY=ON`; the encrypt targets other than
encrypt_policy_trait_test, and receive_contract_encrypted_test, require
`MDNSPP_ENABLE_ENCRYPT=ON`.

**How to run:**

```bash
cmake -B build
cmake --build build
ctest --test-dir build
```

To run a specific test file:

```bash
ctest --test-dir build -R dns_name_validation_test
```

### Cost tests and test accessors

A cost test does not time anything. It counts the work a call does and compares
the count for two input sizes: the cost of handling one packet with 1000
records collected equals the cost with 100. The counts are seams for tests, not
performance claims, and they carry no absolute value.

- `service_monitor::cache_reads_for_test()` counts the cached records and
  target-index owners the monitor's lookups return, so a lookup that returns
  every record it examines counts each of them.
- `service_discovery::browse_reads_for_test()` counts the records the browse's
  span lookup examines (a record added, the records a find returns, one for a
  keyed question) and the instances its address changes re-plan.
- `asio_socket::cancel_receive_for_test()` cancels the socket's pending receive
  without closing it, so asio delivers its abort to the live receive handler.

Every `*_for_test` accessor of the monitor, the discovery and the querier reads
state the executor's thread writes: the counters, the timers, the follow-up,
interest, reconfirm and hold counts. Call them on that thread, between
completions, as the tests do; none of them is synchronized. The counters stay
plain integers in the hot paths for that reason, and making one of them atomic
would hide the rule rather than keep it.

## Protocol integration tests (inproc)

**Location:** `tests/unit/inproc_bus/`, `tests/unit/inproc_rfc/` and
`tests/unit/inproc_legacy_unicast/` (compiled with the unit test suite; targets
`inproc_bus_*_test`, `inproc_rfc_*_test` and `inproc_legacy_unicast_*_test`)
**Framework:** Catch2
**Policy:** `inproc_test_policy` (test_clock via `inproc_harness`); both come from
`mdnspp::testing` (`<mdnspp/inproc/inproc_test_policy.h>`), which links `mdnspp::inproc`

These tests exercise multi-party mDNS scenarios end-to-end using the
deterministic in-process bus. All network I/O stays in-process. `inproc_harness`
(`<mdnspp/inproc/inproc_harness.h>`) provides a shared `inproc_bus<test_clock>`
and `inproc_executor<test_clock>` so tests can advance simulated time with
`h.advance(ms)` instead of sleeping:

- It holds a `scoped_test_clock`, so `test_clock` resets when the harness is
  built and again when it is destroyed.
- `advance(d)` advances `test_clock` by `d`, then drains the executor to
  quiescence (no posted work, no expired timer, no pending packet). It fails
  the test with a `std::system_error` (`mdns_error::timeout`) when the drain has
  not settled after `max_drain_steps` steps.
- `make_server`, `make_monitor`, `make_querier` and `make_observer` construct the
  `basic_*` peer on `inproc_test_policy` with the shared executor, forwarding the
  given options.
- `advance_to_live(server, opts)` advances `opts.probe_initial_delay_max` (so the
  first probe fires whatever the random initial delay), `opts.probe_count`
  `opts.probe_interval` steps (probes 2 to `probe_count` and the conflict window
  after the last probe), and one step per further announcement by the server's
  own wait (`opts.announce_interval`, then that times
  `opts.announce_growth_factor`, and so on); with the default `service_options`
  that is 2000 ms. Pass the server's
  `service_options` when they are not the defaults.

Beyond the core scenarios below, dedicated suites cover legacy unicast
responses (`inproc_legacy_unicast/`, using
`inproc_socket_options::port_override` to simulate a non-5353 source port),
per-record-type TTLs (`inproc_bus/per_type_ttl.cpp`), receive-side TTL
enforcement (`inproc_bus/recv_ttl.cpp`, with unknown-TTL handling in
`inproc_bus/recv_ttl_unknown.cpp`), TC continuation delays
(`inproc_bus/tc_delay.cpp`), and automatic address resolution from the bound
interface (`inproc_bus/auto_address.cpp`).

The core scenarios:

| Scenario | Files |
|----------|-------|
| Probe conflict resolution — two servers with the same name | `inproc_bus/discovery_conflict.cpp` |
| Discovery lifecycle — server announces, monitor finds, server stops, monitor loses | `inproc_bus/discovery.cpp` |
| Known-answer suppression — querier suppresses records already in query | `inproc_rfc/known_answer.cpp` |
| Duplicate answer suppression across queriers | `inproc_rfc/duplicate_answer.cpp` |
| Observer captures all traffic — probes, announces, queries, responses | `inproc_bus/routing.cpp` |
| TC bit multi-packet accumulation end-to-end, each source answered at its own deadline | `inproc_rfc/tc_accumulation.cpp`, `inproc_rfc/tc_timing.cpp` |
| A response with the TC bit set is processed like one without it | `inproc_rfc/tc_response.cpp` |
| Cache-flush propagation across monitors | `inproc_rfc/cache_flush.cpp` |
| Default record TTLs on the wire and in the options | `inproc_rfc/default_ttls.cpp` |
| Query backoff convergence — exponential backoff on repeated queries | `inproc_bus/routing_backoff.cpp` |
| Multiple service types — type-specific monitors see only their type | `inproc_bus/routing.cpp` |
| Goodbye with delayed expiry — `on_lost` does not fire before grace period | `inproc_bus/discovery.cpp` |
| Crash detection through reconfirm — a server stopped without goodbye is lost after its SRV TTL plus the ten-second reconfirm, in `ttl_refresh` and `discover` mode | `inproc_rfc/reconfirm.cpp` |

These tests run as part of the standard unit test suite and require no
additional build flags.

## Install-consume integration test

**Location:** `tests/integration/`
**Entry point:** `tests/integration/run.sh`

Validates the installed CMake package: the script builds and installs mdnspp
into a temporary prefix, then configures a standalone consumer project with
`find_package(mdnspp CONFIG REQUIRED COMPONENTS inproc testing OPTIONAL_COMPONENTS asio encrypt)`
and links `mdnspp::mdnspp`, `mdnspp::inproc`, `mdnspp::testing`, and — when
the corresponding components were found — `mdnspp::asio` and
`mdnspp::encrypt`. The consumer deliberately sets no `CMAKE_CXX_STANDARD`:
it must inherit `cxx_std_20` from the exported targets'
`INTERFACE_COMPILE_FEATURES`. This catches export-name drift, dangling
component references, and standard-propagation regressions that the build
tree masks.

### Package consumer test

**Target:** `package_consumer` (ctest label `package`, timeout 300 s)
**Driver:** `tests/integration/package_check.cmake`, probe project
`tests/integration/package/`

The test installs the current build tree into a work directory under the
build tree and configures the probe project once per scenario, checking the
exit status and an output pattern for each:

- version requests, derived from the project version (for 0.4.0: `0.4` and
  `0.4.0` are accepted; `0.4.1`, `0.5` and `0.3` are rejected by the installed
  version file);
- `COMPONENTS asio` without a visible asio fails with a message that names
  `asio_ROOT`; `OPTIONAL_COMPONENTS asio` loads the package with
  `mdnspp_asio_FOUND` false; a request without the component loads it;
- `COMPONENTS asio` with a visible asio finds the component and links
  `asio::asio` into `mdnspp::asio`;
- the install holds exactly one `asio.h` (`include/mdnspp/asio.h`) and no
  `asio.hpp`;
- `COMPONENTS inproc` configures with no `mdnspp::testing` in the
  `INTERFACE_LINK_LIBRARIES` of `mdnspp::inproc`, and a program that includes
  `mdnspp/inproc/inproc_policy.h` and links only `mdnspp::inproc` builds.
- the source tree added with `add_subdirectory` (`tests/integration/embed/`)
  defines none of `CMAKE_CXX_STANDARD`, `CMAKE_CXX_EXTENSIONS`,
  `CMAKE_CXX_STANDARD_REQUIRED` and `CMAKE_POSITION_INDEPENDENT_CODE`, `mdnspp_encrypt` has extensions off and position-independent code
  on, and the vendored libsodium target has position-independent code on. The
  scenario reuses the outer build's fetched libsodium source and downloads
  nothing.

System asio is hidden from a probe by ignoring `/usr/include`,
`/usr/local/include` and `/opt/homebrew/include`. When the build fetched asio,
the visible scenario receives that tree through `asio_ROOT`. The test runs
with every ctest run that builds the tests; `ctest -L package` runs it alone.

## Convention tests

**Location:** `cmake/checks/`, registered by `tests/unit/conventions_tests.cmake`
**Label:** `conventions` (`ctest -L conventions`)

Five ctest tests run CMake scripts (`cmake -P`) over the tracked source tree and behave the same on Linux, macOS and
Windows. They only read the tree, so they give the same verdict serially and under `ctest -j`.

| Test | Fails on |
|------|----------|
| `conventions_planning_ids` | a planning identifier, planning-tool marker or planning-directory path in a tracked file |
| `conventions_nodiscard` | the `nodiscard` attribute in a `.h`, `.hpp`, `.cpp` or `.cc` file under `lib`, `tests` or `examples` |
| `conventions_using_namespace` | a using-directive in a tracked `.h` file, at any scope |
| `conventions_include_order` | an include block in a `.h`, `.hpp`, `.cpp` or `.cc` file under `lib`, `tests` or `examples` that breaks the include order of the coding conventions |
| `conventions_self_test` | a guard that does not fail on its generated fixture |

The self-test writes one fixture tree per guard under the build directory, each with exactly one violation, and
requires the guard to exit with an error that names the violating `path:line`. A guard that stops matching is therefore
reported on every run. The only planning-directory lines the identifier guard admits are the ignore-file entry and the
workflow `paths-ignore` entries. The include-order guard checks the leading include block of each file, which ends at
the first line that is not an include, a blank line, a comment or a preprocessor directive; comments and conditional
sections inside the block split it into separately checked runs.

## Fuzz tests

**Location:** `tests/fuzz/`
**Framework:** [libFuzzer](https://llvm.org/docs/LibFuzzer.html) (Clang only)
**Build flag:** `MDNSPP_BUILD_FUZZ_TESTS=ON`

Fuzz tests feed randomly mutated byte sequences into the DNS parsing and
serialization layer to discover crashes, assertion failures, and
undefined-behavior sanitizer trips caused by malformed input. libFuzzer drives
mutation and uses coverage feedback to guide the corpus toward interesting code
paths.

Fourteen harnesses are provided:

| Harness | Target |
|---------|--------|
| `fuzz_dns_name` | `dns_name` construction from raw bytes |
| `fuzz_encode_dns_name` | DNS name wire encoding |
| `fuzz_read_dns_name` | Low-level name reader |
| `fuzz_skip_dns_name` | Name-skip cursor arithmetic |
| `fuzz_roundtrip_dns_name` | Name encode→decode round-trip |
| `fuzz_roundtrip_name` | Higher-level name round-trip |
| `fuzz_parse_a` | A record parser |
| `fuzz_parse_aaaa` | AAAA record parser |
| `fuzz_parse_ptr` | PTR record parser |
| `fuzz_parse_srv` | SRV record parser |
| `fuzz_parse_txt` | TXT record parser |
| `fuzz_walk_dns_frame_raw` | Full DNS frame walker (raw callback) |
| `fuzz_walk_dns_frame_smart` | Full DNS frame walker (typed record callback) |
| `fuzz_encrypted_packet` | Encrypted packet handling (requires `MDNSPP_ENABLE_ENCRYPT=ON`); two modes selected by the first input byte: raw attacker-controlled bytes into the decrypt path, and a round-trip mode that encrypts an input-derived payload with the real key, mutates it, and drives the full receive path across cleartext-detection modes, `receive_mode` filtering, and epoch handling |

The five record-parser harnesses draw `record_offset` and `record_length` from the full
`size_t` range.

`fuzz_encrypted_packet` reads multi-byte fields from the input through
`tests/fuzz/fuzz_input.h`, which reads bytes in a fixed sequence and decodes
high byte first, so a corpus entry replays identically with every compiler;
fuzz_input_test covers that decoder in the unit suite.

Seeds are generated at build time by `generate_corpus` (sources in `tests/fuzz/corpus/`) into
`${CMAKE_BINARY_DIR}/fuzz_corpus/<category>/`. The `fuzz_corpus` ALL custom
target regenerates seeds at every build. Category names (e.g., `walk_frame`,
`roundtrip`, `dns_name`) group seeds by function, not by harness binary name.

**How to build (Clang required):**

```bash
cmake -B build -DCMAKE_CXX_COMPILER=clang++ -DMDNSPP_BUILD_FUZZ_TESTS=ON
cmake --build build
```

**How to run a single harness:**

```bash
./build/tests/fuzz/fuzz_walk_dns_frame_smart \
    build/fuzz_corpus/walk_frame/ \
    -max_total_time=60
```

**How to run all harnesses (as in CI):**

The CI workflow (`fuzz.yml`) runs every harness for 60 seconds each and
aggregates exit codes so all harnesses run before the job fails. It triggers
on pushes and pull requests for `master`, `develop`, `hardening`, and `fuzz`,
and accumulates the corpus across runs via the GitHub Actions cache, so
coverage compounds rather than restarting from the generated seeds.

## Compile tests

**Location:** `tests/compile/`
**Purpose:** Concept conformance and header correctness

Compile tests contain no runtime assertions — they succeed if they compile and
link. They verify:

- `defaults_compile_test.cpp` — `defaults.h` type aliases compile and the
  template instantiations are valid.
- `encrypt_defaults_compile_test.cpp` — the encrypt convenience aliases
  compile (built only with `MDNSPP_ENABLE_ENCRYPT=ON`).
- `header_self_contained.cmake` — every installed header of every enabled
  library (`mdnspp`, `mdnspp::testing`, `mdnspp::inproc`, and `mdnspp::asio` and
  `mdnspp::encrypt` when enabled) compiles as the first and only include of a
  generated translation unit, one object library per library
  (`mdnspp_self_contained`, `mdnspp__testing_self_contained` and so on), with
  the project warning flags. The
  `inproc_template_instantiation` object library, linked to
  `mdnspp::testing`, explicitly instantiates `inproc_executor`, `inproc_timer`, `inproc_bus` and `inproc_socket` for
  `std::chrono::steady_clock` and `mdnspp::testing::test_clock`, each from its
  own header alone. A header that depends on being included after another
  breaks the build.

Compile tests run as part of the standard build and are included in `ctest`;
the self-containment check has no `ctest` entry, the build is the check.

The compile-test translation units are also the input of the `clang-tidy` job
of the Linux workflow, which runs `run-clang-tidy-23` with the repository's
`.clang-tidy` (every warning is an error) over them and fails the job on any
finding. The job installs clang-tidy 23 from the LLVM apt repository after
checking the repository key's fingerprint, and uploads the report whether or
not the run passed.

## Network namespace tests (Linux)

**Location:** `tests/unit/netns/` (targets `netns_*_test`, ctest label `netns`),
harness `tests/netns/run.sh`

Cases that need more than one real interface (several NICs, interfaces that
share a link-local address, peers on other links) run inside a fixed
network-namespace topology. `tests/netns/run.sh <build-dir>` enters a new
network and mount namespace (rootless through a user namespace when not run
as root), mounts a private tmpfs on `/run` inside that mount namespace only,
and builds:

- namespace `dut` with veth links `d0` (10.20.0.1/24, fd20:0::1/64) and `d1`
  (10.20.1.1/24, fd20:1::1/64) to peers `q0` in namespace `p0` (10.20.0.2,
  fd20:0::2) and `q1` in namespace `p1` (10.20.1.2, fd20:1::2), default routes
  via `p1`;
- dummy links `l0` and `l1` in `dut`, each carrying only `fe80::20/64`;
- sixteen secondary addresses per family on `q0`, 10.20.0.100 to 10.20.0.115
  and fd20:0::100 to fd20:0::115 (the IPv6 ones deprecated, so the kernel
  never picks one as a default source). They give a defender sixteen different
  source addresses to answer from.

It then runs `ctest -L netns` in the given build directory inside `dut` with
`MDNSPP_REQUIRE_NETNS=1`. The test process lives in `dut`;
`tests/support/netns.h` opens sockets inside `p0` or `p1` from a short-lived
thread, so one process drives every side. The harness waits until every
veth link has IPv6 enabled, which the kernel does only after the link's carrier
comes up. The cases cover IPv6 interface selection among interfaces sharing a
link-local address and peers bound to `d0` or `d1` that must ignore multicast
arriving on the other link while still receiving their own link's and this
host's multicast, and the egress rule: `d0` has the lower interface index,
the default routes leave on `d1`, so an unbound server must advertise `d1`'s
addresses and an unbound IPv6 socket must be pinned to `d1`, and in `p0`,
which has no route, the egress lookup finds nothing without an error.
`netns_nic_group_families_test` runs a default-policy `nic_group` over `d0`
and `d1` against peers that advertise a service's IPv4 address from an IPv4
server and its IPv6 address from an IPv6 server, so the group must find the
service on each link and unite both addresses.
`netns_probe_defense_test` runs two servers that share one sibling registry (as
the per-NIC servers of a `nic_group` do) on `d0` and `d1`, with a defender on
`p0` that answers the `d0` server's probe the way the probe asks, unicast to
its source for a unicast-response question and multicast otherwise, with a
conflicting service record. For each of the sixteen source addresses, in IPv4
and in IPv6, the server on `d0` must see the conflict and the one on `d1` must
not: the per-NIC sockets of a family share port 5353, and the kernel hands a
unicast datagram to one of them by a hash of its addresses, so a unicast
defense would reach the wrong server for about half of the sources. Locally,
with unprivileged user namespaces enabled:

    cmake --build build -j4 --target netns_tests
    tests/netns/run.sh build

Outside the harness the `netns` tests skip (ctest reports them as skipped
through `SKIP_RETURN_CODE`); with `MDNSPP_REQUIRE_NETNS` set they fail
instead. `MDNSPP_REQUIRE_NETWORK` does not affect them. The Linux workflow's
`netns` job builds the `netns_tests` target and runs the harness under
`sudo`, because the runner blocks unprivileged user namespaces.

## Sanitizer jobs in CI

The Linux workflow runs the full test suite (including asio and encrypt) in
two additional configurations on Clang:

- **asan-ubsan** — `-fsanitize=address,undefined,float-cast-overflow -fno-sanitize-recover=all`
- **tsan** — `-fsanitize=thread,float-cast-overflow -fno-sanitize-recover=float-cast-overflow`; this is the configuration under which
  `asio_tsan_server_test` and `asio_tsan_updates_test` exercise cross-thread
  `stop()` / `update_service_info` races meaningfully. The allocation-counting
  encrypt_no_alloc_test is not built in this configuration.

## Standard library

The Linux jobs build against libstdc++; the macOS job builds against libc++
(AppleClang). On Linux, the suite can also run against libc++ with clang and
`-stdlib=libc++`. A system Catch2 is built against libstdc++ and cannot link
into a libc++ test binary, so this configuration enables
`MDNSPP_CMAKE_FETCH_DEPS`, which builds Catch2, asio and libsodium from the
sources pinned in the CMake files:

    CC=clang CXX=clang++ cmake -S . -B build-libcxx -DCMAKE_BUILD_TYPE=Debug \
      -DCMAKE_CXX_FLAGS="-stdlib=libc++" -DMDNSPP_BUILD_TESTS=ON \
      -DMDNSPP_BUILD_EXAMPLES=ON -DMDNSPP_ENABLE_ASIO_POLICY=ON \
      -DMDNSPP_ENABLE_ENCRYPT=ON -DMDNSPP_CMAKE_FETCH_DEPS=ON

## See also

- [inproc-bus.md](inproc-bus.md) — inproc_policy production guide (steady_clock, `run()`)
- [policies.md](policies.md) — mock_policy unit testing setup
- [custom-policies.md](custom-policies.md) — inproc_policy concept walkthrough
