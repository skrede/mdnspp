# Changelog

All notable changes to mdnspp are recorded in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Breaking changes come first in each release, and each one says
what to change in code written against the previous release.

## [0.4.0]

Changes since 0.3.7. This release adds the encryption library, moves the library to C++20, brings the responder and the
resolver closer to RFC 6762 and RFC 6763, and defines how every peer completes, fails and may be destroyed.

### Breaking

#### Build and packaging

- The package version is 0.4.0 with minor-version compatibility. The CMake package of 0.3.7 reported version 2.1.0
  with major-version compatibility.
  - Migration: request `find_package(mdnspp 0.4)`, or no version; a request for `2` or `2.1` no longer matches.
- The asio adapters are built only when `MDNSPP_ENABLE_ASIO_POLICY` is `ON` (default `OFF`). 0.3.7 built
  `mdnspp::asio` whenever asio was found or fetched.
  - Migration: configure with `-DMDNSPP_ENABLE_ASIO_POLICY=ON`; `MDNSPP_CMAKE_FETCH_DEPS=ON` still fetches asio.
- `find_package(mdnspp REQUIRED COMPONENTS asio)` fails at configure time when asio cannot be found, with a message
  that names asio and `asio_ROOT`. The installed package never contains asio headers (see Removed).
  - Migration: install asio (system package, vcpkg, conan) or pass `-Dasio_ROOT=<dir>` for a tree that contains
    `include/asio.hpp`; to load the package without asio, request `OPTIONAL_COMPONENTS asio` and test
    `mdnspp_asio_FOUND`.
- Installed targets carry the names the build tree uses: `mdnspp::asio`, `mdnspp::inproc` and `mdnspp::testing`.
  0.3.7 exported them as `mdnspp::mdnspp_asio`, `mdnspp::mdnspp_inproc` and `mdnspp::mdnspp_testing`.
  - Migration: link the short names.
- `mdnspp::inproc` no longer links `mdnspp::testing`. The test-clock policy `inproc_test_policy` (new header
  `mdnspp/inproc/inproc_test_policy.h`) and `mdnspp/inproc/inproc_harness.h` belong to `mdnspp::testing`, which links
  `mdnspp::inproc`; `mdnspp/inproc/inproc_policy.h` no longer declares the test-clock alias. Include paths are
  unchanged.
  - Migration: link `mdnspp::testing` and include `mdnspp/inproc/inproc_test_policy.h` (or the harness) where the
    test policy or the harness is used.

#### Errors, completions and lifetime

- Construction-time validation reports `mdns_error::invalid_argument` for invalid options and `mdns_error::invalid_name`
  for invalid names. Both compare equal to the condition `std::errc::invalid_argument`, so
  `ec == std::errc::invalid_argument` also holds for `mdns_error::invalid_name`.
  - Migration: compare with `std::errc::invalid_argument` as a condition, not with an `error_code` made from it or by
    category; where the cause matters, test `ec == mdns_error::invalid_name` before the generic condition.
- Every constructor validates its options and throws `std::system_error` (or sets `ec` in the non-throwing overload)
  for values 0.3.7 accepted: among them `announce_count` outside 2 to 8, `announce_interval` below one second or above
  one hour, `probe_count` of zero, non-positive record TTLs, `ttl_refresh_thresholds` that do not strictly increase,
  any interval, delay or wait above one hour, NaN or infinite factors, `query_options::silence_timeout` or
  `max_duration` outside (0, 365 days], zero cache capacities, and a service whose probe exceeds
  `service_options::max_probe_payload` (`mdns_error::probe_too_large`). The API reference lists every rule. The
  `basic_nic_group` and `basic_dynamic_nic_group` constructors check the group's `mdns_opts` the same way and throw,
  rather than reporting every per-NIC instance's construction through `on_error` once the group starts.
  - Migration: bring the values into range; the `mdns_options`, `service_options` and `service_server` pages give
    the ranges.
- `watch`, `unwatch`, `query_service_type` and `query_service_instance` of the monitor, and `watch` and `unwatch` of
  both group types, throw `std::system_error` (`mdns_error::invalid_name`) for an invalid, empty or root name; 0.3.7
  posted the request and treated the name as the root. `async_query`, `async_discover`, `async_browse` and
  `async_discover_subtype` complete with `mdns_error::invalid_name` for such a name.
  - Migration: pass a valid name, or call the new `std::error_code &` overloads.
- `stop()` and destruction complete a pending handler with `std::errc::operation_canceled`; a querier or discovery
  hands over the results collected so far. Destruction posts the completion through the executor, so it runs after
  the destructor returns, while the executor runs; an executor that never runs again destroys it uninvoked.
  - Migration: handle `operation_canceled` in completion handlers, and keep the executor running after destroying a
    peer whose handler must run.
- A fatal receive error ends the operation of every peer and arrives in its completion handler, with the payload
  collected so far, instead of `on_error` with the context `"receive"`. A server shuts down as `stop()` does, goodbye
  included, and completes `on_ready` (while still probing or announcing) and `on_done` with the error. A member of a
  NIC group that fails this way removes its interface and is reported through the group's `on_error` as `"receive"`.
  - Migration: handle the socket's error code in the completion handler.
- Starting a peer twice completes the second call with `std::errc::operation_in_progress`; starting a peer after
  `stop()` or after a fatal receive error completes it with `std::errc::invalid_argument`, even when an operation ran
  before. A rejected server `async_start` completes `on_done` too, right after `on_ready`, with the same code.
  - Migration: construct a new peer for a new run, and check the code in `on_done` before treating it as the end of
    a run.
- `basic_observer`, `basic_querier`, `basic_service_discovery` and `basic_service_server` can no longer be moved, like
  the monitor and NIC types already could not.
  - Migration: hold a peer in `std::optional` or `std::unique_ptr` where it was moved.
- `basic_observer`, `basic_querier` and `basic_service_discovery` no longer declare a nested `error_handler` alias. The
  observer has no error hook; the querier and the service discovery take theirs from `query_options::on_error`.
  - Migration: write `mdnspp::error_handler` from `<mdnspp/callback_types.h>`, or `query_options::error_handler`.
- The `timer_like` contract is "posted, never inline": `expires_after`, `cancel` and destruction complete a pending wait
  once with `std::errc::operation_canceled` through the executor. `default_timer` and `mock_timer` used to drop a
  pending wait on `expires_after`; the asio timer completes with `operation_canceled` in the generic category instead
  of `asio::error::operation_aborted`. `mdnspp::testing::mock_timer` has no default constructor, takes its executor,
  and completes aborted waits when the mock executor drains its posted work.
  - Migration: a wait handler tests the error first; a custom timer posts the canceled completion; tests construct
    `mock_timer` from the mock executor and drain posted work before asserting.
- The asio socket reports receive, send and construction errors in the standard categories: asio's abort as
  `std::errc::operation_canceled`, a bad descriptor as `std::errc::bad_file_descriptor`, any other asio system error
  as a `std::system_category()` code with the native value.
  - Migration: compare with `std::errc`, not with `asio::error` enumerators.
- `nic_monitor` and `nic_group` `start()`, `stop()` and destruction must run on the executor thread or while the
  executor is idle; a group creates its per-interface instances only when the executor runs the work `start()` posts.
  - Migration: post these calls to the executor, or make them before `run()`, and run the executor before reading
    `services()`.
- The asio `async_start` completes when the server is live (its `on_ready` outcome); 0.3.7 completed it when the
  server finished. The new `async_run` completes when the server finishes.
  - Migration: use `async_run` where the completion must wait for the end of the server.

#### Names and types

- Policies, sockets, timers and concepts use snake_case: `DefaultPolicy`, `DefaultContext`, `DefaultSocket`,
  `DefaultTimer` become `default_policy`, `default_context`, `default_socket`, `default_timer`; `AsioPolicy`,
  `AsioSocket`, `AsioTimer` become `asio_policy`, `asio_socket`, `asio_timer`; `MockPolicy`, `MockSocket`,
  `MockTimer` become `mock_policy`, `mock_socket`, `mock_timer`; `InProcPolicy` and `InProcTestPolicy` become
  `inproc_policy` and `inproc_test_policy`; `SocketLike`, `TimerLike`, `Policy` become `socket_like`, `timer_like`,
  `policy_like`. The template `dynamic_nic_group<P>` becomes `basic_dynamic_nic_group<P>`, and the default-policy
  alias `dynamic_nic_grp` becomes `dynamic_nic_group`. `recv_loop` and `peer_traits` move into `mdnspp::detail`.
  - Migration: rename; `mdnspp::context` and the peer aliases of `mdnspp/defaults.h` keep their names.
- `server_peer_options::opts` is renamed `service`, and `service_options::record_ttl` is renamed
  `fallback_record_ttl`.
  - Migration: rename the field.
- `mdnspp::expected`, `mdnspp::unexpected` and `mdnspp::move_only_function` are public and are the library's own types
  in every language standard (0.3.7 had `detail` aliases of the standard types). They are distinct from
  `std::expected` and `std::move_only_function`.
  - Migration: spell the `mdnspp` names; convert explicitly where a standard type is wanted.
- `service_options::on_conflict` takes `const conflict_info &` (name, `conflict_owner`, attempt, `conflict_type`) and
  returns `std::optional<std::string>`; 0.3.7 took
  `(const std::string &, std::string &new_name, unsigned attempt, conflict_type)` and returned `bool`.
  - Migration: return the new name, or `std::nullopt` to give up; `rename_on_conflict(info)` returns a stock rename.
- `service_info::address_ipv4` and `address_ipv6` (optional strings) are replaced by `addresses`, a vector of
  `ip_address` for both families; `service_info` also gains `auto_address` and `host_ownership`.
  - Migration: `info.addresses = {mdnspp::make_ip_address("192.168.1.10")}`, or build the info with
    `service_info::make`.
- `network_interface::ipv4_address` and `ipv6_address` are replaced by `addresses`, every address of the interface
  with its prefix length (`ip_network`); `index` is `uint32_t`.
  - Migration: iterate `addresses` and select by `address_family`.
- The NIC group options are the template `basic_nic_group_options<P>` (alias `nic_group_options` for the default
  policy). `socket_options_factory` takes `(const network_interface &, address_family)` and is called once per address
  family of an interface, because a group runs one instance per family per NIC. Callback-bearing monitor or observer
  options given to a group are rejected with `invalid_argument`; the group has its own interface-stamped `on_found`,
  `on_updated`, `on_lost`, `on_record` and `on_error`.
  - Migration: add the family parameter to the factory and move the callbacks to the group options.
- A custom socket receives `move_only_function<void(std::error_code, const recv_metadata &, std::span<std::byte>)>`:
  the error code comes first, and each `async_receive` yields at most one completion, none after `close()`.
  `P::post` must be callable from any thread and must queue, never run inline.
  - Migration: update custom policies to the error-first, one-shot receive and the queuing post.
- `socket_options::port_override` moves to `inproc_socket_options`, the socket options of `inproc_policy`.
  - Migration: set `port_override` on `mdnspp::inproc::inproc_socket_options`.
- Record types default `ttl` to the RFC 6762 recommendation (4500 for `record_ptr` and `record_txt`, 120 for
  `record_srv`, `record_a` and `record_aaaa`) instead of 0, so a record built without a TTL is no longer a goodbye.
  - Migration: set `ttl = 0` explicitly where a goodbye is meant.
- `dns_name` keeps the case of its input and stores the escaped presentation form (RFC 1035 §5.1); comparison,
  ordering and hashing fold ASCII A to Z only. `operator<=>` returns `std::weak_ordering`, and octets above 0x7F order
  after ASCII on every platform (as unsigned values), so ordered containers of such names may order differently than
  before on x86. Invalid presentation text constructs the empty name; `dns_name::parse` reports
  `mdns_error::invalid_name`.
  - Migration: compare `dns_name` values, not `str()`, which is no longer lowercase; use `dns_name::parse` to detect
    invalid input.
- Stream insertion operators are plain `std::ostream` overloads; wide-character streams are no longer supported.
  - Migration: format into a `std::ostream` and widen the text where needed.
- Option and value structs gain fields (`service_options`, `mdns_options`, `query_options`, `cache_options`,
  `socket_options`, `service_info`, `resolved_service`), and `mdns_options::max_known_answers` now follows
  `max_query_payload`. Positional aggregate initialization no longer compiles or fills other fields.
  - Migration: use designated initializers.
- `service_options::announce_subtypes` defaults to `true`; 0.3.7 defaulted to `false`. A service with subtypes announces
  their PTR records and withdraws them with its goodbye.
  - Migration: set `announce_subtypes = false` to only answer queries for subtypes.
- A querier or discovery ends after `query_options::max_duration`, 30 s by default, even while responses keep arriving;
  0.3.7 ended only on silence.
  - Migration: set a longer `max_duration`, up to 365 days, for an operation that must collect for longer.

#### Service monitor and resolution

- The monitor derives its instances from its record cache. `on_lost` fires when the instance's PTR leaves the cache
  (goodbye, expiry, an unanswered reconfirm) or its type is unwatched; an SRV that vanishes is
  `on_updated(removed, srv)` instead of a loss. A removed event carries the superseded state for every record type, and
  a changed TXT record, SRV priority or SRV weight is reported as removed, then added. An instance is listed only with
  an SRV and an address of its target; hiding and showing it fire removed and added for every record type it has.
  `watch()` reports already cached instances at once, a batch reports instances in name order, and
  `query_service_instance` tracks the instance it names, firing `on_found`, `on_updated` and `on_lost` even for an
  unwatched type. A `cache_options::on_expired` given to the monitor is called after the monitor's own handling (0.3.7
  replaced it) and sees every cached record; evicted records arrive through `on_evicted` only.
  - Migration: treat `on_lost` as the end of an instance and `on_updated(removed, ...)` as a change, and read the old
    value from the removed event.
- `aggregate()` and browse results follow the monitor's rules: a TTL of 0 is a goodbye, an SRV without a PTR lists its
  instance, the instance's TXT is one record with case-insensitive, first-occurrence keys (no merge of variants), only
  the addresses of the anchor SRV's target are listed, the result is sorted by instance name, `wire_ttl` is the anchor
  record's TTL, and a browse returns only instances of the browsed type.
  - Migration: give hand-built records a nonzero TTL, and expect results in instance-name order.

### Added

- The encryption library (target and namespace `mdnspp::encrypt`, CMake option `MDNSPP_ENABLE_ENCRYPT`, libsodium,
  system or fetched): `encrypted_socket<Inner>` wraps any socket with XChaCha20-Poly1305 under a pre-shared
  key, `encrypted_policy<Inner>` composes it with any policy, and `mdnspp/encrypt/defaults.h` provides
  `encrypted_querier`, `encrypted_service_server` and the other peer aliases. It offers key rotation with
  `update_key` and a grace period, an authenticate-only mode, cleartext handling (`accept_cleartext`,
  `cleartext_detection`, `receive_mode`), replay protection per sender and per boot session (`replay_window_size`,
  `max_senders`, `max_sessions_per_sender`), `secure_key` storage zeroed on destruction, `aead_encrypt` and
  `aead_decrypt` on caller buffers, and the `encrypt_error` codes. The wire format is version 2 (52-byte header,
  68 bytes of overhead). Steady-state encrypted send and receive allocate nothing (measured on Linux). Encrypted
  traffic is outside the mDNS RFCs: peers without the key cannot read it. Encrypted peers also run over the asio
  adapters and the in-process bus.
- `service_info::make(instance, service_type, port, service_make_options)` validates the names, escapes the instance
  label and derives the hostname from the OS. Without a hostname the service uses the OS responder's host records
  (`host_ownership::external`) and publishes no A or AAAA records; with one, unset addresses are resolved at start
  from the interface the server sends on.
- `ip_address`, `ip_network`, `address_family` and `make_ip_address` (throwing and `std::error_code` forms).
- Interface selection by `socket_options::interface_name` or `interface_index`, and the constants
  `default_ipv4_group`, `default_ipv6_group` and `default_port`.
- `recv_metadata::destination`, the destination address of a received packet where the platform reports it.
- `conflict_info`, `conflict_owner` and `rename_on_conflict`; services may share a hostname without conflicting.
- `resolved_service::priority` and `weight` from the anchor SRV record.
- Record cache bounds: `cache_options::max_entries` (4096), `max_entries_per_origin` (1024),
  `max_entries_per_rrset` (32), the `on_evicted` callback and `cache_entry::goodbye`.
- `query_options::max_duration` (30 s): a discovery operation or query completes by then even while responses
  arrive. `query_options` and `monitor_options` gain `on_error`.
- `mdns_options::tc_wait_cap` (2000 ms), `qu_response_window` (2 s), and an effective `max_known_answers`
  (0 for unlimited) that caps the known answers a querier sends.
- `service_options::on_error`, `respond_while_announcing` (default on), `rate_limit_additionals` (default on),
  `max_probe_payload` (8952) and `announce_growth_factor` (2.0, from 1.0 to 4.0).
- `mdns_error::invalid_name`, `invalid_argument` and `probe_too_large`.
- `make_service_type()`, the RFC 6763 §7 service type parser, and `service_type_info::subtype`.
- `std::error_code &` overloads of the monitor's `watch`, `unwatch`, `query_service_type` and
  `query_service_instance` and of the groups' `watch` and `unwatch`.
- Monitor follow-up queries in `discover` and `ttl_refresh` mode for an instance's missing SRV, TXT and address records,
  a PTR reconfirm when an SRV expires, and tracking of an instance named by `query_service_instance` without a PTR. A
  browse sends the same follow-ups.
- `nic_monitor_options::enumerator`, a replaceable interface enumeration.
- The asio adapters honor per-operation cancellation (`asio::cancel_after`, parallel groups); `async_run` binds the
  server's `on_done`; `asio_socket` has `get_executor`.
- `default_context(std::error_code &)` and `std::error_code &` forms of `run` and `poll_one`.
- `inproc_executor::drain(std::error_code &)`, `run(std::error_code &)` and `max_drain_steps`; `inproc_bus` endpoints
  span 127.0.0.0/8 and registration reports exhaustion.
- Testing library: `scoped_test_clock`, `mock_timer::expire`, `mock_socket::receive_completion`, full receive metadata
  on the mock socket, and a thread-safe `mock_executor` (no longer copyable).
- CMake components (`asio`, `encrypt`, `inproc`, `testing`), an installed `Findasio.cmake`, and `mdnspp::testing`
  built and installed in every build.

### Changed

- The library requires C++20 (0.3.7 required C++23) and propagates `cxx_std_20` on every target. It sets no global
  language standard, extension or position-independent-code setting; `mdnspp_encrypt` and the fetched libsodium set
  their own.
- `MDNSPP_CMAKE_FETCH_DEPS` fetches asio 1.38.0 (was 1.36.0); the adapters need asio 1.22.1 or newer.
- Default SRV, A and AAAA TTLs of `service_options` are 120 s (was 4500 s), following RFC 6762 §10.
- `mdns_options::max_query_payload` defaults to 1452 bytes (was 1472).
- Announcements: the wait doubles after each one (by `announce_growth_factor`), so four announcements take 7 s instead
  of 3 s; announcements obey the once-a-second multicast limit; an update during announcing starts a fresh round at
  once; queries, probes from other hosts included, are answered while announcing, so `on_query` and
  `on_tc_continuation` can fire before `on_ready`.
- Probing: a standalone server asks for unicast defenses (QU questions) in the first probe of a round only and for
  multicast defenses (QM) in the later probes, because a unicast defense reaches only one of the sockets that share
  the port on a host; servers in a NIC group probe with QM questions throughout. RFC 6762 §8.1 says the probes SHOULD
  be QU questions; this is a documented departure (see `docs/rfc/probing.md`). A probe carries the full proposed record
  set and is never split.
- Responses are split into packets of at most 1452 bytes that keep unique record sets whole; announcements and
  goodbyes go out as bounded bursts; a legacy reply that does not fit sets TC; a record that cannot fit is left out and
  reported through `on_error` (`"record too large to send"`).
- Each record is multicast at most once per second per interface (250 ms for the records a probe asks for); a QU
  query may be answered partly by unicast and partly by multicast, by the quarter-TTL rule applied per record; a
  record another responder repeats with too short a TTL is announced again.
- Enumeration and subtype answers are planned, delayed (20 to 120 ms), aggregated and suppressed like other shared
  records, carry additional records, and are answered on the legacy port. A lone A or AAAA answer adds the other
  family's records as additionals. NSEC records are sent only for names and families the server may deny, with the TTL
  of the listed types, and also in legacy replies.
- A server advertises every address of a missing family, sorted, from the interface it announces on (for an unbound
  server, the interface the kernel sends the group's traffic on), and reports a failed egress lookup through
  `on_error` (`"egress interface lookup"`).
- Truncated queries: a sequence is answered only for the questions it asked, as soon as its final packet arrives or
  at a deadline extended per continuation up to `tc_wait_cap`, with bounded packets, known answers and questions per
  source; `on_tc_continuation` fires only when `on_query` does.
- Inbound packets: packets with a nonzero OPCODE or RCODE, responses from a port other than the multicast port, queries
  from port 0, multicast from an interface other than the bound one, unicast responses from off-link sources and
  unicast responses that answer no QU question sent within `qu_response_window` are ignored. The receive TTL check
  applies to responses only. IPv6 sockets are IPv6-only, and unicast is sent with the multicast TTL (255 by default).
- Cache flush: a record with the cache-flush bit flushes older records of its name, type and class from every sender
  after one second, sparing records received within the last second, and is ignored on shared PTR records. A goodbye
  only shortens a cached record; a repeated record replaces the stored copy. Cache keys include the record class.
- The monitor sweeps expired records at least once a second; `ttl_refresh` and `discover` mode query a watched type
  before the PTR records of its instances expire, grouping the instances due within a second into one query per type and
  sending it, like a reconfirmation or discovery query, no sooner than a second after the previous PTR query of the
  type; they refresh an instance's SRV at most once a second, and refresh PTR and SRV records cached before their type
  was watched, from the time they arrived. `ttl_refresh` mode therefore sends PTR queries for types with known
  instances, and `discover` mode sends more of them when PTR TTLs are short. Instance queries ask for the SRV and TXT of
  the instance and the A and AAAA of its SRV target, with known answers.
- The monitor uses the policy's clock by default, publishes `services()` before it fires callbacks, keeps
  `ttl_remaining` from the last change of an instance's listed state, and lists group addresses sorted.
- Discovery, queries and type enumeration keep at most 1024 records (or types) from one sender and 4096 in total; a
  browse collects each record once; one sender holds at most 64 of the 256 live follow-up questions. Enumerated types
  that differ only in ASCII case are listed once, and subtype names are not listed as types.
- `parse::txt` ignores zero-length TXT strings (an empty TXT record yields no entries) and rejects a string that
  runs past its record, dropping that record. Service types must follow RFC 6763 §7.
- A NIC monitor enumerates once more after `start()` armed its change notifications, so `on_added` and `on_removed`
  may fire right after `start()` for changes since the previous enumeration, and a custom `enumerator` is called once
  more per start. A NIC restarts its peers only when the first address of a family or its up state changes, preferring
  an IPv4 address outside 169.254/16.
- NIC groups report found, updated and lost once per NIC across address families, unite addresses across families and
  NICs, send goodbyes when they stop or lose an interface, and apply a conflict rename to every interface.
- `inproc_executor::drain()` throws `std::system_error` (`mdns_error::timeout`) after `max_drain_steps` steps without
  settling, instead of looping forever; `inproc_harness::advance_to_live` advances `probe_count` probe intervals.
- The member functions `async_query`, `async_observe`, `async_discover`, `async_browse` and the server's
  `async_start` return `bool`, whether they accepted the call (0.3.7 returned `void`).
- `discovery_completion_handler` takes the records by value.
- Every library header compiles on its own; `[[nodiscard]]` is not used anywhere.

### Fixed

- Event loop: a post from another thread always wakes `default_context`; posted work survives a throwing task and
  `restart()`; distant timer deadlines no longer wrap the poll timeout; deadlines under a millisecond no longer
  busy-wait; a receive handler may poll the context re-entrantly; idle poll passes allocate nothing; queued work is
  destroyed before the timers and sockets of its executor; wakeup descriptors are close-on-exec; the executor thread
  check has one layout in debug and release builds, so translation units built with and without `NDEBUG` agree.
- Receive: every socket completes one receive per arm; destroying a peer with a pending asio receive is safe; a
  callback that stops the receive loop is never followed by a re-arm; consecutive transient receive failures back off
  from 10 ms to 500 ms; truncated datagrams are dropped; control messages are bounded; macOS reports the receive TTL
  and IPv6 metadata; link-local IPv6 senders keep their zone; unparsable send destinations are rejected.
- Lifetime: any monitor callback may destroy the monitor; `on_record` and send-error callbacks may destroy a discovery
  or querier; a completion handler may destroy its server; timer completions that arrive after a server or monitor
  was destroyed are ignored; asio cancellation after destruction is safe.
- Server protocol: answers are planned per question; known-answer suppression matches record data and reads target
  names only from inside their record data; legacy replies repeat the query ID and question and never set
  cache-flush; an empty TXT record is a single zero byte; simultaneous probes are tiebroken per probed name; a server
  no longer treats its own, identical or recently announced records as conflicts; a live conflict re-probes before
  `on_conflict` is asked; an identity change and `stop()` withdraw what was announced, except an instance name lost to
  another host; a response before the first probe of a round is no conflict; a timer completion that a conflict or an
  update overtook does nothing; wire TTLs are clamped to 2^31 - 1.
- A probe conflict between two responders on one host that share the port is detected, since the later probes ask for
  multicast defenses.
- Resolver: the monitor, `aggregate()` and browse resolve the same services for any record order within a packet; an
  expiring PTR or SRV of a monitored service is refreshed, also when it was cached before the service was tracked; a
  service named by two watched types survives the loss of one; an instance asked for by name outlives the PTR of its
  unwatched type; steady traffic no longer postpones the loss of an expired service.
- NIC groups: the per-NIC servers of a group recognize each other's records; teardown races between a server and its
  group are closed; a slot's family unions outlive the families being built; a member whose socket fails removes its
  interface; a callback may stop or restart the group, and `on_error`, `interface_filter` and `socket_options_factory`
  may call it, without a deadlock or a use after free; renames are forgotten once no interface holds them; IPv6-only
  Windows adapters get a usable index.
- Parsing: owner-name errors propagate; name and record reads stay inside the record and the buffer; malformed
  service types and subtypes are rejected; zero-padded IPv4 octets in address text are rejected on every platform,
  macOS included.
- Build and platforms: the asio adapter's detail headers are installed; the `mdnspp/asio.h` header guard no longer
  collides with `mdnspp/dns.h`; the headers compile under the Windows `min` and `max` macros and include `ws2tcpip.h`
  before `iphlpapi.h`, as `netioapi.h` requires; two MSVC rejections in the asio adapter and the encrypted socket are
  worked around; the fetched asio is found where git does not create symlinks, and either layout of a caller's
  `asio_SOURCE_DIR` is accepted; the NIC monitor compiles with the libc++ of Xcode 16; `mdnspp::testing` is installed
  whenever the package is.

### Removed

- The `MDNSPP_INSTALL_VENDORED_ASIO` option of development builds, and every install of asio headers: an install
  never places asio headers in the prefix (0.3.7 copied the fetched asio tree there).
  - Migration: supply asio from the system or a package manager, or point `asio_ROOT` at an asio tree.
- The `on_error(handler)` member functions of the observer, querier, service discovery and service server, and
  `observer_options::on_error` with its `error_handler` alias, which development builds of this release had.
  - Migration: set `on_error` in `service_options`, `query_options` or `monitor_options`; an observer has no error
    hook, and its fatal receive error arrives in the `async_observe` completion handler.
- `mdns_options::record_ttl`, which had no effect on the wire.
  - Migration: delete the assignment; record TTLs are the per-type fields of `service_options`.
- `parse_service_type`.
  - Migration: call `make_service_type(text, ec)` or the throwing `make_service_type(text)`.
- The separate-TTL test overloads of the mock and in-process sockets.
  - Migration: pass a `recv_metadata` with the TTL set.

### Known issues

- A live server that loses its instance name to another host sends no goodbye for it, whether it takes a new name or tears
  down (`on_conflict` unset or returning `std::nullopt`): the winner's PTR is identical, so a goodbye would withdraw the
  winner's service. Other hosts keep the old records cached for up to their TTLs (4500 s for the PTR and TXT by
  default). After a teardown that includes the addresses of a lost hostname. Its `on_done` fires with
  `std::error_code{}`, as after `stop()`, so the application cannot tell the two apart.
- Replay protection of the encrypted socket keeps `max_sessions_per_sender` sessions per sender (default 8) and evicts
  the least recently used one. A sender that opens more sessions, for example one encrypted querier per lookup, lets
  packets of an evicted session be replayed; an attacker with recordings of more sessions can replay them in rotation
  until the key is rotated (see the encryption threat model).
