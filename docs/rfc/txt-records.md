# TXT Record Key-Value Pairs

RFC 6763 §6 defines the format and semantics of DNS-SD TXT records. A TXT record
associated with a service instance carries zero or more key-value pairs that describe
service attributes: version numbers, configuration flags, paths, and other metadata.
Each pair is length-prefixed on the wire; keys are case-insensitive ASCII strings and
values are arbitrary byte sequences.

**RFC Reference:** RFC 6763 §6

## Example

Add TXT records when constructing a service. Access them from a resolved service:

```cpp
#include <mdnspp/defaults.h>
#include <mdnspp/service_info.h>

#include <iostream>

int main()
{
    mdnspp::context ctx;

    // Announce a service with TXT key-value pairs
    mdnspp::service_info info{
        .service_name = "MyApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname     = "myhost.local.",
        .port         = 8080,
        .addresses    = {mdnspp::make_ip_address("192.168.1.42")},
        .txt_records  = {
            {"path",    "/api"},     // key=value pair
            {"version", "2"},        // key=value pair
            {"secure",  {}},         // key-only entry (no value)
        },
    };

    mdnspp::service_server srv{ctx, std::move(info)};
    srv.async_start();

    // Discover services and read their TXT records
    mdnspp::monitor_options mon_opts{
        .on_found = [](const mdnspp::resolved_service &svc)
        {
            std::cout << "found: " << svc.instance_name << std::endl;
            for(const auto &txt : svc.txt_entries)
            {
                std::cout << "  " << txt.key;
                if(txt.value)
                    std::cout << "=" << *txt.value;
                std::cout << std::endl;
            }
        },
    };

    mdnspp::service_monitor mon{ctx, std::move(mon_opts)};
    mon.watch("_http._tcp.local.");
    mon.async_start();

    ctx.run();
}
```

TXT records are stored as `std::vector<service_txt>` in both `service_info::txt_records`
(for announcing) and `resolved_service::txt_entries` (for discovered services).

## Compliance Status

| Status | Aspect | Notes |
|--------|--------|-------|
| Implemented | TXT key-value pair encoding | Length-prefixed `key=value` entries on wire |
| Implemented | Key-only entries | Entries without a `=` character; `service_txt::value` is `std::nullopt` |
| Implemented | TXT record parsing | `record_txt::entries` populated from wire format |
| Implemented | TXT record in service_info | `service_info::txt_records` passed to service_server |
| Implemented | TXT correlation in resolved_service | `resolved_service::txt_entries` populated by aggregate() |
| Implemented | Keys compare case-insensitively (RFC 6763 §6.4) | ASCII case folding inside one record; the stored key keeps the case of its first occurrence |
| Implemented | First occurrence of a key wins (RFC 6763 §6.4) | Later occurrences of the same key in one record are ignored |
| Implemented | One TXT record per instance (RFC 6763 §6.8) | When several are cached, one is used whole, picked by content order (a library choice: §6.8 has a client select the variant that meets its needs); their keys are never merged |
| Implemented | A new TXT record replaces the old one | Through the cache flush (RFC 6762 §10.2); a key the old record had disappears |
| Implemented | Empty TXT as single zero byte (RFC 6763 §6.1) | A service with no TXT entries is announced with rdata consisting of one zero byte, never `RDLENGTH=0`; the TXT record is always present in PTR/ANY responses |
| Implemented | Strings without a key (RFC 6763 §6.4) | Strings starting with `=` and zero-length strings are ignored on parse |
| Implemented | Overrunning string | A string whose length byte runs past the end of the record data makes that record a parse error; the other records of the packet are still delivered |

## In-Depth

### Wire format

Each TXT record is a DNS `RDATA` field containing one or more length-prefixed strings.
Each string has the form:
```
<length byte> <key> ["=" <value bytes>]
```

- The length byte counts the total bytes in the string (key + optional "=" + value).
- The maximum length per string is 255 bytes.
- A record with no entries is encoded as a single zero byte (RFC 6763 §6.1); `RDLENGTH=0` is never emitted.
- On parse, strings beginning with `=` (separator with no key) and zero-length strings are ignored.
- A string whose length byte runs past the end of the record data is a parse error: the whole record is
  dropped (`parse::txt` returns `mdns_error::parse_error`), and the other records of the packet are unaffected.
- Keys are case-insensitive per RFC 6763 §6.4.
- The record data of all entries together is at most 65535 bytes (`RDLENGTH` is 16 bits). A server probes its
  whole TXT record in one packet, so it rejects a service whose probe, TXT data included, exceeds
  `service_options::max_probe_payload` bytes of DNS payload (8952 by default) with `mdns_error::probe_too_large`.

RFC 6763 §6.4: "The key MUST be at least one character." and "DNS-SD TXT record strings beginning with an '='
character (i.e., the key is missing) MUST be silently ignored." A zero-length string has a zero-character key and is
ignored on the same basis; a record made of a single zero-length string is the canonical empty TXT record (§6.1).

### Key-only entries

A key without `=` and a key with `=` and nothing after it are different results, and mdnspp keeps them apart.
RFC 6763 §6.4: "If there is no '=' in a DNS-SD TXT record string, then it is a boolean attribute, simply identified
as being present, with no value." The RFC lists "Attribute present, with no value (e.g., "passreq" -- password
required for this service)" and "Attribute present, with empty value (e.g., "PlugIns=" -- the server supports
plugins, but none are presently installed)" as separate categories.

| Wire string | `service_txt::key` | `service_txt::value` |
|-------------|--------------------|----------------------|
| `passreq` | `"passreq"` | `std::nullopt` |
| `PlugIns=` | `"PlugIns"` | `""` (engaged, empty) |
| `PlugIns=JPEG` | `"PlugIns"` | `"JPEG"` |

Both forms survive encoding and parsing unchanged.

### service_txt struct

```cpp
struct service_txt {
    std::string key;
    std::optional<std::string> value;
};
```

Used in both `service_info::txt_records` (outgoing) and `resolved_service::txt_entries`
(incoming, after parsing and normalization).

### Keys inside one record

RFC 6763 §6.4 states, as a normative sentence without an RFC 2119 keyword: "Case is ignored when interpreting a
key, so "papersize=A4", "PAPERSIZE=A4", and "Papersize=A4" are all identical." It also requires: "If a client
receives a TXT record containing the same key more than once, then the client MUST silently ignore all but the first
occurrence of that attribute."

mdnspp compares keys with ASCII case folding only (bytes at and above 0x80 never fold, as for names in RFC 6762
§16). The first occurrence wins and is stored as received, in its original case: `Version=1`, `version=2` and
`VERSION=3` in one record give the single entry `Version=1`. Entries keep their wire order.

### One TXT record per instance

RFC 6763 §6.8: "Generally speaking, every DNS-SD service instance has exactly one TXT record." Further records of
the same name are variants, not fragments to merge. When several TXT records are cached for one instance, the one
that comes first in content order (entries compared by key, then value, a missing value before any value) is used
whole, so the result does not depend on the order in which the records arrived and keys of the other variants never
appear. Section 6.8 has a client select the most preferred variant that meets its needs; picking by content order is a
library choice.

A responder that changes its TXT record announces the new one with the cache-flush bit, which replaces the old one
in the cache (RFC 6762 §10.2); a key the old record had is gone from the new result. Known limitation: the flush
spares records received less than a second earlier, and a responder that changes its TXT record without the
cache-flush bit sends a variant instead of a replacement. In both cases the content order decides, so the old record
can stay in use until it expires or until the flush takes effect.

Records are not authenticated: any host on the link can add a TXT variant for an instance name it does not own, and
the owner's announcement with the cache-flush bit is what supersedes it. The `mdnspp-encrypt` policy (`encrypted_policy<P>` with a pre-shared key, in encrypted or auth-only mode, with a replay window), used with `encrypt_options::accept_cleartext = false`, drops records from hosts that do not hold the key; it does not protect against a host that holds the key, nor while `accept_cleartext` is enabled (see the [threat model](../encrypt/threat-model.md)).

## See Also

- [service_info](../api/service_options.md) — service declaration including TXT records
- [resolved_service](../api/resolved_service.md) — discovered service with `txt_entries`
- [dns-sd](dns-sd.md) — DNS-SD subtype queries and enumeration
- [RFC Compliance](README.md)
