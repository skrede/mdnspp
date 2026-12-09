# Size exceptions

The units sanctioned to exceed their size ceiling (see "File and function size" in `CONVENTIONS.md`).

| File | Unit | Ceiling | Justification |
|------|------|---------|---------------|
| `lib/mdnspp/include/mdnspp/detail/nic_group_server_callbacks.h` | `clone_service_options` | function, 25 lines | A pure field-forwarding list that mirrors every non-callback field of `service_options`, which must be copied field by field because its move-only callbacks make it non-copyable. It grows with each option, and splitting it would scatter one cohesive copy; the arity `static_assert` above it catches a missed field. |
