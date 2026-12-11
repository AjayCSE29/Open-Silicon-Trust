# Expected OST BIO event mappings

Source of truth:

- `demo/bio/include/ost_events.h`
- `demo/bio/ost_event_fifo0/main.c`

Pads:

- PC0 / BIO16: event pulse output.
- PC2 / BIO18: event-burst gate output.

| Code | Event | PC0 pulses | PC2 gate |
|---:|---|---:|---|
| 1 | `REQUEST_RECEIVED` | 1 | 1 burst |
| 2 | `VALIDATION_REJECTED` | 2 | 1 burst |
| 3 | `CHALLENGE_ISSUED` | 3 | 1 burst |
| 4 | `REPLAY_REJECTED` | 4 | 1 burst |
| 5 | `SIGNING_BLOCKED` | 5 | 1 burst |
| other | invalid / unsupported | 0 | stays low |

The BIO program uses a 10 MHz quantum with 500-quanta high/low phases, a fixed
gate lead/tail, and a fixed burst gap. An invalid code produces no pulse and no
gate, remains bounded, and returns to idle.

## Scenario mapping

| Scenario | Event codes | Evidence kind |
|---|---|---|
| valid structured request | 1 | runtime host API |
| malformed CBOR | 2 | runtime host API |
| non-canonical transaction | 2 | runtime host API |
| policy rejection | 2 | runtime host API |
| challenge/replay rejection | 3, 4 | runtime host API + real replay source |
| signing blocked | 5 | source inspection only |
| invalid event code | 9 | harness validation |
| FIFO0 sequence | 1, 2, 3, 4, 5, 9 | harness validation |

The demonstration runner also verifies final PC0 and PC2 idle states and the
full sequence order.
