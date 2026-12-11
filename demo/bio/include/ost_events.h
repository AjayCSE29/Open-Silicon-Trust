/* SPDX-License-Identifier: Apache-2.0 */
#ifndef OST_EVENTS_H
#define OST_EVENTS_H

#include <stdint.h>
#include "bio.h"

/*
 * Open Silicon Trust standalone BIO security-event indicator.
 *
 * PC0 / BIO16: event pulse output
 * PC2 / BIO18: event-burst gate output
 *
 * This component is informational only. It does not access keys, approve
 * transactions, or communicate with Keystore.
 */

#define OST_BIO16_PC0   (1u << 16)
#define OST_BIO18_PC2   (1u << 18)
#define OST_OUTPUT_MASK (OST_BIO16_PC0 | OST_BIO18_PC2)

/* 10 MHz quantum: 500 waits = 50 us. */
#define OST_PULSE_HIGH   500u
#define OST_PULSE_LOW    500u
#define OST_GATE_LEAD      2u
#define OST_GATE_TAIL      2u
#define OST_BURST_GAP   1000u

#define OST_EVENT_REQUEST_RECEIVED      1u
#define OST_EVENT_VALIDATION_REJECTED   2u
#define OST_EVENT_CHALLENGE_ISSUED      3u
#define OST_EVENT_REPLAY_REJECTED       4u
#define OST_EVENT_SIGNING_BLOCKED       5u

static inline void ost_wait_quanta(uint32_t count) {
    while (count != 0u) {
        wait_quantum();
        count--;
    }
}

static inline void ost_outputs_idle(void) {
    /* x23 clear-on-zero: zero clears every masked pin. */
    clear_gpio_pins_n(0u);
}

static inline void ost_setup(void) {
    set_gpio_mask(OST_OUTPUT_MASK);
    set_output_pins(OST_OUTPUT_MASK);
    ost_outputs_idle();
}

static inline void ost_pulse_event(uint32_t code) {
    uint32_t pulse;

    if (code < OST_EVENT_REQUEST_RECEIVED || code > OST_EVENT_SIGNING_BLOCKED) {
        /* Invalid or unsupported code: remain quiet and bounded. */
        ost_outputs_idle();
        return;
    }

    set_gpio_pins(OST_BIO18_PC2);
    ost_wait_quanta(OST_GATE_LEAD);

    for (pulse = 0u; pulse < code; pulse++) {
        set_gpio_pins(OST_BIO16_PC0);
        ost_wait_quanta(OST_PULSE_HIGH);
        /* Clear only the pulse pin; keep the gate asserted. */
        clear_gpio_pins_n(~OST_BIO16_PC0);
        ost_wait_quanta(OST_PULSE_LOW);
    }

    /* Clear only the gate pin; pulse is already low. */
    clear_gpio_pins_n(~OST_BIO18_PC2);
    ost_wait_quanta(OST_GATE_TAIL);
    ost_wait_quanta(OST_BURST_GAP);
}

#endif /* OST_EVENTS_H */
