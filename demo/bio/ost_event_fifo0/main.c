/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>

#include "bio.h"
#include "ost_events.h"

/*
 * FIFO0-driven standalone diagnostic indicator for the in-Xous
 * dabao-console BIO loader path.
 *
 * The console owns FIFO0 and exposes `bio tx <value>` as a FIFO0 write. This
 * variant lets a future approved physical test inject each event code from the
 * existing console without adding a new Xous service.
 *
 * This is still informational only: no keys, no signing, no approval.
 */
void main(void) {
    uint32_t code;

    ost_setup();

    for (;;) {
        code = pop_fifo0();
        ost_pulse_event(code);
    }
}
