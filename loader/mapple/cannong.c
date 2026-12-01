/* SPDX-License-Identifier: MIT
 * Kernel-only integration harness. No MMIO, storage, framebuffer or phone writes.
 * Start.S refuses entries outside EL1 with MMU/cache disabled. LK's actual
 * contract, memory placement, ADT and watchdog handling remain unqualified.
 */
#include <stdint.h>
#include "console.h"
#include "loader.h"

volatile uint32_t *con_fb;
volatile uint32_t cannong_handoff_ready; /* BSS = 0; never enabled by this stage. */
volatile char cannong_diagnostic[1024];
static unsigned diagnostic_at;

static void append(const char *s)
{
    if (!s) return;
    while (*s && diagnostic_at + 1 < sizeof(cannong_diagnostic))
        cannong_diagnostic[diagnostic_at++] = *s++;
    cannong_diagnostic[diagnostic_at] = 0;
}
void con_clear(uint32_t bg) { (void)bg; }
void con_skip(void) { append("\n"); }
void con_str(const char *label, const char *s)
{ append(label); append(": "); append(s); append("\n"); }
void con_hex(const char *label, uint64_t value)
{
    char text[17];
    for (unsigned i = 0; i < 16; ++i) {
        unsigned n = (value >> (4 * (15 - i))) & 15;
        text[i] = n < 10 ? '0' + n : 'a' + n - 10;
    }
    text[16] = 0;
    con_str(label, text);
}
void con_hex2(const char *label, const char *a, uint32_t va, const char *b, uint32_t vb)
{ append(label); con_hex(a, va); con_hex(b, vb); }
static void __attribute__((noreturn)) halt(void)
{ for (;;) __asm__ volatile("wfe"); }
void exc_handler(uint64_t slot, uint64_t *regs)
{ con_hex("exception", slot); con_hex("x30", regs[29]); halt(); }
void secondary_main(uint64_t idx) { (void)idx; halt(); }
void shim_main(uint64_t dtb)
{
    con_str("cannong", "MT6853 / native XNU 8796.141.3 integration only");
    const char *why = "handoff disabled: qualify LK, ADT, RAM and watchdog first";
    /* Keep the actual upstream loader linked and visible in the ELF. There
     * is no code path in this build that sets this volatile gate to one. */
    if (cannong_handoff_ready == 1) why = loader_boot(dtb);
    con_str("STOP", why);
    halt();
}
