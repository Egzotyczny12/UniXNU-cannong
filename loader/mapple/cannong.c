/* SPDX-License-Identifier: MIT
 * Kernel-only integration harness. No MMIO, storage, framebuffer or phone writes.
 * Start.S refuses entries outside EL1 with MMU/cache disabled. LK's actual
 * contract, memory placement, ADT and watchdog handling remain unqualified.
 */
#include <stdint.h>
#include "console.h"
#include "loader.h"
#include "cannong_context.h"
#include "cannong_memory.h"
#include "cannong_fdt_platform.h"

volatile uint32_t *con_fb;
volatile uint32_t cannong_handoff_ready; /* BSS = 0; never enabled by this stage. */
volatile char cannong_diagnostic[1024];
volatile struct cannong_entry_context cannong_entry;
static struct cannong_fdt_memory_inventory cannong_startup_inventory;
static struct cannong_fdt_platform_inventory cannong_startup_platform;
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
void shim_main(uint64_t entry_x0, uint64_t current_el, uint64_t sctlr_el1,
               uint64_t mpidr_el1)
{
    con_str("cannong", "MT6853 / native XNU 8796.141.3 integration only");
    const char *context_error = cannong_capture_entry_context(
        &cannong_entry, entry_x0, current_el, sctlr_el1, mpidr_el1);
    if (!context_error)
        context_error = cannong_validate_entry_context(&cannong_entry);
    con_hex("context_magic", cannong_entry.schema_magic);
    con_hex("context_schema", cannong_entry.schema_version);
    con_hex("context_bytes", cannong_entry.record_bytes);
    con_hex("context_status", cannong_entry.status);
    con_hex("shim_x0_role", cannong_entry.shim_x0_role);
    con_hex("entry_x0_candidate", cannong_entry.entry_x0_candidate);
    con_hex("CurrentEL", cannong_entry.current_el);
    con_hex("SCTLR_EL1", cannong_entry.sctlr_el1);
    con_hex("MPIDR_EL1", cannong_entry.mpidr_el1);
    con_hex("boot_args_abi_bytes", cannong_entry.boot_args_abi.bytes);
    con_hex("boot_args_x0_role", cannong_entry.boot_args_abi.xnu_entry_x0_role);
    con_hex("boot_args_state", cannong_entry.boot_args_abi.state);
    if (context_error)
        con_str("entry_context", context_error);
    else {
        con_hex("candidate_FDT_bytes", cannong_entry.fdt_total_size);
        con_str("entry_context", "candidate FDT validated; LK contract remains unqualified");
    }
    if (!context_error) {
        struct cannong_startup_memory_review memory_review;
        const char *memory_error = cannong_memory_review_startup(
            &cannong_entry, &cannong_startup_inventory, &memory_review);
        if (memory_error)
            con_str("memory_review", memory_error);
        else {
            con_str("memory_review", "FDT inventory captured; layout and handoff unqualified");
            con_hex("memory_review_status", memory_review.status);
            con_hex("FDT_RAM_bank_count", memory_review.ram_bank_count);
            con_hex("FDT_fixed_reservation_count", memory_review.reservation_count);
            con_hex("FDT_dynamic_unresolved_count", memory_review.unresolved_reservation_count);
            con_hex("FDT_mblock_info_present", memory_review.mblock_info_present);
            con_hex("LK_memory_ownership_verified", memory_review.lk_ownership_verified);
            con_hex("boot_args_ABI_bytes", memory_review.boot_args_bytes);
            con_hex("memory_layout_valid", memory_review.memory_layout_valid);
            con_hex("jump_authorized", memory_review.jump_authorized);
        }
        const char *platform_error = cannong_fdt_platform_parse(
            cannong_entry.entry_x0_candidate, &cannong_startup_platform);
        if (!platform_error)
            platform_error = cannong_fdt_platform_validate_context(
                &cannong_entry, &cannong_startup_platform);
        con_str("platform_source", "candidate FDT declarations only; no MMIO or counter access");
        if (platform_error)
            con_str("gic_timer_review", platform_error);
        else {
            con_hex("FDT_GIC_node_count", cannong_startup_platform.gic_count);
            con_hex("FDT_GIC_reg_count", cannong_startup_platform.gic_reg_count);
            for (uint32_t i = 0; i < cannong_startup_platform.gic_reg_count; i++) {
                con_hex("FDT_GIC_reg_base", cannong_startup_platform.gic_reg[i].base);
                con_hex("FDT_GIC_reg_size", cannong_startup_platform.gic_reg[i].size);
            }
            con_hex("FDT_GIC_interrupt_cells", cannong_startup_platform.gic_interrupt_cells);
            con_hex("FDT_GIC_redistributor_regions",
                    cannong_startup_platform.gic_redistributor_regions);
            con_hex("FDT_GIC_stride_present",
                    cannong_startup_platform.gic_redistributor_stride_present);
            con_hex("FDT_timer_node_count", cannong_startup_platform.timer_count);
            con_hex("FDT_timer_clock_frequency_hz",
                    cannong_startup_platform.timer_clock_frequency_hz);
            con_hex("FDT_timer_interrupt_cell_count",
                    cannong_startup_platform.timer_interrupt_cell_count);
            con_hex("FDT_timer_parent_matches_GIC",
                    cannong_startup_platform.timer_interrupt_parent_matches_gic);
            con_str("GIC_ADT_scope", "only ArmCpu ranges are mapped by offline candidate validation");
            con_str("timer_ADT_scope", "FDT frequency is not qualified as XNU timebase");
        }
    }
    const char *why = "handoff disabled: qualify LK, ADT, RAM and watchdog first";
    /* Keep the actual upstream loader linked and visible in the ELF. There
     * is no code path in this build that sets this volatile gate to one. */
    if (cannong_entry.status == CANNONG_CONTEXT_FDT_CANDIDATE_VALID &&
        cannong_handoff_ready == 1)
        why = loader_boot(entry_x0);
    con_str("STOP", why);
    halt();
}
