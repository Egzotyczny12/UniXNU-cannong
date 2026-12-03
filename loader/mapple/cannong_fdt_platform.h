/* SPDX-License-Identifier: MIT */
#pragma once

#include <stdint.h>
#include "cannong_context.h"

#define CANNONG_FDT_PLATFORM_MAX_GIC_REGIONS 8U
#define CANNONG_FDT_PLATFORM_MAX_TIMER_CELLS 16U

struct cannong_fdt_platform_range {
	uint64_t base;
	uint64_t size;
};

/* Raw declarations from one FDT; these are not runtime MMIO/timebase proof. */
struct cannong_fdt_platform_inventory {
	uint32_t gic_count;
	uint32_t gic_phandle;
	uint32_t gic_phandle_present;
	uint32_t gic_interrupt_cells;
	uint32_t gic_interrupt_controller_present;
	uint32_t gic_reg_count;
	struct cannong_fdt_platform_range gic_reg[CANNONG_FDT_PLATFORM_MAX_GIC_REGIONS];
	uint32_t gic_redistributor_regions;
	uint32_t gic_redistributor_regions_present;
	uint32_t gic_redistributor_stride;
	uint32_t gic_redistributor_stride_present;
	uint32_t timer_count;
	uint32_t timer_interrupt_parent;
	uint32_t timer_interrupt_parent_present;
	uint32_t timer_clock_frequency_hz;
	uint32_t timer_clock_frequency_present;
	uint32_t timer_interrupt_cells[CANNONG_FDT_PLATFORM_MAX_TIMER_CELLS];
	uint32_t timer_interrupt_cell_count;
	uint32_t timer_interrupt_parent_matches_gic;
};

const char *cannong_fdt_platform_parse(
	uintptr_t fdt, struct cannong_fdt_platform_inventory *platform);

/* Confirms this parsed platform record still belongs to CTX1's candidate FDT. */
const char *cannong_fdt_platform_validate_context(
	const volatile struct cannong_entry_context *context,
	const struct cannong_fdt_platform_inventory *platform);
