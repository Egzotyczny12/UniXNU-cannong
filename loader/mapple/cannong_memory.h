/* SPDX-License-Identifier: MIT */
#pragma once

#include <stdint.h>
#include "cannong_context.h"

#define CANNONG_MEMORY_MAX_BANKS 32U
#define CANNONG_MEMORY_MAX_RESERVATIONS 128U

struct cannong_memory_range {
	uint64_t base;
	uint64_t size;
};

struct cannong_fdt_memory_inventory {
	struct cannong_memory_range banks[CANNONG_MEMORY_MAX_BANKS];
	struct cannong_memory_range reservations[CANNONG_MEMORY_MAX_RESERVATIONS];
	uint32_t bank_count;
	uint32_t reservation_count;
	uint32_t unresolved_reservations;
	uint8_t reserved_memory_present;
	uint8_t mblock_info_present;
	uint8_t lk_ownership_verified;
};

struct cannong_memory_layout {
	struct cannong_memory_range xnu_window;
	struct cannong_memory_range source_payload;
	struct cannong_memory_range source_fdt;
	struct cannong_memory_range kernel;
	struct cannong_memory_range adt;
	struct cannong_memory_range boot_args_page;
	uint64_t page_size;
};

/* Parses FDT memory and fixed/dynamic reservations; it never infers LK ownership. */
const char *cannong_fdt_memory_inventory(
	uintptr_t fdt, struct cannong_fdt_memory_inventory *inventory);

/* Checks placement geometry, RAM coverage, reservation collisions and ownership. */
const char *cannong_memory_validate_layout(
	const volatile struct cannong_entry_context *context,
	const struct cannong_fdt_memory_inventory *inventory,
	const struct cannong_memory_layout *layout,
	int require_lk_ownership);
