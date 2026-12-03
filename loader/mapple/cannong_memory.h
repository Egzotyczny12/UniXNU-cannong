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

enum cannong_startup_memory_status {
	CANNONG_STARTUP_MEMORY_CTX1_INVALID = 1,
	CANNONG_STARTUP_MEMORY_FDT_INVALID = 2,
	CANNONG_STARTUP_MEMORY_DYNAMIC_UNRESOLVED = 3,
	CANNONG_STARTUP_MEMORY_LK_OWNERSHIP_UNQUALIFIED = 4,
	CANNONG_STARTUP_MEMORY_LAYOUT_UNVALIDATED = 5,
};

/* Small BSS/stack-safe summary for shim diagnostics; never authorizes handoff. */
struct cannong_startup_memory_review {
	uint32_t status;
	uint32_t ctx1_valid;
	uint32_t fdt_inventory_valid;
	uint32_t fdt_bytes;
	uint32_t ram_bank_count;
	uint32_t reservation_count;
	uint32_t unresolved_reservation_count;
	uint32_t mblock_info_present;
	uint32_t lk_ownership_verified;
	uint32_t boot_args_bytes;
	uint32_t boot_args_state;
	uint32_t memory_layout_valid;
	uint32_t jump_authorized;
};

/* Parses FDT memory and fixed/dynamic reservations; it never infers LK ownership. */
const char *cannong_fdt_memory_inventory(
	uintptr_t fdt, struct cannong_fdt_memory_inventory *inventory);

/* Captures FDT/CTX1 facts for shim diagnostics; layout and jump stay unqualified. */
const char *cannong_memory_review_startup(
	const volatile struct cannong_entry_context *context,
	struct cannong_fdt_memory_inventory *inventory,
	struct cannong_startup_memory_review *review);

/* Checks placement geometry, RAM coverage, reservation collisions and ownership. */
const char *cannong_memory_validate_layout(
	const volatile struct cannong_entry_context *context,
	const struct cannong_fdt_memory_inventory *inventory,
	const struct cannong_memory_layout *layout,
	int require_lk_ownership);
