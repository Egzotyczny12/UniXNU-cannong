/* SPDX-License-Identifier: MIT */
#pragma once

#include <stdint.h>

enum cannong_context_status {
	CANNONG_CONTEXT_EMPTY = 0,
	CANNONG_CONTEXT_CAPTURED_REJECTED = 1,
	CANNONG_CONTEXT_FDT_CANDIDATE_VALID = 2,
};

enum cannong_x0_role {
	CANNONG_X0_UNCLASSIFIED = 0,
	CANNONG_X0_SHIM_FDT_CANDIDATE = 1,
	CANNONG_X0_XNU_BOOT_ARGS_PHYSICAL = 2,
};

enum cannong_boot_args_state {
	CANNONG_BOOT_ARGS_ABI_ONLY_NOT_PREPARED = 0,
	CANNONG_BOOT_ARGS_BUFFER_BUILT_VALIDATED = 1,
};

#define CANNONG_CONTEXT_MAGIC 0x43545831U /* "CTX1" */
#define CANNONG_CONTEXT_SCHEMA 1U

/* Describes the pinned loader ABI; it is not a populated XNU boot_args object. */
struct cannong_boot_args_abi {
	uint32_t revision;
	uint32_t version;
	uint32_t bytes;
	uint32_t device_tree_p_offset;
	uint32_t device_tree_length_offset;
	uint32_t command_line_offset;
	uint32_t boot_flags_offset;
	uint32_t xnu_entry_x0_role;
	uint32_t state;
};

/* Shim x0 is a candidate FDT. XNU's later x0 must be a physical boot_args PA. */
struct cannong_entry_context {
	uint32_t schema_magic;
	uint32_t schema_version;
	uint32_t record_bytes;
	uint32_t status;
	uint32_t shim_x0_role;
	uint64_t entry_x0_candidate;
	uint64_t current_el;
	uint64_t sctlr_el1;
	uint64_t mpidr_el1;
	uint32_t fdt_total_size;
	struct cannong_boot_args_abi boot_args_abi;
};

const char *cannong_capture_entry_context(volatile struct cannong_entry_context *context,
					 uint64_t entry_x0, uint64_t current_el,
					 uint64_t sctlr_el1, uint64_t mpidr_el1);
const char *cannong_validate_entry_context(
	const volatile struct cannong_entry_context *context);
