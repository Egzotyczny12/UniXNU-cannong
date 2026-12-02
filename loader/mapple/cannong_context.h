/* SPDX-License-Identifier: MIT */
#pragma once

#include <stdint.h>

enum cannong_context_status {
	CANNONG_CONTEXT_EMPTY = 0,
	CANNONG_CONTEXT_FDT_CANDIDATE_VALID = 1,
};

/* x0 is only the shim's candidate FDT pointer. XNU's later x0 is boot_args PA. */
struct cannong_entry_context {
	uint64_t entry_x0_candidate;
	uint64_t current_el;
	uint64_t sctlr_el1;
	uint64_t mpidr_el1;
	uint32_t fdt_total_size;
	uint32_t status;
};

const char *cannong_capture_entry_context(volatile struct cannong_entry_context *context,
					 uint64_t entry_x0, uint64_t current_el,
					 uint64_t sctlr_el1, uint64_t mpidr_el1);
