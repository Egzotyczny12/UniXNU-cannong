/* SPDX-License-Identifier: MIT */
#include "cannong_context.h"
#include "cannong_fdt.h"

const char *cannong_capture_entry_context(volatile struct cannong_entry_context *context,
					 uint64_t entry_x0, uint64_t current_el,
					 uint64_t sctlr_el1, uint64_t mpidr_el1)
{
	uint32_t fdt_total_size = 0;
	if (!context)
		return "missing entry-context storage";
	context->entry_x0_candidate = entry_x0;
	context->current_el = current_el;
	context->sctlr_el1 = sctlr_el1;
	context->mpidr_el1 = mpidr_el1;
	context->fdt_total_size = 0;
	context->status = CANNONG_CONTEXT_EMPTY;
	if (current_el != 4)
		return "shim context is not EL1";
	if (sctlr_el1 & 0x1005U)
		return "EL1 MMU or instruction/data cache enabled";
	if (!entry_x0 || (entry_x0 & 7U))
		return "shim x0 FDT candidate is null or unaligned";
	if (!cannong_fdt_validate((uintptr_t)entry_x0, &fdt_total_size))
		return "shim x0 does not point to a bounded valid FDT";
	context->fdt_total_size = fdt_total_size;
	context->status = CANNONG_CONTEXT_FDT_CANDIDATE_VALID;
	return 0;
}
