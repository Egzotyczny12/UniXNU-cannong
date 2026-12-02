/* SPDX-License-Identifier: MIT */
#include "cannong_context.h"
#include "cannong_fdt.h"

const char *cannong_capture_entry_context(volatile struct cannong_entry_context *context,
					 uint64_t entry_x0, uint64_t current_el,
					 uint64_t sctlr_el1, uint64_t mpidr_el1)
{
	uint32_t fdt_total_size = 0;
	const char *error = 0;
	if (!context)
		return "missing entry-context storage";
	context->schema_magic = 0;
	context->schema_version = CANNONG_CONTEXT_SCHEMA;
	context->record_bytes = sizeof(*context);
	context->status = CANNONG_CONTEXT_CAPTURED_REJECTED;
	context->shim_x0_role = CANNONG_X0_SHIM_FDT_CANDIDATE;
	context->entry_x0_candidate = entry_x0;
	context->current_el = current_el;
	context->sctlr_el1 = sctlr_el1;
	context->mpidr_el1 = mpidr_el1;
	context->fdt_total_size = 0;
	context->boot_args_abi.revision = 2;
	context->boot_args_abi.version = 2;
	context->boot_args_abi.bytes = 736;
	context->boot_args_abi.device_tree_p_offset = 96;
	context->boot_args_abi.device_tree_length_offset = 104;
	context->boot_args_abi.command_line_offset = 108;
	context->boot_args_abi.boot_flags_offset = 720;
	context->boot_args_abi.xnu_entry_x0_role = CANNONG_X0_XNU_BOOT_ARGS_PHYSICAL;
	context->boot_args_abi.state = CANNONG_BOOT_ARGS_ABI_ONLY_NOT_PREPARED;
	if (current_el != 4)
		error = "shim context is not EL1";
	else if (sctlr_el1 & 0x1005U)
		error = "EL1 MMU or instruction/data cache enabled";
	else if (!entry_x0 || (entry_x0 & 7U))
		error = "shim x0 FDT candidate is null or unaligned";
	else if (!cannong_fdt_validate((uintptr_t)entry_x0, &fdt_total_size))
		error = "shim x0 does not point to a bounded valid FDT";
	if (error == 0) {
		context->fdt_total_size = fdt_total_size;
		context->status = CANNONG_CONTEXT_FDT_CANDIDATE_VALID;
	}
	__asm__ volatile("" ::: "memory");
	context->schema_magic = CANNONG_CONTEXT_MAGIC;
	return error;
}
