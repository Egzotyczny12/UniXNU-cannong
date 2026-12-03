/* SPDX-License-Identifier: MIT */
#include "cannong_boot_args.h"

static const char *check_inputs(const struct cannong_boot_args_values *values,
				uint32_t *command_bytes)
{
	if (!values || !values->virt_base || !values->phys_base || !values->mem_size ||
	    !values->device_tree_va || !values->device_tree_length || !values->command_line)
		return "boot_args input is incomplete";
	if (values->phys_base > UINT64_MAX - values->mem_size)
		return "boot_args physical memory range overflows";
	uint64_t memory_end = values->phys_base + values->mem_size;
	if (values->top_of_kernel_data <= values->phys_base ||
	    values->top_of_kernel_data > memory_end)
		return "boot_args topOfKernelData is outside supplied memory";
	uint32_t n = 0;
	while (n < CANNONG_BOOT_ARGS_COMMAND_LINE_BYTES && values->command_line[n])
		n++;
	if (n == CANNONG_BOOT_ARGS_COMMAND_LINE_BYTES)
		return "boot_args command line is unterminated";
	*command_bytes = n;
	return 0;
}

const char *cannong_boot_args_validate(
	const volatile struct cannong_entry_context *context,
	const volatile void *buffer, size_t buffer_bytes,
	const struct cannong_boot_args_values *values)
{
	uint32_t command_bytes = 0;
	const char *error = check_inputs(values, &command_bytes);
	if (error)
		return error;
	if (!context || cannong_validate_entry_context(context))
		return "boot_args has no valid CTX1 record";
	if (context->boot_args_abi.state != CANNONG_BOOT_ARGS_ABI_ONLY_NOT_PREPARED &&
	    context->boot_args_abi.state != CANNONG_BOOT_ARGS_BUFFER_BUILT_VALIDATED)
		return "CTX1 boot_args state is invalid";
	if (!buffer || ((uintptr_t)buffer & 7U) || buffer_bytes != CANNONG_BOOT_ARGS_BYTES)
		return "boot_args buffer size/alignment mismatch";

	const volatile struct cannong_boot_args *args = buffer;
	if (args->revision != context->boot_args_abi.revision ||
	    args->version != context->boot_args_abi.version ||
	    args->virt_base != values->virt_base ||
	    args->phys_base != values->phys_base ||
	    args->mem_size != values->mem_size ||
	    args->top_of_kernel_data != values->top_of_kernel_data ||
	    args->device_tree_p != values->device_tree_va ||
	    args->device_tree_length != values->device_tree_length ||
	    args->mem_size_actual != values->mem_size ||
	    args->video.base_addr || args->video.display || args->video.row_bytes ||
	    args->video.width || args->video.height || args->video.depth ||
	    args->machine_type || args->boot_flags)
		return "boot_args fields do not match the supplied ABI inputs";
	for (uint32_t i = 0; i < CANNONG_BOOT_ARGS_COMMAND_LINE_BYTES; i++) {
		char expected = i < command_bytes ? values->command_line[i] : 0;
		if (args->command_line[i] != expected)
			return "boot_args command line differs from input";
	}
	return 0;
}

const char *cannong_boot_args_build(
	volatile struct cannong_entry_context *context,
	volatile void *buffer, size_t buffer_bytes,
	const struct cannong_boot_args_values *values)
{
	uint32_t command_bytes = 0;
	const char *error = check_inputs(values, &command_bytes);
	if (error)
		return error;
	if (!context || cannong_validate_entry_context(context))
		return "boot_args build requires a valid CTX1 record";
	if (context->boot_args_abi.state != CANNONG_BOOT_ARGS_ABI_ONLY_NOT_PREPARED)
		return "boot_args buffer may only be built once per CTX1 record";
	if (!buffer || ((uintptr_t)buffer & 7U) || buffer_bytes != CANNONG_BOOT_ARGS_BYTES)
		return "boot_args buffer size/alignment mismatch";

	volatile struct cannong_boot_args *args = buffer;
	volatile uint8_t *bytes = (volatile uint8_t *)buffer;
	for (size_t i = 0; i < CANNONG_BOOT_ARGS_BYTES; i++)
		bytes[i] = 0;
	args->revision = context->boot_args_abi.revision;
	args->version = context->boot_args_abi.version;
	args->virt_base = values->virt_base;
	args->phys_base = values->phys_base;
	args->mem_size = values->mem_size;
	args->top_of_kernel_data = values->top_of_kernel_data;
	args->device_tree_p = values->device_tree_va;
	args->device_tree_length = values->device_tree_length;
	for (uint32_t i = 0; i < command_bytes; i++)
		args->command_line[i] = values->command_line[i];
	args->mem_size_actual = values->mem_size;

	error = cannong_boot_args_validate(context, buffer, buffer_bytes, values);
	if (error)
		return error;
	__asm__ volatile("" ::: "memory");
	context->boot_args_abi.state = CANNONG_BOOT_ARGS_BUFFER_BUILT_VALIDATED;
	return 0;
}
