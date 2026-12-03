/* SPDX-License-Identifier: MIT */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "cannong_context.h"

#define CANNONG_BOOT_ARGS_BYTES 736U
#define CANNONG_BOOT_ARGS_COMMAND_LINE_BYTES 608U

struct cannong_boot_video {
	uint64_t base_addr, display, row_bytes, width, height, depth;
};

struct cannong_boot_args {
	uint16_t revision, version;
	uint64_t virt_base, phys_base, mem_size, top_of_kernel_data;
	struct cannong_boot_video video;
	uint32_t machine_type;
	uint64_t device_tree_p;
	uint32_t device_tree_length;
	char command_line[CANNONG_BOOT_ARGS_COMMAND_LINE_BYTES];
	uint64_t boot_flags, mem_size_actual;
};

struct cannong_boot_args_values {
	uint64_t virt_base, phys_base, mem_size, top_of_kernel_data;
	uint64_t device_tree_va; /* deviceTreeP is consumed as a VA by the XNU ABI. */
	uint32_t device_tree_length;
	const char *command_line;
};

_Static_assert(sizeof(struct cannong_boot_args) == CANNONG_BOOT_ARGS_BYTES,
	       "cannong boot_args size");
_Static_assert(offsetof(struct cannong_boot_args, device_tree_p) == 96,
	       "cannong deviceTreeP offset");
_Static_assert(offsetof(struct cannong_boot_args, device_tree_length) == 104,
	       "cannong deviceTreeLength offset");
_Static_assert(offsetof(struct cannong_boot_args, command_line) == 108,
	       "cannong CommandLine offset");
_Static_assert(offsetof(struct cannong_boot_args, boot_flags) == 720,
	       "cannong bootFlags offset");

const char *cannong_boot_args_build(
	volatile struct cannong_entry_context *context,
	volatile void *buffer, size_t buffer_bytes,
	const struct cannong_boot_args_values *values);

const char *cannong_boot_args_validate(
	const volatile struct cannong_entry_context *context,
	const volatile void *buffer, size_t buffer_bytes,
	const struct cannong_boot_args_values *values);
