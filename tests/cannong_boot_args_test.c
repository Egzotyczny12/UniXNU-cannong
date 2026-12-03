#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "../loader/mapple/cannong_boot_args.h"
#include "../loader/mapple/cannong_fdt.h"

static _Alignas(8) uint8_t fdt[80];
static _Alignas(8) uint8_t boot_args_bytes[CANNONG_BOOT_ARGS_BYTES];

static void put_be32(unsigned offset, uint32_t value)
{
	fdt[offset] = (uint8_t)(value >> 24);
	fdt[offset + 1] = (uint8_t)(value >> 16);
	fdt[offset + 2] = (uint8_t)(value >> 8);
	fdt[offset + 3] = (uint8_t)value;
}

static void make_fdt(void)
{
	memset(fdt, 0, sizeof(fdt));
	put_be32(0, 0xd00dfeed);
	put_be32(4, 73);
	put_be32(8, 56);
	put_be32(12, 72);
	put_be32(16, 40);
	put_be32(20, 17);
	put_be32(24, 16);
	put_be32(32, 1);
	put_be32(36, 16);
	put_be32(56, 1); /* Root BEGIN_NODE. */
	put_be32(64, 2); /* Root END_NODE. */
	put_be32(68, 9); /* FDT_END. */
}

int main(void)
{
	struct cannong_entry_context context = {0};
	struct cannong_boot_args_values values = {
		.virt_base = 0xfffffff000000000ULL,
		.phys_base = 0x10000000,
		.mem_size = 0x01000000,
		.top_of_kernel_data = 0x10002000,
		.device_tree_va = 0xfffffff000003000ULL,
		.device_tree_length = 73,
		.command_line = "-v keepsyms=1",
	};
	volatile struct cannong_boot_args *args =
		(volatile struct cannong_boot_args *)boot_args_bytes;

	make_fdt();
	assert(cannong_capture_entry_context(&context, (uintptr_t)fdt, 4, 0, 0) == 0);
	memset(boot_args_bytes, 0xa5, sizeof(boot_args_bytes));
	assert(cannong_boot_args_build(&context, boot_args_bytes,
				       sizeof(boot_args_bytes), &values) == 0);
	assert(context.boot_args_abi.state == CANNONG_BOOT_ARGS_BUFFER_BUILT_VALIDATED);
	assert(cannong_boot_args_validate(&context, boot_args_bytes,
					  sizeof(boot_args_bytes), &values) == 0);
	assert(args->revision == 2 && args->version == 2);
	assert(args->virt_base == values.virt_base && args->phys_base == values.phys_base);
	assert(args->mem_size == values.mem_size);
	assert(args->top_of_kernel_data == values.top_of_kernel_data);
	assert(args->device_tree_p == values.device_tree_va);
	assert(args->device_tree_length == values.device_tree_length);
	assert(args->mem_size_actual == values.mem_size);
	assert(strcmp((const char *)args->command_line, values.command_line) == 0);
	assert(args->boot_flags == 0 && args->machine_type == 0);
	assert(args->video.base_addr == 0 && args->video.depth == 0);

	args->device_tree_length++;
	assert(cannong_boot_args_validate(&context, boot_args_bytes,
					  sizeof(boot_args_bytes), &values) != 0);
	args->device_tree_length--;
	args->boot_flags = 1;
	assert(cannong_boot_args_validate(&context, boot_args_bytes,
					  sizeof(boot_args_bytes), &values) != 0);
	args->boot_flags = 0;
	assert(cannong_boot_args_validate(&context, boot_args_bytes,
					  sizeof(boot_args_bytes) - 1, &values) != 0);
	assert(cannong_boot_args_validate(&context, boot_args_bytes + 1,
					  sizeof(boot_args_bytes), &values) != 0);
	assert(cannong_boot_args_build(&context, boot_args_bytes,
				       sizeof(boot_args_bytes), &values) != 0);

	values.phys_base = UINT64_MAX - 0xff;
	assert(cannong_boot_args_validate(&context, boot_args_bytes,
					  sizeof(boot_args_bytes), &values) != 0);
	values.phys_base = 0x10000000;
	values.top_of_kernel_data = 0x20000000;
	assert(cannong_boot_args_validate(&context, boot_args_bytes,
					  sizeof(boot_args_bytes), &values) != 0);
	return 0;
}
