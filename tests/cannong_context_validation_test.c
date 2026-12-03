#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "../loader/mapple/cannong_context.h"
#include "../loader/mapple/cannong_fdt.h"

static _Alignas(8) uint8_t fdt[256];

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
	put_be32(4, 113);
	put_be32(8, 56);
	put_be32(12, 104);
	put_be32(16, 40);
	put_be32(20, 17);
	put_be32(24, 16);
	put_be32(32, 9);
	put_be32(36, 48);
	put_be32(56, 1);       /* FDT_BEGIN_NODE, root name is empty */
	put_be32(64, 1);       /* FDT_BEGIN_NODE, "chosen" */
	memcpy(fdt + 68, "chosen", 7);
	put_be32(76, 3);       /* FDT_PROP */
	put_be32(80, 4);
	put_be32(84, 0);       /* strings offset: "bootargs" */
	memcpy(fdt + 88, "args", 4);
	put_be32(92, 2);       /* FDT_END_NODE */
	put_be32(96, 2);       /* FDT_END_NODE */
	put_be32(100, 9);      /* FDT_END */
	memcpy(fdt + 104, "bootargs", 9);
}

int main(void)
{
	struct cannong_entry_context context = {0};
	uint32_t total = 0;
	make_fdt();
	assert(cannong_fdt_validate((uintptr_t)fdt, &total));
	assert(total == 113);
	assert(cannong_capture_entry_context(&context, (uintptr_t)fdt, 4, 0,
					     0x80000000) == NULL);
	assert(context.schema_magic == CANNONG_CONTEXT_MAGIC);
	assert(context.schema_version == CANNONG_CONTEXT_SCHEMA);
	assert(context.record_bytes == sizeof(context));
	assert(context.status == CANNONG_CONTEXT_FDT_CANDIDATE_VALID);
	assert(context.shim_x0_role == CANNONG_X0_SHIM_FDT_CANDIDATE);
	assert(context.entry_x0_candidate == (uintptr_t)fdt);
	assert(context.current_el == 4 && context.sctlr_el1 == 0);
	assert(context.mpidr_el1 == 0x80000000 && context.fdt_total_size == 113);
	assert(context.boot_args_abi.revision == 2 && context.boot_args_abi.version == 2);
	assert(context.boot_args_abi.bytes == 736);
	assert(context.boot_args_abi.device_tree_p_offset == 96);
	assert(context.boot_args_abi.device_tree_length_offset == 104);
	assert(context.boot_args_abi.command_line_offset == 108);
	assert(context.boot_args_abi.boot_flags_offset == 720);
	assert(context.boot_args_abi.xnu_entry_x0_role == CANNONG_X0_XNU_BOOT_ARGS_PHYSICAL);
	assert(context.boot_args_abi.state == CANNONG_BOOT_ARGS_ABI_ONLY_NOT_PREPARED);
	assert(cannong_validate_entry_context(&context) == NULL);
	context.shim_x0_role = CANNONG_X0_UNCLASSIFIED;
	assert(cannong_validate_entry_context(&context) != NULL);
	context.shim_x0_role = CANNONG_X0_SHIM_FDT_CANDIDATE;
	context.boot_args_abi.boot_flags_offset++;
	assert(cannong_validate_entry_context(&context) != NULL);
	context.boot_args_abi.boot_flags_offset--;
	context.current_el = 8;
	assert(cannong_validate_entry_context(&context) != NULL);
	context.current_el = 4;
	assert(cannong_validate_entry_context(&context) == NULL);

	assert(cannong_capture_entry_context(&context, 1, 4, 0, 0) != NULL);
	assert(context.schema_magic == CANNONG_CONTEXT_MAGIC);
	assert(context.status == CANNONG_CONTEXT_CAPTURED_REJECTED);
	assert(cannong_validate_entry_context(&context) != NULL);
	assert(cannong_capture_entry_context(&context, (uintptr_t)fdt, 8, 0, 0) != NULL);
	assert(context.status == CANNONG_CONTEXT_CAPTURED_REJECTED);
	assert(cannong_capture_entry_context(&context, (uintptr_t)fdt, 4, 0x1000, 0) != NULL);
	assert(context.status == CANNONG_CONTEXT_CAPTURED_REJECTED);

	make_fdt();
	put_be32(4, 39);        /* totalsize is shorter than the FDT header */
	assert(!cannong_fdt_validate((uintptr_t)fdt, NULL));
	make_fdt();
	put_be32(8, 112);        /* structure outside the declared totalsize */
	assert(!cannong_fdt_validate((uintptr_t)fdt, NULL));
	make_fdt();
	put_be32(56, 7);         /* invalid structure token */
	assert(!cannong_fdt_validate((uintptr_t)fdt, NULL));
	make_fdt();
	put_be32(84, 9);         /* property name offset outside strings block */
	assert(!cannong_fdt_validate((uintptr_t)fdt, NULL));
	make_fdt();
	put_be32(100, 2);        /* missing FDT_END */
	assert(!cannong_fdt_validate((uintptr_t)fdt, NULL));
	return 0;
}
