#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../loader/mapple/cannong_context.h"
#include "../loader/mapple/cannong_fdt.h"
#include "../loader/mapple/cannong_memory.h"
#include "../loader/mapple/cannong_fdt_platform.h"

static _Alignas(8) uint8_t fdt[2048];
static uint8_t structure[1024];
static uint8_t strings[256];
static uint32_t structure_size, strings_size;

static void put_be32(uint8_t *where, uint32_t value)
{
	where[0] = (uint8_t)(value >> 24);
	where[1] = (uint8_t)(value >> 16);
	where[2] = (uint8_t)(value >> 8);
	where[3] = (uint8_t)value;
}

static void append_u32(uint32_t value)
{
	put_be32(structure + structure_size, value);
	structure_size += 4;
}

static void append_bytes(const void *bytes, uint32_t length)
{
	if (length)
		memcpy(structure + structure_size, bytes, length);
	structure_size += length;
	while (structure_size & 3U)
		structure[structure_size++] = 0;
}

static void begin_node(const char *name)
{
	append_u32(1);
	append_bytes(name, (uint32_t)strlen(name) + 1);
}

static void end_node(void)
{
	append_u32(2);
}

static uint32_t string_offset(const char *name)
{
	uint32_t offset = 0;
	while (offset < strings_size) {
		if (!strcmp((const char *)strings + offset, name))
			return offset;
		offset += (uint32_t)strlen((const char *)strings + offset) + 1;
	}
	uint32_t length = (uint32_t)strlen(name) + 1;
	memcpy(strings + strings_size, name, length);
	strings_size += length;
	return offset;
}

static void property(const char *name, const void *value, uint32_t length)
{
	append_u32(3);
	append_u32(length);
	append_u32(string_offset(name));
	append_bytes(value, length);
}

static void property_u32(const char *name, uint32_t value)
{
	uint8_t data[4];
	put_be32(data, value);
	property(name, data, sizeof(data));
}

static void property_u64_pair(const char *name, uint64_t base, uint64_t size)
{
	uint8_t data[16];
	put_be32(data, (uint32_t)(base >> 32));
	put_be32(data + 4, (uint32_t)base);
	put_be32(data + 8, (uint32_t)(size >> 32));
	put_be32(data + 12, (uint32_t)size);
	property(name, data, sizeof(data));
}

static void property_u64(const char *name, uint64_t value)
{
	uint8_t data[8];
	put_be32(data, (uint32_t)(value >> 32));
	put_be32(data + 4, (uint32_t)value);
	property(name, data, sizeof(data));
}

static void property_cells(const char *name, const uint32_t *values, uint32_t count)
{
	uint8_t data[64];
	assert(count <= sizeof(data) / 4);
	for (uint32_t i = 0; i < count; i++)
		put_be32(data + i * 4U, values[i]);
	property(name, data, count * 4U);
}

static void add_gic_and_timer(void)
{
	static const uint32_t gic_reg_cells[] = {
		0, 0x0c000000, 0, 0x00040000,
		0, 0x0c040000, 0, 0x00200000,
		0, 0x0c53d668, 0, 0x00000100,
	};
	static const uint32_t timer_interrupts[] = {
		1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4,
	};
	begin_node("interrupt-controller@c000000");
	property("compatible", "arm,gic-v3", sizeof("arm,gic-v3"));
	property_cells("reg", gic_reg_cells, 12);
	property("interrupt-controller", NULL, 0);
	property_u32("#interrupt-cells", 3);
	property_u32("#address-cells", 2);
	property_u32("#size-cells", 2);
	property_u32("phandle", 1);
	property_u32("#redistributor-regions", 1);
	end_node();
	begin_node("timer");
	property("compatible", "arm,armv8-timer", sizeof("arm,armv8-timer"));
	property_u32("interrupt-parent", 1);
	property_cells("interrupts", timer_interrupts, 12);
	property_u32("clock-frequency", 13000000);
	end_node();
}

static void make_fdt(int dynamic_reservation)
{
	memset(fdt, 0, sizeof(fdt));
	memset(structure, 0, sizeof(structure));
	memset(strings, 0, sizeof(strings));
	structure_size = strings_size = 0;
	begin_node("");
	property_u32("#address-cells", 2);
	property_u32("#size-cells", 2);
	begin_node("memory@10000000");
	property("device_type", "memory", 7);
	property_u64_pair("reg", 0x10000000, 0x01000000);
	property_u32("mblock_info", 1);
	end_node();
	begin_node("reserved-memory");
	property_u32("#address-cells", 2);
	property_u32("#size-cells", 2);
	property("ranges", NULL, 0);
	begin_node("fixed@10001000");
	property_u64_pair("reg", 0x10001000, 0x1000);
	end_node();
	if (dynamic_reservation) {
		begin_node("dynamic");
		property_u64("size", 0x2000);
		end_node();
	}
	end_node();
	add_gic_and_timer();
	end_node();
	append_u32(9);

	const uint32_t reserve_offset = 40;
	const uint32_t structure_offset = 56;
	const uint32_t strings_offset = structure_offset + structure_size;
	const uint32_t total = strings_offset + strings_size;
	put_be32(fdt, 0xd00dfeed);
	put_be32(fdt + 4, total);
	put_be32(fdt + 8, structure_offset);
	put_be32(fdt + 12, strings_offset);
	put_be32(fdt + 16, reserve_offset);
	put_be32(fdt + 20, 17);
	put_be32(fdt + 24, 16);
	put_be32(fdt + 32, strings_size);
	put_be32(fdt + 36, structure_size);
	memcpy(fdt + structure_offset, structure, structure_size);
	memcpy(fdt + strings_offset, strings, strings_size);
}

static void make_layout_context(struct cannong_entry_context *context,
				struct cannong_fdt_memory_inventory *inventory,
				struct cannong_memory_layout *layout)
{
	uint32_t total = 0;
	assert(cannong_fdt_validate((uintptr_t)fdt, &total));
	assert(cannong_capture_entry_context(context, (uintptr_t)fdt, 4, 0,
					     0x80000000) == NULL);
	assert(context->fdt_total_size == total);
	assert(cannong_fdt_memory_inventory((uintptr_t)fdt, inventory) == NULL);
	/* The host fixture represents its own FDT input as an observed RAM bank. */
	inventory->banks[1].base = (uintptr_t)fdt & ~(uint64_t)0xfffff;
	inventory->banks[1].size = 0x200000;
	inventory->bank_count = 2;
	*layout = (struct cannong_memory_layout) {
		.xnu_window = { 0x10400000, 0x00400000 },
		.source_payload = { 0x10800000, 0x1000 },
		.source_fdt = { (uintptr_t)fdt, total },
		.kernel = { 0x10400000, 0x10000 },
		.adt = { 0x10410000, 0x2000 },
		.boot_args_page = { 0x10414000, 0x4000 },
		.page_size = 0x4000,
	};
}

int main(void)
{
	struct cannong_fdt_memory_inventory inventory;
	struct cannong_fdt_platform_inventory platform;
	struct cannong_startup_memory_review review;
	struct cannong_entry_context context = {0};
	make_fdt(1);
	const char *inventory_error = cannong_fdt_memory_inventory((uintptr_t)fdt, &inventory);
	if (inventory_error) {
		fprintf(stderr, "FDT inventory: %s\n", inventory_error);
		return 1;
	}
	assert(inventory.bank_count == 1);
	assert(inventory.reservation_count == 1);
	assert(inventory.unresolved_reservations == 1);
	assert(inventory.reserved_memory_present);
	assert(inventory.mblock_info_present);
	assert(!inventory.lk_ownership_verified);
	const char *platform_error = cannong_fdt_platform_parse((uintptr_t)fdt, &platform);
	if (platform_error) {
		fprintf(stderr, "FDT platform: %s\n", platform_error);
		return 3;
	}
	assert(platform.gic_count == 1 && platform.gic_reg_count == 3);
	assert(platform.gic_interrupt_cells == 3);
	assert(platform.gic_interrupt_controller_present);
	assert(platform.gic_phandle_present && platform.gic_phandle == 1);
	assert(platform.gic_redistributor_regions_present && platform.gic_redistributor_regions == 1);
	assert(!platform.gic_redistributor_stride_present);
	assert(platform.gic_reg[0].base == 0x0c000000 && platform.gic_reg[0].size == 0x40000);
	assert(platform.gic_reg[1].base == 0x0c040000 && platform.gic_reg[1].size == 0x200000);
	assert(platform.gic_reg[2].base == 0x0c53d668 && platform.gic_reg[2].size == 0x100);
	assert(platform.timer_count == 1 && platform.timer_clock_frequency_present);
	assert(platform.timer_clock_frequency_hz == 13000000);
	assert(platform.timer_interrupt_cell_count == 12);
	assert(platform.timer_interrupt_parent_matches_gic);
	assert(cannong_capture_entry_context(&context, (uintptr_t)fdt, 4, 0,
					     0x80000000) == NULL);
	assert(cannong_fdt_platform_validate_context(&context, &platform) == NULL);
	struct cannong_fdt_platform_inventory incomplete_platform = platform;
	incomplete_platform.gic_interrupt_controller_present = 0;
	assert(cannong_fdt_platform_validate_context(&context, &incomplete_platform) != NULL);
	incomplete_platform = platform;
	incomplete_platform.gic_redistributor_regions_present = 0;
	assert(cannong_fdt_platform_validate_context(&context, &incomplete_platform) != NULL);
	assert(cannong_memory_review_startup(&context, &inventory, &review) == NULL);
	assert(review.ctx1_valid && review.fdt_inventory_valid);
	assert(review.fdt_bytes == context.fdt_total_size);
	assert(review.ram_bank_count == 1 && review.reservation_count == 1);
	assert(review.unresolved_reservation_count == 1);
	assert(review.status == CANNONG_STARTUP_MEMORY_DYNAMIC_UNRESOLVED);
	assert(review.boot_args_bytes == 736);
	assert(!review.memory_layout_valid && !review.jump_authorized);
	put_be32(fdt + 4, context.fdt_total_size + 1);
	assert(cannong_memory_review_startup(&context, &inventory, &review) != NULL);
	assert(review.status == CANNONG_STARTUP_MEMORY_FDT_INVALID);
	assert(!review.jump_authorized);
	assert(cannong_fdt_platform_validate_context(&context, &platform) != NULL);
	put_be32(fdt + 4, context.fdt_total_size);

	struct cannong_memory_layout layout;
	make_fdt(0);
	make_layout_context(&context, &inventory, &layout);
	assert(inventory.unresolved_reservations == 0);
	assert(cannong_memory_review_startup(&context, &inventory, &review) == NULL);
	assert(review.status == CANNONG_STARTUP_MEMORY_LK_OWNERSHIP_UNQUALIFIED);
	assert(review.mblock_info_present && !review.lk_ownership_verified);
	assert(!review.memory_layout_valid && !review.jump_authorized);
	/* Startup review reparses the source inventory; restore the test-only host bank. */
	inventory.banks[1].base = (uintptr_t)fdt & ~(uint64_t)0xfffff;
	inventory.banks[1].size = 0x200000;
	inventory.bank_count = 2;
	const char *layout_error = cannong_memory_validate_layout(&context, &inventory, &layout, 0);
	if (layout_error) {
		fprintf(stderr, "layout validation: %s\n", layout_error);
		return 2;
	}
	assert(cannong_memory_validate_layout(&context, &inventory, &layout, 1) != NULL);

	inventory.reservations[0] = (struct cannong_memory_range){ 0x10400000, 0x1000 };
	assert(cannong_memory_validate_layout(&context, &inventory, &layout, 0) != NULL);
	inventory.reservations[0] = (struct cannong_memory_range){ 0x10001000, 0x1000 };

	inventory.unresolved_reservations = 1;
	assert(cannong_memory_validate_layout(&context, &inventory, &layout, 0) != NULL);
	inventory.unresolved_reservations = 0;

	layout.boot_args_page.base++;
	assert(cannong_memory_validate_layout(&context, &inventory, &layout, 0) != NULL);
	layout.boot_args_page.base = 0x10414000;
	layout.source_payload.base = layout.xnu_window.base;
	assert(cannong_memory_validate_layout(&context, &inventory, &layout, 0) != NULL);
	layout.source_payload.base = 0x10800000;
	layout.source_fdt.size++;
	assert(cannong_memory_validate_layout(&context, &inventory, &layout, 0) != NULL);
	memset(&context, 0, sizeof(context));
	assert(cannong_memory_review_startup(&context, &inventory, &review) != NULL);
	assert(review.status == CANNONG_STARTUP_MEMORY_CTX1_INVALID);
	assert(!review.jump_authorized);
	return 0;
}
