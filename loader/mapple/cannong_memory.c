/* SPDX-License-Identifier: MIT */
#include "cannong_memory.h"
#include "cannong_fdt.h"

#define FDT_BEGIN_NODE 1U
#define FDT_END_NODE 2U
#define FDT_PROP 3U
#define FDT_NOP 4U
#define FDT_END 9U

static uint32_t be32(uintptr_t p)
{
	return __builtin_bswap32(*(const volatile uint32_t *)p);
}

static int range_inside(uint32_t total, uint32_t offset, uint32_t size)
{
	return offset <= total && size <= total - offset;
}

static int property_name_is(uintptr_t strings, uint32_t strings_size,
			    uint32_t offset, const char *name)
{
	if (offset >= strings_size)
		return 0;
	uintptr_t p = strings + offset;
	for (uint32_t i = offset; i < strings_size; i++, p++) {
		char actual = *(const volatile char *)p;
		if (actual != *name)
			return 0;
		if (!actual)
			return 1;
		name++;
	}
	return 0;
}

static int node_name_is(const volatile char *name, uint32_t length,
			const char *expected)
{
	uint32_t i = 0;
	while (expected[i] && i < length && name[i] == expected[i])
		i++;
	return !expected[i] && i == length;
}

static int node_name_starts_memory(const volatile char *name, uint32_t length)
{
	static const char prefix[] = "memory";
	if (length < sizeof(prefix) - 1)
		return 0;
	for (uint32_t i = 0; i < sizeof(prefix) - 1; i++)
		if (name[i] != prefix[i])
			return 0;
	return length == sizeof(prefix) - 1 || name[sizeof(prefix) - 1] == '@';
}

static int add_range(struct cannong_memory_range *ranges, uint32_t *count,
		     uint32_t capacity, uint64_t base, uint64_t size)
{
	if (!size || base > UINT64_MAX - size || *count >= capacity)
		return 0;
	ranges[*count].base = base;
	ranges[*count].size = size;
	(*count)++;
	return 1;
}

static uint64_t read_cells(uintptr_t p, uint32_t cells)
{
	if (cells == 1)
		return be32(p);
	return (uint64_t)be32(p) << 32 | be32(p + 4);
}

static const char *parse_reg(uintptr_t value, uint32_t bytes, uint32_t ac,
			     uint32_t sc, struct cannong_memory_range *ranges,
			     uint32_t *count, uint32_t capacity)
{
	if (ac < 1 || ac > 2 || sc < 1 || sc > 2)
		return "unsupported FDT memory cell width";
	uint32_t stride = 4U * (ac + sc);
	if (!bytes || bytes % stride)
		return "malformed FDT memory reg tuples";
	for (uint32_t offset = 0; offset < bytes; offset += stride) {
		uint64_t base = read_cells(value + offset, ac);
		uint64_t size = read_cells(value + offset + 4U * ac, sc);
		if (!add_range(ranges, count, capacity, base, size))
			return "invalid/oversized FDT memory range inventory";
	}
	return 0;
}

const char *cannong_fdt_memory_inventory(
	uintptr_t fdt, struct cannong_fdt_memory_inventory *inventory)
{
	uint32_t total_size = 0;
	if (!inventory || !cannong_fdt_validate(fdt, &total_size))
		return "invalid FDT for memory inventory";
	for (uint32_t i = 0; i < sizeof(*inventory); i++)
		((volatile uint8_t *)inventory)[i] = 0;

	uint32_t off_struct = be32(fdt + 8);
	uint32_t off_strings = be32(fdt + 12);
	uint32_t off_reserve = be32(fdt + 16);
	uint32_t size_strings = be32(fdt + 32);
	uint32_t size_struct = be32(fdt + 36);
	uintptr_t structure = fdt + off_struct;
	uintptr_t structure_end = structure + size_struct;
	uintptr_t strings = fdt + off_strings;
	uint32_t reserve_end = 0;

	for (uint32_t offset = off_reserve; offset <= total_size - 16; offset += 16) {
		uint64_t base = (uint64_t)be32(fdt + offset) << 32 | be32(fdt + offset + 4);
		uint64_t size = (uint64_t)be32(fdt + offset + 8) << 32 | be32(fdt + offset + 12);
		if (!base && !size) {
			reserve_end = offset + 16;
			break;
		}
		if (!add_range(inventory->reservations, &inventory->reservation_count,
			       CANNONG_MEMORY_MAX_RESERVATIONS, base, size))
			return "invalid FDT reservation-map entry";
	}
	if (!reserve_end)
		return "unterminated FDT reservation map";

	uint32_t address_cells = 2, size_cells = 1;
	uint32_t reserved_address_cells = 0, reserved_size_cells = 0;
	int reserved_seen = 0, reserved_ranges_empty = 0;
	int memory_node = 0, memory_type = 0, memory_reg_seen = 0, memory_mblock = 0;
	uintptr_t memory_reg = 0;
	uint32_t memory_reg_bytes = 0;
	int reserved_child = 0, child_reg_seen = 0, child_size_seen = 0;
	int child_disabled = 0;
	uintptr_t child_reg = 0;
	uintptr_t child_size_value = 0;
	uint32_t child_reg_bytes = 0;
	uint32_t child_size_bytes = 0;
	uint32_t depth = 0;

	for (uintptr_t cursor = structure; cursor < structure_end;) {
		if (structure_end - cursor < 4)
			return "truncated FDT memory structure";
		uint32_t token = be32(cursor);
		cursor += 4;
		if (token == FDT_BEGIN_NODE) {
			uintptr_t name = cursor;
			uint32_t name_length = 0;
			while (cursor < structure_end && *(const volatile uint8_t *)cursor) {
				cursor++;
				name_length++;
			}
			if (cursor >= structure_end)
				return "unterminated FDT node name";
			cursor = (cursor + 4U) & ~(uintptr_t)3U;
			depth++;
			if (depth == 2) {
				memory_node = node_name_starts_memory((const volatile char *)name, name_length);
				memory_type = memory_reg_seen = memory_mblock = 0;
				memory_reg = 0;
				memory_reg_bytes = 0;
				if (node_name_is((const volatile char *)name, name_length, "reserved-memory")) {
					reserved_seen = 1;
					reserved_address_cells = address_cells;
					reserved_size_cells = size_cells;
					reserved_ranges_empty = 0;
				}
			} else if (depth == 3 && reserved_seen) {
				reserved_child = 1;
				child_reg_seen = child_size_seen = child_disabled = 0;
				child_reg = 0;
				child_size_value = 0;
				child_reg_bytes = 0;
				child_size_bytes = 0;
			}
		} else if (token == FDT_PROP) {
			if (structure_end - cursor < 8)
				return "truncated FDT memory property";
			uint32_t length = be32(cursor);
			uint32_t name_offset = be32(cursor + 4);
			uintptr_t value = cursor + 8;
			if (!range_inside(total_size, (uint32_t)(value - fdt), length) ||
			    name_offset >= size_strings)
				return "FDT memory property outside bounds";
			if (depth == 1 && length == 4 && property_name_is(strings, size_strings, name_offset, "#address-cells"))
				address_cells = be32(value);
			else if (depth == 1 && length == 4 && property_name_is(strings, size_strings, name_offset, "#size-cells"))
				size_cells = be32(value);
			else if (depth == 2 && memory_node && property_name_is(strings, size_strings, name_offset, "device_type")) {
				static const char memory_name[] = "memory";
				memory_type = length == sizeof(memory_name);
				for (uint32_t i = 0; memory_type && i < sizeof(memory_name); i++)
					if (*(const volatile char *)(value + i) != memory_name[i]) memory_type = 0;
			} else if (depth == 2 && memory_node && property_name_is(strings, size_strings, name_offset, "reg")) {
				if (memory_reg_seen) return "duplicate FDT memory reg";
				memory_reg_seen = 1;
				memory_reg = value;
				memory_reg_bytes = length;
			} else if (depth == 2 && memory_node && property_name_is(strings, size_strings, name_offset, "mblock_info")) {
				memory_mblock = 1;
			} else if (depth == 2 && reserved_seen && length == 4 &&
				   property_name_is(strings, size_strings, name_offset, "#address-cells")) {
				reserved_address_cells = be32(value);
			} else if (depth == 2 && reserved_seen && length == 4 &&
				   property_name_is(strings, size_strings, name_offset, "#size-cells")) {
				reserved_size_cells = be32(value);
			} else if (depth == 2 && reserved_seen &&
				   property_name_is(strings, size_strings, name_offset, "ranges")) {
				if (length) return "translated reserved-memory ranges are unsupported";
				reserved_ranges_empty = 1;
			} else if (depth == 3 && reserved_child &&
				   property_name_is(strings, size_strings, name_offset, "reg")) {
				if (child_reg_seen) return "duplicate reserved-memory reg";
				child_reg_seen = 1;
				child_reg = value;
				child_reg_bytes = length;
			} else if (depth == 3 && reserved_child &&
				   property_name_is(strings, size_strings, name_offset, "size")) {
				if (child_size_seen) return "duplicate dynamic reservation size";
				child_size_seen = 1;
				child_size_value = value;
				child_size_bytes = length;
			} else if (depth == 3 && reserved_child &&
				   property_name_is(strings, size_strings, name_offset, "status")) {
				static const char disabled[] = "disabled";
				child_disabled = length == sizeof(disabled);
				for (uint32_t i = 0; child_disabled && i < sizeof(disabled); i++)
					if (*(const volatile char *)(value + i) != disabled[i]) child_disabled = 0;
			}
			cursor = (value + length + 3U) & ~(uintptr_t)3U;
		} else if (token == FDT_END_NODE) {
			if (depth == 3 && reserved_child) {
				if (!child_disabled) {
					if (child_reg_seen && child_size_seen)
						return "reserved-memory node has both reg and size";
					if (child_reg_seen) {
						const char *error = parse_reg(child_reg, child_reg_bytes,
							reserved_address_cells, reserved_size_cells,
							inventory->reservations, &inventory->reservation_count,
							CANNONG_MEMORY_MAX_RESERVATIONS);
						if (error) return error;
					} else {
						if (child_size_seen &&
						    (reserved_size_cells < 1 || reserved_size_cells > 2 ||
						     child_size_bytes != reserved_size_cells * 4U ||
						     !read_cells(child_size_value, reserved_size_cells)))
							return "malformed dynamic reservation size";
						inventory->unresolved_reservations++;
					}
				}
				reserved_child = 0;
			}
			if (depth == 2 && memory_node && memory_type) {
				if (!memory_reg_seen) return "FDT memory node has no reg";
				const char *error = parse_reg(memory_reg, memory_reg_bytes,
						      address_cells, size_cells,
						      inventory->banks, &inventory->bank_count,
						      CANNONG_MEMORY_MAX_BANKS);
				if (error) return error;
				if (memory_mblock) inventory->mblock_info_present = 1;
			}
			if (depth == 2 && reserved_seen) {
				if (!reserved_ranges_empty || reserved_address_cells < 1 || reserved_address_cells > 2 ||
				    reserved_size_cells < 1 || reserved_size_cells > 2)
					return "reserved-memory geometry is not an identity cell map";
				inventory->reserved_memory_present = 1;
				reserved_seen = 0;
			}
			if (!depth) return "FDT node depth underflow";
			depth--;
		} else if (token == FDT_NOP) {
			continue;
		} else if (token == FDT_END) {
			break;
		} else {
			return "invalid FDT memory token";
		}
		if (cursor > structure_end)
			return "FDT memory token exceeds structure block";
	}

	if (!inventory->bank_count)
		return "FDT has no physical memory banks";
	if (!inventory->reserved_memory_present)
		return "FDT lacks a qualified reserved-memory table";
	for (uint32_t i = 0; i < inventory->bank_count; i++) {
		uint64_t end = inventory->banks[i].base + inventory->banks[i].size;
		for (uint32_t j = i + 1; j < inventory->bank_count; j++) {
			uint64_t other_end = inventory->banks[j].base + inventory->banks[j].size;
			if (inventory->banks[i].base < other_end && inventory->banks[j].base < end)
				return "overlapping FDT memory banks";
		}
	}
	/* FDT RAM/reservations describe layout; they do not prove LK lifetime or ownership. */
	inventory->lk_ownership_verified = 0;
	return 0;
}

const char *cannong_memory_review_startup(
	const volatile struct cannong_entry_context *context,
	struct cannong_fdt_memory_inventory *inventory,
	struct cannong_startup_memory_review *review)
{
	if (!review)
		return "missing startup memory review storage";
	uint32_t *fields = (uint32_t *)review;
	for (uint32_t i = 0; i < sizeof(*review) / sizeof(*fields); i++)
		fields[i] = 0;
	if (!context || cannong_validate_entry_context(context)) {
		review->status = CANNONG_STARTUP_MEMORY_CTX1_INVALID;
		return "startup memory review requires valid CTX1";
	}
	review->ctx1_valid = 1;
	review->boot_args_bytes = context->boot_args_abi.bytes;
	review->boot_args_state = context->boot_args_abi.state;
	if (!inventory) {
		review->status = CANNONG_STARTUP_MEMORY_FDT_INVALID;
		return "missing FDT memory inventory storage";
	}
	uint32_t current_fdt_bytes = 0;
	if (!cannong_fdt_validate((uintptr_t)context->entry_x0_candidate,
				  &current_fdt_bytes) ||
	    current_fdt_bytes != context->fdt_total_size) {
		review->status = CANNONG_STARTUP_MEMORY_FDT_INVALID;
		return "CTX1 FDT size differs from current candidate";
	}
	const char *error = cannong_fdt_memory_inventory(
		(uintptr_t)context->entry_x0_candidate, inventory);
	if (error) {
		review->status = CANNONG_STARTUP_MEMORY_FDT_INVALID;
		return error;
	}
	review->fdt_inventory_valid = 1;
	review->fdt_bytes = context->fdt_total_size;
	review->ram_bank_count = inventory->bank_count;
	review->reservation_count = inventory->reservation_count;
	review->unresolved_reservation_count = inventory->unresolved_reservations;
	review->mblock_info_present = inventory->mblock_info_present;
	review->lk_ownership_verified = inventory->lk_ownership_verified;
	/* This entry-only review has no payload placement; it can never clear either gate. */
	review->memory_layout_valid = 0;
	review->jump_authorized = 0;
	if (inventory->unresolved_reservations)
		review->status = CANNONG_STARTUP_MEMORY_DYNAMIC_UNRESOLVED;
	else if (!inventory->lk_ownership_verified)
		review->status = CANNONG_STARTUP_MEMORY_LK_OWNERSHIP_UNQUALIFIED;
	else
		review->status = CANNONG_STARTUP_MEMORY_LAYOUT_UNVALIDATED;
	return 0;
}

static int valid_range(struct cannong_memory_range range)
{
	return range.size && range.base <= UINT64_MAX - range.size;
}

static int overlap(struct cannong_memory_range a, struct cannong_memory_range b)
{
	return a.base < b.base + b.size && b.base < a.base + a.size;
}

static int contains(struct cannong_memory_range outer, struct cannong_memory_range inner)
{
	return valid_range(outer) && valid_range(inner) && outer.base <= inner.base &&
	       inner.base + inner.size <= outer.base + outer.size;
}

static int in_fdt_bank(const struct cannong_fdt_memory_inventory *inventory,
		       struct cannong_memory_range range)
{
	for (uint32_t i = 0; i < inventory->bank_count; i++)
		if (contains(inventory->banks[i], range))
			return 1;
	return 0;
}

const char *cannong_memory_validate_layout(
	const volatile struct cannong_entry_context *context,
	const struct cannong_fdt_memory_inventory *inventory,
	const struct cannong_memory_layout *layout,
	int require_lk_ownership)
{
	if (!context || cannong_validate_entry_context(context) ||
	    context->boot_args_abi.state != CANNONG_BOOT_ARGS_ABI_ONLY_NOT_PREPARED)
		return "memory layout requires a fresh valid CTX1 record";
	if (!inventory || !layout || !inventory->bank_count || !inventory->reserved_memory_present)
		return "incomplete FDT memory inventory";
	if (layout->source_fdt.base != context->entry_x0_candidate ||
	    layout->source_fdt.size != context->fdt_total_size)
		return "memory layout FDT differs from CTX1 input";
	if (!layout->page_size || (layout->page_size & (layout->page_size - 1)) ||
	    !valid_range(layout->xnu_window) || !valid_range(layout->source_payload) ||
	    !valid_range(layout->source_fdt) || !valid_range(layout->kernel) ||
	    !valid_range(layout->adt) || !valid_range(layout->boot_args_page))
		return "invalid/overflowing memory layout range";
	if ((layout->xnu_window.base | layout->xnu_window.size | layout->kernel.base |
	     layout->kernel.size | layout->adt.base | layout->boot_args_page.base |
	     layout->boot_args_page.size) & (layout->page_size - 1))
		return "misaligned XNU layout range";
	if ((layout->source_payload.base | layout->source_fdt.base) & 7U)
		return "misaligned live payload/FDT input";
	if (!in_fdt_bank(inventory, layout->xnu_window) ||
	    !in_fdt_bank(inventory, layout->source_payload) ||
	    !in_fdt_bank(inventory, layout->source_fdt))
		return "layout/input range is outside FDT memory banks";
	if (!contains(layout->xnu_window, layout->kernel) ||
	    !contains(layout->xnu_window, layout->adt) ||
	    !contains(layout->xnu_window, layout->boot_args_page))
		return "kernel/ADT/boot_args lies outside XNU window";
	if (layout->kernel.base != layout->xnu_window.base ||
	    layout->kernel.base + layout->kernel.size != layout->adt.base ||
	    layout->boot_args_page.base < layout->adt.base + layout->adt.size ||
	    layout->boot_args_page.base - (layout->adt.base + layout->adt.size) >= layout->page_size ||
	    layout->boot_args_page.size != layout->page_size)
		return "kernel/ADT/boot_args relative layout differs from loader";
	if (overlap(layout->xnu_window, layout->source_payload) ||
	    overlap(layout->xnu_window, layout->source_fdt) ||
	    overlap(layout->source_payload, layout->source_fdt))
		return "live payload/FDT overlaps output XNU window or each other";
	for (uint32_t i = 0; i < inventory->reservation_count; i++) {
		if (!valid_range(inventory->reservations[i]))
			return "invalid FDT reservation interval";
		if (overlap(layout->xnu_window, inventory->reservations[i]))
			return "XNU window overlaps FDT fixed/memreserve interval";
	}
	if (inventory->unresolved_reservations)
		return "FDT has dynamic reservations without runtime base addresses";
	if (require_lk_ownership && !inventory->lk_ownership_verified)
		return "LK/mblock ownership and lifetime are unqualified";
	return 0;
}
