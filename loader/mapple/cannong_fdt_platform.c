/* SPDX-License-Identifier: MIT */
#include "cannong_fdt_platform.h"
#include "cannong_fdt.h"

#define FDT_BEGIN_NODE 1U
#define FDT_END_NODE 2U
#define FDT_PROP 3U
#define FDT_NOP 4U
#define FDT_END 9U
#define FDT_MAX_DEPTH 32U

struct node_frame {
	uint32_t parent_address_cells;
	uint32_t parent_size_cells;
	uint32_t child_address_cells;
	uint32_t child_size_cells;
	uintptr_t compatible;
	uint32_t compatible_bytes;
	uintptr_t reg;
	uint32_t reg_bytes;
	uintptr_t phandle;
	uintptr_t linux_phandle;
	uintptr_t interrupt_cells;
	uintptr_t interrupt_controller;
	uintptr_t redistributor_regions;
	uintptr_t redistributor_stride;
	uintptr_t timer_parent;
	uintptr_t timer_frequency;
	uintptr_t timer_interrupts;
	uint32_t timer_interrupts_bytes;
};

static uint32_t be32(uintptr_t address)
{
	return __builtin_bswap32(*(const volatile uint32_t *)address);
}

static int property_name_is(uintptr_t strings, uint32_t strings_size,
			    uint32_t offset, const char *name)
{
	if (offset >= strings_size)
		return 0;
	for (uint32_t i = offset; i < strings_size; i++) {
		char actual = *(const volatile char *)(strings + i);
		if (actual != *name)
			return 0;
		if (!actual)
			return 1;
		name++;
	}
	return 0;
}

static int compatible_has(uintptr_t value, uint32_t bytes, const char *expected)
{
	uint32_t expected_bytes = 0;
	while (expected[expected_bytes])
		expected_bytes++;
	for (uint32_t offset = 0; offset < bytes;) {
		uint32_t end = offset;
		while (end < bytes && *(const volatile uint8_t *)(value + end))
			end++;
		if (end == bytes)
			return 0;
		if (end - offset == expected_bytes) {
			uint32_t i = 0;
			while (i < expected_bytes &&
			       *(const volatile char *)(value + offset + i) == expected[i])
				i++;
			if (i == expected_bytes)
				return 1;
		}
		offset = end + 1;
	}
	return 0;
}

static int read_property_cell(uintptr_t value, uint32_t bytes, uint32_t *out)
{
	if (bytes != 4)
		return 0;
	*out = be32(value);
	return 1;
}

static const char *parse_gic_reg(const struct node_frame *node,
				 struct cannong_fdt_platform_inventory *platform)
{
	uint32_t ac = node->parent_address_cells;
	uint32_t sc = node->parent_size_cells;
	if (!node->reg || ac < 1 || ac > 2 || sc < 1 || sc > 2)
		return "GIC FDT reg/cell geometry is incomplete";
	uint32_t stride = 4U * (ac + sc);
	if (!node->reg_bytes || node->reg_bytes % stride)
		return "GIC FDT reg has malformed tuples";
	uint32_t count = node->reg_bytes / stride;
	if (count > CANNONG_FDT_PLATFORM_MAX_GIC_REGIONS)
		return "GIC FDT reg tuple count exceeds parser capacity";
	for (uint32_t i = 0; i < count; i++) {
		uintptr_t tuple = node->reg + i * stride;
		uint64_t base = ac == 1 ? be32(tuple) :
			((uint64_t)be32(tuple) << 32) | be32(tuple + 4);
		uintptr_t size_cell = tuple + ac * 4U;
		uint64_t size = sc == 1 ? be32(size_cell) :
			((uint64_t)be32(size_cell) << 32) | be32(size_cell + 4);
		if (!size || base > UINT64_MAX - size)
			return "GIC FDT reg has an empty or overflowing range";
		platform->gic_reg[i].base = base;
		platform->gic_reg[i].size = size;
	}
	platform->gic_reg_count = count;
	return 0;
}

static const char *capture_node(const struct node_frame *node,
				struct cannong_fdt_platform_inventory *platform)
{
	if (node->compatible && compatible_has(node->compatible, node->compatible_bytes,
						       "arm,gic-v3")) {
		if (++platform->gic_count != 1)
			return "FDT has duplicate GICv3 nodes";
		const char *error = parse_gic_reg(node, platform);
		if (error)
			return error;
		if (node->phandle && node->linux_phandle &&
		    be32(node->phandle) != be32(node->linux_phandle))
			return "GIC phandle properties disagree";
		if (node->phandle || node->linux_phandle) {
			platform->gic_phandle = be32(node->phandle ? node->phandle : node->linux_phandle);
			platform->gic_phandle_present = platform->gic_phandle != 0;
		}
		if (node->interrupt_cells) {
			if (!read_property_cell(node->interrupt_cells, 4, &platform->gic_interrupt_cells))
				return "GIC #interrupt-cells has invalid width";
		}
		platform->gic_interrupt_controller_present = node->interrupt_controller != 0;
		if (node->redistributor_regions) {
			if (!read_property_cell(node->redistributor_regions, 4,
						&platform->gic_redistributor_regions))
				return "GIC #redistributor-regions has invalid width";
			platform->gic_redistributor_regions_present = 1;
		}
		if (node->redistributor_stride) {
			if (!read_property_cell(node->redistributor_stride, 4,
						&platform->gic_redistributor_stride))
				return "GIC redistributor-stride has invalid width";
			platform->gic_redistributor_stride_present = 1;
		}
	}
	if (node->compatible && compatible_has(node->compatible, node->compatible_bytes,
						       "arm,armv8-timer")) {
		if (++platform->timer_count != 1)
			return "FDT has duplicate ARMv8 timer nodes";
		if (node->timer_frequency) {
			if (!read_property_cell(node->timer_frequency, 4,
						&platform->timer_clock_frequency_hz) ||
			    !platform->timer_clock_frequency_hz)
				return "ARMv8 timer clock-frequency is invalid";
			platform->timer_clock_frequency_present = 1;
		}
		if (node->timer_parent) {
			if (!read_property_cell(node->timer_parent, 4,
						&platform->timer_interrupt_parent))
				return "ARMv8 timer interrupt-parent has invalid width";
			platform->timer_interrupt_parent_present = 1;
		}
		if (node->timer_interrupts) {
			if (!node->timer_interrupts_bytes || (node->timer_interrupts_bytes & 3U) ||
			    node->timer_interrupts_bytes / 4U > CANNONG_FDT_PLATFORM_MAX_TIMER_CELLS)
				return "ARMv8 timer interrupts property has invalid size";
			platform->timer_interrupt_cell_count = node->timer_interrupts_bytes / 4U;
			for (uint32_t i = 0; i < platform->timer_interrupt_cell_count; i++)
				platform->timer_interrupt_cells[i] = be32(node->timer_interrupts + i * 4U);
		}
	}
	return 0;
}

const char *cannong_fdt_platform_parse(
	uintptr_t fdt, struct cannong_fdt_platform_inventory *platform)
{
	uint32_t total = 0;
	if (!platform || !cannong_fdt_validate(fdt, &total))
		return "invalid FDT for GIC/timer inventory";
	for (uint32_t i = 0; i < sizeof(*platform); i++)
		((uint8_t *)platform)[i] = 0;
	struct node_frame frames[FDT_MAX_DEPTH];
	for (uint32_t i = 0; i < FDT_MAX_DEPTH; i++) {
		for (uint32_t j = 0; j < sizeof(frames[i]); j++)
			((uint8_t *)&frames[i])[j] = 0;
	}
	uint32_t off_struct = be32(fdt + 8);
	uint32_t off_strings = be32(fdt + 12);
	uint32_t size_strings = be32(fdt + 32);
	uint32_t size_struct = be32(fdt + 36);
	uintptr_t structure = fdt + off_struct;
	uintptr_t structure_end = structure + size_struct;
	uintptr_t strings = fdt + off_strings;
	uint32_t depth = 0;
	for (uintptr_t cursor = structure; cursor < structure_end;) {
		if (structure_end - cursor < 4)
			return "truncated FDT platform structure";
		uint32_t token = be32(cursor);
		cursor += 4;
		if (token == FDT_BEGIN_NODE) {
			if (depth >= FDT_MAX_DEPTH)
				return "FDT platform nesting exceeds parser capacity";
			uintptr_t name = cursor;
			while (cursor < structure_end && *(const volatile uint8_t *)cursor)
				cursor++;
			if (cursor >= structure_end)
				return "unterminated FDT platform node name";
			cursor = (cursor + 4U) & ~(uintptr_t)3U;
			struct node_frame *node = &frames[depth];
			uint32_t parent_ac = depth ? frames[depth - 1].child_address_cells : 2;
			uint32_t parent_sc = depth ? frames[depth - 1].child_size_cells : 1;
			for (uint32_t i = 0; i < sizeof(*node); i++)
				((uint8_t *)node)[i] = 0;
			node->parent_address_cells = parent_ac;
			node->parent_size_cells = parent_sc;
			node->child_address_cells = parent_ac;
			node->child_size_cells = parent_sc;
			(void)name;
			depth++;
		} else if (token == FDT_PROP) {
			if (!depth || structure_end - cursor < 8)
				return "truncated FDT platform property";
			uint32_t length = be32(cursor);
			uint32_t name_offset = be32(cursor + 4);
			uintptr_t value = cursor + 8;
			if (value > structure_end || length > structure_end - value ||
			    name_offset >= size_strings || value < fdt ||
			    value - fdt > total || length > total - (uint32_t)(value - fdt))
				return "FDT platform property outside bounds";
			struct node_frame *node = &frames[depth - 1];
			if (property_name_is(strings, size_strings, name_offset, "#address-cells")) {
				if (!read_property_cell(value, length, &node->child_address_cells))
					return "FDT #address-cells has invalid width";
			} else if (property_name_is(strings, size_strings, name_offset, "#size-cells")) {
				if (!read_property_cell(value, length, &node->child_size_cells))
					return "FDT #size-cells has invalid width";
			} else if (property_name_is(strings, size_strings, name_offset, "compatible")) {
				if (node->compatible) return "duplicate FDT compatible property";
				node->compatible = value;
				node->compatible_bytes = length;
			} else if (property_name_is(strings, size_strings, name_offset, "reg")) {
				if (node->reg) return "duplicate FDT reg property";
				node->reg = value;
				node->reg_bytes = length;
			} else if (property_name_is(strings, size_strings, name_offset, "phandle")) {
				uint32_t phandle_value = 0;
				if (node->phandle || !read_property_cell(value, length, &phandle_value))
					return "FDT phandle has invalid width or is duplicated";
				if (!phandle_value)
					return "FDT phandle is zero";
				node->phandle = value;
			} else if (property_name_is(strings, size_strings, name_offset, "linux,phandle")) {
				if (node->linux_phandle || length != 4)
					return "FDT linux,phandle has invalid width or is duplicated";
				node->linux_phandle = value;
			} else if (property_name_is(strings, size_strings, name_offset, "#interrupt-cells")) {
				if (node->interrupt_cells || length != 4)
					return "FDT #interrupt-cells has invalid width or is duplicated";
				node->interrupt_cells = value;
			} else if (property_name_is(strings, size_strings, name_offset, "interrupt-controller")) {
				if (node->interrupt_controller || length)
					return "FDT interrupt-controller marker is malformed";
				node->interrupt_controller = value;
			} else if (property_name_is(strings, size_strings, name_offset, "#redistributor-regions")) {
				if (node->redistributor_regions || length != 4)
					return "FDT #redistributor-regions is malformed";
				node->redistributor_regions = value;
			} else if (property_name_is(strings, size_strings, name_offset, "redistributor-stride")) {
				if (node->redistributor_stride || length != 4)
					return "FDT redistributor-stride is malformed";
				node->redistributor_stride = value;
			} else if (property_name_is(strings, size_strings, name_offset, "interrupt-parent")) {
				if (node->timer_parent || length != 4)
					return "FDT interrupt-parent is malformed or duplicated";
				node->timer_parent = value;
			} else if (property_name_is(strings, size_strings, name_offset, "clock-frequency")) {
				if (node->timer_frequency || length != 4)
					return "FDT clock-frequency is malformed or duplicated";
				node->timer_frequency = value;
			} else if (property_name_is(strings, size_strings, name_offset, "interrupts")) {
				if (node->timer_interrupts)
					return "FDT interrupts property is duplicated";
				node->timer_interrupts = value;
				node->timer_interrupts_bytes = length;
			}
			if (value > UINTPTR_MAX - length - 3U)
				return "FDT platform property alignment overflows address space";
			cursor = (value + length + 3U) & ~(uintptr_t)3U;
		} else if (token == FDT_END_NODE) {
			if (!depth)
				return "FDT platform node depth underflow";
			const char *error = capture_node(&frames[depth - 1], platform);
			if (error) return error;
			depth--;
		} else if (token == FDT_NOP) {
			continue;
		} else if (token == FDT_END) {
			if (depth) return "FDT platform ends with open nodes";
			break;
		} else {
			return "invalid FDT platform token";
		}
		if (cursor > structure_end)
			return "FDT platform token exceeds structure block";
	}
	if (platform->gic_count != 1 || platform->timer_count != 1)
		return "FDT must contain one GICv3 and one ARMv8 timer node";
	if (!platform->gic_interrupt_cells || !platform->gic_reg_count ||
	    !platform->timer_clock_frequency_present || !platform->timer_interrupt_cell_count)
		return "FDT GIC/timer declaration is incomplete";
	if (platform->timer_interrupt_cell_count % platform->gic_interrupt_cells)
		return "timer interrupt cells do not match GIC #interrupt-cells";
	platform->timer_interrupt_parent_matches_gic =
		platform->timer_interrupt_parent_present && platform->gic_phandle_present &&
		platform->timer_interrupt_parent == platform->gic_phandle;
	return 0;
}

const char *cannong_fdt_platform_validate_context(
	const volatile struct cannong_entry_context *context,
	const struct cannong_fdt_platform_inventory *platform)
{
	uint32_t current_fdt_bytes = 0;
	if (!context || cannong_validate_entry_context(context) || !platform)
		return "FDT platform validation requires valid CTX1 and inventory";
	if (!cannong_fdt_validate((uintptr_t)context->entry_x0_candidate,
				  &current_fdt_bytes) ||
	    current_fdt_bytes != context->fdt_total_size)
		return "CTX1 FDT size differs from current platform candidate";
	if (platform->gic_count != 1 || platform->timer_count != 1 ||
	    !platform->gic_phandle_present || !platform->gic_interrupt_controller_present ||
	    !platform->gic_redistributor_regions_present ||
	    !platform->timer_interrupt_parent_matches_gic)
		return "FDT platform nodes or GIC/timer interrupt-parent relation are unqualified";
	return 0;
}
