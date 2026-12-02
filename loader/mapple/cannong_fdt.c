/* SPDX-License-Identifier: MIT */
#include "cannong_fdt.h"

#include <stdint.h>

#define FDT_MAGIC 0xd00dfeedU
#define FDT_HEADER_BYTES 40U
#define FDT_BEGIN_NODE 1U
#define FDT_END_NODE 2U
#define FDT_PROP 3U
#define FDT_NOP 4U
#define FDT_END 9U

static uint32_t read_be32(uintptr_t address)
{
	return __builtin_bswap32(*(const volatile uint32_t *)address);
}

static int range_inside(uint32_t total, uint32_t offset, uint32_t length)
{
	return offset <= total && length <= total - offset;
}

static int contains_nul(uintptr_t address, uint32_t length)
{
	for (uint32_t i = 0; i < length; i++)
		if (*(const volatile uint8_t *)(address + i) == 0)
			return 1;
	return 0;
}

static uintptr_t align4(uintptr_t address)
{
	return (address + 3U) & ~(uintptr_t)3U;
}

static int overlaps(uint32_t a, uint32_t as, uint32_t b, uint32_t bs)
{
	return a < b + bs && b < a + as;
}

int cannong_fdt_validate(uintptr_t fdt, uint32_t *total_size)
{
	uint32_t total, off_struct, off_strings, off_reserve;
	uint32_t size_struct, size_strings, version, compatible_version;
	uintptr_t structure, structure_end, strings;
	uint32_t reserve_end = 0;
	uint32_t depth = 0, roots = 0;
	int ended = 0;

	if (!fdt || (fdt & 7U) || fdt > UINTPTR_MAX - FDT_HEADER_BYTES)
		return 0;
	if (read_be32(fdt) != FDT_MAGIC)
		return 0;
	total = read_be32(fdt + 4);
	if (total < FDT_HEADER_BYTES || fdt > UINTPTR_MAX - total)
		return 0;
	off_struct = read_be32(fdt + 8);
	off_strings = read_be32(fdt + 12);
	off_reserve = read_be32(fdt + 16);
	version = read_be32(fdt + 20);
	compatible_version = read_be32(fdt + 24);
	size_strings = read_be32(fdt + 32);
	size_struct = read_be32(fdt + 36);
	/* Version 17 defines size_dt_struct at header offset 36, which this parser uses. */
	if (version < 17 || compatible_version > version ||
	    off_struct < FDT_HEADER_BYTES || off_strings < FDT_HEADER_BYTES ||
	    off_reserve < FDT_HEADER_BYTES || (off_struct & 3U) || (off_reserve & 7U) ||
	    !size_struct || !size_strings || !range_inside(total, off_struct, size_struct) ||
	    !range_inside(total, off_strings, size_strings))
		return 0;
	if (overlaps(off_struct, size_struct, off_strings, size_strings))
		return 0;

	for (uint32_t offset = off_reserve; range_inside(total, offset, 16); offset += 16) {
		uint64_t address = (uint64_t)read_be32(fdt + offset) << 32 |
				   read_be32(fdt + offset + 4);
		uint64_t size = (uint64_t)read_be32(fdt + offset + 8) << 32 |
				read_be32(fdt + offset + 12);
		if (!address && !size) {
			reserve_end = offset + 16;
			break;
		}
		if (size > UINT64_MAX - address)
			return 0;
	}
	if (!reserve_end || overlaps(off_reserve, reserve_end - off_reserve,
				      off_struct, size_struct) ||
	    overlaps(off_reserve, reserve_end - off_reserve, off_strings, size_strings))
		return 0;

	structure = fdt + off_struct;
	structure_end = structure + size_struct;
	strings = fdt + off_strings;
	for (uintptr_t cursor = structure; cursor < structure_end;) {
		if (structure_end - cursor < 4)
			return 0;
		uint32_t token = read_be32(cursor);
		cursor += 4;
		if (token == FDT_BEGIN_NODE) {
			uintptr_t name_end = cursor;
			while (name_end < structure_end && *(const volatile uint8_t *)name_end)
				name_end++;
			if (name_end == structure_end)
				return 0;
			if (!depth) {
				if (roots++ || name_end != cursor)
					return 0;
			}
			depth++;
			cursor = align4(name_end + 1);
			if (cursor > structure_end)
				return 0;
		} else if (token == FDT_END_NODE) {
			if (!depth)
				return 0;
			depth--;
		} else if (token == FDT_PROP) {
			if (!depth || structure_end - cursor < 8)
				return 0;
			uint32_t length = read_be32(cursor);
			uint32_t name_offset = read_be32(cursor + 4);
			cursor += 8;
			if (!range_inside((uint32_t)size_struct, (uint32_t)(cursor - structure), length) ||
			    name_offset >= size_strings ||
			    !contains_nul(strings + name_offset, size_strings - name_offset))
				return 0;
			cursor = align4(cursor + length);
			if (cursor > structure_end)
				return 0;
		} else if (token == FDT_NOP) {
			continue;
		} else if (token == FDT_END) {
			if (depth || roots != 1)
				return 0;
			ended = 1;
			break;
		} else {
			return 0;
		}
	}
	if (!ended)
		return 0;
	if (total_size)
		*total_size = total;
	return 1;
}
