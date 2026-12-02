/* SPDX-License-Identifier: MIT */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define CANNONG_PAYLOAD_SEGMENT_LIMIT 64U
#define CANNONG_PAYLOAD_CMDLINE_SIZE 608U

struct cannong_payload_seg {
	uint64_t vmaddr, vmsize, file_off, file_size;
};

struct cannong_payload {
	char magic[8];
	uint32_t version, nsegs;
	uint64_t virt_base, entry_va, adt_off, adt_size, kernel_end;
	uint64_t phys_base, mem_size;
	char cmdline[CANNONG_PAYLOAD_CMDLINE_SIZE];
	struct cannong_payload_seg segs[];
};

_Static_assert(offsetof(struct cannong_payload, segs) == 0x2a8, "MAPPLEPL header layout");
_Static_assert(sizeof(struct cannong_payload_seg) == 32, "MAPPLEPL segment layout");

/* Return a short error string, or NULL for a structurally valid MAPPLEPL.
 * This validates only the serialized container; it does not authorize a jump,
 * choose a physical address, or qualify the ADT or LK handoff. */
static inline const char *cannong_payload_validate(const void *bytes, uint64_t length)
{
	const struct cannong_payload *p = (const struct cannong_payload *)bytes;
	uint64_t table_end;
	int command_line_terminated = 0;
	int entry_is_file_backed = 0;

	if (!bytes || length < sizeof(*p))
		return "truncated payload header";
	if (p->magic[0] != 'M' || p->magic[1] != 'A' || p->magic[2] != 'P' ||
	    p->magic[3] != 'P' || p->magic[4] != 'L' || p->magic[5] != 'E' ||
	    p->magic[6] != 'P' || p->magic[7] != 'L')
		return "no MAPPLEPL payload";
	if (p->version != 1)
		return "unsupported payload version";
	if (!p->nsegs || p->nsegs > CANNONG_PAYLOAD_SEGMENT_LIMIT)
		return "invalid payload segment count";
	table_end = (uint64_t)offsetof(struct cannong_payload, segs) +
		    (uint64_t)p->nsegs * sizeof(struct cannong_payload_seg);
	if (table_end > length)
		return "truncated payload segment table";
	if ((p->adt_off & 7) || p->adt_off < table_end || p->adt_off > length ||
	    p->adt_size > length - p->adt_off)
		return "invalid payload ADT bounds";
	if (!p->virt_base || (p->virt_base & 0xfff) ||
	    p->kernel_end <= p->virt_base || (p->kernel_end & 0xfff) ||
	    p->entry_va < p->virt_base || p->entry_va >= p->kernel_end)
		return "invalid payload virtual range";
	if ((p->phys_base == 0) != (p->mem_size == 0))
		return "incomplete payload physical window";
	if (p->phys_base && ((p->phys_base & 0xfff) ||
	    p->mem_size < p->kernel_end - p->virt_base ||
	    p->mem_size > UINT64_MAX - p->phys_base))
		return "invalid payload physical window";
	for (uint32_t i = 0; i < CANNONG_PAYLOAD_CMDLINE_SIZE; i++)
		if (p->cmdline[i] == 0) {
			command_line_terminated = 1;
			break;
		}
	if (!command_line_terminated)
		return "unterminated payload command line";

	uint64_t previous_vm_end = 0;
	for (uint32_t i = 0; i < p->nsegs; i++) {
		const struct cannong_payload_seg *s = &p->segs[i];
		if (!s->vmsize || (s->vmaddr & 0xfff) || s->file_size > s->vmsize ||
		    (s->file_off & 7) || s->file_off < table_end ||
		    s->file_off > p->adt_off || s->file_size > p->adt_off - s->file_off ||
		    s->vmaddr > p->kernel_end || s->vmsize > p->kernel_end - s->vmaddr ||
		    (i && s->vmaddr < previous_vm_end))
			return "invalid or overlapping payload segment";
		if (i == 0 && s->vmaddr != p->virt_base)
			return "payload virtual base differs from first segment";
		if (s->file_size && p->entry_va >= s->vmaddr &&
		    p->entry_va - s->vmaddr < s->file_size)
			entry_is_file_backed = 1;
		previous_vm_end = s->vmaddr + s->vmsize;
	}
	if (!entry_is_file_backed)
		return "payload entry is not file-backed";
	return NULL;
}
