#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "../loader/mapple/cannong_payload.h"

#define VA UINT64_C(0xfffffff007004000)

static unsigned char image[4096];

static struct cannong_payload *valid_payload(void)
{
	memset(image, 0, sizeof(image));
	struct cannong_payload *p = (struct cannong_payload *)image;
	memcpy(p->magic, "MAPPLEPL", 8);
	p->version = 1;
	p->nsegs = 1;
	p->virt_base = VA;
	p->entry_va = VA + 0x100;
	p->adt_off = offsetof(struct cannong_payload, segs) + sizeof(struct cannong_payload_seg) + 0x200;
	p->kernel_end = VA + 0x1000;
	p->segs[0] = (struct cannong_payload_seg){ VA, 0x1000,
		offsetof(struct cannong_payload, segs) + sizeof(struct cannong_payload_seg), 0x200 };
	return p;
}

int main(void)
{
	struct cannong_payload *p = valid_payload();
	assert(offsetof(struct cannong_payload, segs) == 0x2a8);
	assert(cannong_payload_validate(image, p->adt_off) == NULL);
	assert(cannong_payload_validate(image, offsetof(struct cannong_payload, segs) - 1) != NULL);

	p = valid_payload();
	p->nsegs = CANNONG_PAYLOAD_SEGMENT_LIMIT + 1;
	assert(cannong_payload_validate(image, sizeof(image)) != NULL);

	p = valid_payload();
	assert(cannong_payload_validate(image, offsetof(struct cannong_payload, segs)) != NULL);

	p = valid_payload();
	p->entry_va = VA + 0x300;
	assert(cannong_payload_validate(image, p->adt_off) != NULL);

	p = valid_payload();
	p->segs[0].file_size = p->adt_off;
	assert(cannong_payload_validate(image, p->adt_off) != NULL);

	p = valid_payload();
	p->adt_off = UINT64_MAX - 7;
	assert(cannong_payload_validate(image, sizeof(image)) != NULL);

	p = valid_payload();
	p->phys_base = 0x40000000;
	assert(cannong_payload_validate(image, p->adt_off) != NULL);

	p = valid_payload();
	p->phys_base = 0x40000001;
	p->mem_size = 0x2000;
	assert(cannong_payload_validate(image, p->adt_off) != NULL);

	p = valid_payload();
	p->phys_base = UINT64_MAX - 0xfff;
	p->mem_size = 0x2000;
	assert(cannong_payload_validate(image, p->adt_off) != NULL);

	p = valid_payload();
	p->segs[0].vmaddr = VA + 0x1000;
	assert(cannong_payload_validate(image, p->adt_off) != NULL);

	p = valid_payload();
	p->nsegs = 2;
	p->kernel_end = VA + 0x2000;
	p->adt_off = offsetof(struct cannong_payload, segs) + 2 * sizeof(struct cannong_payload_seg) + 0x300;
	p->segs[0].file_off = offsetof(struct cannong_payload, segs) + 2 * sizeof(struct cannong_payload_seg);
	p->segs[0].file_size = 0x200;
	p->segs[1] = (struct cannong_payload_seg){ VA + 0x800, 0x1000,
		p->segs[0].file_off + p->segs[0].file_size, 0x100 };
	assert(cannong_payload_validate(image, p->adt_off) != NULL);
	return 0;
}
