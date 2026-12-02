/* SPDX-License-Identifier: MIT */
#pragma once

#include <stdint.h>

/* Check the complete serialized FDT structure and return its declared size. */
int cannong_fdt_validate(uintptr_t fdt, uint32_t *total_size);
