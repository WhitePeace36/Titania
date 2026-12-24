#pragma once
/* The result of a finished call in the program's IO_STATUS_BLOCK (writable, any alignment): Status and Information. Status shares 8
 * bytes with a pointer on x64, and the 4 behind it stay what they were (bug: a whole block of our own was copied over them). */
#include "titania.h"
#include <string.h>

static inline void tt_iosb_store(void *io, NTSTATUS st, ULONG_PTR info)
{
    memcpy(io, &st, sizeof st);
    memcpy((uint8_t *)io + sizeof(void *), &info, sizeof info);
}
