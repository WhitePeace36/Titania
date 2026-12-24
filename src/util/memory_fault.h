/* The filter for a tt_seh_guard around code of the program whose memory faults Windows swallows (the last Release of an object). */
#pragma once
#include "titania.h"

namespace tt {

/* an access violation, or a page of a file view that cannot be read (STATUS_IN_PAGE_ERROR) */
inline bool memory_fault(const EXCEPTION_RECORD *rec, void *) { return rec && (rec->ExceptionCode == 0xC0000005u || rec->ExceptionCode == 0xC0000006u); }

} // namespace tt
