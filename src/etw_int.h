/* etw_int.h: internal declarations shared between src/etw.cpp and src/tdh.cpp */
#pragma once

#include "titania.h"
#include "com.h"
#include <string>
#include <vector>

struct tt_etw_provider_info {
    GUID guid;
    std::string name;   /* UTF-8, from EventProviderSetTraits if set, else empty */
    bool classic;       /* true: RegisterTraceGuids (MOF/WPP), false: EventRegister */
};

/* Snapshot of unique registered ETW providers (for TdhEnumerateProviders / Tdh* lookups). */
std::vector<tt_etw_provider_info> tt_etw_snapshot_providers(void);
bool tt_etw_find_provider(const GUID &guid, tt_etw_provider_info *out);
ULONG tt_etw_trace_event_instance(ULONG64 logger, const void *hdr, const void *inst, const void *parent);
NTSTATUS tt_etw_nt_trace_control(ULONG code, const void *in_buf, ULONG in_len,
                                 void *out_buf, ULONG out_len, ULONG *ret_len);
