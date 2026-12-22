#pragma once
/* Win11 10.0.26100 WOW64 PEB64 / TEB64 / RUPP64 shadow-mirror helpers (i386 only). */
#include <stddef.h>
#include <stdint.h>
#include "titania.h"

#if !TT_64
extern uint8_t *tt_peb64_shadow;
extern "C" void tt_peb64_params_sync_std_console(void);

/* Win11 10.0.26100 PEB64 field offsets */
static constexpr size_t PEB64_BitField                         = 0x003u;
static constexpr size_t PEB64_Mutant                           = 0x008u;
static constexpr size_t PEB64_ImageBaseAddress                 = 0x010u;
static constexpr size_t PEB64_CrossProcessFlags                = 0x050u;
static constexpr size_t PEB64_ApiSetMap                        = 0x068u;
static constexpr size_t PEB64_ReadOnlySharedMemoryBase         = 0x088u;
static constexpr size_t PEB64_ReadOnlyStaticServerData         = 0x098u;
static constexpr size_t PEB64_AnsiCodePageData                 = 0x0A0u;
static constexpr size_t PEB64_OemCodePageData                  = 0x0A8u;
static constexpr size_t PEB64_UnicodeCaseTableData             = 0x0B0u;
static constexpr size_t PEB64_NumberOfProcessors               = 0x0B8u;
static constexpr size_t PEB64_NtGlobalFlag                     = 0x0BCu;
static constexpr size_t PEB64_CriticalSectionTimeout           = 0x0C0u;
static constexpr size_t PEB64_HeapSegmentReserve               = 0x0C8u;
static constexpr size_t PEB64_HeapSegmentCommit                = 0x0D0u;
static constexpr size_t PEB64_HeapDeCommitTotalFreeThreshold   = 0x0D8u;
static constexpr size_t PEB64_HeapDeCommitFreeBlockThreshold   = 0x0E0u;
static constexpr size_t PEB64_MaximumNumberOfHeaps             = 0x0ECu;
static constexpr size_t PEB64_GdiDCAttributeList               = 0x108u;
static constexpr size_t PEB64_OSMajorVersion                   = 0x118u;
static constexpr size_t PEB64_OSMinorVersion                   = 0x11Cu;
static constexpr size_t PEB64_OSBuildNumber                    = 0x120u;
static constexpr size_t PEB64_OSPlatformId                     = 0x124u;
static constexpr size_t PEB64_ImageSubsystem                   = 0x128u;
static constexpr size_t PEB64_ImageSubsystemMajorVersion       = 0x12Cu;
static constexpr size_t PEB64_ImageSubsystemMinorVersion       = 0x130u;
static constexpr size_t PEB64_ActiveProcessAffinityMask        = 0x138u;
static constexpr size_t PEB64_SessionId                        = 0x2C0u;
static constexpr size_t PEB64_SystemDefaultActivationContextData = 0x308u;
static constexpr size_t PEB64_ActiveCodePage                   = 0x34Cu;
static constexpr size_t PEB64_OemCodePage                      = 0x34Eu;
static constexpr size_t PEB64_CsrServerReadOnlySharedMemoryBase = 0x380u;
static constexpr size_t PEB64_TppWorkerpList                   = 0x390u;
static constexpr size_t PEB64_PlaceholderCompatibilityMode     = 0x7B0u;

/* Win11 10.0.26100 TEB64 field offsets (teb64 == teb32 - 0x2000) */
static constexpr size_t TEB64_NtTibVersion                     = 0x020u;
static constexpr size_t TEB64_CurrentLocale                    = 0x108u;
static constexpr size_t TEB64_RealClientId                     = 0x7D8u;
static constexpr size_t TEB64_GdiClientPID                     = 0x7F0u;
static constexpr size_t TEB64_GdiClientTID                     = 0x7F4u;
static constexpr size_t TEB64_CurrentIdealProcessor            = 0x1744u;
static constexpr size_t TEB64_SameTebFlags                     = 0x17EEu;

static inline void tt_peb64_store_u8(size_t off, uint8_t v)
{
    if (tt_peb64_shadow) __atomic_store_n((uint8_t *)(tt_peb64_shadow + off), v, __ATOMIC_RELEASE);
}
static inline void tt_peb64_store_u16(size_t off, uint16_t v)
{
    if (tt_peb64_shadow) __atomic_store_n((uint16_t *)(tt_peb64_shadow + off), v, __ATOMIC_RELEASE);
}
static inline void tt_peb64_store_u32(size_t off, uint32_t v)
{
    if (tt_peb64_shadow) __atomic_store_n((uint32_t *)(tt_peb64_shadow + off), v, __ATOMIC_RELEASE);
}
static inline void tt_peb64_store_u64(size_t off, uint64_t v)
{
    if (tt_peb64_shadow) __atomic_store_n((uint64_t *)(tt_peb64_shadow + off), v, __ATOMIC_RELEASE);
}
static inline void tt_peb64_store_ptr(size_t off, const void *p)
{
    tt_peb64_store_u64(off, (uint64_t)(uintptr_t)p);
}
static inline void tt_peb64_or_u8(size_t off, uint8_t bits)
{
    if (tt_peb64_shadow) __atomic_fetch_or((uint8_t *)(tt_peb64_shadow + off), bits, __ATOMIC_RELEASE);
}
static inline void tt_peb64_or_u32(size_t off, uint32_t bits)
{
    if (tt_peb64_shadow) __atomic_fetch_or((uint32_t *)(tt_peb64_shadow + off), bits, __ATOMIC_RELEASE);
}
static inline void tt_peb64_and_u32(size_t off, uint32_t mask)
{
    if (tt_peb64_shadow) __atomic_fetch_and((uint32_t *)(tt_peb64_shadow + off), mask, __ATOMIC_ACQ_REL);
}
static inline uint8_t *tt_teb64_of(uint8_t *teb32)
{
    return teb32 ? (teb32 - 0x2000u) : nullptr;
}
#endif
