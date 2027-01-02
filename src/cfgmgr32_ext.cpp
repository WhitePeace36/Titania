/*
 * cfgmgr32 / setupapi extended Configuration Manager APIs:
 *
 *  - Range Lists (RANGE_LIST / RANGE_ELEMENT): sorted disjoint inclusive 64-bit
 *    interval sets (CM_Create_Range_List, CM_Free_Range_List, CM_Add_Range,
 *    CM_Delete_Range, CM_Dup_Range_List, CM_First_Range, CM_Next_Range,
 *    CM_Find_Range, CM_Intersect_Range_List, CM_Invert_Range_List,
 *    CM_Merge_Range_List, CM_Test_Range_Available) with overflow-checked 64-bit
 *    DWORDLONG arithmetic and leak-free RANGE_ELEMENT cursors.
 *  - Logical Configurations & Resource Descriptors (LOG_CONF / RES_DES /
 *    CONFLICT_LIST): per-devnode typed logical configurations ordered by
 *    priority, resource descriptor lists, and cross-devnode conflict detection.
 *  - Hardware Profiles, Global State, DevNode State & Registry Keys:
 *    CM_Get_Global_State{,_Ex}, CM_Get_Hardware_Profile_Info{,_Ex}A/W,
 *    CM_Get_HW_Prof_Flags{,_Ex}A/W, CM_Set_HW_Prof_Flags{,_Ex}A/W,
 *    CM_Add_ID{,_Ex}A/W, CM_Enable/Disable/Setup_DevNode{,_Ex},
 *    CM_Query_And_Remove_SubTree{,_Ex}A/W, CM_Request_Device_Eject{,_Ex}A/W,
 *    CM_Delete_DevNode_Key{,_Ex}, CM_Delete_Class_Key{,_Ex},
 *    CM_Delete_Device_Interface_Key{,_Ex}A/W,
 *    CM_Get_Device_Interface_Alias_ExA/W, CM_Is_Version_Available{,_Ex},
 *    CM_Is_Dock_Station_Present{,_Ex}, CM_Set_DevNode_Problem{,_Ex},
 *    CM_Run_Detection{,_Ex}, CM_Query_Arbitrator_Free_{Data,Size}{,_Ex},
 *    CM_Register_Device_Driver{,_Ex}.
 *
 * Exported from BOTH cfgmgr32.dll and setupapi.dll (disjoint from src/devenum.cpp).
 */
#include "titania.h"
#include "util/nosuspend.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/code_ptr.h"
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/random.h"
#include "util/sized_read.h"
#include "util/try_alloc.h"
#include "util/io_threads.h"
#include "util/sysv_lock.h"
extern void tt_devenum_delete_custom_devnode_prop(DWORD dn, const void *fmtid_16, DWORD pid);   /* devenum.cpp */
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <list>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

typedef DWORD CONFIGRET;
typedef LONG HRESULT;
constexpr HRESULT S_OK_          = 0;
constexpr HRESULT E_INVALIDARG_  = (HRESULT)0x80070057u;
constexpr HRESULT E_OUTOFMEMORY_ = (HRESULT)0x8007000Eu;
constexpr HRESULT E_HANDLE_      = (HRESULT)0x80070006u;
#ifndef S_OK
#define S_OK S_OK_
#endif
#ifndef E_INVALIDARG
#define E_INVALIDARG E_INVALIDARG_
#endif
#ifndef E_OUTOFMEMORY
#define E_OUTOFMEMORY E_OUTOFMEMORY_
#endif
#ifndef E_HANDLE
#define E_HANDLE E_HANDLE_
#endif
typedef DWORD DEVINST;
typedef DWORD DEVNODE;
typedef DWORD_PTR LOG_CONF;
typedef DWORD_PTR RANGE_LIST;
typedef DWORD_PTR RANGE_ELEMENT;
typedef DWORD_PTR RES_DES;
typedef ULONG_PTR CONFLICT_LIST;
typedef ULONG RESOURCEID;
typedef ULONG PRIORITY;
typedef ULONG PNP_VETO_TYPE;
typedef uint64_t DWORDLONG;
typedef HANDLE HMACHINE;
typedef HANDLE HKEY_;

constexpr CONFIGRET CR_SUCCESS                  = 0x00;
constexpr CONFIGRET CR_OUT_OF_MEMORY            = 0x02;
constexpr CONFIGRET CR_INVALID_POINTER          = 0x03;
constexpr CONFIGRET CR_INVALID_FLAG             = 0x04;
constexpr CONFIGRET CR_INVALID_DEVNODE          = 0x05;
constexpr CONFIGRET CR_INVALID_RES_DES          = 0x06;
constexpr CONFIGRET CR_INVALID_LOG_CONF         = 0x07;
constexpr CONFIGRET CR_INVALID_RESOURCEID       = 0x0B;
constexpr CONFIGRET CR_NO_SUCH_DEVNODE          = 0x0D;
constexpr CONFIGRET CR_NO_MORE_LOG_CONF         = 0x0E;
constexpr CONFIGRET CR_NO_MORE_RES_DES          = 0x0F;
constexpr CONFIGRET CR_INVALID_RANGE_LIST       = 0x11;
constexpr CONFIGRET CR_INVALID_RANGE            = 0x12;
constexpr CONFIGRET CR_FAILURE                  = 0x13;
constexpr CONFIGRET CR_BUFFER_SMALL             = 0x1A;
constexpr CONFIGRET CR_REGISTRY_ERROR           = 0x1D;
constexpr CONFIGRET CR_INVALID_DEVICE_ID        = 0x1E;
constexpr CONFIGRET CR_INVALID_DATA             = 0x1F;
constexpr CONFIGRET CR_NO_MORE_HW_PROFILES      = 0x23;
constexpr CONFIGRET CR_NO_SUCH_VALUE            = 0x25;
constexpr CONFIGRET CR_NO_SUCH_REGISTRY_KEY     = 0x2E;
constexpr CONFIGRET CR_ACCESS_DENIED            = 0x33;
constexpr CONFIGRET CR_NO_SUCH_DEVICE_INTERFACE = 0x37;
constexpr CONFIGRET CR_INVALID_CONFLICT_LIST    = 0x39;
constexpr CONFIGRET CR_INVALID_INDEX            = 0x3A;
constexpr CONFIGRET CR_INVALID_STRUCTURE_SIZE   = 0x3B;

constexpr ULONG CM_ADD_RANGE_ADDIFCONFLICT      = 0x00000000;
constexpr ULONG CM_ADD_RANGE_DONOTADDIFCONFLICT = 0x00000001;
constexpr ULONG CM_ADD_RANGE_BITS               = 0x00000001;

constexpr ULONG BASIC_LOG_CONF                  = 0;
constexpr ULONG FILTERED_LOG_CONF               = 1;
constexpr ULONG ALLOC_LOG_CONF                  = 2;
constexpr ULONG BOOT_LOG_CONF                   = 3;
constexpr ULONG FORCED_LOG_CONF                 = 4;
constexpr ULONG OVERRIDE_LOG_CONF               = 5;
constexpr ULONG NUM_LOG_CONF                    = 6;
constexpr ULONG LOG_CONF_BITS                   = 0x00000007;
constexpr ULONG PRIORITY_EQUAL_FIRST            = 0x00000008;

constexpr RESOURCEID ResType_All                = 0x00000000;
constexpr RESOURCEID ResType_None               = 0x00000000;
constexpr RESOURCEID ResType_Mem                = 0x00000001;
constexpr RESOURCEID ResType_IO                 = 0x00000002;
constexpr RESOURCEID ResType_DMA                = 0x00000003;
constexpr RESOURCEID ResType_IRQ                = 0x00000004;
constexpr RESOURCEID ResType_BusNumber          = 0x00000006;
constexpr RESOURCEID ResType_MemLarge           = 0x00000007;

constexpr ULONG CM_CDMASK_DEVINST               = 0x00000001;
constexpr ULONG CM_CDMASK_RESDES                = 0x00000002;
constexpr ULONG CM_CDMASK_FLAGS                 = 0x00000004;
constexpr ULONG CM_CDMASK_DESCRIPTION           = 0x00000008;
constexpr ULONG CM_CDMASK_VALID                 = 0x0000000F;
constexpr ULONG CM_CDFLAGS_DRIVER               = 0x00000001;

constexpr ULONG CM_GLOBAL_STATE_CAN_DO_UI          = 0x00000001;
constexpr ULONG CM_GLOBAL_STATE_SERVICES_AVAILABLE = 0x00000004;

constexpr ULONG CM_HWPI_NOT_DOCKABLE            = 0x00000000;
constexpr ULONG CM_SET_HW_PROF_FLAGS_BITS       = 0x00000001;
constexpr ULONG CSCONFIGFLAG_BITS               = 0x00000007;
constexpr ULONG CM_ADD_ID_HARDWARE              = 0x00000000;
constexpr ULONG CM_ADD_ID_COMPATIBLE            = 0x00000001;
constexpr ULONG CM_ADD_ID_BITS                  = 0x00000001;
constexpr ULONG CM_DRP_HARDWAREID               = 0x00000002;
constexpr ULONG CM_DRP_COMPATIBLEIDS            = 0x00000003;
constexpr ULONG CM_DISABLE_VALID_BITS           = 0x0000000F; /* CM_DISABLE_BITS | CM_DISABLE_PERSIST */
constexpr ULONG CM_SETUP_MAX                    = 0x00000008; /* CM_SETUP_DEVNODE_CONFIG_RESET */
constexpr ULONG CM_REMOVE_VALID_BITS            = 0x00000007; /* CM_REMOVE_BITS | CM_REMOVE_DISABLE */
constexpr ULONG CM_DELETE_CLASS_SUBKEYS         = 0x00000001;
constexpr ULONG CM_DELETE_CLASS_INTERFACE       = 0x00000002;
constexpr ULONG CM_DELETE_CLASS_BITS            = 0x00000003;
constexpr ULONG CM_SET_DEVNODE_PROBLEM_OVERRIDE = 0x00000001;
constexpr ULONG CM_SET_DEVNODE_PROBLEM_BITS     = 0x00000001;
constexpr ULONG CM_DETECT_BITS                  = 0x80000007;
constexpr ULONG CM_QUERY_ARBITRATOR_BITS        = 0x00000001;
constexpr ULONG CM_REGISTER_DEVICE_DRIVER_BITS  = 0x00000003;
constexpr ULONG MAX_CONFIG_VALUE                = 9999;
constexpr ULONG MAX_PROFILE_LEN                 = 80;
constexpr ULONG MAX_PATH_                       = 260;
constexpr WORD  CONFIGMG_VERSION_               = 0x0400;

#define CM_LOCAL_ONLY(m) do { if (m) return CR_ACCESS_DENIED; } while (0)

struct GUID_ { DWORD d1; WORD d2, d3; BYTE d4[8]; };

/* CONFLICT_DETAILS_{A,W}: declared outside pshpack1 in cfgmgr32.h (default ABI alignment) */
struct CONFLICT_DETAILS_A_ {
    ULONG   CD_ulSize;
    ULONG   CD_ulMask;
    DEVINST CD_dnDevInst;
    RES_DES CD_rdResDes;
    ULONG   CD_ulFlags;
    char    CD_szDescription[MAX_PATH_];
};
struct CONFLICT_DETAILS_W_ {
    ULONG   CD_ulSize;
    ULONG   CD_ulMask;
    DEVINST CD_dnDevInst;
    RES_DES CD_rdResDes;
    ULONG   CD_ulFlags;
    WCHAR   CD_szDescription[MAX_PATH_];
};
#ifdef __x86_64__
static_assert(sizeof(CONFLICT_DETAILS_A_) == 288, "CONFLICT_DETAILS_A x64 size");
static_assert(sizeof(CONFLICT_DETAILS_W_) == 552, "CONFLICT_DETAILS_W x64 size");
static_assert(offsetof(CONFLICT_DETAILS_A_, CD_rdResDes) == 16, "CONFLICT_DETAILS_A x64 rdResDes");
static_assert(offsetof(CONFLICT_DETAILS_A_, CD_szDescription) == 28, "CONFLICT_DETAILS_A x64 desc");
#else
static_assert(sizeof(CONFLICT_DETAILS_A_) == 280, "CONFLICT_DETAILS_A i386 size");
static_assert(sizeof(CONFLICT_DETAILS_W_) == 540, "CONFLICT_DETAILS_W i386 size");
static_assert(offsetof(CONFLICT_DETAILS_A_, CD_rdResDes) == 12, "CONFLICT_DETAILS_A i386 rdResDes");
static_assert(offsetof(CONFLICT_DETAILS_A_, CD_szDescription) == 20, "CONFLICT_DETAILS_A i386 desc");
#endif

#pragma pack(push, 1)
struct HWPROFILEINFO_A_ {
    ULONG HWPI_ulHWProfile;
    char  HWPI_szFriendlyName[MAX_PROFILE_LEN];
    DWORD HWPI_dwFlags;
};
struct HWPROFILEINFO_W_ {
    ULONG HWPI_ulHWProfile;
    WCHAR HWPI_szFriendlyName[MAX_PROFILE_LEN];
    DWORD HWPI_dwFlags;
};
#pragma pack(pop)
static_assert(sizeof(HWPROFILEINFO_A_) == 88, "HWPROFILEINFO_A size");
static_assert(sizeof(HWPROFILEINFO_W_) == 168, "HWPROFILEINFO_W size");

/* ------------------------------------------------------------------ helpers */

#define CFGMGR_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })

bool probe_read_astr(const char *s, std::string &out)
{
    return tt_peek_guest_astr(s, out);
}

bool probe_read_wstr(const WCHAR *s, std::u16string &out)
{
    return tt_peek_guest_wstr(s, out);
}

std::u16string acp_to_u16(const std::string &s)
{
    if (s.empty()) return {};
    WCHAR *w = tt_acp2w(s.c_str(), (int)s.size());
    if (!w) return {};
    std::u16string r((const char16_t *)w);
    free(w);
    return r;
}

std::string u16_to_acp(const std::u16string &s)
{
    if (s.empty()) return {};
    char *a = tt_w2acp((const WCHAR *)s.c_str(), (int)s.size());
    if (!a) return {};
    std::string r(a);
    free(a);
    return r;
}

std::string u16_to_utf8(const std::u16string &s)
{
    if (s.empty()) return {};
    char *u = tt_w2u((const WCHAR *)s.c_str(), (int)s.size());
    if (!u) return {};
    std::string r(u);
    free(u);
    return r;
}

std::u16string utf8_to_u16(const std::string &s)
{
    if (s.empty()) return {};
    WCHAR *w = tt_u2w(s.c_str(), (int)s.size());
    if (!w) return {};
    std::u16string r((const char16_t *)w);
    free(w);
    return r;
}

std::string upper_ascii(const std::string &s)
{
    std::string r = s;
    for (char &c : r) c = static_cast<char>(tt_ascii_toupper(static_cast<unsigned char>(c)));
    return r;
}

std::u16string upper_u16(const std::u16string &s)
{
    return tt_u16_ascii_upper(s);
}

std::string guid_to_str(const GUID_ &g)
{
    return tt_guid_format_a(g, true, true);
}

/* Validate DEVINST against devenum.cpp via CM_Get_Device_ID_Size */
static __attribute__((noinline)) bool validate_devinst(DEVINST dn)
{
    if (!dn) return false;
    typedef CONFIGRET (WINAPI *fn_t)(ULONG *, DEVINST, ULONG);
    auto fn = CFGMGR_API("cfgmgr32", "CM_Get_Device_ID_Size", fn_t);
    if (!fn) return false;
    ULONG sz = 0;
    return fn(&sz, dn, 0) == CR_SUCCESS;
}

bool get_devinst_id_w(DEVINST dn, std::u16string &id_out)
{
    typedef CONFIGRET (WINAPI *sz_t)(ULONG *, DEVINST, ULONG);
    typedef CONFIGRET (WINAPI *get_t)(DEVINST, WCHAR *, ULONG, ULONG);
    auto fn_sz = CFGMGR_API("cfgmgr32", "CM_Get_Device_ID_Size", sz_t);
    auto fn_get = CFGMGR_API("cfgmgr32", "CM_Get_Device_IDW", get_t);
    if (!fn_sz || !fn_get) return false;
    ULONG sz = 0;
    if (fn_sz(&sz, dn, 0) != CR_SUCCESS) return false;
    std::vector<WCHAR> buf(sz + 2, 0);
    if (fn_get(dn, buf.data(), (ULONG)buf.size(), 0) != CR_SUCCESS) return false;
    id_out.assign((const char16_t *)buf.data());
    return true;
}

const HKEY_ HKEY_LOCAL_MACHINE_   = (HKEY_)(LONG_PTR)(LONG)0x80000002;
const HKEY_ HKEY_CURRENT_USER_    = (HKEY_)(LONG_PTR)(LONG)0x80000001;
const HKEY_ HKEY_CURRENT_CONFIG_  = (HKEY_)(LONG_PTR)(LONG)0x80000005;

/* ================================================================== 1. Range Lists */

struct Interval {
    DWORDLONG start;
    DWORDLONG end;
};

struct RangeListObj {
    std::vector<Interval> ranges; /* sorted, disjoint, non-adjacent */
};

pthread_mutex_t g_range_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uint32_t, RangeListObj *> g_ranges;
uint32_t g_next_range_id = 1;

RangeListObj *range_of_locked(RANGE_LIST rlh)
{
    if (!rlh || rlh > 0xFFFFu) return nullptr;
    auto it = g_ranges.find((uint32_t)rlh);
    return it == g_ranges.end() ? nullptr : it->second;
}

/* Pack (range_list_id, next_index) into RANGE_ELEMENT without heap allocation.
 * On i386 DWORD_PTR is 32 bits: 16 bits list id (1..65535) + 16 bits index (0..65535).
 * On x64 DWORD_PTR is 64 bits: 32 bits list id + 32 bits index. */
RANGE_ELEMENT encode_range_elem(uint32_t id, size_t next_idx)
{
#ifdef __x86_64__
    if (next_idx > 0xFFFFFFFFu) return 0;
    return ((RANGE_ELEMENT)id << 32) | (RANGE_ELEMENT)next_idx;
#else
    if (next_idx > 0xFFFFu) return 0;
    return ((RANGE_ELEMENT)(id & 0xFFFFu) << 16) | (RANGE_ELEMENT)next_idx;
#endif
}

bool decode_range_elem(RANGE_ELEMENT el, uint32_t &id, size_t &idx)
{
    if (!el) return false;
#ifdef __x86_64__
    id = (uint32_t)(el >> 32);
    idx = (size_t)(el & 0xFFFFFFFFu);
#else
    id = (uint32_t)((el >> 16) & 0xFFFFu);
    idx = (size_t)(el & 0xFFFFu);
#endif
    return id != 0;
}

bool intervals_overlap(const std::vector<Interval> &v, DWORDLONG start, DWORDLONG end)
{
    /* Binary search: find first interval with iv.end >= start */
    auto it = std::lower_bound(v.begin(), v.end(), start,
                               [](const Interval &iv, DWORDLONG s) { return iv.end < s; });
    return it != v.end() && it->start <= end;
}

bool lists_overlap(const std::vector<Interval> &a, const std::vector<Interval> &b)
{
    size_t i = 0, j = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i].end < b[j].start) { i++; continue; }
        if (b[j].end < a[i].start) { j++; continue; }
        return true;
    }
    return false;
}

/* Merge a vector of intervals into canonical sorted disjoint non-adjacent form */
void canonicalize_intervals(std::vector<Interval> &v)
{
    if (v.size() <= 1) return;
    std::sort(v.begin(), v.end(), [](const Interval &a, const Interval &b) {
        return a.start < b.start || (a.start == b.start && a.end < b.end);
    });
    size_t w = 0;
    for (size_t i = 1; i < v.size(); i++) {
        Interval &cur = v[w];
        const Interval &nxt = v[i];
        /* Overlap or adjacent (overflow-safe when cur.end == UINT64_MAX) */
        if (nxt.start <= cur.end || (cur.end < UINT64_MAX && cur.end + 1 >= nxt.start)) {
            if (nxt.end > cur.end) cur.end = nxt.end;
        } else {
            v[++w] = nxt;
        }
    }
    v.resize(w + 1);
}

/* Align `val` up according to `alignment` (supports 0/1/~0ULL = unaligned,
 * power-of-2 stride like 0x1000, Windows MR_Align mask like ~0xFFFULL, or general stride). */
bool align_up_range(DWORDLONG val, DWORDLONG alignment, DWORDLONG &out)
{
    if (alignment == 0 || alignment == 1 || alignment == UINT64_MAX) {
        out = val;
        return true;
    }
    /* Power-of-2 stride: e.g. 0x1000 */
    if ((alignment & (alignment - 1)) == 0) {
        DWORDLONG mask = alignment - 1;
        DWORDLONG tmp = 0;
        if (__builtin_add_overflow(val, mask, &tmp)) return false;
        out = tmp & ~mask;
        return true;
    }
    /* Windows MR_Align bitmask: high bits 1, low bits 0 (e.g. 0xFFFFFFFFFFFFF000ULL) */
    DWORDLONG inv = ~alignment;
    if ((inv & (inv + 1)) == 0) {
        DWORDLONG tmp = 0;
        if (__builtin_add_overflow(val, inv, &tmp)) return false;
        out = tmp & alignment;
        return true;
    }
    /* General nonzero stride */
    DWORDLONG rem = val % alignment;
    if (rem == 0) { out = val; return true; }
    DWORDLONG delta = alignment - rem;
    return !__builtin_add_overflow(val, delta, &out);
}

static WINAPI CONFIGRET tt_CM_Create_Range_List(RANGE_LIST *prlh, ULONG ulFlags)
{
    if (!prlh || !tt_mem_writable(prlh, sizeof(*prlh))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_range_lock);
    uint32_t id = 0;
    for (uint32_t tries = 0; tries < 0xFFFFu; tries++) {
        uint32_t cand = g_next_range_id++;
        if (g_next_range_id == 0 || g_next_range_id > 0xFFFFu) g_next_range_id = 1;
        if (cand >= 1 && cand <= 0xFFFFu && !g_ranges.count(cand)) { id = cand; break; }
    }
    if (!id) return CR_OUT_OF_MEMORY;
    RangeListObj *obj = new (std::nothrow) RangeListObj;
    if (!obj) return CR_OUT_OF_MEMORY;
    if (!tt::try_hash_insert_probe(g_ranges)) { l.unlock(); delete obj; return CR_OUT_OF_MEMORY; }
    g_ranges[id] = obj;
    l.unlock();
    RANGE_LIST out_rlh = (RANGE_LIST)id;
    if (!tt_probe_poke_copy(prlh, &out_rlh, sizeof out_rlh)) {
        RangeListObj *doomed = nullptr;
        {
            tt::SysvScopedLock gl(g_range_lock);
            auto it = g_ranges.find(id);
            if (it != g_ranges.end() && it->second == obj) {
                doomed = it->second;
                g_ranges.erase(it);
            }
        }
        delete doomed;
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Free_Range_List(RANGE_LIST rlh, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    RangeListObj *obj = nullptr;
    {
        tt::SysvScopedLock l(g_range_lock);
        if (!rlh || rlh > 0xFFFFu) return CR_INVALID_RANGE_LIST;
        auto it = g_ranges.find((uint32_t)rlh);
        if (it == g_ranges.end()) return CR_INVALID_RANGE_LIST;
        obj = it->second;
        g_ranges.erase(it);
    }
    delete obj;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Add_Range(DWORDLONG ullStartValue, DWORDLONG ullEndValue, RANGE_LIST rlh, ULONG ulFlags)
{
    if (ulFlags & ~CM_ADD_RANGE_BITS) return CR_INVALID_FLAG;
    if (ullStartValue > ullEndValue) return CR_INVALID_RANGE;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;
    if ((ulFlags & CM_ADD_RANGE_DONOTADDIFCONFLICT) && intervals_overlap(obj->ranges, ullStartValue, ullEndValue))
        return CR_FAILURE;
    if (!tt::try_vec_grow(obj->ranges, obj->ranges.size() + 1))
        return CR_OUT_OF_MEMORY;
    obj->ranges.push_back({ ullStartValue, ullEndValue });
    canonicalize_intervals(obj->ranges);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Delete_Range(DWORDLONG ullStartValue, DWORDLONG ullEndValue, RANGE_LIST rlh, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    if (ullStartValue > ullEndValue) return CR_INVALID_RANGE;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;
    std::vector<Interval> out;
    if (!tt::try_vec_grow(out, obj->ranges.size() + 1))
        return CR_OUT_OF_MEMORY;
    for (const Interval &iv : obj->ranges) {
        if (iv.end < ullStartValue || iv.start > ullEndValue) {
            out.push_back(iv);
        } else {
            if (iv.start < ullStartValue) out.push_back({ iv.start, ullStartValue - 1 });
            if (iv.end > ullEndValue) out.push_back({ ullEndValue + 1, iv.end });
        }
    }
    obj->ranges.swap(out);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Dup_Range_List(RANGE_LIST rlhOld, RANGE_LIST rlhNew, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *src = range_of_locked(rlhOld);
    RangeListObj *dst = range_of_locked(rlhNew);
    if (!src || !dst) return CR_INVALID_RANGE_LIST;
    if (src != dst) dst->ranges = src->ranges;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_First_Range(RANGE_LIST rlh, DWORDLONG *pullStart, DWORDLONG *pullEnd,
                                          RANGE_ELEMENT *preElement, ULONG ulFlags)
{
    if (!pullStart || !pullEnd || !preElement ||
        !tt_mem_writable(pullStart, sizeof(*pullStart)) ||
        !tt_mem_writable(pullEnd, sizeof(*pullEnd)) ||
        !tt_mem_writable(preElement, sizeof(*preElement)))
        return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;
    if (obj->ranges.empty()) {
        l.unlock();
        *preElement = 0;
        return CR_FAILURE;
    }
    DWORDLONG s = obj->ranges[0].start, e = obj->ranges[0].end;
    l.unlock();
    *pullStart = s;
    *pullEnd = e;
    *preElement = encode_range_elem((uint32_t)rlh, 1);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Next_Range(RANGE_ELEMENT *preElement, DWORDLONG *pullStart,
                                         DWORDLONG *pullEnd, ULONG ulFlags)
{
    if (!preElement || !pullStart || !pullEnd ||
        !tt_mem_writable(preElement, sizeof(*preElement)) ||
        !tt_mem_writable(pullStart, sizeof(*pullStart)) ||
        !tt_mem_writable(pullEnd, sizeof(*pullEnd)))
        return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    uint32_t id = 0;
    size_t idx = 0;
    if (!decode_range_elem(*preElement, id, idx)) return CR_FAILURE;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *obj = range_of_locked((RANGE_LIST)id);
    if (!obj) {
        l.unlock();
        *preElement = 0;
        return CR_INVALID_RANGE_LIST;
    }
    if (idx >= obj->ranges.size()) {
        l.unlock();
        *preElement = 0;
        return CR_FAILURE;
    }
    DWORDLONG s = obj->ranges[idx].start, e = obj->ranges[idx].end;
    l.unlock();
    *pullStart = s;
    *pullEnd = e;
    *preElement = encode_range_elem(id, idx + 1);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Test_Range_Available(DWORDLONG ullStartValue, DWORDLONG ullEndValue,
                                                   RANGE_LIST rlh, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    if (ullStartValue > ullEndValue) return CR_INVALID_RANGE;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;
    return intervals_overlap(obj->ranges, ullStartValue, ullEndValue) ? CR_FAILURE : CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Find_Range(DWORDLONG *pullStart, DWORDLONG ullStart, ULONG ulLength,
                                         DWORDLONG ullAlignment, DWORDLONG ullEnd, RANGE_LIST rlh, ULONG ulFlags)
{
    if (!pullStart || !tt_mem_writable(pullStart, sizeof(*pullStart))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (ulLength == 0 || ullStart > ullEnd) return CR_INVALID_RANGE;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;

    DWORDLONG span = (DWORDLONG)(ulLength - 1);
    DWORDLONG cand = 0;
    if (!align_up_range(ullStart, ullAlignment, cand)) return CR_FAILURE;

    for (const Interval &iv : obj->ranges) {
        DWORDLONG cand_end = 0;
        if (__builtin_add_overflow(cand, span, &cand_end) || cand_end > ullEnd)
            return CR_FAILURE;
        if (iv.end < cand) continue;
        if (cand_end < iv.start) {
            l.unlock();
            *pullStart = cand;
            return CR_SUCCESS;
        }
        if (iv.end == UINT64_MAX) return CR_FAILURE;
        if (!align_up_range(iv.end + 1, ullAlignment, cand)) return CR_FAILURE;
    }
    DWORDLONG cand_end = 0;
    if (__builtin_add_overflow(cand, span, &cand_end) || cand_end > ullEnd)
        return CR_FAILURE;
    l.unlock();
    *pullStart = cand;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Intersect_Range_List(RANGE_LIST rlhOld1, RANGE_LIST rlhOld2,
                                                   RANGE_LIST rlhNew, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *a = range_of_locked(rlhOld1);
    RangeListObj *b = range_of_locked(rlhOld2);
    RangeListObj *dst = range_of_locked(rlhNew);
    if (!a || !b || !dst) return CR_INVALID_RANGE_LIST;
    std::vector<Interval> out;
    size_t i = 0, j = 0;
    while (i < a->ranges.size() && j < b->ranges.size()) {
        DWORDLONG lo = std::max(a->ranges[i].start, b->ranges[j].start);
        DWORDLONG hi = std::min(a->ranges[i].end, b->ranges[j].end);
        if (lo <= hi) {
            if (!tt::try_vec_grow(out, out.size() + 1u)) return CR_OUT_OF_MEMORY;
            out.push_back({ lo, hi });
        }
        if (a->ranges[i].end < b->ranges[j].end) i++;
        else j++;
    }
    dst->ranges.swap(out);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Invert_Range_List(RANGE_LIST rlhOld, RANGE_LIST rlhNew,
                                                DWORDLONG ullMaxValue, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *src = range_of_locked(rlhOld);
    RangeListObj *dst = range_of_locked(rlhNew);
    if (!src || !dst) return CR_INVALID_RANGE_LIST;
    std::vector<Interval> out;
    DWORDLONG cur = 0;
    bool exhausted = false;
    for (const Interval &iv : src->ranges) {
        if (iv.start > ullMaxValue) break;
        if (cur < iv.start) {
            if (!tt::try_vec_grow(out, out.size() + 1u)) return CR_OUT_OF_MEMORY;
            out.push_back({ cur, iv.start - 1 });
        }
        if (iv.end >= ullMaxValue) { exhausted = true; break; }
        cur = iv.end + 1;
    }
    if (!exhausted && cur <= ullMaxValue) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return CR_OUT_OF_MEMORY;
        out.push_back({ cur, ullMaxValue });
    }
    dst->ranges.swap(out);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Merge_Range_List(RANGE_LIST rlhOld1, RANGE_LIST rlhOld2,
                                               RANGE_LIST rlhNew, ULONG ulFlags)
{
    if (ulFlags & ~CM_ADD_RANGE_BITS) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_range_lock);
    RangeListObj *a = range_of_locked(rlhOld1);
    RangeListObj *b = range_of_locked(rlhOld2);
    RangeListObj *dst = range_of_locked(rlhNew);
    if (!a || !b || !dst) return CR_INVALID_RANGE_LIST;
    if ((ulFlags & CM_ADD_RANGE_DONOTADDIFCONFLICT) && lists_overlap(a->ranges, b->ranges))
        return CR_FAILURE;
    std::vector<Interval> out;
    size_t total = 0;
    if (!tt::checked_add(a->ranges.size(), b->ranges.size(), &total) ||
        !tt::try_vec_grow(out, total))
        return CR_OUT_OF_MEMORY;
    out.insert(out.end(), a->ranges.begin(), a->ranges.end());
    out.insert(out.end(), b->ranges.begin(), b->ranges.end());
    canonicalize_intervals(out);
    dst->ranges.swap(out);
    return CR_SUCCESS;
}

/* ================================================================== 2. LogConf & ResDes */

struct LogConfObj;

struct ResDesObj {
    LogConfObj *parent = nullptr;
    RESOURCEID res_id = 0;
    std::vector<BYTE> data;
    bool removed = false;
    int handles = 0;
};

struct LogConfObj {
    DEVINST devinst = 0;
    ULONG type = 0;
    PRIORITY priority = 0;
    bool removed = false;
    int handles = 0;
    std::vector<ResDesObj *> res_list;
};

struct ConflictEntry {
    DEVINST devinst = 0;
    ULONG flags = 0;
    std::u16string desc;
};

struct ConflictListObj {
    std::vector<ConflictEntry> items;
};

pthread_mutex_t g_lc_lock = PTHREAD_MUTEX_INITIALIZER;
/* key = (devinst, logconf_type) -> ordered list of LogConfObj* */
std::map<std::pair<DEVINST, ULONG>, std::vector<LogConfObj *>> g_dev_logconfs;
std::unordered_map<LOG_CONF, LogConfObj *> g_lc_handles;
std::unordered_map<RES_DES, ResDesObj *> g_rd_handles;
std::unordered_map<CONFLICT_LIST, ConflictListObj *> g_conflict_handles;

/* Disjoint handle spaces so CM_Get_Next_Res_Des / CM_Free_Res_Des_Handle can tell LOG_CONF from RES_DES */
constexpr DWORD_PTR LC_HANDLE_BASE = 0x10000000u;
constexpr DWORD_PTR RD_HANDLE_BASE = 0x20000000u;
constexpr ULONG_PTR CL_HANDLE_BASE = 0x30000000u;
DWORD_PTR g_next_lc_handle = 1;
DWORD_PTR g_next_rd_handle = 1;
ULONG_PTR g_next_cl_handle = 1;

LOG_CONF alloc_lc_handle_locked(LogConfObj *obj, bool probed = false)
{
    if (!probed && !tt::try_hash_insert_probe(g_lc_handles)) return 0;
    LOG_CONF h = LC_HANDLE_BASE | (g_next_lc_handle++ & 0x0FFFFFFFu);
    while (h == LC_HANDLE_BASE || g_lc_handles.count(h))
        h = LC_HANDLE_BASE | (g_next_lc_handle++ & 0x0FFFFFFFu);
    g_lc_handles.emplace(h, obj);
    obj->handles++;
    return h;
}

RES_DES alloc_rd_handle_locked(ResDesObj *obj, bool probed = false)
{
    if (!probed && !tt::try_hash_insert_probe(g_rd_handles)) return 0;
    RES_DES h = RD_HANDLE_BASE | (g_next_rd_handle++ & 0x0FFFFFFFu);
    while (h == RD_HANDLE_BASE || g_rd_handles.count(h))
        h = RD_HANDLE_BASE | (g_next_rd_handle++ & 0x0FFFFFFFu);
    g_rd_handles.emplace(h, obj);
    obj->handles++;
    return h;
}

void maybe_destroy_rd_locked(ResDesObj *rd)
{
    if (rd && rd->removed && rd->handles <= 0) delete rd;
}

void maybe_destroy_lc_locked(LogConfObj *lc)
{
    if (!lc || !lc->removed || lc->handles > 0) return;
    for (ResDesObj *rd : lc->res_list) {
        rd->removed = true;
        rd->parent = nullptr;
        maybe_destroy_rd_locked(rd);
    }
    lc->res_list.clear();
    delete lc;
}

static WINAPI CONFIGRET tt_CM_Add_Empty_Log_Conf_Ex(LOG_CONF *plcLogConf, DEVINST dnDevInst,
                                                    PRIORITY Priority, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!plcLogConf || !tt_mem_writable(plcLogConf, sizeof(*plcLogConf))) return CR_INVALID_POINTER;
    ULONG type = ulFlags & LOG_CONF_BITS;
    if ((ulFlags & ~(LOG_CONF_BITS | PRIORITY_EQUAL_FIRST)) || type >= NUM_LOG_CONF)
        return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;

    LogConfObj *obj = new (std::nothrow) LogConfObj;
    if (!obj) return CR_OUT_OF_MEMORY;
    obj->devinst = dnDevInst;
    obj->type = type;
    obj->priority = Priority;

    tt::SysvScopedLock l(g_lc_lock);
    auto dkey = std::make_pair(dnDevInst, type);
    auto dit = g_dev_logconfs.find(dkey);
    if ((dit == g_dev_logconfs.end() &&
         !tt::try_alloc_probe(sizeof(std::pair<const std::pair<DEVINST, ULONG>, std::vector<LogConfObj *>>) + 64u)) ||
        !tt::try_hash_insert_probe(g_lc_handles)) {
        l.unlock();
        delete obj;
        return CR_OUT_OF_MEMORY;
    }
    if (dit == g_dev_logconfs.end())
        dit = g_dev_logconfs.emplace(dkey, std::vector<LogConfObj *>{}).first;
    auto &vec = dit->second;
    if (!tt::try_vec_grow(vec, vec.size() + 1u)) {
        if (vec.empty()) g_dev_logconfs.erase(dit);
        l.unlock();
        delete obj;
        return CR_OUT_OF_MEMORY;
    }
    auto pos = vec.end();
    if (ulFlags & PRIORITY_EQUAL_FIRST) {
        pos = std::lower_bound(vec.begin(), vec.end(), Priority,
                               [](const LogConfObj *c, PRIORITY p) { return c->priority < p; });
    } else {
        pos = std::upper_bound(vec.begin(), vec.end(), Priority,
                               [](PRIORITY p, const LogConfObj *c) { return p < c->priority; });
    }
    vec.insert(pos, obj);
    LOG_CONF out_lc = alloc_lc_handle_locked(obj, true);
    l.unlock();
    if (!tt_poke(plcLogConf, out_lc)) {
        tt::SysvScopedLock rl(g_lc_lock);
        auto hit = g_lc_handles.find(out_lc);
        if (hit != g_lc_handles.end()) {
            LogConfObj *o = hit->second;
            g_lc_handles.erase(hit);
            o->handles--;
            if (!o->removed) {
                o->removed = true;
                auto dit = g_dev_logconfs.find({ o->devinst, o->type });
                if (dit != g_dev_logconfs.end()) {
                    auto &v = dit->second;
                    v.erase(std::remove(v.begin(), v.end(), o), v.end());
                    if (v.empty()) g_dev_logconfs.erase(dit);
                }
            }
            maybe_destroy_lc_locked(o);
        }
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Add_Empty_Log_Conf(LOG_CONF *plcLogConf, DEVINST dnDevInst,
                                                 PRIORITY Priority, ULONG ulFlags)
{
    return tt_CM_Add_Empty_Log_Conf_Ex(plcLogConf, dnDevInst, Priority, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Free_Log_Conf_Ex(LOG_CONF lcLogConfToBeFreed, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConfToBeFreed);
    if (it == g_lc_handles.end()) return CR_INVALID_LOG_CONF;
    LogConfObj *obj = it->second;
    if (obj->removed) return CR_INVALID_LOG_CONF;
    obj->removed = true;
    auto dit = g_dev_logconfs.find({ obj->devinst, obj->type });
    if (dit != g_dev_logconfs.end()) {
        auto &vec = dit->second;
        vec.erase(std::remove(vec.begin(), vec.end(), obj), vec.end());
        if (vec.empty()) g_dev_logconfs.erase(dit);
    }
    for (ResDesObj *rd : obj->res_list) {
        rd->removed = true;
        rd->parent = nullptr;
        maybe_destroy_rd_locked(rd);
    }
    obj->res_list.clear();
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Free_Log_Conf(LOG_CONF lcLogConfToBeFreed, ULONG ulFlags)
{
    return tt_CM_Free_Log_Conf_Ex(lcLogConfToBeFreed, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Free_Log_Conf_Handle(LOG_CONF lcLogConf)
{
    tt::SysvScopedLock l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConf);
    if (it == g_lc_handles.end()) return CR_INVALID_LOG_CONF;
    LogConfObj *obj = it->second;
    g_lc_handles.erase(it);
    obj->handles--;
    maybe_destroy_lc_locked(obj);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_First_Log_Conf_Ex(LOG_CONF *plcLogConf, DEVINST dnDevInst,
                                                    ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (plcLogConf && !tt_mem_writable(plcLogConf, sizeof(*plcLogConf))) return CR_INVALID_POINTER;
    if ((ulFlags & ~LOG_CONF_BITS) || ulFlags >= NUM_LOG_CONF) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    tt::SysvScopedLock l(g_lc_lock);
    auto dit = g_dev_logconfs.find({ dnDevInst, ulFlags });
    if (dit == g_dev_logconfs.end() || dit->second.empty()) return CR_NO_MORE_LOG_CONF;
    LOG_CONF out_lc = plcLogConf ? alloc_lc_handle_locked(dit->second[0]) : 0;
    if (plcLogConf && !out_lc) return CR_OUT_OF_MEMORY;
    l.unlock();
    if (plcLogConf && !tt_poke(plcLogConf, out_lc)) {
        tt_CM_Free_Log_Conf_Handle(out_lc);
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_First_Log_Conf(LOG_CONF *plcLogConf, DEVINST dnDevInst, ULONG ulFlags)
{
    return tt_CM_Get_First_Log_Conf_Ex(plcLogConf, dnDevInst, ulFlags, NULL);
}

static WINAPI __attribute__((noinline)) CONFIGRET tt_CM_Get_Next_Log_Conf_Ex(LOG_CONF *plcLogConf, LOG_CONF lcLogConf,
                                                   ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (plcLogConf && !tt_mem_writable(plcLogConf, sizeof(*plcLogConf))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    tt::ScopedLock l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConf);
    if (it == g_lc_handles.end() || it->second->removed) return CR_INVALID_LOG_CONF;
    LogConfObj *cur = it->second;
    auto dit = g_dev_logconfs.find({ cur->devinst, cur->type });
    if (dit == g_dev_logconfs.end()) return CR_NO_MORE_LOG_CONF;
    const auto &vec = dit->second;
    for (size_t i = 0; i < vec.size(); i++) {
        if (vec[i] == cur) {
            if (i + 1 >= vec.size()) return CR_NO_MORE_LOG_CONF;
            LOG_CONF out_lc = plcLogConf ? alloc_lc_handle_locked(vec[i + 1]) : 0;
            if (plcLogConf && !out_lc) return CR_OUT_OF_MEMORY;
            l.unlock();
            if (plcLogConf && !tt_poke(plcLogConf, out_lc)) {
                tt_CM_Free_Log_Conf_Handle(out_lc);
                return CR_INVALID_POINTER;
            }
            return CR_SUCCESS;
        }
    }
    return CR_NO_MORE_LOG_CONF;
}

static WINAPI CONFIGRET tt_CM_Get_Next_Log_Conf(LOG_CONF *plcLogConf, LOG_CONF lcLogConf, ULONG ulFlags)
{
    return tt_CM_Get_Next_Log_Conf_Ex(plcLogConf, lcLogConf, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Get_Log_Conf_Priority_Ex(LOG_CONF lcLogConf, PRIORITY *pPriority,
                                                       ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pPriority || !tt_mem_writable(pPriority, sizeof(*pPriority))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    tt::ScopedLock l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConf);
    if (it == g_lc_handles.end() || it->second->removed) return CR_INVALID_LOG_CONF;
    PRIORITY prio = it->second->priority;
    l.unlock();
    return tt_poke(pPriority, prio) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Get_Log_Conf_Priority(LOG_CONF lcLogConf, PRIORITY *pPriority, ULONG ulFlags)
{
    return tt_CM_Get_Log_Conf_Priority_Ex(lcLogConf, pPriority, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Add_Res_Des_Ex(RES_DES *prdResDes, LOG_CONF lcLogConf, RESOURCEID ResourceID,
                                             const void *ResourceData, ULONG ResourceLen, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (prdResDes && !tt_mem_writable(prdResDes, sizeof(*prdResDes))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (ResourceID == ResType_None) return CR_INVALID_RESOURCEID;
    if (ResourceLen == 0) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;

    std::vector<BYTE> data;
    if (!tt::try_vec_grow(data, ResourceLen)) return CR_OUT_OF_MEMORY;
    data.resize(ResourceLen);
    if (!tt_peek_copy(data.data(), ResourceData, ResourceLen)) return CR_INVALID_POINTER;

    tt::SysvScopedLock l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConf);
    if (it == g_lc_handles.end() || it->second->removed) return CR_INVALID_LOG_CONF;
    LogConfObj *lc = it->second;

    ResDesObj *rd = new (std::nothrow) ResDesObj;
    if (!rd) return CR_OUT_OF_MEMORY;
    if (!tt::try_vec_grow(lc->res_list, lc->res_list.size() + 1u) ||
        (prdResDes && !tt::try_hash_insert_probe(g_rd_handles))) {
        delete rd;
        return CR_OUT_OF_MEMORY;
    }
    rd->parent = lc;
    rd->res_id = ResourceID;
    rd->data = std::move(data);
    lc->res_list.push_back(rd);
    RES_DES out_rd = prdResDes ? alloc_rd_handle_locked(rd, true) : 0;
    l.unlock();
    if (prdResDes && !tt_poke(prdResDes, out_rd)) {
        tt::SysvScopedLock rl(g_lc_lock);
        auto hit = g_rd_handles.find(out_rd);
        if (hit != g_rd_handles.end() && hit->second == rd) {
            ResDesObj *r = hit->second;
            g_rd_handles.erase(hit);
            r->handles--;
            if (!r->removed && r->parent) {
                auto &rl_list = r->parent->res_list;
                rl_list.erase(std::remove(rl_list.begin(), rl_list.end(), r), rl_list.end());
                r->removed = true;
                r->parent = nullptr;
            }
            maybe_destroy_rd_locked(r);
        }
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Add_Res_Des(RES_DES *prdResDes, LOG_CONF lcLogConf, RESOURCEID ResourceID,
                                          const void *ResourceData, ULONG ResourceLen, ULONG ulFlags)
{
    return tt_CM_Add_Res_Des_Ex(prdResDes, lcLogConf, ResourceID, ResourceData, ResourceLen, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Modify_Res_Des_Ex(RES_DES *prdResDes, RES_DES rdResDes, RESOURCEID ResourceID,
                                                const void *ResourceData, ULONG ResourceLen, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!prdResDes || !tt_mem_writable(prdResDes, sizeof(*prdResDes))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (ResourceID == ResType_None) return CR_INVALID_RESOURCEID;
    if (ResourceLen == 0) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;

    std::vector<BYTE> data;
    if (!tt::try_vec_grow(data, ResourceLen)) return CR_OUT_OF_MEMORY;
    data.resize(ResourceLen);
    if (!tt_peek_copy(data.data(), ResourceData, ResourceLen)) return CR_INVALID_POINTER;

    tt::SysvScopedLock l(g_lc_lock);
    auto it = g_rd_handles.find(rdResDes);
    if (it == g_rd_handles.end() || it->second->removed) return CR_INVALID_RES_DES;
    if (!tt::try_hash_insert_probe(g_rd_handles)) return CR_OUT_OF_MEMORY;
    ResDesObj *rd = it->second;
    rd->res_id = ResourceID;
    rd->data = std::move(data);
    RES_DES out_rd = alloc_rd_handle_locked(rd, true);
    l.unlock();
    if (!tt_poke(prdResDes, out_rd)) {
        tt::SysvScopedLock rl(g_lc_lock);
        auto hit = g_rd_handles.find(out_rd);
        if (hit != g_rd_handles.end() && hit->second == rd) {
            ResDesObj *r = hit->second;
            g_rd_handles.erase(hit);
            r->handles--;
            maybe_destroy_rd_locked(r);
        }
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Modify_Res_Des(RES_DES *prdResDes, RES_DES rdResDes, RESOURCEID ResourceID,
                                             const void *ResourceData, ULONG ResourceLen, ULONG ulFlags)
{
    return tt_CM_Modify_Res_Des_Ex(prdResDes, rdResDes, ResourceID, ResourceData, ResourceLen, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Free_Res_Des_Ex(RES_DES *prdResDes, RES_DES rdResDes, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!prdResDes || !tt_mem_writable(prdResDes, sizeof(*prdResDes))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_lc_lock);
    auto it = g_rd_handles.find(rdResDes);
    if (it == g_rd_handles.end() || it->second->removed) return CR_INVALID_RES_DES;
    ResDesObj *rd = it->second;
    LogConfObj *lc = rd->parent;
    if (!lc) return CR_INVALID_RES_DES;
    auto &list = lc->res_list;
    size_t idx = list.size();
    for (size_t i = 0; i < list.size(); i++) {
        if (list[i] == rd) { idx = i; break; }
    }
    if (idx == list.size()) return CR_INVALID_RES_DES;
    if ((idx > 0 && !tt::try_hash_insert_probe(g_rd_handles)) ||
        (idx == 0 && !tt::try_hash_insert_probe(g_lc_handles)))
        return CR_OUT_OF_MEMORY;
    list.erase(list.begin() + (ptrdiff_t)idx);
    rd->removed = true;
    rd->parent = nullptr;
    RES_DES out_rd = (idx > 0) ? alloc_rd_handle_locked(list[idx - 1], true)
                               : (RES_DES)alloc_lc_handle_locked(lc, true);
    l.unlock();
    if (!tt_poke(prdResDes, out_rd)) {
        tt::SysvScopedLock rl(g_lc_lock);
        auto rit = g_rd_handles.find(out_rd);
        if (rit != g_rd_handles.end()) {
            ResDesObj *r = rit->second;
            g_rd_handles.erase(rit);
            r->handles--;
            maybe_destroy_rd_locked(r);
        } else {
            auto lit = g_lc_handles.find((LOG_CONF)out_rd);
            if (lit != g_lc_handles.end()) {
                LogConfObj *o = lit->second;
                g_lc_handles.erase(lit);
                o->handles--;
                maybe_destroy_lc_locked(o);
            }
        }
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Free_Res_Des(RES_DES *prdResDes, RES_DES rdResDes, ULONG ulFlags)
{
    return tt_CM_Free_Res_Des_Ex(prdResDes, rdResDes, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Free_Res_Des_Handle(RES_DES rdResDes)
{
    tt::SysvScopedLock l(g_lc_lock);
    auto it = g_rd_handles.find(rdResDes);
    if (it != g_rd_handles.end()) {
        ResDesObj *rd = it->second;
        g_rd_handles.erase(it);
        rd->handles--;
        maybe_destroy_rd_locked(rd);
        return CR_SUCCESS;
    }
    /* CM_Free_Res_Des returns a LOG_CONF handle when freeing the first resource descriptor */
    auto lit = g_lc_handles.find((LOG_CONF)rdResDes);
    if (lit != g_lc_handles.end()) {
        LogConfObj *lc = lit->second;
        g_lc_handles.erase(lit);
        lc->handles--;
        maybe_destroy_lc_locked(lc);
        return CR_SUCCESS;
    }
    return CR_INVALID_RES_DES;
}

static WINAPI CONFIGRET tt_CM_Get_Next_Res_Des_Ex(RES_DES *prdResDes, RES_DES rdResDes, RESOURCEID ForResource,
                                                  RESOURCEID *pResourceID, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (prdResDes && !tt_mem_writable(prdResDes, sizeof(*prdResDes))) return CR_INVALID_POINTER;
    if (pResourceID && !tt_mem_writable(pResourceID, sizeof(*pResourceID))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    tt::SysvScopedLock l(g_lc_lock);
    LogConfObj *lc = nullptr;
    size_t start_idx = 0;

    auto lit = g_lc_handles.find((LOG_CONF)rdResDes);
    if (lit != g_lc_handles.end()) {
        if (lit->second->removed) return CR_INVALID_LOG_CONF;
        lc = lit->second;
        start_idx = 0;
    } else {
        auto rit = g_rd_handles.find(rdResDes);
        if (rit == g_rd_handles.end() || rit->second->removed || !rit->second->parent)
            return CR_INVALID_RES_DES;
        ResDesObj *cur = rit->second;
        lc = cur->parent;
        bool found_cur = false;
        for (size_t i = 0; i < lc->res_list.size(); i++) {
            if (lc->res_list[i] == cur) { start_idx = i + 1; found_cur = true; break; }
        }
        if (!found_cur) return CR_NO_MORE_RES_DES;
    }

    for (size_t i = start_idx; i < lc->res_list.size(); i++) {
        ResDesObj *cand = lc->res_list[i];
        if (ForResource == ResType_All || cand->res_id == ForResource) {
            RESOURCEID out_id = cand->res_id;
            RES_DES out_rd = prdResDes ? alloc_rd_handle_locked(cand) : 0;
            if (prdResDes && !out_rd) return CR_OUT_OF_MEMORY;
            l.unlock();
            if ((pResourceID && !tt_poke(pResourceID, out_id)) || (prdResDes && !tt_poke(prdResDes, out_rd))) {
                if (out_rd) tt_CM_Free_Res_Des_Handle(out_rd);
                return CR_INVALID_POINTER;
            }
            return CR_SUCCESS;
        }
    }
    return CR_NO_MORE_RES_DES;
}

static WINAPI CONFIGRET tt_CM_Get_Next_Res_Des(RES_DES *prdResDes, RES_DES rdResDes, RESOURCEID ForResource,
                                               RESOURCEID *pResourceID, ULONG ulFlags)
{
    return tt_CM_Get_Next_Res_Des_Ex(prdResDes, rdResDes, ForResource, pResourceID, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Get_Res_Des_Data_Size_Ex(ULONG *pulSize, RES_DES rdResDes, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pulSize || !tt_mem_writable(pulSize, sizeof(*pulSize))) return CR_INVALID_POINTER;
    if (ulFlags > 2u /* CM_RESDES_WIDTH_DEFAULT(0), 32(1), 64(2) */) return CR_INVALID_FLAG;
    tt::ScopedLock l(g_lc_lock);
    auto it = g_rd_handles.find(rdResDes);
    if (it == g_rd_handles.end() || it->second->removed) return CR_INVALID_RES_DES;
    ULONG sz = (ULONG)it->second->data.size();
    l.unlock();
    return tt_poke(pulSize, sz) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Get_Res_Des_Data_Size(ULONG *pulSize, RES_DES rdResDes, ULONG ulFlags)
{
    return tt_CM_Get_Res_Des_Data_Size_Ex(pulSize, rdResDes, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Get_Res_Des_Data_Ex(RES_DES rdResDes, void *Buffer, ULONG BufferLen,
                                                  ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!Buffer) return CR_INVALID_POINTER;
    if (ulFlags > 2u) return CR_INVALID_FLAG;
    std::vector<BYTE> copy;
    {
        tt::SysvScopedLock l(g_lc_lock);
        auto it = g_rd_handles.find(rdResDes);
        if (it == g_rd_handles.end() || it->second->removed) return CR_INVALID_RES_DES;
        const auto &d = it->second->data;
        if (BufferLen < d.size()) return CR_BUFFER_SMALL;
        if (!d.empty()) {
            if (!tt::try_vec_grow(copy, d.size())) return CR_OUT_OF_MEMORY;
            copy.assign(d.begin(), d.end());
        }
    }
    if (!copy.empty()) {
        if (!tt_mem_writable(Buffer, copy.size()) || !tt_poke_copy(Buffer, copy.data(), copy.size()))
            return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_Res_Des_Data(RES_DES rdResDes, void *Buffer, ULONG BufferLen, ULONG ulFlags)
{
    return tt_CM_Get_Res_Des_Data_Ex(rdResDes, Buffer, BufferLen, ulFlags, NULL);
}

/* Simple resource conflict comparator for Mem / MemLarge / IO / IRQ / DMA / BusNumber / raw match */
bool res_des_conflicts(RESOURCEID id, const BYTE *a, size_t alen, const BYTE *b, size_t blen)
{
    if ((id == ResType_Mem || id == ResType_MemLarge) && alen >= 24 && blen >= 24) {
        /* MEM_DES: MD_Count(4), MD_Type(4), MD_Alloc_Base(8), MD_Alloc_End(8) */
        uint64_t a0, a1, b0, b1;
        memcpy(&a0, a + 8, 8); memcpy(&a1, a + 16, 8);
        memcpy(&b0, b + 8, 8); memcpy(&b1, b + 16, 8);
        if (a0 <= a1 && b0 <= b1) return a0 <= b1 && b0 <= a1;
    } else if (id == ResType_IO && alen >= 24 && blen >= 24) {
        /* IO_DES: IOD_Count(4), IOD_Type(4), IOD_Alloc_Base(8), IOD_Alloc_End(8) */
        uint64_t a0, a1, b0, b1;
        memcpy(&a0, a + 8, 8); memcpy(&a1, a + 16, 8);
        memcpy(&b0, b + 8, 8); memcpy(&b1, b + 16, 8);
        if (a0 <= a1 && b0 <= b1) return a0 <= b1 && b0 <= a1;
    } else if (id == ResType_IRQ && alen >= 16 && blen >= 16) {
        /* IRQ_DES: IRQD_Count(4), IRQD_Type(4), IRQD_Flags(4), IRQD_Alloc_Num(4) */
        uint32_t af, an, bf, bn;
        memcpy(&af, a + 8, 4); memcpy(&an, a + 12, 4);
        memcpy(&bf, b + 8, 4); memcpy(&bn, b + 12, 4);
        /* fIRQD_Share == 0x01 */
        if (an == bn && !((af & 1u) && (bf & 1u))) return true;
        return false;
    } else if (id == ResType_DMA && alen >= 16 && blen >= 16) {
        /* DMA_DES: DD_Count(4), DD_Type(4), DD_Flags(4), DD_Alloc_Chan(4) */
        uint32_t ac, bc;
        memcpy(&ac, a + 12, 4); memcpy(&bc, b + 12, 4);
        return ac == bc;
    } else if (id == ResType_BusNumber && alen >= 20 && blen >= 20) {
        uint32_t a0, a1, b0, b1;
        memcpy(&a0, a + 12, 4); memcpy(&a1, a + 16, 4);
        memcpy(&b0, b + 12, 4); memcpy(&b1, b + 16, 4);
        if (a0 <= a1 && b0 <= b1) return a0 <= b1 && b0 <= a1;
    }
    return alen == blen && alen > 0 && memcmp(a, b, alen) == 0;
}

CONFIGRET find_conflicting_devnodes(DEVINST self_dn, RESOURCEID id, const BYTE *data, ULONG len, std::vector<DEVINST> &hits)
{
    hits.clear();
    std::vector<BYTE> local_data;
    if (len > 0 && data) {
        if (!tt::try_vec_grow(local_data, len)) return CR_OUT_OF_MEMORY;
        local_data.resize(len);
        if (!tt_peek_copy(local_data.data(), data, len)) return CR_INVALID_POINTER;
    }
    const BYTE *dptr = local_data.empty() ? nullptr : local_data.data();
    tt::SysvScopedLock l(g_lc_lock);
    for (const auto &kv : g_dev_logconfs) {
        DEVINST other_dn = kv.first.first;
        ULONG lc_type = kv.first.second;
        if (other_dn == self_dn) continue;
        if (lc_type != ALLOC_LOG_CONF && lc_type != FORCED_LOG_CONF && lc_type != BOOT_LOG_CONF) continue;
        bool matched = false;
        for (const LogConfObj *lc : kv.second) {
            for (const ResDesObj *rd : lc->res_list) {
                if (rd->res_id == id && res_des_conflicts(id, dptr, len, rd->data.data(), rd->data.size())) {
                    matched = true;
                    break;
                }
            }
            if (matched) break;
        }
        if (matched && std::find(hits.begin(), hits.end(), other_dn) == hits.end()) {
            if (!tt::try_vec_grow(hits, hits.size() + 1u)) return CR_OUT_OF_MEMORY;
            hits.push_back(other_dn);
        }
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Detect_Resource_Conflict_Ex(DEVINST dnDevInst, RESOURCEID ResourceID,
                                                          const void *ResourceData, ULONG ResourceLen,
                                                          BOOL *pbConflictDetected, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pbConflictDetected || !tt_mem_writable(pbConflictDetected, sizeof(*pbConflictDetected)))
        return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (ResourceID == ResType_None) return CR_INVALID_RESOURCEID;
    if (ResourceLen == 0) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;

    std::vector<DEVINST> hits;
    CONFIGRET cr = find_conflicting_devnodes(dnDevInst, ResourceID, (const BYTE *)ResourceData, ResourceLen, hits);
    if (cr != CR_SUCCESS) return cr;
    BOOL detected = hits.empty() ? FALSE : TRUE;
    return tt_poke(pbConflictDetected, detected) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Detect_Resource_Conflict(DEVINST dnDevInst, RESOURCEID ResourceID,
                                                       const void *ResourceData, ULONG ResourceLen,
                                                       BOOL *pbConflictDetected, ULONG ulFlags)
{
    return tt_CM_Detect_Resource_Conflict_Ex(dnDevInst, ResourceID, ResourceData, ResourceLen,
                                             pbConflictDetected, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Query_Resource_Conflict_List(CONFLICT_LIST *pclConflictList, DEVINST dnDevInst,
                                                           RESOURCEID ResourceID, const void *ResourceData,
                                                           ULONG ResourceLen, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pclConflictList || !tt_mem_writable(pclConflictList, sizeof(*pclConflictList)))
        return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (ResourceID == ResType_None) return CR_INVALID_RESOURCEID;
    if (ResourceLen == 0) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;

    std::vector<DEVINST> hits;
    CONFIGRET cr = find_conflicting_devnodes(dnDevInst, ResourceID, (const BYTE *)ResourceData, ResourceLen, hits);
    if (cr != CR_SUCCESS) return cr;
    ConflictListObj *cl = new (std::nothrow) ConflictListObj;
    if (!cl) return CR_OUT_OF_MEMORY;
    if (!hits.empty() && !tt::try_vec_grow(cl->items, hits.size())) {
        delete cl;
        return CR_OUT_OF_MEMORY;
    }
    for (DEVINST dn : hits) {
        ConflictEntry e;
        e.devinst = dn;
        e.flags = CM_CDFLAGS_DRIVER;
        if (!get_devinst_id_w(dn, e.desc)) e.desc = u"Conflicting Device";
        cl->items.push_back(std::move(e));
    }
    tt::SysvScopedLock l(g_lc_lock);
    if (!tt::try_hash_insert_probe(g_conflict_handles)) {
        l.unlock();
        delete cl;
        return CR_OUT_OF_MEMORY;
    }
    CONFLICT_LIST h = CL_HANDLE_BASE | (g_next_cl_handle++ & 0x0FFFFFFFu);
    while (h == CL_HANDLE_BASE || g_conflict_handles.count(h))
        h = CL_HANDLE_BASE | (g_next_cl_handle++ & 0x0FFFFFFFu);
    g_conflict_handles[h] = cl;
    l.unlock();
    if (!tt_poke(pclConflictList, h)) {
        ConflictListObj *drop = nullptr;
        {
            tt::SysvScopedLock rl(g_lc_lock);
            auto hit = g_conflict_handles.find(h);
            if (hit != g_conflict_handles.end() && hit->second == cl) {
                drop = hit->second;
                g_conflict_handles.erase(hit);
            }
        }
        delete drop;
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Free_Resource_Conflict_Handle(CONFLICT_LIST clConflictList)
{
    ConflictListObj *cl = nullptr;
    {
        tt::SysvScopedLock l(g_lc_lock);
        auto it = g_conflict_handles.find(clConflictList);
        if (it == g_conflict_handles.end()) return CR_INVALID_CONFLICT_LIST;
        cl = it->second;
        g_conflict_handles.erase(it);
    }
    delete cl;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_Resource_Conflict_Count(CONFLICT_LIST clConflictList, ULONG *pulCount)
{
    if (!pulCount || !tt_mem_writable(pulCount, sizeof(*pulCount))) return CR_INVALID_POINTER;
    tt::ScopedLock l(g_lc_lock);
    auto it = g_conflict_handles.find(clConflictList);
    if (it == g_conflict_handles.end()) return CR_INVALID_CONFLICT_LIST;
    ULONG cnt = (ULONG)it->second->items.size();
    l.unlock();
    return tt_poke(pulCount, cnt) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Get_Resource_Conflict_DetailsW(CONFLICT_LIST clConflictList, ULONG ulIndex,
                                                             CONFLICT_DETAILS_W_ *pDetails)
{
    CONFLICT_DETAILS_W_ d{};
    if (!pDetails || !tt_mem_writable(pDetails, sizeof(d)) || !tt_peek_copy(&d, pDetails, sizeof(d)))
        return CR_INVALID_POINTER;
    if (d.CD_ulSize != sizeof(d)) return CR_INVALID_STRUCTURE_SIZE;
    ULONG mask = d.CD_ulMask;
    if (mask & ~CM_CDMASK_VALID) return CR_INVALID_FLAG;
    ConflictEntry e;
    {
        tt::SysvScopedLock l(g_lc_lock);
        auto it = g_conflict_handles.find(clConflictList);
        if (it == g_conflict_handles.end()) return CR_INVALID_CONFLICT_LIST;
        if (ulIndex >= it->second->items.size()) return CR_INVALID_INDEX;
        e = it->second->items[ulIndex];
    }
    if (mask & CM_CDMASK_DEVINST) d.CD_dnDevInst = e.devinst;
    if (mask & CM_CDMASK_RESDES) d.CD_rdResDes = 0;
    if (mask & CM_CDMASK_FLAGS) d.CD_ulFlags = e.flags;
    if (mask & CM_CDMASK_DESCRIPTION) {
        size_t n = std::min(e.desc.size(), (size_t)(MAX_PATH_ - 1));
        if (n) memcpy(d.CD_szDescription, e.desc.data(), n * sizeof(WCHAR));
        d.CD_szDescription[n] = 0;
    }
    return tt_poke_copy(pDetails, &d, sizeof(d)) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Get_Resource_Conflict_DetailsA(CONFLICT_LIST clConflictList, ULONG ulIndex,
                                                             CONFLICT_DETAILS_A_ *pDetails)
{
    CONFLICT_DETAILS_A_ d{};
    if (!pDetails || !tt_mem_writable(pDetails, sizeof(d)) || !tt_peek_copy(&d, pDetails, sizeof(d)))
        return CR_INVALID_POINTER;
    if (d.CD_ulSize != sizeof(d)) return CR_INVALID_STRUCTURE_SIZE;
    ULONG mask = d.CD_ulMask;
    if (mask & ~CM_CDMASK_VALID) return CR_INVALID_FLAG;
    ConflictEntry e;
    {
        tt::SysvScopedLock l(g_lc_lock);
        auto it = g_conflict_handles.find(clConflictList);
        if (it == g_conflict_handles.end()) return CR_INVALID_CONFLICT_LIST;
        if (ulIndex >= it->second->items.size()) return CR_INVALID_INDEX;
        e = it->second->items[ulIndex];
    }
    if (mask & CM_CDMASK_DEVINST) d.CD_dnDevInst = e.devinst;
    if (mask & CM_CDMASK_RESDES) d.CD_rdResDes = 0;
    if (mask & CM_CDMASK_FLAGS) d.CD_ulFlags = e.flags;
    if (mask & CM_CDMASK_DESCRIPTION) {
        std::string a = u16_to_acp(e.desc);
        size_t n = std::min(a.size(), (size_t)(MAX_PATH_ - 1));
        if (n) memcpy(d.CD_szDescription, a.data(), n);
        d.CD_szDescription[n] = 0;
    }
    return tt_poke_copy(pDetails, &d, sizeof(d)) ? CR_SUCCESS : CR_INVALID_POINTER;
}

/* ================================================================== 3. Profiles, State & DevNode APIs */

static WINAPI CONFIGRET tt_CM_Get_Global_State_Ex(ULONG *pulState, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pulState || !tt_mem_writable(pulState, sizeof(*pulState))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    ULONG st = CM_GLOBAL_STATE_CAN_DO_UI | CM_GLOBAL_STATE_SERVICES_AVAILABLE;
    return tt_poke(pulState, st) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Get_Global_State(ULONG *pulState, ULONG ulFlags)
{
    return tt_CM_Get_Global_State_Ex(pulState, ulFlags, NULL);
}

void ensure_hwprofile_reg_key()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, []() {
        tt_reg_system reg_sys_;   /* the system's own key, also for an unelevated caller (titania.h) */
        typedef LONG (WINAPI *create_t)(HKEY_, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY_ *, DWORD *);
        typedef LONG (WINAPI *setv_t)(HKEY_, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
        typedef LONG (WINAPI *close_t)(HKEY_);
        auto rcreate = CFGMGR_API("advapi32", "RegCreateKeyExW", create_t);
        auto rset = CFGMGR_API("advapi32", "RegSetValueExW", setv_t);
        auto rclose = CFGMGR_API("advapi32", "RegCloseKey", close_t);
        if (!rcreate || !rset || !rclose) return;
        HKEY_ k = NULL;
        const char16_t *path = u"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
        if (rcreate(HKEY_LOCAL_MACHINE_, (const WCHAR *)path, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &k, nullptr) == 0 && k) {
            const char16_t *fn = u"Profile 0001";
            const char16_t *guid = u"{846ee340-7039-11de-9d20-806e6f6e6963}";
            rset(k, (const WCHAR *)u"FriendlyName", 0, 1 /* REG_SZ */, (const BYTE *)fn, (DWORD)(12 + 1) * 2);
            rset(k, (const WCHAR *)u"HwProfileGuid", 0, 1 /* REG_SZ */, (const BYTE *)guid, (DWORD)(38 + 1) * 2);
            rclose(k);
        }
    });
}

static WINAPI CONFIGRET tt_CM_Get_Hardware_Profile_Info_ExW(ULONG ulIndex, HWPROFILEINFO_W_ *pInfo,
                                                            ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pInfo || !tt_mem_writable(pInfo, sizeof(*pInfo))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (ulIndex != 0 && ulIndex != 0xFFFFFFFFu) return CR_NO_MORE_HW_PROFILES;
    ensure_hwprofile_reg_key();
    HWPROFILEINFO_W_ info{};
    info.HWPI_ulHWProfile = 1;
    static const char16_t kName[] = u"Profile 0001";
    memcpy(info.HWPI_szFriendlyName, kName, sizeof(kName));
    info.HWPI_dwFlags = CM_HWPI_NOT_DOCKABLE;
    return tt_poke_copy(pInfo, &info, sizeof(info)) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Get_Hardware_Profile_InfoW(ULONG ulIndex, HWPROFILEINFO_W_ *pInfo, ULONG ulFlags)
{
    return tt_CM_Get_Hardware_Profile_Info_ExW(ulIndex, pInfo, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Get_Hardware_Profile_Info_ExA(ULONG ulIndex, HWPROFILEINFO_A_ *pInfo,
                                                            ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pInfo || !tt_mem_writable(pInfo, sizeof(*pInfo))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (ulIndex != 0 && ulIndex != 0xFFFFFFFFu) return CR_NO_MORE_HW_PROFILES;
    ensure_hwprofile_reg_key();
    HWPROFILEINFO_A_ info{};
    info.HWPI_ulHWProfile = 1;
    static const char kName[] = "Profile 0001";
    memcpy(info.HWPI_szFriendlyName, kName, sizeof(kName));
    info.HWPI_dwFlags = CM_HWPI_NOT_DOCKABLE;
    return tt_poke_copy(pInfo, &info, sizeof(info)) ? CR_SUCCESS : CR_INVALID_POINTER;
}

static WINAPI CONFIGRET tt_CM_Get_Hardware_Profile_InfoA(ULONG ulIndex, HWPROFILEINFO_A_ *pInfo, ULONG ulFlags)
{
    return tt_CM_Get_Hardware_Profile_Info_ExA(ulIndex, pInfo, ulFlags, NULL);
}

/* Per-(profile, instance_id) CSCONFIGFLAG storage */
pthread_mutex_t g_state_lock = PTHREAD_MUTEX_INITIALIZER;
using HwProfKey_ = std::pair<ULONG, std::u16string>;
std::map<HwProfKey_, ULONG> g_hwprof_flags;
std::unordered_map<DEVINST, ULONG> g_dev_problems;
std::unordered_set<DEVINST> g_dev_disabled;

CONFIGRET get_hw_prof_flags_impl(const std::u16string &inst_id, ULONG profile, ULONG *pulValue, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pulValue || !tt_mem_writable(pulValue, sizeof(*pulValue))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (inst_id.empty()) return CR_INVALID_DEVICE_ID;
    if (profile > MAX_CONFIG_VALUE) return CR_INVALID_DATA;
    ULONG eff_prof = profile ? profile : 1;
    HwProfKey_ key{ eff_prof, upper_u16(inst_id) };
    tt::SysvScopedLock l(g_state_lock);
    auto it = g_hwprof_flags.find(key);
    ULONG val = (it != g_hwprof_flags.end()) ? it->second : 0;
    l.unlock();
    *pulValue = val;
    return CR_SUCCESS;
}

CONFIGRET set_hw_prof_flags_impl(const std::u16string &inst_id, ULONG config, ULONG ulValue, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_SET_HW_PROF_FLAGS_BITS) return CR_INVALID_FLAG;
    if (inst_id.empty()) return CR_INVALID_DEVICE_ID;
    if (config > MAX_CONFIG_VALUE) return CR_INVALID_DATA;
    if (ulValue & ~CSCONFIGFLAG_BITS) return CR_INVALID_DATA;
    ULONG eff_prof = config ? config : 1;
    HwProfKey_ key{ eff_prof, upper_u16(inst_id) };
    tt::SysvScopedLock l(g_state_lock);
    auto it = g_hwprof_flags.find(key);
    if (ulValue == 0) {
        if (it != g_hwprof_flags.end()) g_hwprof_flags.erase(it);
    } else if (it != g_hwprof_flags.end()) {
        it->second = ulValue;
    } else {
        size_t node_bytes = 0;
        if (!tt::checked_mul(key.second.size(), sizeof(char16_t), &node_bytes) ||
            !tt::checked_add(node_bytes, sizeof(HwProfKey_) + 64u, &node_bytes) ||
            !tt::try_alloc_probe(node_bytes))
            return CR_OUT_OF_MEMORY;
        g_hwprof_flags.emplace(std::move(key), ulValue);
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_HW_Prof_Flags_ExW(WCHAR *szDevInstName, ULONG ulHardwareProfile,
                                                    ULONG *pulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::u16string id;
    if (!probe_read_wstr(szDevInstName, id)) return CR_INVALID_POINTER;
    return get_hw_prof_flags_impl(id, ulHardwareProfile, pulValue, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Get_HW_Prof_FlagsW(WCHAR *szDevInstName, ULONG ulHardwareProfile, ULONG *pulValue, ULONG ulFlags)
{ return tt_CM_Get_HW_Prof_Flags_ExW(szDevInstName, ulHardwareProfile, pulValue, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Get_HW_Prof_Flags_ExA(char *szDevInstName, ULONG ulHardwareProfile,
                                                    ULONG *pulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::string a;
    if (!probe_read_astr(szDevInstName, a)) return CR_INVALID_POINTER;
    return get_hw_prof_flags_impl(acp_to_u16(a), ulHardwareProfile, pulValue, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Get_HW_Prof_FlagsA(char *szDevInstName, ULONG ulHardwareProfile, ULONG *pulValue, ULONG ulFlags)
{ return tt_CM_Get_HW_Prof_Flags_ExA(szDevInstName, ulHardwareProfile, pulValue, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Set_HW_Prof_Flags_ExW(WCHAR *szDevInstName, ULONG ulConfig,
                                                    ULONG ulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::u16string id;
    if (!probe_read_wstr(szDevInstName, id)) return CR_INVALID_POINTER;
    return set_hw_prof_flags_impl(id, ulConfig, ulValue, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Set_HW_Prof_FlagsW(WCHAR *szDevInstName, ULONG ulConfig, ULONG ulValue, ULONG ulFlags)
{ return tt_CM_Set_HW_Prof_Flags_ExW(szDevInstName, ulConfig, ulValue, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Set_HW_Prof_Flags_ExA(char *szDevInstName, ULONG ulConfig,
                                                    ULONG ulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::string a;
    if (!probe_read_astr(szDevInstName, a)) return CR_INVALID_POINTER;
    return set_hw_prof_flags_impl(acp_to_u16(a), ulConfig, ulValue, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Set_HW_Prof_FlagsA(char *szDevInstName, ULONG ulConfig, ULONG ulValue, ULONG ulFlags)
{ return tt_CM_Set_HW_Prof_Flags_ExA(szDevInstName, ulConfig, ulValue, ulFlags, NULL); }

/* CM_Add_ID{,_Ex}A/W: appends an ID to the devnode's CM_DRP_HARDWAREID or CM_DRP_COMPATIBLEIDS MULTI_SZ */
CONFIGRET add_id_impl(DEVINST dn, const std::u16string &id, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_ADD_ID_BITS) return CR_INVALID_FLAG;
    if (id.empty()) return CR_INVALID_DATA;
    if (!validate_devinst(dn)) return CR_INVALID_DEVNODE;

    typedef CONFIGRET (WINAPI *getp_t)(DEVINST, ULONG, ULONG *, void *, ULONG *, ULONG);
    typedef CONFIGRET (WINAPI *setp_t)(DEVINST, ULONG, const void *, ULONG, ULONG);
    auto getp = CFGMGR_API("cfgmgr32", "CM_Get_DevNode_Registry_PropertyW", getp_t);
    auto setp = CFGMGR_API("cfgmgr32", "CM_Set_DevNode_Registry_PropertyW", setp_t);
    if (!getp || !setp) return CR_FAILURE;

    ULONG prop = (ulFlags & CM_ADD_ID_COMPATIBLE) ? CM_DRP_COMPATIBLEIDS : CM_DRP_HARDWAREID;
    ULONG type = 0, len = 0;
    std::vector<std::u16string> items;
    CONFIGRET cr = getp(dn, prop, &type, nullptr, &len, 0);
    if ((cr == CR_BUFFER_SMALL || cr == CR_SUCCESS) && len >= 2) {
        std::vector<char16_t> buf((len + 1) / 2 + 2, 0);
        ULONG blen = (ULONG)(buf.size() * sizeof(char16_t));
        if (getp(dn, prop, &type, buf.data(), &blen, 0) == CR_SUCCESS) {
            size_t chars = blen / sizeof(char16_t);
            size_t i = 0;
            while (i < chars && buf[i]) {
                size_t start = i;
                while (i < chars && buf[i]) i++;
                items.emplace_back(buf.data() + start, i - start);
                i++;
            }
        }
    }
    std::u16string uid = upper_u16(id);
    for (const auto &ex : items) {
        if (upper_u16(ex) == uid) return CR_SUCCESS; /* already present */
    }
    items.push_back(id);
    std::u16string msz;
    for (const auto &s : items) { msz += s; msz.push_back(u'\0'); }
    msz.push_back(u'\0');
    return setp(dn, prop, msz.data(), (ULONG)(msz.size() * sizeof(char16_t)), 0);
}

static WINAPI CONFIGRET tt_CM_Add_ID_ExW(DEVINST dn, WCHAR *pszID, ULONG ulFlags, HMACHINE hMachine)
{
    std::u16string id;
    if (!probe_read_wstr(pszID, id)) return CR_INVALID_POINTER;
    return add_id_impl(dn, id, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Add_IDW(DEVINST dn, WCHAR *pszID, ULONG ulFlags)
{ return tt_CM_Add_ID_ExW(dn, pszID, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Add_ID_ExA(DEVINST dn, char *pszID, ULONG ulFlags, HMACHINE hMachine)
{
    std::string a;
    if (!probe_read_astr(pszID, a)) return CR_INVALID_POINTER;
    return add_id_impl(dn, acp_to_u16(a), ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Add_IDA(DEVINST dn, char *pszID, ULONG ulFlags)
{ return tt_CM_Add_ID_ExA(dn, pszID, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Enable_DevNode_Ex(DEVINST dnDevInst, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    tt::SysvScopedLock l(g_state_lock);
    g_dev_disabled.erase(dnDevInst);
    g_dev_problems.erase(dnDevInst);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Enable_DevNode(DEVINST dnDevInst, ULONG ulFlags)
{ return tt_CM_Enable_DevNode_Ex(dnDevInst, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Disable_DevNode_Ex(DEVINST dnDevInst, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_DISABLE_VALID_BITS) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    tt::SysvScopedLock l(g_state_lock);
    if (g_dev_disabled.find(dnDevInst) == g_dev_disabled.end()) {
        if (!tt::try_hash_insert_probe(g_dev_disabled)) return CR_OUT_OF_MEMORY;
        g_dev_disabled.insert(dnDevInst);
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Disable_DevNode(DEVINST dnDevInst, ULONG ulFlags)
{ return tt_CM_Disable_DevNode_Ex(dnDevInst, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Setup_DevNode_Ex(DEVINST dnDevInst, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags > CM_SETUP_MAX) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Setup_DevNode(DEVINST dnDevInst, ULONG ulFlags)
{ return tt_CM_Setup_DevNode_Ex(dnDevInst, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Query_And_Remove_SubTree_ExW(DEVINST dnAncestor, PNP_VETO_TYPE *pVetoType,
                                                           WCHAR *pszVetoName, ULONG ulNameLength,
                                                           ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_REMOVE_VALID_BITS) return CR_INVALID_FLAG;
    if (pVetoType && !tt_mem_writable(pVetoType, sizeof(*pVetoType))) return CR_INVALID_POINTER;
    if (pszVetoName && ulNameLength > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)ulNameLength, sizeof(WCHAR), &bytes) || !tt_mem_writable(pszVetoName, bytes))
            return CR_INVALID_POINTER;
    }
    if (!validate_devinst(dnAncestor)) return CR_INVALID_DEVNODE;
    if (pVetoType) *pVetoType = 0 /* PNP_VetoTypeUnknown */;
    if (pszVetoName && ulNameLength > 0) pszVetoName[0] = 0;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Query_And_Remove_SubTreeW(DEVINST dnAncestor, PNP_VETO_TYPE *pVetoType,
                                                        WCHAR *pszVetoName, ULONG ulNameLength, ULONG ulFlags)
{ return tt_CM_Query_And_Remove_SubTree_ExW(dnAncestor, pVetoType, pszVetoName, ulNameLength, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Query_And_Remove_SubTree_ExA(DEVINST dnAncestor, PNP_VETO_TYPE *pVetoType,
                                                           char *pszVetoName, ULONG ulNameLength,
                                                           ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_REMOVE_VALID_BITS) return CR_INVALID_FLAG;
    if (pVetoType && !tt_mem_writable(pVetoType, sizeof(*pVetoType))) return CR_INVALID_POINTER;
    if (pszVetoName && ulNameLength > 0 && !tt_mem_writable(pszVetoName, ulNameLength))
        return CR_INVALID_POINTER;
    if (!validate_devinst(dnAncestor)) return CR_INVALID_DEVNODE;
    if (pVetoType) *pVetoType = 0;
    if (pszVetoName && ulNameLength > 0) pszVetoName[0] = 0;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Query_And_Remove_SubTreeA(DEVINST dnAncestor, PNP_VETO_TYPE *pVetoType,
                                                        char *pszVetoName, ULONG ulNameLength, ULONG ulFlags)
{ return tt_CM_Query_And_Remove_SubTree_ExA(dnAncestor, pVetoType, pszVetoName, ulNameLength, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Request_Device_Eject_ExW(DEVINST dnDevInst, PNP_VETO_TYPE *pVetoType,
                                                       WCHAR *pszVetoName, ULONG ulNameLength,
                                                       ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags) return CR_INVALID_FLAG;
    if (pVetoType && !tt_mem_writable(pVetoType, sizeof(*pVetoType))) return CR_INVALID_POINTER;
    if (pszVetoName && ulNameLength > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)ulNameLength, sizeof(WCHAR), &bytes) || !tt_mem_writable(pszVetoName, bytes))
            return CR_INVALID_POINTER;
    }
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    if (pVetoType) *pVetoType = 0;
    if (pszVetoName && ulNameLength > 0) pszVetoName[0] = 0;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Request_Device_EjectW(DEVINST dnDevInst, PNP_VETO_TYPE *pVetoType,
                                                    WCHAR *pszVetoName, ULONG ulNameLength, ULONG ulFlags)
{ return tt_CM_Request_Device_Eject_ExW(dnDevInst, pVetoType, pszVetoName, ulNameLength, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Request_Device_Eject_ExA(DEVINST dnDevInst, PNP_VETO_TYPE *pVetoType,
                                                       char *pszVetoName, ULONG ulNameLength,
                                                       ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags) return CR_INVALID_FLAG;
    if (pVetoType && !tt_mem_writable(pVetoType, sizeof(*pVetoType))) return CR_INVALID_POINTER;
    if (pszVetoName && ulNameLength > 0 && !tt_mem_writable(pszVetoName, ulNameLength))
        return CR_INVALID_POINTER;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    if (pVetoType) *pVetoType = 0;
    if (pszVetoName && ulNameLength > 0) pszVetoName[0] = 0;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Request_Device_EjectA(DEVINST dnDevInst, PNP_VETO_TYPE *pVetoType,
                                                    char *pszVetoName, ULONG ulNameLength, ULONG ulFlags)
{ return tt_CM_Request_Device_Eject_ExA(dnDevInst, pVetoType, pszVetoName, ulNameLength, ulFlags, NULL); }

CONFIGRET reg_err_to_cr(LONG r)
{
    if (r == 0) return CR_SUCCESS;
    if (r == 2 /* ERROR_FILE_NOT_FOUND */) return CR_NO_SUCH_REGISTRY_KEY;
    if (r == 5 /* ERROR_ACCESS_DENIED */) return CR_ACCESS_DENIED;
    return CR_REGISTRY_ERROR;
}

static WINAPI CONFIGRET tt_CM_Delete_DevNode_Key_Ex(DEVNODE dnDevNode, ULONG ulHardwareProfile,
                                                    ULONG ulFlags, HMACHINE hMachine)
{
    (void)ulHardwareProfile;
    CM_LOCAL_ONLY(hMachine);
    if ((ulFlags & ~0x301u) || (ulFlags & 0x300u) == 0x300u) return CR_INVALID_FLAG;
    std::u16string id;
    if (!get_devinst_id_w(dnDevNode, id) || id.empty()) return CR_INVALID_DEVNODE;

    /* Match CM_Open_DevNode_Key_Ex key paths safely; never delete an empty path */
    HKEY_ root = (ulFlags & 0x200u) ? HKEY_CURRENT_CONFIG_
               : (ulFlags & 0x100u) ? HKEY_CURRENT_USER_
               : HKEY_LOCAL_MACHINE_;
    std::u16string sub;
    if (ulFlags & 1u /* CM_REGISTRY_SOFTWARE */) {
        /* Read CM_DRP_DRIVER (0x0A) to get class driver key, if any */
        typedef CONFIGRET (WINAPI *getp_t)(DEVINST, ULONG, ULONG *, void *, ULONG *, ULONG);
        auto getp = CFGMGR_API("cfgmgr32", "CM_Get_DevNode_Registry_PropertyW", getp_t);
        WCHAR drv[260] = {};
        ULONG len = sizeof(drv) - sizeof(WCHAR), type = 0;
        if (getp && getp(dnDevNode, 0x0A /* CM_DRP_DRIVER */, &type, drv, &len, 0) == CR_SUCCESS && drv[0]) {
            drv[259] = 0;
            sub = u"SYSTEM\\CurrentControlSet\\Control\\Class\\" + std::u16string((const char16_t *)drv);
        } else {
            return CR_NO_SUCH_REGISTRY_KEY;
        }
    } else if (root == HKEY_LOCAL_MACHINE_) {
        sub = u"SYSTEM\\CurrentControlSet\\Enum\\" + id + u"\\Device Parameters";
    } else {
        sub = u"SYSTEM\\CurrentControlSet\\Enum\\" + id;
    }

    typedef LONG (WINAPI *deltree_t)(HKEY_, const WCHAR *);
    typedef LONG (WINAPI *delkey_t)(HKEY_, const WCHAR *);
    auto deltree = CFGMGR_API("advapi32", "RegDeleteTreeW", deltree_t);
    auto delkey = CFGMGR_API("advapi32", "RegDeleteKeyW", delkey_t);
    if (!deltree && !delkey) return CR_REGISTRY_ERROR;
    LONG r = deltree ? deltree(root, (const WCHAR *)sub.c_str())
                     : delkey(root, (const WCHAR *)sub.c_str());
    return reg_err_to_cr(r);
}
static WINAPI CONFIGRET tt_CM_Delete_DevNode_Key(DEVNODE dnDevNode, ULONG ulHardwareProfile, ULONG ulFlags)
{ return tt_CM_Delete_DevNode_Key_Ex(dnDevNode, ulHardwareProfile, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Delete_Class_Key_Ex(GUID_ *ClassGuid, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    GUID_ g{};
    if (!ClassGuid || !tt_mem_readable(ClassGuid, sizeof(g)) || !tt_peek_copy(&g, ClassGuid, sizeof(g)))
        return CR_INVALID_POINTER;
    if (ulFlags & ~CM_DELETE_CLASS_BITS) return CR_INVALID_FLAG;
    std::string p8 = (ulFlags & CM_DELETE_CLASS_INTERFACE)
        ? "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\" + guid_to_str(g)
        : "SYSTEM\\CurrentControlSet\\Control\\Class\\" + guid_to_str(g);
    std::u16string pw = utf8_to_u16(p8);

    typedef LONG (WINAPI *deltree_t)(HKEY_, const WCHAR *);
    typedef LONG (WINAPI *delkey_t)(HKEY_, const WCHAR *);
    auto deltree = CFGMGR_API("advapi32", "RegDeleteTreeW", deltree_t);
    auto delkey = CFGMGR_API("advapi32", "RegDeleteKeyW", delkey_t);
    if (!delkey) return CR_REGISTRY_ERROR;
    LONG r = ((ulFlags & CM_DELETE_CLASS_SUBKEYS) && deltree)
        ? deltree(HKEY_LOCAL_MACHINE_, (const WCHAR *)pw.c_str())
        : delkey(HKEY_LOCAL_MACHINE_, (const WCHAR *)pw.c_str());
    return reg_err_to_cr(r);
}
static WINAPI CONFIGRET tt_CM_Delete_Class_Key(GUID_ *ClassGuid, ULONG ulFlags)
{ return tt_CM_Delete_Class_Key_Ex(ClassGuid, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Delete_Device_Interface_Key_ExW(const WCHAR *pszDeviceInterface, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags) return CR_INVALID_FLAG;
    std::u16string iface;
    if (!probe_read_wstr(pszDeviceInterface, iface)) return CR_INVALID_POINTER;
    if (iface.empty()) return CR_NO_SUCH_DEVICE_INTERFACE;

    /* Validate interface & check if its registry key exists via CM_Open_Device_Interface_Key_ExW */
    typedef CONFIGRET (WINAPI *open_t)(const WCHAR *, DWORD, DWORD, HKEY_ *, ULONG, HMACHINE);
    typedef LONG (WINAPI *close_t)(HKEY_);
    auto open_fn = CFGMGR_API("cfgmgr32", "CM_Open_Device_Interface_Key_ExW", open_t);
    auto close_fn = CFGMGR_API("advapi32", "RegCloseKey", close_t);
    if (!open_fn) return CR_FAILURE;
    HKEY_ k = NULL;
    CONFIGRET cr = open_fn((const WCHAR *)iface.c_str(), 0x20019 /* KEY_READ */, 1 /* OpenExisting */, &k, 0, NULL);
    if (cr != CR_SUCCESS) return cr;
    if (k && close_fn) close_fn(k);

    /* Derive DeviceClasses\{guid}\##?#<rest>\#<ref>\Device Parameters matching devenum.cpp */
    std::string p8 = u16_to_utf8(iface);
    size_t lb = p8.find('{');
    size_t rb = (lb != std::string::npos) ? p8.find('}', lb) : std::string::npos;
    if (lb == std::string::npos || rb == std::string::npos || rb - lb != 37) return CR_NO_SUCH_DEVICE_INTERFACE;
    std::string guid = upper_ascii(p8.substr(lb, 38));
    std::string base = p8.substr(0, rb + 1);
    size_t off = 0;
    if (base.size() >= 4 &&
        (base[0] == '\\' || base[0] == '/') &&
        (base[1] == '\\' || base[1] == '/') &&
        (base[2] == '?' || base[2] == '.') &&
        (base[3] == '\\' || base[3] == '/'))
        off = 4;
    std::string rest = base.substr(off);
    for (char &c : rest) if (c == '\\' || c == '/') c = '#';
    std::string norm = "##?#" + rest;
    std::string ref = "#";
    if (rb + 1 < p8.size() && (p8[rb + 1] == '\\' || p8[rb + 1] == '/')) {
        std::string r = p8.substr(rb + 2);
        if (!r.empty()) ref = "#" + r;
    }
    std::string sub = "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\" + guid + "\\" + norm + "\\" + ref + "\\Device Parameters";
    std::u16string subw = utf8_to_u16(sub);
    typedef LONG (WINAPI *deltree_t)(HKEY_, const WCHAR *);
    typedef LONG (WINAPI *delkey_t)(HKEY_, const WCHAR *);
    auto deltree = CFGMGR_API("advapi32", "RegDeleteTreeW", deltree_t);
    auto delkey = CFGMGR_API("advapi32", "RegDeleteKeyW", delkey_t);
    if (!deltree && !delkey) return CR_REGISTRY_ERROR;
    LONG r = deltree ? deltree(HKEY_LOCAL_MACHINE_, (const WCHAR *)subw.c_str())
                     : delkey(HKEY_LOCAL_MACHINE_, (const WCHAR *)subw.c_str());
    return reg_err_to_cr(r);
}
static WINAPI CONFIGRET tt_CM_Delete_Device_Interface_KeyW(const WCHAR *pszDeviceInterface, ULONG ulFlags)
{ return tt_CM_Delete_Device_Interface_Key_ExW(pszDeviceInterface, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Delete_Device_Interface_Key_ExA(const char *pszDeviceInterface, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags) return CR_INVALID_FLAG;
    std::string a;
    if (!probe_read_astr(pszDeviceInterface, a)) return CR_INVALID_POINTER;
    std::u16string w = acp_to_u16(a);
    return tt_CM_Delete_Device_Interface_Key_ExW((const WCHAR *)w.c_str(), ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Delete_Device_Interface_KeyA(const char *pszDeviceInterface, ULONG ulFlags)
{ return tt_CM_Delete_Device_Interface_Key_ExA(pszDeviceInterface, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Get_Device_Interface_Alias_ExW(const WCHAR *pszDeviceInterface, GUID_ *AliasInterfaceGuid,
                                                             WCHAR *pszAliasDeviceInterface, ULONG *pulLength,
                                                             ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    std::u16string iface;
    if (!probe_read_wstr(pszDeviceInterface, iface)) return CR_INVALID_POINTER;
    if (!AliasInterfaceGuid || !tt_mem_readable(AliasInterfaceGuid, sizeof(*AliasInterfaceGuid))) return CR_INVALID_POINTER;
    if (!pulLength || !tt_mem_writable(pulLength, sizeof(*pulLength))) return CR_INVALID_POINTER;
    if (*pulLength > 0) {
        size_t bytes = 0;
        if (!pszAliasDeviceInterface || !tt::checked_mul((size_t)*pulLength, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(pszAliasDeviceInterface, bytes))
            return CR_INVALID_POINTER;
    }
    typedef CONFIGRET (WINAPI *fn_t)(const WCHAR *, GUID_ *, WCHAR *, ULONG *, ULONG);
    auto fn = CFGMGR_API("cfgmgr32", "CM_Get_Device_Interface_AliasW", fn_t);
    return fn ? fn(pszDeviceInterface, AliasInterfaceGuid, pszAliasDeviceInterface, pulLength, ulFlags) : CR_FAILURE;
}

static WINAPI CONFIGRET tt_CM_Get_Device_Interface_Alias_ExA(const char *pszDeviceInterface, GUID_ *AliasInterfaceGuid,
                                                             char *pszAliasDeviceInterface, ULONG *pulLength,
                                                             ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    std::string iface;
    if (!probe_read_astr(pszDeviceInterface, iface)) return CR_INVALID_POINTER;
    if (!AliasInterfaceGuid || !tt_mem_readable(AliasInterfaceGuid, sizeof(*AliasInterfaceGuid))) return CR_INVALID_POINTER;
    if (!pulLength || !tt_mem_writable(pulLength, sizeof(*pulLength))) return CR_INVALID_POINTER;
    if (*pulLength > 0 && (!pszAliasDeviceInterface || !tt_mem_writable(pszAliasDeviceInterface, *pulLength)))
        return CR_INVALID_POINTER;
    typedef CONFIGRET (WINAPI *fn_t)(const char *, GUID_ *, char *, ULONG *, ULONG);
    auto fn = CFGMGR_API("cfgmgr32", "CM_Get_Device_Interface_AliasA", fn_t);
    return fn ? fn(pszDeviceInterface, AliasInterfaceGuid, pszAliasDeviceInterface, pulLength, ulFlags) : CR_FAILURE;
}

static WINAPI BOOL tt_CM_Is_Version_Available_Ex(WORD wVersion, HMACHINE hMachine)
{
    if (hMachine) return FALSE;
    return wVersion <= CONFIGMG_VERSION_ ? TRUE : FALSE;
}
static WINAPI BOOL tt_CM_Is_Version_Available(WORD wVersion)
{ return tt_CM_Is_Version_Available_Ex(wVersion, NULL); }

static WINAPI CONFIGRET tt_CM_Is_Dock_Station_Present_Ex(BOOL *pbPresent, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pbPresent || !tt_mem_writable(pbPresent, sizeof(*pbPresent))) return CR_INVALID_POINTER;
    *pbPresent = FALSE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Is_Dock_Station_Present(BOOL *pbPresent)
{ return tt_CM_Is_Dock_Station_Present_Ex(pbPresent, NULL); }

static WINAPI CONFIGRET tt_CM_Set_DevNode_Problem_Ex(DEVINST dnDevInst, ULONG ulProblem, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_SET_DEVNODE_PROBLEM_BITS) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    tt::SysvScopedLock l(g_state_lock);
    auto it = g_dev_problems.find(dnDevInst);
    if (it != g_dev_problems.end() && it->second != 0 && ulProblem != 0 && !(ulFlags & CM_SET_DEVNODE_PROBLEM_OVERRIDE))
        return CR_FAILURE;
    if (ulProblem == 0) {
        g_dev_problems.erase(dnDevInst);
    } else if (it != g_dev_problems.end()) {
        it->second = ulProblem;
    } else {
        if (!tt::try_hash_insert_probe(g_dev_problems)) return CR_OUT_OF_MEMORY;
        g_dev_problems.emplace(dnDevInst, ulProblem);
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Set_DevNode_Problem(DEVINST dnDevInst, ULONG ulProblem, ULONG ulFlags)
{ return tt_CM_Set_DevNode_Problem_Ex(dnDevInst, ulProblem, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Run_Detection_Ex(ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_DETECT_BITS) return CR_INVALID_FLAG;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Run_Detection(ULONG ulFlags)
{ return tt_CM_Run_Detection_Ex(ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Query_Arbitrator_Free_Size_Ex(ULONG *pulSize, DEVINST dnDevInst,
                                                            RESOURCEID ResourceID, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pulSize || !tt_mem_writable(pulSize, sizeof(*pulSize))) return CR_INVALID_POINTER;
    if (ulFlags & ~CM_QUERY_ARBITRATOR_BITS) return CR_INVALID_FLAG;
    if (ResourceID == ResType_None) return CR_INVALID_RESOURCEID;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    *pulSize = 0;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Query_Arbitrator_Free_Size(ULONG *pulSize, DEVINST dnDevInst,
                                                         RESOURCEID ResourceID, ULONG ulFlags)
{ return tt_CM_Query_Arbitrator_Free_Size_Ex(pulSize, dnDevInst, ResourceID, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Query_Arbitrator_Free_Data_Ex(void *pData, ULONG DataLen, DEVINST dnDevInst,
                                                            RESOURCEID ResourceID, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_QUERY_ARBITRATOR_BITS) return CR_INVALID_FLAG;
    if (ResourceID == ResType_None) return CR_INVALID_RESOURCEID;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    if (DataLen > 0) {
        if (!pData || !tt_mem_writable(pData, DataLen)) return CR_INVALID_POINTER;
        memset(pData, 0, DataLen);
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Query_Arbitrator_Free_Data(void *pData, ULONG DataLen, DEVINST dnDevInst,
                                                         RESOURCEID ResourceID, ULONG ulFlags)
{ return tt_CM_Query_Arbitrator_Free_Data_Ex(pData, DataLen, dnDevInst, ResourceID, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Register_Device_Driver_Ex(DEVINST dnDevInst, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~CM_REGISTER_DEVICE_DRIVER_BITS) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Register_Device_Driver(DEVINST dnDevInst, ULONG ulFlags)
{ return tt_CM_Register_Device_Driver_Ex(dnDevInst, ulFlags, NULL); }

/* ============================================================================
 *  Remaining CM_* / CMP_* exports
 * ============================================================================ */

constexpr CONFIGRET CR_CALL_NOT_IMPLEMENTED_ = 0x34;
constexpr CONFIGRET CR_NO_SUCH_MACHINE_      = 0x2F;
constexpr CONFIGRET CR_INVALID_MACHINENAME_  = 0x29;
constexpr CONFIGRET CR_INVALID_PROPERTY_     = 0x35;
constexpr CONFIGRET CR_ALREADY_SUCH_DEVINST_ = 0x2A;
constexpr CONFIGRET CR_NOT_EMPTY_            = 0x2B;
constexpr CONFIGRET CR_READ_ONLY_            = 0x32;
constexpr CONFIGRET CR_DEVICE_INTERFACE_ACTIVE_ = 0x38;

static WINAPI DWORD tt_CM_MapCrToSpErr(CONFIGRET cr, DWORD default_err)
{
    switch (cr) {
    case CR_SUCCESS:                  return ERROR_SUCCESS;
    case CR_OUT_OF_MEMORY:            return ERROR_NOT_ENOUGH_MEMORY;
    case CR_INVALID_POINTER:          return 1784u /* ERROR_INVALID_USER_BUFFER */;
    case CR_INVALID_FLAG:             return 1004u /* ERROR_INVALID_FLAGS */;
    case CR_INVALID_DEVNODE:
    case CR_NO_SUCH_DEVNODE:          return 0xE000020Bu /* ERROR_NO_SUCH_DEVINST */;
    case CR_INVALID_DEVICE_ID:        return 0xE000020Cu /* ERROR_INVALID_DEVINST_NAME */;
    case CR_BUFFER_SMALL:             return ERROR_INSUFFICIENT_BUFFER;
    case CR_NO_SUCH_VALUE:            return 1168u /* ERROR_NOT_FOUND */;
    case CR_NO_SUCH_REGISTRY_KEY:     return ERROR_FILE_NOT_FOUND;
    case CR_ACCESS_DENIED:            return ERROR_ACCESS_DENIED;
    case CR_CALL_NOT_IMPLEMENTED_:    return ERROR_CALL_NOT_IMPLEMENTED;
    case CR_INVALID_PROPERTY_:        return ERROR_INVALID_PARAMETER;
    case CR_INVALID_DATA:             return ERROR_INVALID_DATA;
    case CR_NO_SUCH_DEVICE_INTERFACE: return 0xE000022Bu /* ERROR_NO_SUCH_DEVICE_INTERFACE */;
    case CR_INVALID_STRUCTURE_SIZE:   return 1784u /* ERROR_INVALID_USER_BUFFER */;
    case CR_REGISTRY_ERROR:           return 1011u /* ERROR_CANTOPEN */;
    default:                          return default_err;
    }
}

struct DEVPROPKEY_ {
    GUID_ fmtid;
    ULONG pid;
};
static_assert(sizeof(DEVPROPKEY_) == 20, "DEVPROPKEY ABI size");

struct DEVPROPCOMPKEY_ {
    DEVPROPKEY_  Key;
    DWORD        Store;
    const WCHAR *LocaleName;
};

struct DEVPROPERTY_ {
    DEVPROPCOMPKEY_ CompKey;
    DWORD           Type;
    ULONG           BufferSize;
    void           *Buffer;
};

struct DEVPROP_FILTER_EXPRESSION_ {
    DWORD       Operator;
    DEVPROPERTY_ Property;
};

struct DEV_OBJECT_ {
    DWORD              ObjectType;
    const WCHAR       *pszObjectId;
    ULONG              cPropertyCount;
    const DEVPROPERTY_ *pProperties;
};

struct DEV_QUERY_RESULT_ACTION_DATA_ {
    DWORD Action;
    union {
        DWORD       State;
        DEV_OBJECT_ DeviceObject;
    } Data;
};

struct DEV_QUERY_PARAMETER_ {
    DEVPROPKEY_ Key;
    DWORD       Type;
    ULONG       BufferSize;
    void       *Buffer;
};

#ifdef __x86_64__
static_assert(sizeof(DEVPROPCOMPKEY_) == 32, "DEVPROPCOMPKEY x64 size");
static_assert(sizeof(DEVPROPERTY_) == 48, "DEVPROPERTY x64 size");
static_assert(sizeof(DEVPROP_FILTER_EXPRESSION_) == 56, "DEVPROP_FILTER_EXPRESSION x64 size");
static_assert(sizeof(DEV_OBJECT_) == 32, "DEV_OBJECT x64 size");
static_assert(sizeof(DEV_QUERY_RESULT_ACTION_DATA_) == 40, "DEV_QUERY_RESULT_ACTION_DATA x64 size");
static_assert(sizeof(DEV_QUERY_PARAMETER_) == 40, "DEV_QUERY_PARAMETER x64 size");
#else
static_assert(sizeof(DEVPROPCOMPKEY_) == 28, "DEVPROPCOMPKEY i386 size");
static_assert(sizeof(DEVPROPERTY_) == 40, "DEVPROPERTY i386 size");
static_assert(sizeof(DEVPROP_FILTER_EXPRESSION_) == 44, "DEVPROP_FILTER_EXPRESSION i386 size");
static_assert(sizeof(DEV_OBJECT_) == 16, "DEV_OBJECT i386 size");
static_assert(sizeof(DEV_QUERY_RESULT_ACTION_DATA_) == 20, "DEV_QUERY_RESULT_ACTION_DATA i386 size");
static_assert(sizeof(DEV_QUERY_PARAMETER_) == 32, "DEV_QUERY_PARAMETER i386 size");
#endif

struct StoredDevProp {
    DEVPROPKEY_       key{};
    DWORD             store = 0;
    std::u16string    locale;
    DWORD             type = 0;
    std::vector<BYTE> data;
};

struct RegisteredDevIface {
    DEVINST        devinst = 0;
    GUID_          iface_guid{};
    std::u16string path;
    bool           enabled = true;
};

static pthread_mutex_t g_dq_lock = PTHREAD_MUTEX_INITIALIZER;
using CustomPropKey_ = std::pair<DWORD, std::u16string>;
static std::map<CustomPropKey_, std::vector<StoredDevProp>> g_custom_obj_props;
static std::map<std::u16string, RegisteredDevIface> g_reg_interfaces;
static std::unordered_map<const DEV_OBJECT_ *, ULONG> g_dq_alloc_objs;
static std::unordered_map<const DEVPROPERTY_ *, ULONG> g_dq_alloc_props;

static std::u16string u16_lower_ascii(const std::u16string &s)
{
    std::u16string r = s;
    for (auto &c : r) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    return r;
}

static bool u16_ieq_ascii(const WCHAR *a, const WCHAR *b)
{
    if (a == b) return true;
    std::u16string sa, sb;
    if (!probe_read_wstr(a, sa) || !probe_read_wstr(b, sb)) return false;
    if (sa.size() != sb.size()) return false;
    for (size_t i = 0; i < sa.size(); i++) {
        char16_t ca = sa[i], cb = sb[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

static bool devpropkey_eq(const DEVPROPKEY_ &a, const DEVPROPKEY_ &b)
{
    return a.pid == b.pid && memcmp(&a.fmtid, &b.fmtid, sizeof(GUID_)) == 0;
}

static std::u16string format_guid_u16(const GUID_ &g)
{
    return tt_guid_format_w(g, false, true);
}

static std::u16string devinst_to_id_u16(DEVINST dn)
{
    std::u16string id;
    if (!get_devinst_id_w(dn, id)) return {};
    return id;
}

static void set_custom_prop_locked(DWORD obj_type, const std::u16string &id_low, const DEVPROPKEY_ &key,
                                   DWORD store, const std::u16string &locale, DWORD type, const BYTE *buf, ULONG sz,
                                   std::vector<BYTE> *take = nullptr)
{
    auto assign_data = [&](std::vector<BYTE> &dst) {
        if (take) dst = std::move(*take);
        else if (sz && buf) dst.assign(buf, buf + sz);
        else dst.clear();
    };
    CustomPropKey_ map_key{ obj_type, id_low };
    auto mit = g_custom_obj_props.find(map_key);
    if (mit != g_custom_obj_props.end()) {
        auto &vec = mit->second;
        for (auto it = vec.begin(); it != vec.end(); ++it) {
            if (devpropkey_eq(it->key, key) && it->store == store && u16_lower_ascii(it->locale) == u16_lower_ascii(locale)) {
                if (type == 0 /* DEVPROP_TYPE_EMPTY */) {
                    vec.erase(it);
                    if (vec.empty()) g_custom_obj_props.erase(mit);
                    return;
                }
                it->type = type;
                assign_data(it->data);
                return;
            }
        }
        if (type == 0) return;
        StoredDevProp sp;
        sp.key = key;
        sp.store = store;
        sp.locale = locale;
        sp.type = type;
        assign_data(sp.data);
        vec.push_back(std::move(sp));
        return;
    }
    if (type == 0) return;
    StoredDevProp sp;
    sp.key = key;
    sp.store = store;
    sp.locale = locale;
    sp.type = type;
    assign_data(sp.data);
    std::vector<StoredDevProp> v;
    v.push_back(std::move(sp));
    g_custom_obj_props.emplace(std::move(map_key), std::move(v));
}

static WINAPI CONFIGRET tt_CM_Set_DevNode_Property_ExW(DEVINST dnDevInst, const DEVPROPKEY_ *PropertyKey,
                                                     DWORD PropertyType, const BYTE *PropertyBuffer,
                                                     ULONG PropertyBufferSize, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    DEVPROPKEY_ k{};
    if (!PropertyKey || !tt_mem_readable(PropertyKey, sizeof(k)) || !tt_peek_copy(&k, PropertyKey, sizeof k))
        return CR_INVALID_POINTER;
    if (PropertyBufferSize > 0) {
        if (!PropertyBuffer || !tt_mem_readable(PropertyBuffer, PropertyBufferSize)) return CR_INVALID_POINTER;
    }
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    std::vector<BYTE> local_buf;
    if (PropertyBufferSize > 0) {
        if (!tt::try_vec_grow(local_buf, PropertyBufferSize)) return CR_OUT_OF_MEMORY;
        local_buf.resize(PropertyBufferSize);
        if (!tt_peek_copy(local_buf.data(), PropertyBuffer, PropertyBufferSize)) return CR_INVALID_POINTER;
    }
    std::u16string id = u16_lower_ascii(devinst_to_id_u16(dnDevInst));
    if (!id.empty()) {
        tt::SysvScopedLock l(g_dq_lock);
        set_custom_prop_locked(3 /* DevObjectTypeDevice */, id, k, 0, {}, PropertyType,
                               nullptr, 0, &local_buf);
    }
    tt_devenum_delete_custom_devnode_prop(dnDevInst, &k.fmtid, k.pid);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Set_DevNode_PropertyW(DEVINST dn, const DEVPROPKEY_ *k, DWORD t, const BYTE *b, ULONG s, ULONG f)
{ return tt_CM_Set_DevNode_Property_ExW(dn, k, t, b, s, f, NULL); }

static WINAPI CONFIGRET tt_CM_Set_Class_Property_ExW(const GUID_ *ClassGUID, const DEVPROPKEY_ *PropertyKey,
                                                     DWORD PropertyType, const BYTE *PropertyBuffer,
                                                     ULONG PropertyBufferSize, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~0x3u) return CR_INVALID_FLAG;
    GUID_ g{};
    DEVPROPKEY_ k{};
    if (!ClassGUID || !tt_mem_readable(ClassGUID, sizeof(g)) || !tt_peek_copy(&g, ClassGUID, sizeof g) ||
        !PropertyKey || !tt_mem_readable(PropertyKey, sizeof(k)) || !tt_peek_copy(&k, PropertyKey, sizeof k))
        return CR_INVALID_POINTER;
    if (PropertyBufferSize > 0) {
        if (!PropertyBuffer || !tt_mem_readable(PropertyBuffer, PropertyBufferSize)) return CR_INVALID_POINTER;
    }
    std::vector<BYTE> local_buf;
    if (PropertyBufferSize > 0) {
        if (!tt::try_vec_grow(local_buf, PropertyBufferSize)) return CR_OUT_OF_MEMORY;
        local_buf.resize(PropertyBufferSize);
        if (!tt_peek_copy(local_buf.data(), PropertyBuffer, PropertyBufferSize)) return CR_INVALID_POINTER;
    }
    DWORD otype = (ulFlags & 1u) ? 4u /* DeviceInterfaceClass */ : 7u /* DeviceInstallerClass */;
    tt::SysvScopedLock l(g_dq_lock);
    set_custom_prop_locked(otype, u16_lower_ascii(format_guid_u16(g)), k, 0, {}, PropertyType,
                           nullptr, 0, &local_buf);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Set_Class_PropertyW(const GUID_ *g, const DEVPROPKEY_ *k, DWORD t, const BYTE *b, ULONG s, ULONG f)
{ return tt_CM_Set_Class_Property_ExW(g, k, t, b, s, f, NULL); }

static WINAPI CONFIGRET tt_CM_Set_Device_Interface_Property_ExW(const WCHAR *pszDeviceInterface,
                                                                const DEVPROPKEY_ *PropertyKey, DWORD PropertyType,
                                                                const BYTE *PropertyBuffer, ULONG PropertyBufferSize,
                                                                ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    std::u16string iface;
    if (!probe_read_wstr(pszDeviceInterface, iface) || iface.empty()) return CR_INVALID_POINTER;
    DEVPROPKEY_ k{};
    if (!PropertyKey || !tt_mem_readable(PropertyKey, sizeof(k)) || !tt_peek_copy(&k, PropertyKey, sizeof k))
        return CR_INVALID_POINTER;
    if (PropertyBufferSize > 0) {
        if (!PropertyBuffer || !tt_mem_readable(PropertyBuffer, PropertyBufferSize)) return CR_INVALID_POINTER;
    }
    std::vector<BYTE> local_buf;
    if (PropertyBufferSize > 0) {
        if (!tt::try_vec_grow(local_buf, PropertyBufferSize)) return CR_OUT_OF_MEMORY;
        local_buf.resize(PropertyBufferSize);
        if (!tt_peek_copy(local_buf.data(), PropertyBuffer, PropertyBufferSize)) return CR_INVALID_POINTER;
    }
    tt::SysvScopedLock l(g_dq_lock);
    set_custom_prop_locked(1 /* DevObjectTypeDeviceInterface */, u16_lower_ascii(iface), k, 0, {}, PropertyType,
                           nullptr, 0, &local_buf);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Set_Device_Interface_PropertyW(const WCHAR *p, const DEVPROPKEY_ *k, DWORD t, const BYTE *b, ULONG s, ULONG f)
{ return tt_CM_Set_Device_Interface_Property_ExW(p, k, t, b, s, f, NULL); }

static WINAPI CONFIGRET tt_CM_Register_Device_Interface_ExW(DEVINST dnDevInst, const GUID_ *InterfaceClassGuid,
                                                            const WCHAR *pszReference, WCHAR *pszDeviceInterface,
                                                            ULONG *pulLength, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    GUID_ g{};
    ULONG avail = 0;
    if (!InterfaceClassGuid || !tt_mem_readable(InterfaceClassGuid, sizeof(g)) || !tt_peek_copy(&g, InterfaceClassGuid, sizeof g) ||
        !pulLength || !tt_mem_writable(pulLength, sizeof(avail)) || !tt_peek_copy(&avail, pulLength, sizeof avail))
        return CR_INVALID_POINTER;
    std::u16string ref;
    if (pszReference && !probe_read_wstr(pszReference, ref)) return CR_INVALID_POINTER;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;

    std::u16string id = devinst_to_id_u16(dnDevInst);
    for (auto &c : id) if (c == u'\\') c = u'#';
    std::u16string path = u"\\\\?\\" + id + u"#" + format_guid_u16(g);
    if (!ref.empty()) { path.push_back(u'\\'); path += ref; }

    ULONG need = (ULONG)(path.size() + 1);
    if (avail < need) {
        return tt_poke(pulLength, need) ? CR_BUFFER_SMALL : CR_INVALID_POINTER;
    }
    if (!pszDeviceInterface || !tt_mem_writable(pszDeviceInterface, need * sizeof(WCHAR)) ||
        !tt_poke_copy(pszDeviceInterface, path.c_str(), need * sizeof(WCHAR)) ||
        !tt_poke(pulLength, need))
        return CR_INVALID_POINTER;

    std::u16string low = u16_lower_ascii(path);
    tt::SysvScopedLock l(g_dq_lock);
    auto it = g_reg_interfaces.find(low);
    if (it == g_reg_interfaces.end()) {
        if (!tt::try_alloc_probe(sizeof(std::pair<const std::u16string, RegisteredDevIface>) + 64u))
            return CR_OUT_OF_MEMORY;
        g_reg_interfaces.emplace(std::move(low), RegisteredDevIface{ dnDevInst, g, std::move(path), true });
    } else {
        it->second = RegisteredDevIface{ dnDevInst, g, std::move(path), true };
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Register_Device_InterfaceW(DEVINST dn, const GUID_ *g, const WCHAR *ref, WCHAR *out, ULONG *len, ULONG f)
{ return tt_CM_Register_Device_Interface_ExW(dn, g, ref, out, len, f, NULL); }

static WINAPI CONFIGRET tt_CM_Register_Device_Interface_ExA(DEVINST dnDevInst, const GUID_ *InterfaceClassGuid,
                                                            const char *pszReference, char *pszDeviceInterface,
                                                            ULONG *pulLength, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    ULONG avail = 0;
    if (!pulLength || !tt_mem_writable(pulLength, sizeof(avail)) || !tt_peek_copy(&avail, pulLength, sizeof avail))
        return CR_INVALID_POINTER;
    std::string ref_a;
    if (pszReference && !probe_read_astr(pszReference, ref_a)) return CR_INVALID_POINTER;
    std::u16string ref_w = acp_to_u16(ref_a);
    const WCHAR *ref_ptr = pszReference ? (const WCHAR *)ref_w.c_str() : nullptr;
    ULONG wlen = 0;
    CONFIGRET cr = tt_CM_Register_Device_Interface_ExW(dnDevInst, InterfaceClassGuid, ref_ptr,
                                                       nullptr, &wlen, ulFlags, hMachine);
    if (cr != CR_BUFFER_SMALL && cr != CR_SUCCESS) return cr;
    std::vector<WCHAR> wbuf;
    if (!tt::try_vec_grow(wbuf, wlen ? wlen : 1u)) return CR_OUT_OF_MEMORY;
    wbuf.resize(wlen ? wlen : 1u, 0);
    cr = tt_CM_Register_Device_Interface_ExW(dnDevInst, InterfaceClassGuid, ref_ptr,
                                             wbuf.data(), &wlen, ulFlags, hMachine);
    if (cr != CR_SUCCESS) {
        if (cr == CR_BUFFER_SMALL && !tt_poke(pulLength, wlen)) return CR_INVALID_POINTER;
        return cr;
    }
    std::string path = u16_to_acp((const char16_t *)wbuf.data());
    ULONG need = (ULONG)path.size() + 1;
    if (avail < need) return tt_poke(pulLength, need) ? CR_BUFFER_SMALL : CR_INVALID_POINTER;
    if (!pszDeviceInterface || !tt_mem_writable(pszDeviceInterface, need) ||
        !tt_poke_copy(pszDeviceInterface, path.c_str(), need) ||
        !tt_poke(pulLength, need))
        return CR_INVALID_POINTER;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Register_Device_InterfaceA(DEVINST dn, const GUID_ *g, const char *ref, char *out, ULONG *len, ULONG f)
{ return tt_CM_Register_Device_Interface_ExA(dn, g, ref, out, len, f, NULL); }

static WINAPI CONFIGRET tt_CM_Unregister_Device_Interface_ExW(const WCHAR *pszDeviceInterface, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    std::u16string path;
    if (!probe_read_wstr(pszDeviceInterface, path) || path.empty()) return CR_INVALID_POINTER;
    tt::SysvScopedLock l(g_dq_lock);
    auto it = g_reg_interfaces.find(u16_lower_ascii(path));
    if (it == g_reg_interfaces.end()) return CR_NO_SUCH_DEVICE_INTERFACE;
    g_reg_interfaces.erase(it);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Unregister_Device_InterfaceW(const WCHAR *p, ULONG f)
{ return tt_CM_Unregister_Device_Interface_ExW(p, f, NULL); }

static WINAPI CONFIGRET tt_CM_Unregister_Device_Interface_ExA(const char *pszDeviceInterface, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    std::string a;
    if (!probe_read_astr(pszDeviceInterface, a) || a.empty()) return CR_INVALID_POINTER;
    std::u16string w = acp_to_u16(a);
    return tt_CM_Unregister_Device_Interface_ExW((const WCHAR *)w.c_str(), ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Unregister_Device_InterfaceA(const char *p, ULONG f)
{ return tt_CM_Unregister_Device_Interface_ExA(p, f, NULL); }

namespace {
struct StagedDriverPkg {
    std::string dir_unix;
    std::string file_unix;
};
pthread_mutex_t g_drvpkg_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::string, StagedDriverPkg> g_drvpkgs;

static bool cm_mkdir_p(const std::string &dir)
{
    if (dir.empty()) return false;
    struct stat st = {};
    if (stat(dir.c_str(), &st) == 0) return S_ISDIR(st.st_mode);
    size_t sl = dir.find_last_of('/');
    if (sl != std::string::npos && sl > 0) {
        if (!cm_mkdir_p(dir.substr(0, sl))) return false;
    }
    if (mkdir(dir.c_str(), 0755) != 0 && errno != EEXIST) return false;
    return stat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

static bool cm_copy_file_chunked(const char *src, const char *dst)
{
    if (!src || !*src || !dst || !*dst) return false;
    int in_fd = -1;
    do { in_fd = open(src, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC); } while (in_fd < 0 && errno == EINTR);
    if (in_fd < 0) return false;
    struct stat st = {};
    if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(in_fd); return false; }
    struct stat dst_st = {};
    if (lstat(dst, &dst_st) == 0) {
        if (!S_ISREG(dst_st.st_mode)) { close(in_fd); return false; }
    } else if (errno != ENOENT) {
        close(in_fd);
        return false;
    }
    const char *sl = strrchr(dst, '/');
    size_t dir_len = sl ? (size_t)(sl - dst + 1) : 0;
    size_t base_len = strlen(dst + dir_len);
    static std::atomic<uint64_t> tmp_seq{ 0 };
    std::string tmp;
    int out_fd = -1;
    for (int tries = 0; tries < 16; tries++) {
        uint64_t r = 0;
        if (!tt_getrandom_full(&r, sizeof r)) r = ((uint64_t)getpid() << 32);
        r ^= tmp_seq.fetch_add(1, std::memory_order_relaxed);
        char sfx[32];
        snprintf(sfx, sizeof sfx, ".tt-tmp.%016llx", (unsigned long long)r);
        tmp = base_len <= 220 ? (std::string(dst) + sfx) : (std::string(dst, dir_len) + sfx);
        do { out_fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644); } while (out_fd < 0 && errno == EINTR);
        if (out_fd >= 0) break;
        if (errno != EEXIST) break;
    }
    if (out_fd < 0) { close(in_fd); return false; }
    std::vector<uint8_t> chunk;
    if (!tt::try_vec_grow(chunk, 65536)) { close(in_fd); close(out_fd); unlink(tmp.c_str()); return false; }
    chunk.resize(65536);
    bool ok = true;
    for (;;) {
        ssize_t r;
        do { r = read(in_fd, chunk.data(), chunk.size()); } while (r < 0 && errno == EINTR);
        if (r < 0) { ok = false; break; }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w;
            do { w = write(out_fd, chunk.data() + off, (size_t)r - off); } while (w < 0 && errno == EINTR);
            if (w <= 0) { ok = false; break; }
            off += (size_t)w;
        }
        if (!ok) break;
    }
    close(in_fd);
    if (ok) {
        while (fsync(out_fd) != 0) {
            if (errno == EINTR) continue;
            if (errno == EINVAL) break;
            ok = false;
            break;
        }
    }
    if (close(out_fd) != 0) ok = false;
    if (!ok || rename(tmp.c_str(), dst) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}
} // namespace

/* Win11 26100 (S147-RP-09): retired Win9x/NT4 API unconditionally returns CR_CALL_NOT_IMPLEMENTED (52). */
static WINAPI CONFIGRET tt_CM_Move_DevNode_Ex(DEVINST dnFrom, DEVINST dnTo, ULONG ulFlags, HMACHINE hMachine)
{
    (void)dnFrom; (void)dnTo; (void)ulFlags; (void)hMachine;
    return CR_CALL_NOT_IMPLEMENTED_;
}
static WINAPI CONFIGRET tt_CM_Move_DevNode(DEVINST f, DEVINST t, ULONG fl) { return tt_CM_Move_DevNode_Ex(f, t, fl, NULL); }

static WINAPI CONFIGRET tt_CM_Query_Remove_SubTree_Ex(DEVINST dn, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~0x3u) return CR_INVALID_FLAG;
    if (!validate_devinst(dn)) return CR_INVALID_DEVNODE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Query_Remove_SubTree(DEVINST dn, ULONG fl) { return tt_CM_Query_Remove_SubTree_Ex(dn, fl, NULL); }

static WINAPI CONFIGRET tt_CM_Remove_SubTree_Ex(DEVINST dn, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags & ~0x3u) return CR_INVALID_FLAG;
    if (!validate_devinst(dn)) return CR_INVALID_DEVNODE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Remove_SubTree(DEVINST dn, ULONG fl) { return tt_CM_Remove_SubTree_Ex(dn, fl, NULL); }

static WINAPI CONFIGRET tt_CM_Uninstall_DevNode_Ex(DEVINST dn, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    if (!validate_devinst(dn)) return CR_INVALID_DEVNODE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Uninstall_DevNode(DEVINST dn, ULONG fl) { return tt_CM_Uninstall_DevNode_Ex(dn, fl, NULL); }

static WINAPI CONFIGRET tt_CM_Request_Eject_PC_Ex(HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    return CR_FAILURE;
}
static WINAPI CONFIGRET tt_CM_Request_Eject_PC(void) { return tt_CM_Request_Eject_PC_Ex(NULL); }

static WINAPI CONFIGRET tt_CM_Set_HW_Prof_Ex(ULONG ulHardwareProfile, ULONG ulFlags, HMACHINE hMachine)
{
    (void)ulHardwareProfile;
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Set_HW_Prof(ULONG p, ULONG f) { return tt_CM_Set_HW_Prof_Ex(p, f, NULL); }

static WINAPI CONFIGRET tt_CM_Install_DevNode_ExW(DEVINST dn, const WCHAR *inf_path, ULONG flags, void *a4,
                                                  void *a5, void *a6, void *a7, void *a8, HMACHINE hMachine)
{
    (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)flags;
    CM_LOCAL_ONLY(hMachine);
    if (!validate_devinst(dn)) return CR_INVALID_DEVNODE;
    std::u16string tmp;
    if (inf_path && !probe_read_wstr(inf_path, tmp)) return CR_INVALID_POINTER;
    return CR_CALL_NOT_IMPLEMENTED_;
}
static WINAPI CONFIGRET tt_CM_Install_DevNodeW(DEVINST dn, const WCHAR *inf, ULONG fl, void *a4, void *a5, void *a6, void *a7, void *a8)
{ return tt_CM_Install_DevNode_ExW(dn, inf, fl, a4, a5, a6, a7, a8, NULL); }

static WINAPI CONFIGRET tt_CM_Add_Driver_Package_ExW(const WCHAR *inf_path, const WCHAR *dest_dir, const WCHAR *cat_dir,
                                                     ULONG flags, void *a5, void *a6, void *a7, void *a8, void *a9,
                                                     void *a10, HMACHINE hMachine)
{
    (void)flags; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10;
    CM_LOCAL_ONLY(hMachine);
    std::u16string inf_w, dest_w, cat_w;
    if (!inf_path || !probe_read_wstr(inf_path, inf_w) || inf_w.empty()) return CR_INVALID_POINTER;
    if (dest_dir && !probe_read_wstr(dest_dir, dest_w)) return CR_INVALID_POINTER;
    if (cat_dir && !probe_read_wstr(cat_dir, cat_w)) return CR_INVALID_POINTER;

    std::string inf_u8 = u16_to_utf8(inf_w);
    char *src_unix = inf_u8.empty() ? nullptr : tt_win_to_unix(inf_u8.c_str());
    if (!src_unix) return CR_NO_SUCH_VALUE;
    struct stat st = {};
    if (stat(src_unix, &st) != 0 || !S_ISREG(st.st_mode)) {
        free(src_unix);
        return CR_NO_SUCH_VALUE;
    }

    /* Extract filename & build DriverStore\FileRepository\<name>_<hash>\<name> */
    std::string fname = src_unix;
    size_t sl = fname.find_last_of('/');
    if (sl != std::string::npos) fname = fname.substr(sl + 1);
    if (fname.empty()) { free(src_unix); return CR_INVALID_DATA; }

    uint64_t h = 1469598103934665603ULL;
    for (unsigned char c : inf_u8) { h ^= (uint64_t)tt_ascii_tolower(c); h *= 1099511628211ULL; }
    char hbuf[24];
    snprintf(hbuf, sizeof hbuf, "%016llx", (unsigned long long)h);

    std::string repo_unix;
    if (!dest_w.empty()) {
        std::string du8 = u16_to_utf8(dest_w);
        char *du = tt_win_to_unix(du8.c_str());
        if (du) { repo_unix = du; free(du); }
    }
    if (repo_unix.empty()) {
        char *du = tt_win_to_unix("C:\\Windows\\System32\\DriverStore\\FileRepository");
        if (!du) { free(src_unix); return CR_FAILURE; }
        repo_unix = du;
        free(du);
    }
    std::string pkg_dir = repo_unix + "/" + fname + "_" + hbuf;
    std::string dst_file = pkg_dir + "/" + fname;
    if (!cm_mkdir_p(pkg_dir) || !cm_copy_file_chunked(src_unix, dst_file.c_str())) {
        free(src_unix);
        return CR_FAILURE;
    }
    free(src_unix);

    std::string key = upper_ascii(inf_u8);
    {
        tt::SysvScopedLock lk(g_drvpkg_lock);
        auto it = g_drvpkgs.find(key);
        if (it == g_drvpkgs.end()) {
            if (!tt::try_hash_insert_probe(g_drvpkgs)) return CR_OUT_OF_MEMORY;
            g_drvpkgs.emplace(std::move(key), StagedDriverPkg{ std::move(pkg_dir), std::move(dst_file) });
        } else {
            it->second = StagedDriverPkg{ std::move(pkg_dir), std::move(dst_file) };
        }
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Add_Driver_PackageW(const WCHAR *a1, const WCHAR *a2, const WCHAR *a3, ULONG a4,
                                                  void *a5, void *a6, void *a7, void *a8, void *a9, void *a10)
{ return tt_CM_Add_Driver_Package_ExW(a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, NULL); }

static WINAPI CONFIGRET tt_CM_Delete_Driver_Package_ExW(const WCHAR *inf_path, const WCHAR *dest_dir, ULONG flags,
                                                        void *a4, void *a5, void *a6, HMACHINE hMachine)
{
    (void)flags; (void)a4; (void)a5; (void)a6;
    CM_LOCAL_ONLY(hMachine);
    std::u16string inf_w, dest_w;
    if (!inf_path || !probe_read_wstr(inf_path, inf_w) || inf_w.empty()) return CR_INVALID_POINTER;
    if (dest_dir && !probe_read_wstr(dest_dir, dest_w)) return CR_INVALID_POINTER;

    std::string inf_u8 = u16_to_utf8(inf_w);
    std::string key = upper_ascii(inf_u8);
    StagedDriverPkg pkg;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_drvpkg_lock);
        auto it = g_drvpkgs.find(key);
        if (it != g_drvpkgs.end()) {
            pkg = std::move(it->second);
            g_drvpkgs.erase(it);
            found = true;
        }
    }
    if (found) {
        (void)unlink(pkg.file_unix.c_str());
        (void)rmdir(pkg.dir_unix.c_str());
        return CR_SUCCESS;
    }
    /* Also allow deleting directly by staged DriverStore path strictly inside prefix DriverStore/FileRepository */
    char *u = inf_u8.empty() ? nullptr : tt_win_to_unix(inf_u8.c_str());
    if (u) {
        std::string up(u);
        free(u);
        std::string repo_win = dest_w.empty() ? "C:\\Windows\\System32\\DriverStore\\FileRepository" : u16_to_utf8(dest_w);
        char *ru = repo_win.empty() ? nullptr : tt_win_to_unix(repo_win.c_str());
        if (ru) {
            char *repo_real = realpath(ru, nullptr);
            std::string rroot = repo_real ? std::string(repo_real) : std::string();
            free(repo_real);
            free(ru);
            size_t sl = up.find_last_of('/');
            if (!rroot.empty() && sl != std::string::npos && sl > 0 && sl + 1 < up.size()) {
                std::string parent = up.substr(0, sl);
                std::string fname = up.substr(sl + 1);
                struct stat lst = {};
                char *parent_real = (fname != "." && fname != "..") ? realpath(parent.c_str(), nullptr) : nullptr;
                if (parent_real) {
                    std::string pr(parent_real);
                    free(parent_real);
                    std::string prefix = rroot + "/";
                    /* Parent must be a direct child package directory strictly inside FileRepository */
                    if (pr.size() > prefix.size() && pr.compare(0, prefix.size(), prefix) == 0 &&
                        pr.find('/', prefix.size()) == std::string::npos) {
                        std::string target = pr + "/" + fname;
                        if (lstat(target.c_str(), &lst) == 0 && S_ISREG(lst.st_mode) && unlink(target.c_str()) == 0) {
                            (void)rmdir(pr.c_str());
                            return CR_SUCCESS;
                        }
                    }
                }
            }
        }
    }
    return CR_NO_SUCH_VALUE;
}
static WINAPI CONFIGRET tt_CM_Delete_Driver_PackageW(const WCHAR *a1, const WCHAR *a2, ULONG a3, void *a4, void *a5, void *a6)
{ return tt_CM_Delete_Driver_Package_ExW(a1, a2, a3, a4, a5, a6, NULL); }

/* Legacy power scheme exports (forwarded to powrprof semantics) */
static WINAPI DWORD tt_CM_Apply_PowerScheme(void) { return ERROR_SUCCESS; }
static WINAPI DWORD tt_CM_Delete_PowerScheme(const GUID_ *scheme, void *ctx)
{
    (void)ctx;
    if (!scheme || !tt_mem_readable(scheme, sizeof(*scheme))) return ERROR_INVALID_PARAMETER;
    return ERROR_ACCESS_DENIED;
}
/* Win11 26100 (S147-RP-09): retired cfgmgr32 power scheme stub returns CR_CALL_NOT_IMPLEMENTED (52). */
static WINAPI DWORD tt_CM_Duplicate_PowerScheme(const GUID_ *src, GUID_ **dst, void *ctx)
{
    (void)src; (void)dst; (void)ctx;
    return CR_CALL_NOT_IMPLEMENTED_;
}
/* Win11 26100 (Wave F9 / #37): retired cfgmgr32 power scheme stub returns CR_CALL_NOT_IMPLEMENTED (52). */
static WINAPI DWORD tt_CM_Import_PowerScheme(const WCHAR *path, GUID_ **dst, void *ctx)
{
    (void)path; (void)dst; (void)ctx;
    return CR_CALL_NOT_IMPLEMENTED_;
}
static pthread_mutex_t g_cm_power_lock = PTHREAD_MUTEX_INITIALIZER;
static GUID_ g_cm_active_power_scheme = { 0x381b4222u, 0xf694u, 0x41f0u, { 0x96u, 0x85u, 0xffu, 0x5bu, 0xb2u, 0x60u, 0xdfu, 0x2eu } };

static WINAPI DWORD tt_CM_RestoreAll_DefaultPowerSchemes(DWORD *pError)
{
    if (pError && !tt_mem_writable(pError, sizeof(*pError))) return ERROR_INVALID_PARAMETER;
    {
        tt::SysvScopedLock lk(g_cm_power_lock);
        g_cm_active_power_scheme = { 0x381b4222u, 0xf694u, 0x41f0u, { 0x96u, 0x85u, 0xffu, 0x5bu, 0xb2u, 0x60u, 0xdfu, 0x2eu } };
    }
    if (pError) {
        DWORD ok = ERROR_SUCCESS;
        if (!tt_poke_copy(pError, &ok, sizeof(ok))) return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_CM_Restore_DefaultPowerScheme(const GUID_ *scheme, DWORD *pError)
{
    if (pError && !tt_mem_writable(pError, sizeof(*pError))) return ERROR_INVALID_PARAMETER;
    GUID_ g{};
    if (!scheme || !tt_mem_readable(scheme, sizeof(g)) || !tt_peek_copy(&g, scheme, sizeof g)) {
        if (pError) { DWORD err = ERROR_INVALID_PARAMETER; tt_poke_copy(pError, &err, sizeof(err)); }
        return ERROR_INVALID_PARAMETER;
    }
    {
        tt::SysvScopedLock lk(g_cm_power_lock);
        g_cm_active_power_scheme = g;
    }
    if (pError) {
        DWORD ok = ERROR_SUCCESS;
        if (!tt_poke_copy(pError, &ok, sizeof(ok))) return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_CM_Set_ActiveScheme(const GUID_ *scheme, DWORD *pError)
{
    if (pError && !tt_mem_writable(pError, sizeof(*pError))) return ERROR_INVALID_PARAMETER;
    GUID_ g{};
    if (scheme && (!tt_mem_readable(scheme, sizeof(g)) || !tt_peek_copy(&g, scheme, sizeof g))) {
        if (pError) { DWORD err = ERROR_INVALID_PARAMETER; tt_poke_copy(pError, &err, sizeof(err)); }
        return ERROR_INVALID_PARAMETER;
    }
    if (scheme) {
        tt::SysvScopedLock lk(g_cm_power_lock);
        g_cm_active_power_scheme = g;
    }
    if (pError) {
        DWORD ok = ERROR_SUCCESS;
        if (!tt_poke_copy(pError, &ok, sizeof(ok))) return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}
static WINAPI DWORD tt_CM_Write_UserPowerKey(const GUID_ *scheme, const GUID_ *subgroup, const GUID_ *setting,
                                             ULONG access, ULONG type, BYTE *buf, DWORD buf_sz, void *ctx)
{
    (void)access; (void)type; (void)ctx;
    if (scheme && !tt_mem_readable(scheme, sizeof(*scheme))) return ERROR_INVALID_PARAMETER;
    if (subgroup && !tt_mem_readable(subgroup, sizeof(*subgroup))) return ERROR_INVALID_PARAMETER;
    if (setting && !tt_mem_readable(setting, sizeof(*setting))) return ERROR_INVALID_PARAMETER;
    if (buf_sz > 0 && (!buf || !tt_mem_readable(buf, buf_sz))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

/* CMP_* internal PnP helpers */
static WINAPI CONFIGRET tt_CMP_GetBlockedDriverInfo(BYTE *buf, ULONG *len, ULONG flags, HMACHINE hMachine)
{
    (void)flags;
    CM_LOCAL_ONLY(hMachine);
    ULONG in_len = 0;
    if (!len || !tt_mem_writable(len, sizeof(in_len)) || !tt_peek_copy(&in_len, len, sizeof(in_len)))
        return CR_INVALID_POINTER;
    if (buf && in_len > 0 && !tt_mem_writable(buf, in_len)) return CR_INVALID_POINTER;
    return tt_poke(len, (ULONG)0) ? CR_SUCCESS : CR_INVALID_POINTER;
}
static WINAPI CONFIGRET tt_CMP_GetServerSideDeviceInstallFlags(ULONG *flags_out, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    if (!flags_out || !tt_mem_writable(flags_out, sizeof(*flags_out))) return CR_INVALID_POINTER;
    return tt_poke(flags_out, (ULONG)0) ? CR_SUCCESS : CR_INVALID_POINTER;
}
static std::atomic<uint32_t> g_cmp_detection_id{ 0 };
static std::atomic<uint32_t> g_cmp_logon_pid{ 0 };

static WINAPI CONFIGRET tt_CMP_Init_Detection(ULONG private_id)
{
    if (private_id == 0) return CR_INVALID_DATA;
    g_cmp_detection_id.store(private_id, std::memory_order_relaxed);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CMP_RegisterServiceNotification(HANDLE svc, void *filter, DWORD flags, HANDLE *out_notify)
{
    (void)svc; (void)flags;
    if (!filter || !tt_mem_readable(filter, sizeof(DWORD)) || !out_notify || !tt_mem_writable(out_notify, sizeof(*out_notify)) ||
        !tt_poke(out_notify, (HANDLE)nullptr))
        return CR_INVALID_POINTER;
    return CR_CALL_NOT_IMPLEMENTED_;
}
static WINAPI CONFIGRET tt_CMP_Register_Notification(void *filter, void *ctx, void *cb, HANDLE *out_notify, DWORD flags)
{
    (void)flags;
    typedef CONFIGRET (WINAPI *reg_t)(void *, void *, void *, HANDLE *);
    auto pReg = CFGMGR_API("cfgmgr32", "CM_Register_Notification", reg_t);
    return pReg ? pReg(filter, ctx, cb, out_notify) : CR_CALL_NOT_IMPLEMENTED_;
}
static WINAPI CONFIGRET tt_CMP_Report_LogOn(ULONG private_id, DWORD pid)
{
    if (private_id == 0 || pid == 0) return CR_INVALID_DATA;
    g_cmp_detection_id.store(private_id, std::memory_order_relaxed);
    g_cmp_logon_pid.store(pid, std::memory_order_relaxed);
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CMP_WaitServicesAvailable(HMACHINE hMachine) { CM_LOCAL_ONLY(hMachine); return CR_SUCCESS; }
static WINAPI CONFIGRET tt_CMP_WaitServices(HMACHINE hMachine) { CM_LOCAL_ONLY(hMachine); return CR_SUCCESS; }

static pthread_mutex_t g_cmp_notify_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<uintptr_t> g_cmp_notifies;
static uint64_t g_cmp_notify_seq = 1;

static WINAPI CONFIGRET tt_CMP_RegisterNotification(HANDLE hRecipient, void *lpvNotificationFilter,
                                                    DWORD dwFlags, HANDLE *phDevNotify,
                                                    DWORD dwReserved1, DWORD dwReserved2)
{
    (void)dwReserved1; (void)dwReserved2;
    DWORD sz = 0;
    if (!lpvNotificationFilter || !tt_mem_readable(lpvNotificationFilter, 12) ||
        !tt_peek_copy(&sz, lpvNotificationFilter, sizeof(sz)))
        return CR_INVALID_POINTER;
    if (!phDevNotify || !tt_mem_writable(phDevNotify, sizeof(*phDevNotify)))
        return CR_INVALID_POINTER;
    if (sz < 12 || !tt_mem_readable(lpvNotificationFilter, sz))
        return CR_INVALID_DATA;
    (void)hRecipient;
    (void)dwFlags;
    tt::SysvScopedLock lk(g_cmp_notify_lock);
    if (!tt::try_hash_insert_probe(g_cmp_notifies))
        return CR_OUT_OF_MEMORY;
    uintptr_t tok = (uintptr_t)(0x434D4E00u + (g_cmp_notify_seq++ & 0x00FFFFFFu));
    if (tok == 0) tok = 0x434D4E01u;
    g_cmp_notifies.insert(tok);
    lk.unlock();
    if (!tt_poke(phDevNotify, (HANDLE)tok)) {
        tt::SysvScopedLock lk2(g_cmp_notify_lock);
        g_cmp_notifies.erase(tok);
        return CR_INVALID_POINTER;
    }
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CMP_UnregisterNotification(HANDLE hDevNotify)
{
    if (!hDevNotify) return CR_INVALID_DATA;
    tt::SysvScopedLock lk(g_cmp_notify_lock);
    auto it = g_cmp_notifies.find((uintptr_t)hDevNotify);
    if (it == g_cmp_notifies.end()) return CR_INVALID_DATA;
    g_cmp_notifies.erase(it);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Remove_Unmarked_Children_Ex(DEVINST dnDevInst, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Remove_Unmarked_Children(DEVINST dnDevInst, ULONG ulFlags)
{
    return tt_CM_Remove_Unmarked_Children_Ex(dnDevInst, ulFlags, NULL);
}
static WINAPI CONFIGRET tt_CM_Reset_Children_Marks_Ex(DEVINST dnDevInst, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags != 0) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    return CR_SUCCESS;
}
static WINAPI CONFIGRET tt_CM_Reset_Children_Marks(DEVINST dnDevInst, ULONG ulFlags)
{
    return tt_CM_Reset_Children_Marks_Ex(dnDevInst, ulFlags, NULL);
}

/* ============================================================================
 *  Windows Device Query APIs (DevCreateObjectQuery*, DevGetObjects*,
 *  DevGetObjectProperties*, DevFindProperty, DevFree*, DevSetObjectProperties)
 * ============================================================================ */

constexpr ULONG DQ_FLAG_UPDATE_RESULTS = 0x1u;
constexpr ULONG DQ_FLAG_ALL_PROPERTIES = 0x2u;
constexpr ULONG DQ_FLAG_LOCALIZE       = 0x4u;
constexpr ULONG DQ_FLAG_ASYNC_CLOSE    = 0x8u;
constexpr ULONG DQ_FLAG_VALID_QUERY    = 0xFu;
constexpr ULONG DQ_FLAG_VALID_SYNC     = 0x6u; /* AllProperties | Localize */

constexpr DWORD DQ_STATE_INITIALIZED   = 0;
constexpr DWORD DQ_STATE_ENUM_COMPLETE = 1;
constexpr DWORD DQ_STATE_ABORTED       = 2;
constexpr DWORD DQ_STATE_CLOSED        = 3;

constexpr DWORD DQ_ACTION_STATE_CHANGE = 0;
constexpr DWORD DQ_ACTION_ADD          = 1;

constexpr DWORD DP_OP_MOD_NOT          = 0x00010000u;
constexpr DWORD DP_OP_MOD_ICASE        = 0x00020000u;
constexpr DWORD DP_OP_EXISTS           = 0x00000001u;
constexpr DWORD DP_OP_EQUALS           = 0x00000002u;
constexpr DWORD DP_OP_GT               = 0x00000003u;
constexpr DWORD DP_OP_LT               = 0x00000004u;
constexpr DWORD DP_OP_GTE              = 0x00000005u;
constexpr DWORD DP_OP_LTE              = 0x00000006u;
constexpr DWORD DP_OP_BIT_AND          = 0x00000007u;
constexpr DWORD DP_OP_BIT_OR           = 0x00000008u;
constexpr DWORD DP_OP_BEGINS_WITH      = 0x00000009u;
constexpr DWORD DP_OP_ENDS_WITH        = 0x0000000Au;
constexpr DWORD DP_OP_CONTAINS         = 0x0000000Bu;
constexpr DWORD DP_OP_AND_OPEN         = 0x00100000u;
constexpr DWORD DP_OP_AND_CLOSE        = 0x00200000u;
constexpr DWORD DP_OP_OR_OPEN          = 0x00300000u;
constexpr DWORD DP_OP_OR_CLOSE         = 0x00400000u;
constexpr DWORD DP_OP_NOT_OPEN         = 0x00500000u;
constexpr DWORD DP_OP_NOT_CLOSE        = 0x00600000u;
constexpr DWORD DP_OP_MASK_EVAL        = 0x00000FFFu;
constexpr DWORD DP_OP_MASK_LIST        = 0x0000F000u;
constexpr DWORD DP_OP_MASK_LOGICAL     = 0x0FF00000u;
constexpr DWORD DP_OP_MASK_ARRAY       = 0xF0000000u;

constexpr DWORD DEVPROP_TYPE_STRING_   = 18u;
constexpr DWORD DEVPROP_TYPE_GUID_     = 13u;

struct OwnedDevProp {
    DEVPROPKEY_       key{};
    DWORD             store = 0;
    std::u16string    locale;
    bool              has_locale = false;
    DWORD             type = 0;
    std::vector<BYTE> data;
};

struct OwnedFilter {
    DWORD          op = 0;
    OwnedDevProp   prop;
};

struct OwnedDevObject {
    DWORD                     type = 0;
    std::u16string            id;
    std::vector<OwnedDevProp> props;
};

static HRESULT copy_filters_from_guest(ULONG count, const DEVPROP_FILTER_EXPRESSION_ *filters, std::vector<OwnedFilter> &out)
{
    out.clear();
    if (count == 0) return S_OK;
    size_t flt_bytes = 0;
    if (!filters || !tt::checked_mul((size_t)count, sizeof(DEVPROP_FILTER_EXPRESSION_), &flt_bytes) ||
        !tt_mem_readable(filters, flt_bytes))
        return E_INVALIDARG;
    if (!tt::try_vec_grow(out, count))
        return E_OUTOFMEMORY;
    struct GroupFrame { DWORD close_op; bool has_leaf; };
    std::vector<GroupFrame> stack;
    for (ULONG i = 0; i < count; i++) {
        DEVPROP_FILTER_EXPRESSION_ fe{};
        if (!tt_peek_copy(&fe, &filters[i], sizeof fe)) return E_INVALIDARG;
        DWORD logical = fe.Operator & DP_OP_MASK_LOGICAL;
        if (logical) {
            if (fe.Operator & ~DP_OP_MASK_LOGICAL) return E_INVALIDARG;
            if (logical == DP_OP_AND_OPEN || logical == DP_OP_OR_OPEN || logical == DP_OP_NOT_OPEN) {
                if (!tt::try_vec_grow(stack, stack.size() + 1u))
                    return E_OUTOFMEMORY;
                stack.push_back({ logical + (DP_OP_AND_CLOSE - DP_OP_AND_OPEN), false });
            } else if (logical == DP_OP_AND_CLOSE || logical == DP_OP_OR_CLOSE || logical == DP_OP_NOT_CLOSE) {
                if (stack.empty() || stack.back().close_op != logical || !stack.back().has_leaf) return E_INVALIDARG;
                stack.pop_back();
                if (!stack.empty()) stack.back().has_leaf = true;
            } else {
                return E_INVALIDARG;
            }
            OwnedFilter of;
            of.op = fe.Operator;
            out.push_back(std::move(of));
            continue;
        }
        /* Validate leaf operator and buffer size against property type */
        DWORD eval_op  = fe.Operator & DP_OP_MASK_EVAL;
        DWORD list_op  = fe.Operator & DP_OP_MASK_LIST;
        DWORD array_op = fe.Operator & DP_OP_MASK_ARRAY;
        DWORD mods     = fe.Operator & 0x000F0000u;
        if (mods & ~(DP_OP_MOD_NOT | DP_OP_MOD_ICASE)) return E_INVALIDARG;
        if (eval_op > 11u) return E_INVALIDARG;
        if (list_op > 0x4000u || (list_op & 0x0FFFu)) return E_INVALIDARG;
        if (array_op != 0 && array_op != 0x10000000u) return E_INVALIDARG;
        if ((eval_op != 0 /* NONE */ && eval_op != 1 /* EXISTS */) || list_op || array_op) {
            DWORD pt = fe.Property.Type;
            if (pt == 0 /* DEVPROP_TYPE_EMPTY */ || pt == 1 /* DEVPROP_TYPE_NULL */) {
                if (fe.Property.BufferSize != 0 || fe.Property.Buffer != nullptr) return E_INVALIDARG;
            } else {
                if (!fe.Property.Buffer && fe.Property.BufferSize == 0) return E_INVALIDARG;
                DWORD expected = 0;
                switch (pt) {
                case 2: case 3: case 0x11: expected = 1; break; /* SBYTE, BYTE, BOOLEAN */
                case 4: case 5: expected = 2; break; /* INT16, UINT16 */
                case 6: case 7: case 0x0A: case 0x17: case 0x18: expected = 4; break; /* INT32, UINT32, FLOAT, ERROR, NTSTATUS */
                case 8: case 9: case 0x0B: case 0x10: expected = 8; break; /* INT64, UINT64, DOUBLE, FILETIME */
                case 0x0D: expected = 16; break; /* GUID */
                }
                if (expected && fe.Property.BufferSize != expected) return E_INVALIDARG;
                if (!expected && fe.Property.BufferSize == 0) return E_INVALIDARG;
            }
        }
        if (!stack.empty()) stack.back().has_leaf = true;
        OwnedFilter of;
        of.op = fe.Operator;
        of.prop.key = fe.Property.CompKey.Key;
        of.prop.store = fe.Property.CompKey.Store;
        if (fe.Property.CompKey.LocaleName) {
            if (!probe_read_wstr(fe.Property.CompKey.LocaleName, of.prop.locale)) return E_INVALIDARG;
            of.prop.has_locale = true;
        }
        of.prop.type = fe.Property.Type;
        if (fe.Property.BufferSize > 0) {
            if (!fe.Property.Buffer || !tt_mem_readable(fe.Property.Buffer, fe.Property.BufferSize))
                return E_INVALIDARG;
            if (!tt::try_alloc_probe(fe.Property.BufferSize)) return E_OUTOFMEMORY;
            of.prop.data.resize(fe.Property.BufferSize);
            if (!tt_peek_copy(of.prop.data.data(), fe.Property.Buffer, fe.Property.BufferSize))
                return E_INVALIDARG;
        }
        out.push_back(std::move(of));
    }
    return stack.empty() ? S_OK : E_INVALIDARG;
}

static HRESULT copy_compkeys_from_guest(ULONG count, const DEVPROPCOMPKEY_ *keys, std::vector<OwnedDevProp> &out)
{
    out.clear();
    if (count == 0) return S_OK;
    size_t key_bytes = 0, vec_bytes = 0;
    if (!keys || !tt::checked_mul((size_t)count, sizeof(DEVPROPCOMPKEY_), &key_bytes) ||
        !tt_mem_readable(keys, key_bytes))
        return E_INVALIDARG;
    if (!tt::checked_mul((size_t)count, sizeof(OwnedDevProp), &vec_bytes) || !tt::try_alloc_probe(vec_bytes))
        return E_OUTOFMEMORY;
    out.reserve(count);
    for (ULONG i = 0; i < count; i++) {
        DEVPROPCOMPKEY_ ck{};
        if (!tt_peek_copy(&ck, &keys[i], sizeof ck)) return E_INVALIDARG;
        OwnedDevProp p;
        p.key = ck.Key;
        p.store = ck.Store;
        if (ck.LocaleName) {
            if (!probe_read_wstr(ck.LocaleName, p.locale)) return E_INVALIDARG;
            p.has_locale = true;
        }
        out.push_back(std::move(p));
    }
    return S_OK;
}

static const OwnedDevProp *find_owned_prop(const std::vector<OwnedDevProp> &props, const OwnedDevProp &want)
{
    std::u16string want_loc = u16_lower_ascii(want.locale);
    for (const auto &p : props) {
        if (!devpropkey_eq(p.key, want.key) || p.store != want.store) continue;
        if (p.has_locale != want.has_locale) continue;
        if (p.has_locale && u16_lower_ascii(p.locale) != want_loc) continue;
        return &p;
    }
    return nullptr;
}

static int compare_u16_prop(const std::vector<BYTE> &a, const std::vector<BYTE> &b, bool icase)
{
    size_t na = a.size() / 2, nb = b.size() / 2;
    while (na > 0 && ((const uint16_t *)a.data())[na - 1] == 0) na--;
    while (nb > 0 && ((const uint16_t *)b.data())[nb - 1] == 0) nb--;
    size_t n = na < nb ? na : nb;
    for (size_t i = 0; i < n; i++) {
        uint16_t ca = 0, cb = 0;
        memcpy(&ca, a.data() + i * 2, 2);
        memcpy(&cb, b.data() + i * 2, 2);
        if (icase) {
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
        }
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    return na == nb ? 0 : (na < nb ? -1 : 1);
}

template <class T>
static int compare_typed_scalar(const std::vector<BYTE> &a, const std::vector<BYTE> &b)
{
    T va{}, vb{};
    memcpy(&va, a.data(), sizeof(T));
    memcpy(&vb, b.data(), sizeof(T));
    if (va < vb) return -1;
    if (va > vb) return 1;
    return 0;
}

static bool eval_single_filter(const std::vector<OwnedDevProp> &props, const OwnedFilter &f)
{
    DWORD eval = f.op & DP_OP_MASK_EVAL;
    bool icase = (f.op & DP_OP_MOD_ICASE) != 0;
    const OwnedDevProp *p = find_owned_prop(props, f.prop);
    bool ret = false;
    switch (eval) {
    case DP_OP_EXISTS:
        ret = (p != nullptr && p->type != 0);
        break;
    case DP_OP_EQUALS:
        if (f.prop.type == 0 /* DEVPROP_TYPE_EMPTY */ || f.prop.type == 1 /* DEVPROP_TYPE_NULL */) {
            ret = (!p || p->type == 0 || p->type == 1);
            break;
        }
        /* fall through */
    case DP_OP_LT:
    case DP_OP_GT:
    case DP_OP_LTE:
    case DP_OP_GTE:
        if (p && p->type == f.prop.type) {
            int cmp = 0;
            bool ordered_ok = true;
            if (p->type == DEVPROP_TYPE_STRING_) {
                cmp = compare_u16_prop(p->data, f.prop.data, icase);
            } else if (p->data.size() == f.prop.data.size()) {
                switch (p->type) {
                case 2: /* DEVPROP_TYPE_SBYTE */
                    if (p->data.size() != 1) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<int8_t>(p->data, f.prop.data);
                    break;
                case 3:  /* DEVPROP_TYPE_BYTE */
                case 17: /* DEVPROP_TYPE_BOOLEAN */
                    if (p->data.size() != 1) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<uint8_t>(p->data, f.prop.data);
                    break;
                case 4: /* DEVPROP_TYPE_INT16 */
                    if (p->data.size() != 2) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<int16_t>(p->data, f.prop.data);
                    break;
                case 5: /* DEVPROP_TYPE_UINT16 */
                    if (p->data.size() != 2) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<uint16_t>(p->data, f.prop.data);
                    break;
                case 6:  /* DEVPROP_TYPE_INT32 */
                case 24: /* DEVPROP_TYPE_NTSTATUS */
                    if (p->data.size() != 4) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<int32_t>(p->data, f.prop.data);
                    break;
                case 7:  /* DEVPROP_TYPE_UINT32 */
                case 23: /* DEVPROP_TYPE_ERROR */
                    if (p->data.size() != 4) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<uint32_t>(p->data, f.prop.data);
                    break;
                case 8: /* DEVPROP_TYPE_INT64 */
                    if (p->data.size() != 8) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<int64_t>(p->data, f.prop.data);
                    break;
                case 9:  /* DEVPROP_TYPE_UINT64 */
                case 16: /* DEVPROP_TYPE_FILETIME */
                    if (p->data.size() != 8) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<uint64_t>(p->data, f.prop.data);
                    break;
                case 10: /* DEVPROP_TYPE_FLOAT */
                    if (p->data.size() != 4) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<float>(p->data, f.prop.data);
                    break;
                case 11: /* DEVPROP_TYPE_DOUBLE */
                    if (p->data.size() != 8) { ordered_ok = false; break; }
                    cmp = compare_typed_scalar<double>(p->data, f.prop.data);
                    break;
                case DEVPROP_TYPE_GUID_:
                    if (eval != DP_OP_EQUALS) { ordered_ok = false; break; }
                    cmp = p->data.empty() ? 0 : memcmp(p->data.data(), f.prop.data.data(), p->data.size());
                    break;
                default:
                    cmp = p->data.empty() ? 0 : memcmp(p->data.data(), f.prop.data.data(), p->data.size());
                    break;
                }
            } else {
                ordered_ok = false;
            }
            if (!ordered_ok) break;
            if (eval == DP_OP_EQUALS) ret = (cmp == 0);
            else if (eval == DP_OP_LT) ret = (cmp < 0);
            else if (eval == DP_OP_GT) ret = (cmp > 0);
            else if (eval == DP_OP_LTE) ret = (cmp <= 0);
            else if (eval == DP_OP_GTE) ret = (cmp >= 0);
        }
        break;
    case DP_OP_BIT_AND:
    case DP_OP_BIT_OR:
        if (p && p->type == f.prop.type && p->data.size() == 4 && f.prop.data.size() == 4) {
            uint32_t a = 0, b = 0;
            memcpy(&a, p->data.data(), 4);
            memcpy(&b, f.prop.data.data(), 4);
            ret = (eval == DP_OP_BIT_AND) ? ((a & b) == b) : ((a & b) != 0);
        }
        break;
    case DP_OP_BEGINS_WITH:
    case DP_OP_ENDS_WITH:
    case DP_OP_CONTAINS:
        if (p && p->type == DEVPROP_TYPE_STRING_ && f.prop.type == DEVPROP_TYPE_STRING_) {
            auto to_s = [&](const std::vector<BYTE> &v) {
                size_t n = v.size() / 2;
                std::u16string s(n, 0);
                if (n) memcpy(&s[0], v.data(), n * 2);
                while (!s.empty() && s.back() == 0) s.pop_back();
                return icase ? u16_lower_ascii(s) : s;
            };
            std::u16string hay = to_s(p->data), ned = to_s(f.prop.data);
            if (eval == DP_OP_BEGINS_WITH) ret = hay.size() >= ned.size() && hay.compare(0, ned.size(), ned) == 0;
            else if (eval == DP_OP_ENDS_WITH) ret = hay.size() >= ned.size() && hay.compare(hay.size() - ned.size(), ned.size(), ned) == 0;
            else ret = hay.find(ned) != std::u16string::npos;
        }
        break;
    default:
        return false;
    }
    if (f.op & DP_OP_MOD_NOT) ret = !ret;
    return ret;
}

static bool eval_filter_range(const std::vector<OwnedDevProp> &props, DWORD outer_op,
                              const OwnedFilter *first, const OwnedFilter *last)
{
    bool ret = true;
    for (const OwnedFilter *it = first; it < last; ++it) {
        if (it->op == 0 || (it->op & (DP_OP_MASK_LIST | DP_OP_MASK_ARRAY))) {
            ret = false;
        } else if (it->op & DP_OP_MASK_LOGICAL) {
            DWORD open = it->op & DP_OP_MASK_LOGICAL;
            DWORD close = open + (DP_OP_AND_CLOSE - DP_OP_AND_OPEN);
            int depth = 0;
            const OwnedFilter *end_blk = it + 1;
            while (end_blk < last) {
                DWORD lg = end_blk->op & DP_OP_MASK_LOGICAL;
                if (lg == close && depth == 0) break;
                if (lg == open) depth++;
                else if (lg == close) depth--;
                ++end_blk;
            }
            ret = eval_filter_range(props, open, it + 1, end_blk);
            it = end_blk;
        } else {
            ret = eval_single_filter(props, *it);
        }
        if ((outer_op == DP_OP_AND_OPEN || outer_op == DP_OP_NOT_OPEN) && !ret) break;
        if (outer_op == DP_OP_OR_OPEN && ret) break;
    }
    return (outer_op == DP_OP_NOT_OPEN) ? !ret : ret;
}

static void fetch_object_props(DWORD obj_type, const std::u16string &id, bool all_props,
                               const std::vector<OwnedDevProp> &req_keys, std::vector<OwnedDevProp> &out)
{
    out.clear();
    std::u16string id_low = u16_lower_ascii(id);
    std::vector<StoredDevProp> custom;
    {
        tt::SysvScopedLock l(g_dq_lock);
        auto it = g_custom_obj_props.find({ obj_type, id_low });
        if (it != g_custom_obj_props.end()) custom = it->second;
    }

    auto read_cm_prop = [&](const DEVPROPKEY_ &key, DWORD store, bool has_locale, const std::u16string &locale,
                            DWORD &out_type, std::vector<BYTE> &out_data) -> bool {
        std::u16string want_loc = u16_lower_ascii(locale);
        for (const auto &cp : custom) {
            if (!devpropkey_eq(cp.key, key) || cp.store != store) continue;
            bool cp_has_loc = !cp.locale.empty();
            if (cp_has_loc != has_locale) continue;
            if (has_locale && u16_lower_ascii(cp.locale) != want_loc) continue;
            out_type = cp.type;
            out_data = cp.data;
            return true;
        }
        if (store != 0 || has_locale) return false;
        if (obj_type == 3 /* DevObjectTypeDevice */) {
            typedef CONFIGRET (WINAPI *loc_t)(DEVINST *, WCHAR *, ULONG);
            typedef CONFIGRET (WINAPI *gp_t)(DEVINST, const DEVPROPKEY_ *, DWORD *, BYTE *, ULONG *, ULONG);
            auto pLoc = CFGMGR_API("cfgmgr32", "CM_Locate_DevNodeW", loc_t);
            auto pGp = CFGMGR_API("cfgmgr32", "CM_Get_DevNode_PropertyW", gp_t);
            if (!pLoc || !pGp) return false;
            DEVINST dn = 0;
            if (pLoc(&dn, (WCHAR *)id.c_str(), 0) != CR_SUCCESS) return false;
            DWORD pt = 0; ULONG sz = 0;
            CONFIGRET cr = pGp(dn, &key, &pt, nullptr, &sz, 0);
            if (cr != CR_BUFFER_SMALL && cr != CR_SUCCESS) return false;
            if (sz > 0 && tt_sized_read(sz, CR_BUFFER_SMALL, [&](ULONG &n) { out_data.resize(n); return pGp(dn, &key, &pt, out_data.data(), &n, 0); }) != CR_SUCCESS) return false;
            out_type = pt;
            out_data.resize(sz);
            return true;
        }
        if (obj_type == 1 /* DevObjectTypeDeviceInterface */ || obj_type == 8 /* DeviceInterfaceDisplay */) {
            typedef CONFIGRET (WINAPI *gip_t)(const WCHAR *, const DEVPROPKEY_ *, DWORD *, BYTE *, ULONG *, ULONG);
            auto pGip = CFGMGR_API("cfgmgr32", "CM_Get_Device_Interface_PropertyW", gip_t);
            if (!pGip) return false;
            DWORD pt = 0; ULONG sz = 0;
            CONFIGRET cr = pGip((const WCHAR *)id.c_str(), &key, &pt, nullptr, &sz, 0);
            if (cr != CR_BUFFER_SMALL && cr != CR_SUCCESS) return false;
            if (sz > 0 && tt_sized_read(sz, CR_BUFFER_SMALL, [&](ULONG &n) { out_data.resize(n); return pGip((const WCHAR *)id.c_str(), &key, &pt, out_data.data(), &n, 0); }) != CR_SUCCESS) return false;
            out_type = pt;
            out_data.resize(sz);
            return true;
        }
        return false;
    };

    if (all_props) {
        std::vector<DEVPROPKEY_> keys;
        if (obj_type == 3) {
            typedef CONFIGRET (WINAPI *loc_t)(DEVINST *, WCHAR *, ULONG);
            typedef CONFIGRET (WINAPI *gk_t)(DEVINST, DEVPROPKEY_ *, ULONG *, ULONG);
            auto pLoc = CFGMGR_API("cfgmgr32", "CM_Locate_DevNodeW", loc_t);
            auto pGk = CFGMGR_API("cfgmgr32", "CM_Get_DevNode_Property_Keys", gk_t);
            DEVINST dn = 0;
            if (pLoc && pGk && pLoc(&dn, (WCHAR *)id.c_str(), 0) == CR_SUCCESS) {
                ULONG n = 0;
                if (pGk(dn, nullptr, &n, 0) == CR_BUFFER_SMALL && n > 0) {
                    if (tt_sized_read(n, CR_BUFFER_SMALL, [&](ULONG &k) -> CONFIGRET {
                            if (!tt::try_vec_grow(keys, k)) return CR_OUT_OF_MEMORY;
                            keys.resize(k);
                            return pGk(dn, keys.data(), &k, 0);
                        }) == CR_SUCCESS) keys.resize(n);
                    else keys.clear();
                }
            }
        } else if (obj_type == 1 || obj_type == 8) {
            typedef CONFIGRET (WINAPI *gik_t)(const WCHAR *, DEVPROPKEY_ *, ULONG *, ULONG);
            auto pGik = CFGMGR_API("cfgmgr32", "CM_Get_Device_Interface_Property_KeysW", gik_t);
            if (pGik) {
                ULONG n = 0;
                if (pGik((const WCHAR *)id.c_str(), nullptr, &n, 0) == CR_BUFFER_SMALL && n > 0) {
                    if (tt_sized_read(n, CR_BUFFER_SMALL, [&](ULONG &k) -> CONFIGRET {
                            if (!tt::try_vec_grow(keys, k)) return CR_OUT_OF_MEMORY;
                            keys.resize(k);
                            return pGik((const WCHAR *)id.c_str(), keys.data(), &k, 0);
                        }) == CR_SUCCESS) keys.resize(n);
                    else keys.clear();
                }
            }
        }
        for (const auto &k : keys) {
            OwnedDevProp p;
            p.key = k;
            p.store = 0;
            if (read_cm_prop(k, 0, false, {}, p.type, p.data)) out.push_back(std::move(p));
        }
        for (const auto &cp : custom) {
            bool dup = false;
            std::u16string cploc = u16_lower_ascii(cp.locale);
            for (const auto &ex : out) {
                if (devpropkey_eq(ex.key, cp.key) && ex.store == cp.store &&
                    ex.has_locale == !cp.locale.empty() && u16_lower_ascii(ex.locale) == cploc) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                OwnedDevProp p;
                p.key = cp.key;
                p.store = cp.store;
                p.locale = cp.locale;
                p.has_locale = !cp.locale.empty();
                p.type = cp.type;
                p.data = cp.data;
                out.push_back(std::move(p));
            }
        }
    } else {
        for (const auto &rk : req_keys) {
            OwnedDevProp p = rk;
            p.type = 0;
            p.data.clear();
            read_cm_prop(rk.key, rk.store, rk.has_locale, rk.locale, p.type, p.data);
            out.push_back(std::move(p));
        }
    }
}

static void enumerate_ids_for_type(DWORD obj_type, std::vector<std::u16string> &out_ids)
{
    out_ids.clear();
    std::unordered_set<std::u16string> seen;
    auto push_unique = [&](const std::u16string &s) {
        if (s.empty()) return;
        std::u16string low = u16_lower_ascii(s);
        if (seen.find(low) != seen.end()) return;
        std::u16string copy;
        if (!tt::try_str_reserve(copy, s.size())) return;
        copy = s;
        if (!tt::try_vec_grow(out_ids, out_ids.size() + 1u)) return;
        if (!tt::try_hash_insert_probe(seen)) return;
        seen.insert(std::move(low));
        out_ids.push_back(std::move(copy));
    };

    if (obj_type == 3 /* DevObjectTypeDevice */) {
        typedef CONFIGRET (WINAPI *sz_t)(ULONG *, const WCHAR *, ULONG);
        typedef CONFIGRET (WINAPI *ls_t)(const WCHAR *, WCHAR *, ULONG, ULONG);
        auto pSz = CFGMGR_API("cfgmgr32", "CM_Get_Device_ID_List_SizeW", sz_t);
        auto pLs = CFGMGR_API("cfgmgr32", "CM_Get_Device_ID_ListW", ls_t);
        ULONG len = 0;
        if (pSz && pLs && pSz(&len, nullptr, 0) == CR_SUCCESS && len > 1) {
            std::vector<WCHAR> buf;
            if (tt::try_vec_grow(buf, len)) {
                buf.assign(len, 0);
                if (pLs(nullptr, buf.data(), len, 0) == CR_SUCCESS) {
                    size_t i = 0;
                    while (i < len && buf[i]) {
                        size_t st = i;
                        while (i < len && buf[i]) i++;
                        push_unique(std::u16string((const char16_t *)&buf[st], i - st));
                        if (i < len) i++;
                    }
                }
            }
        }
    } else if (obj_type == 1 /* DevObjectTypeDeviceInterface */ || obj_type == 8 /* DeviceInterfaceDisplay */) {
        typedef CONFIGRET (WINAPI *ec_t)(ULONG, GUID_ *, ULONG);
        typedef CONFIGRET (WINAPI *isz_t)(ULONG *, const GUID_ *, const WCHAR *, ULONG);
        typedef CONFIGRET (WINAPI *ils_t)(const GUID_ *, const WCHAR *, WCHAR *, ULONG, ULONG);
        auto pEc = CFGMGR_API("cfgmgr32", "CM_Enumerate_Classes", ec_t);
        auto pIsz = CFGMGR_API("cfgmgr32", "CM_Get_Device_Interface_List_SizeW", isz_t);
        auto pIls = CFGMGR_API("cfgmgr32", "CM_Get_Device_Interface_ListW", ils_t);
        if (pEc && pIsz && pIls) {
            for (ULONG idx = 0; ; idx++) {
                GUID_ cg{};
                if (pEc(idx, &cg, 1 /* CM_ENUMERATE_CLASSES_INTERFACE */) != CR_SUCCESS) break;
                ULONG len = 0;
                if (pIsz(&len, &cg, nullptr, 0) == CR_SUCCESS && len > 1) {
                    std::vector<WCHAR> buf;
                    if (tt::try_vec_grow(buf, len)) {
                        buf.assign(len, 0);
                        if (pIls(&cg, nullptr, buf.data(), len, 0) == CR_SUCCESS) {
                            size_t i = 0;
                            while (i < len && buf[i]) {
                                size_t st = i;
                                while (i < len && buf[i]) i++;
                                push_unique(std::u16string((const char16_t *)&buf[st], i - st));
                                if (i < len) i++;
                            }
                        }
                    }
                }
                if (idx == UINT32_MAX) break;
            }
        }
        tt::SysvScopedLock l(g_dq_lock);
        for (const auto &kv : g_reg_interfaces) {
            if (kv.second.enabled) push_unique(kv.second.path);
        }
    } else if (obj_type == 4 /* DeviceInterfaceClass */ || obj_type == 7 /* DeviceInstallerClass */) {
        typedef CONFIGRET (WINAPI *ec_t)(ULONG, GUID_ *, ULONG);
        auto pEc = CFGMGR_API("cfgmgr32", "CM_Enumerate_Classes", ec_t);
        ULONG fl = (obj_type == 4) ? 1u : 0u;
        if (pEc) {
            for (ULONG idx = 0; ; idx++) {
                GUID_ cg{};
                if (pEc(idx, &cg, fl) != CR_SUCCESS) break;
                push_unique(format_guid_u16(cg));
                if (idx == UINT32_MAX) break;
            }
        }
    }
    /* Include any objects that had custom properties attached via DevSetObjectProperties */
    tt::SysvScopedLock l(g_dq_lock);
    for (const auto &kv : g_custom_obj_props) {
        if (kv.first.first == obj_type) push_unique(kv.first.second);
    }
}

static bool materialize_props(const std::vector<OwnedDevProp> &src, const DEVPROPERTY_ **out_ptr, ULONG *out_len)
{
    *out_len = 0;
    *out_ptr = nullptr;
    if (src.empty()) return true;
    size_t arr_bytes = 0;
    if (!tt::checked_mul(src.size(), sizeof(DEVPROPERTY_), &arr_bytes)) return false;
    auto *arr = (DEVPROPERTY_ *)tt_heap_alloc(arr_bytes, true);
    if (!arr) return false;
    for (size_t i = 0; i < src.size(); i++) {
        arr[i].CompKey.Key = src[i].key;
        arr[i].CompKey.Store = src[i].store;
        if (src[i].has_locale) {
            size_t loc_bytes = 0;
            if (!tt::checked_mul(src[i].locale.size() + 1u, sizeof(WCHAR), &loc_bytes)) {
                for (size_t j = 0; j < i; j++) { tt_heap_free((void *)arr[j].CompKey.LocaleName); tt_heap_free(arr[j].Buffer); }
                tt_heap_free(arr);
                return false;
            }
            WCHAR *loc = (WCHAR *)tt_heap_alloc(loc_bytes, false);
            if (!loc) {
                for (size_t j = 0; j < i; j++) { tt_heap_free((void *)arr[j].CompKey.LocaleName); tt_heap_free(arr[j].Buffer); }
                tt_heap_free(arr);
                return false;
            }
            memcpy(loc, src[i].locale.data(), src[i].locale.size() * sizeof(WCHAR));
            loc[src[i].locale.size()] = 0;
            arr[i].CompKey.LocaleName = loc;
        }
        arr[i].Type = src[i].type;
        arr[i].BufferSize = (ULONG)src[i].data.size();
        if (!src[i].data.empty()) {
            void *b = tt_heap_alloc(src[i].data.size(), false);
            if (!b) {
                tt_heap_free((void *)arr[i].CompKey.LocaleName);
                for (size_t j = 0; j < i; j++) { tt_heap_free((void *)arr[j].CompKey.LocaleName); tt_heap_free(arr[j].Buffer); }
                tt_heap_free(arr);
                return false;
            }
            memcpy(b, src[i].data.data(), src[i].data.size());
            arr[i].Buffer = b;
        }
    }
    *out_len = (ULONG)src.size();
    *out_ptr = arr;
    return true;
}

static void free_materialized_props(ULONG len, const DEVPROPERTY_ *props)
{
    if (!props) return;
    auto *arr = (DEVPROPERTY_ *)props;
    for (ULONG i = 0; i < len; i++) {
        tt_heap_free((void *)arr[i].CompKey.LocaleName);
        tt_heap_free(arr[i].Buffer);
    }
    tt_heap_free(arr);
}

static bool collect_matching_objects(DWORD obj_type, ULONG flags, const std::vector<OwnedDevProp> &req_keys,
                                     const std::vector<OwnedFilter> &filters,
                                     const std::vector<std::u16string> *restrict_ids,
                                     std::vector<OwnedDevObject> &out_objs)
{
    out_objs.clear();
    std::vector<std::u16string> ids;
    if (restrict_ids) ids = *restrict_ids;
    else enumerate_ids_for_type(obj_type, ids);

    bool all_props = (flags & DQ_FLAG_ALL_PROPERTIES) != 0;
    for (const auto &id : ids) {
        if (!filters.empty()) {
            std::vector<OwnedDevProp> all_for_filter;
            fetch_object_props(obj_type, id, true, {}, all_for_filter);
            if (!eval_filter_range(all_for_filter, DP_OP_AND_OPEN, filters.data(), filters.data() + filters.size()))
                continue;
        }
        OwnedDevObject obj;
        obj.type = obj_type;
        obj.id = id;
        fetch_object_props(obj_type, id, all_props, req_keys, obj.props);
        out_objs.push_back(std::move(obj));
    }
    return true;
}

static WINAPI HRESULT tt_DevGetObjectsEx(DWORD type, ULONG flags, ULONG props_len, const DEVPROPCOMPKEY_ *props,
                                         ULONG filters_len, const DEVPROP_FILTER_EXPRESSION_ *filters,
                                         ULONG params_len, const DEV_QUERY_PARAMETER_ *params,
                                         ULONG *objs_len, const DEV_OBJECT_ **objs)
{
    if (!objs_len || !tt_mem_writable(objs_len, sizeof(*objs_len)) ||
        !objs || !tt_mem_writable(objs, sizeof(*objs)))
        return E_INVALIDARG;
    if ((flags & ~DQ_FLAG_VALID_SYNC) || (!!props_len != !!props) || (!!filters_len != !!filters) ||
        (!!params_len != !!params) || (props_len && (flags & DQ_FLAG_ALL_PROPERTIES)))
        return E_INVALIDARG;
    if (params_len && !tt_probe_read_array(params, params_len, sizeof(DEV_QUERY_PARAMETER_)))
        return E_INVALIDARG;

    std::vector<OwnedDevProp> req_keys;
    std::vector<OwnedFilter> owned_filters;
    HRESULT hr = copy_compkeys_from_guest(props_len, props, req_keys);
    if (hr != S_OK) return hr;
    hr = copy_filters_from_guest(filters_len, filters, owned_filters);
    if (hr != S_OK) return hr;

    {
        ULONG zlen = 0; const DEV_OBJECT_ *zarr = nullptr;
        if (!tt_probe_poke_copy(objs_len, &zlen, sizeof zlen) || !tt_probe_poke_copy(objs, &zarr, sizeof zarr))
            return E_INVALIDARG;
    }
    if (type == 0 || type > 12) return S_OK;

    std::vector<OwnedDevObject> found;
    collect_matching_objects(type, flags, req_keys, owned_filters, nullptr, found);
    if (found.empty()) return S_OK;

    size_t arr_bytes = 0;
    if (!tt::checked_mul(found.size(), sizeof(DEV_OBJECT_), &arr_bytes)) return E_OUTOFMEMORY;
    auto *arr = (DEV_OBJECT_ *)tt_heap_alloc(arr_bytes, true);
    if (!arr) return E_OUTOFMEMORY;
    for (size_t i = 0; i < found.size(); i++) {
        arr[i].ObjectType = found[i].type;
        size_t id_bytes = 0;
        if (!tt::checked_mul(found[i].id.size() + 1u, sizeof(WCHAR), &id_bytes)) {
            for (size_t j = 0; j < i; j++) { tt_heap_free((void *)arr[j].pszObjectId); free_materialized_props(arr[j].cPropertyCount, arr[j].pProperties); }
            tt_heap_free(arr);
            return E_OUTOFMEMORY;
        }
        WCHAR *idw = (WCHAR *)tt_heap_alloc(id_bytes, false);
        if (!idw) {
            for (size_t j = 0; j < i; j++) { tt_heap_free((void *)arr[j].pszObjectId); free_materialized_props(arr[j].cPropertyCount, arr[j].pProperties); }
            tt_heap_free(arr);
            return E_OUTOFMEMORY;
        }
        memcpy(idw, found[i].id.data(), found[i].id.size() * sizeof(WCHAR));
        idw[found[i].id.size()] = 0;
        arr[i].pszObjectId = idw;
        if (!materialize_props(found[i].props, &arr[i].pProperties, &arr[i].cPropertyCount)) {
            tt_heap_free(idw);
            for (size_t j = 0; j < i; j++) { tt_heap_free((void *)arr[j].pszObjectId); free_materialized_props(arr[j].cPropertyCount, arr[j].pProperties); }
            tt_heap_free(arr);
            return E_OUTOFMEMORY;
        }
    }
    {
        tt::SysvScopedLock l(g_dq_lock);
        if (!tt::try_hash_insert_probe(g_dq_alloc_objs)) {
            l.unlock();
            for (size_t j = 0; j < found.size(); j++) { tt_heap_free((void *)arr[j].pszObjectId); free_materialized_props(arr[j].cPropertyCount, arr[j].pProperties); }
            tt_heap_free(arr);
            return E_OUTOFMEMORY;
        }
        g_dq_alloc_objs[arr] = (ULONG)found.size();
    }
    ULONG out_len = (ULONG)found.size();
    const DEV_OBJECT_ *out_arr = arr;
    if (!tt_probe_poke_copy(objs_len, &out_len, sizeof out_len) || !tt_probe_poke_copy(objs, &out_arr, sizeof out_arr)) {
        ULONG owned_len = 0;
        bool owned = false;
        {
            tt::SysvScopedLock l(g_dq_lock);
            auto it = g_dq_alloc_objs.find(arr);
            if (it != g_dq_alloc_objs.end()) {
                owned_len = it->second;
                g_dq_alloc_objs.erase(it);
                owned = true;
            }
        }
        if (owned) {
            for (ULONG j = 0; j < owned_len; j++) { tt_heap_free((void *)arr[j].pszObjectId); free_materialized_props(arr[j].cPropertyCount, arr[j].pProperties); }
            tt_heap_free(arr);
        }
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DevGetObjects(DWORD type, ULONG flags, ULONG props_len, const DEVPROPCOMPKEY_ *props,
                                       ULONG filters_len, const DEVPROP_FILTER_EXPRESSION_ *filters,
                                       ULONG *objs_len, const DEV_OBJECT_ **objs)
{
    return tt_DevGetObjectsEx(type, flags, props_len, props, filters_len, filters, 0, nullptr, objs_len, objs);
}

static WINAPI void tt_DevFreeObjects(ULONG len, const DEV_OBJECT_ *objs)
{
    (void)len;
    if (!objs) return;
    ULONG real_len = 0;
    {
        tt::SysvScopedLock l(g_dq_lock);
        auto it = g_dq_alloc_objs.find(objs);
        if (it == g_dq_alloc_objs.end()) return;
        real_len = it->second;
        g_dq_alloc_objs.erase(it);
    }
    auto *arr = (DEV_OBJECT_ *)objs;
    for (ULONG i = 0; i < real_len; i++) {
        tt_heap_free((void *)arr[i].pszObjectId);
        free_materialized_props(arr[i].cPropertyCount, arr[i].pProperties);
    }
    tt_heap_free(arr);
}

static WINAPI HRESULT tt_DevGetObjectPropertiesEx(DWORD type, const WCHAR *id, ULONG flags, ULONG props_len,
                                                  const DEVPROPCOMPKEY_ *props, ULONG params_len,
                                                  const DEV_QUERY_PARAMETER_ *params, ULONG *buf_len,
                                                  const DEVPROPERTY_ **buf)
{
    if (flags & ~DQ_FLAG_VALID_SYNC) return E_INVALIDARG;
    if (type == 0 || type > 12) return (HRESULT)0x80070002u /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */;
    std::u16string id_str;
    if (!id || !probe_read_wstr(id, id_str) || id_str.empty()) return E_INVALIDARG;
    if ((!!props_len != !!props) || (!!params_len != !!params) ||
        (props_len && (flags & DQ_FLAG_ALL_PROPERTIES)))
        return E_INVALIDARG;
    if (params_len && !tt_probe_read_array(params, params_len, sizeof(DEV_QUERY_PARAMETER_)))
        return E_INVALIDARG;

    std::vector<OwnedDevProp> req_keys;
    HRESULT hr = copy_compkeys_from_guest(props_len, props, req_keys);
    if (hr != S_OK) return hr;

    /* Verify object exists in enumerated set or custom store before checking output pointers */
    std::vector<std::u16string> ids;
    enumerate_ids_for_type(type, ids);
    std::u16string id_low = u16_lower_ascii(id_str);
    bool exists = false;
    for (const auto &cand : ids) if (u16_lower_ascii(cand) == id_low) { exists = true; break; }
    if (!exists) return (HRESULT)0x80070002u /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */;

    if (!buf_len || !buf) return E_INVALIDARG;
    {
        ULONG zlen = 0; const DEVPROPERTY_ *zbuf = nullptr;
        if (!tt_probe_poke_copy(buf_len, &zlen, sizeof zlen) || !tt_probe_poke_copy(buf, &zbuf, sizeof zbuf))
            return E_INVALIDARG;
    }

    std::vector<OwnedDevProp> out_props;
    fetch_object_props(type, id_str, (flags & DQ_FLAG_ALL_PROPERTIES) != 0, req_keys, out_props);
    const DEVPROPERTY_ *local_buf = nullptr;
    ULONG local_len = 0;
    if (!materialize_props(out_props, &local_buf, &local_len)) return E_OUTOFMEMORY;
    if (local_buf) {
        tt::SysvScopedLock l(g_dq_lock);
        if (!tt::try_hash_insert_probe(g_dq_alloc_props)) {
            l.unlock();
            free_materialized_props(local_len, local_buf);
            return E_OUTOFMEMORY;
        }
        g_dq_alloc_props[local_buf] = local_len;
    }
    if (!tt_probe_poke_copy(buf, &local_buf, sizeof local_buf) || !tt_probe_poke_copy(buf_len, &local_len, sizeof local_len)) {
        if (local_buf) {
            ULONG owned_len = 0;
            bool owned = false;
            {
                tt::SysvScopedLock l(g_dq_lock);
                auto it = g_dq_alloc_props.find(local_buf);
                if (it != g_dq_alloc_props.end()) {
                    owned_len = it->second;
                    g_dq_alloc_props.erase(it);
                    owned = true;
                }
            }
            if (owned) free_materialized_props(owned_len, local_buf);
        }
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_DevGetObjectProperties(DWORD type, const WCHAR *id, ULONG flags, ULONG props_len,
                                                const DEVPROPCOMPKEY_ *props, ULONG *buf_len, const DEVPROPERTY_ **buf)
{
    return tt_DevGetObjectPropertiesEx(type, id, flags, props_len, props, 0, nullptr, buf_len, buf);
}

static WINAPI void tt_DevFreeObjectProperties(ULONG len, const DEVPROPERTY_ *props)
{
    (void)len;
    if (!props) return;
    ULONG real_len = 0;
    {
        tt::SysvScopedLock l(g_dq_lock);
        auto it = g_dq_alloc_props.find(props);
        if (it == g_dq_alloc_props.end()) return;
        real_len = it->second;
        g_dq_alloc_props.erase(it);
    }
    free_materialized_props(real_len, props);
}

static WINAPI const DEVPROPERTY_ *tt_DevFindProperty(const DEVPROPKEY_ *key, DWORD store, const WCHAR *locale,
                                                     ULONG props_len, const DEVPROPERTY_ *props)
{
    size_t bytes = 0;
    if (!key || !tt_mem_readable(key, sizeof(*key)) || !props_len || !props ||
        !tt::checked_mul((size_t)props_len, sizeof(DEVPROPERTY_), &bytes) ||
        !tt_mem_readable(props, bytes))
        return nullptr;
    DEVPROPKEY_ k{};
    memcpy(&k, key, sizeof k);
    for (ULONG i = 0; i < props_len; i++) {
        if (devpropkey_eq(props[i].CompKey.Key, k) && props[i].CompKey.Store == store &&
            u16_ieq_ascii(props[i].CompKey.LocaleName, locale))
            return &props[i];
    }
    return nullptr;
}

static HRESULT stage_dev_props_from_guest(ULONG props_len, const DEVPROPERTY_ *props, std::vector<StoredDevProp> &staged)
{
    staged.clear();
    if (props_len == 0) return S_OK;
    size_t bytes = 0, vec_bytes = 0;
    if (!props || !tt::checked_mul((size_t)props_len, sizeof(DEVPROPERTY_), &bytes) ||
        !tt_mem_readable(props, bytes))
        return E_INVALIDARG;
    if (!tt::checked_mul((size_t)props_len, sizeof(StoredDevProp), &vec_bytes) || !tt::try_alloc_probe(vec_bytes))
        return E_OUTOFMEMORY;
    staged.reserve(props_len);
    for (ULONG i = 0; i < props_len; i++) {
        DEVPROPERTY_ p{};
        if (!tt_peek_copy(&p, &props[i], sizeof p)) return E_INVALIDARG;
        std::u16string loc;
        if (p.CompKey.LocaleName && !probe_read_wstr(p.CompKey.LocaleName, loc)) return E_INVALIDARG;
        if (p.BufferSize > 0 && (!p.Buffer || !tt_mem_readable(p.Buffer, p.BufferSize)))
            return E_INVALIDARG;
        StoredDevProp sp;
        sp.key = p.CompKey.Key;
        sp.store = p.CompKey.Store;
        sp.locale = std::move(loc);
        sp.type = p.Type;
        if (p.BufferSize) {
            if (!tt::try_alloc_probe(p.BufferSize)) return E_OUTOFMEMORY;
            sp.data.resize(p.BufferSize);
            if (!tt_peek_copy(sp.data.data(), p.Buffer, p.BufferSize)) return E_INVALIDARG;
        }
        staged.push_back(std::move(sp));
    }
    return S_OK;
}

static WINAPI HRESULT tt_DevSetObjectProperties(DWORD type, const WCHAR *id, ULONG props_len, const DEVPROPERTY_ *props)
{
    if (type == 0 || type > 12) return E_INVALIDARG;
    std::u16string id_str;
    if (!id || !probe_read_wstr(id, id_str) || id_str.empty()) return E_INVALIDARG;
    std::vector<StoredDevProp> staged;
    HRESULT hr = stage_dev_props_from_guest(props_len, props, staged);
    if (hr != S_OK) return hr;
    std::u16string id_low = u16_lower_ascii(id_str);
    tt::SysvScopedLock l(g_dq_lock);
    for (auto &sp : staged) {
        set_custom_prop_locked(type, id_low, sp.key, sp.store, sp.locale, sp.type,
                               nullptr, 0, &sp.data);
    }
    return S_OK;
}

using PDEV_QUERY_RESULT_CALLBACK_ = void (WINAPI *)(HANDLE, void *, const DEV_QUERY_RESULT_ACTION_DATA_ *);

struct DevQueryCtx {
    pthread_mutex_t              mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t               cv = PTHREAD_COND_INITIALIZER;
    std::atomic<LONG>            refcount{ 1 };
    DWORD                        type = 0;
    ULONG                        flags = 0;
    DWORD                        state = DQ_STATE_INITIALIZED;
    bool                         worker_done = false;
    bool                         close_notified = false;
    bool                         has_restrict_ids = false;
    pid_t                        worker_tid = 0;
    const DEVPROPERTY_          *active_props = nullptr;
    ULONG                        active_props_len = 0;
    std::vector<std::u16string>  restrict_ids;
    std::vector<OwnedDevProp>    req_keys;
    std::vector<OwnedFilter>     filters;
    PDEV_QUERY_RESULT_CALLBACK_  callback = nullptr;
    void                        *user_data = nullptr;
    DevQueryCtx                 *next_retired = nullptr;

    ~DevQueryCtx()
    {
        if (active_props) { free_materialized_props(active_props_len, active_props); active_props = nullptr; active_props_len = 0; }
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }
};

static pthread_mutex_t g_dq_handles_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<DevQueryCtx *> g_dq_handles;
static DevQueryCtx *g_dq_retired = nullptr;
static void dq_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_dq_drain_hook, dq_drain_retired)

static void dq_retire(DevQueryCtx *ctx)
{
    DevQueryCtx *h = __atomic_load_n(&g_dq_retired, __ATOMIC_RELAXED);
    do { ctx->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_dq_retired, &h, ctx, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dq_drain_hook);
}

static void dq_repush_retired(void *p)
{
    auto *list = static_cast<DevQueryCtx *>(p);
    if (!list) return;
    DevQueryCtx *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    DevQueryCtx *h = __atomic_load_n(&g_dq_retired, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_dq_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dq_drain_hook);
}

static void dq_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_dq_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dq_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, dq_repush_retired, /*at_end=*/true);
    DevQueryCtx *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_dq_retired, (DevQueryCtx *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        DevQueryCtx *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}

static void dq_release(DevQueryCtx *ctx)
{
    if (ctx->refcount.fetch_sub(1, std::memory_order_acq_rel) == 1) delete ctx;
}

static void dq_worker_unwind(void *p)
{
    auto *ctx = (DevQueryCtx *)p;
    if (!ctx) return;
    {
        tt_mutex_lock_plain(&ctx->mu);
        tt_pin_drop(&ctx->worker_tid);
        ctx->worker_tid = 0;
        ctx->worker_done = true;
        pthread_cond_broadcast(&ctx->cv);
        tt_mutex_unlock_plain(&ctx->mu);
    }
    if (ctx->refcount.fetch_sub(1, std::memory_order_acq_rel) == 1) dq_retire(ctx);
}

static void dq_close_notify_unwind(void *p)
{
    if (auto *ctx = (DevQueryCtx *)p) dq_release(ctx);
}

static void WINAPI dq_worker_cb(void *tp_instance, void *data)
{
    (void)tp_instance;
    auto *ctx = (DevQueryCtx *)data;
    tt::UnwindUndo worker_undo(ctx, dq_worker_unwind, true);
    {
        tt::SysvScopedLock l(ctx->mu);
        (void)tt_pin_add(&ctx->worker_tid);
        ctx->worker_tid = tt_current() ? tt_current()->tid : 0;
    }
    {
        auto *found = new (std::nothrow) std::vector<OwnedDevObject>();
        struct FoundGuard { std::vector<OwnedDevObject> *p; ~FoundGuard() { delete p; } } found_guard{ found };
        if (found) {
            collect_matching_objects(ctx->type, ctx->flags, ctx->req_keys, ctx->filters,
                                     ctx->has_restrict_ids ? &ctx->restrict_ids : nullptr, *found);
            tt::UnwindUndo found_undo(found, [](void *p) { delete (std::vector<OwnedDevObject> *)p; });

            for (const auto &obj : *found) {
                {
                    tt::SysvScopedLock l(ctx->mu);
                    if (ctx->state == DQ_STATE_CLOSED) break;
                }
                const DEVPROPERTY_ *props = nullptr;
                ULONG plen = 0;
                {
                    tt::NoSuspend ns;
                    if (!materialize_props(obj.props, &props, &plen)) continue;
                    tt::SysvScopedLock l(ctx->mu);
                    ctx->active_props = props;
                    ctx->active_props_len = plen;
                }
                size_t id_bytes = 0;
                WCHAR *idw = nullptr;
                if (tt::checked_mul(obj.id.size() + 1u, sizeof(WCHAR), &id_bytes)) {
                    idw = (WCHAR *)tt_heap_alloc(id_bytes, false);
                    if (idw) {
                        memcpy(idw, obj.id.data(), obj.id.size() * sizeof(WCHAR));
                        idw[obj.id.size()] = 0;
                    }
                }
                if (idw && tt_code_callable((const void *)ctx->callback)) {
                    tt::UnwindUndo idw_u(idw, tt_heap_free);
                    tt::GuestScratch<DEV_QUERY_RESULT_ACTION_DATA_> act;
                    if (act) {
                        tt::UnwindUndo act_u(act.heap ? (void *)act.get() : nullptr, tt_heap_free);
                        act->Action = DQ_ACTION_ADD;
                        act->Data.DeviceObject.ObjectType = obj.type;
                        act->Data.DeviceObject.pszObjectId = idw;
                        act->Data.DeviceObject.cPropertyCount = plen;
                        act->Data.DeviceObject.pProperties = props;
                        tt::AppCall ac;
                        ctx->callback((HANDLE)ctx, ctx->user_data, act.get());
                    }
                }
                if (idw) tt_heap_free(idw);
                {
                    tt::NoSuspend ns;
                    {
                        tt::SysvScopedLock l(ctx->mu);
                        ctx->active_props = nullptr;
                        ctx->active_props_len = 0;
                    }
                    free_materialized_props(plen, props);
                }
            }
        }
    }

    bool closed = false;
    {
        tt::SysvScopedLock l(ctx->mu);
        closed = (ctx->state == DQ_STATE_CLOSED);
        if (!closed) ctx->state = DQ_STATE_ENUM_COMPLETE;
    }
    if (!closed && tt_code_callable((const void *)ctx->callback)) {
        tt::GuestScratch<DEV_QUERY_RESULT_ACTION_DATA_> act;
        if (act) {
            tt::UnwindUndo act_u(act.heap ? (void *)act.get() : nullptr, tt_heap_free);
            act->Action = DQ_ACTION_STATE_CHANGE;
            act->Data.State = DQ_STATE_ENUM_COMPLETE;
            tt::AppCall ac;
            ctx->callback((HANDLE)ctx, ctx->user_data, act.get());
        }
    }
    /* Re-check under ctx->mu whether DevCloseObjectQuery raced with (or ran inside) ENUM_COMPLETE.
     * Delivering DQ_STATE_CLOSED sequentially before setting worker_done guarantees exactly-once
     * notification without concurrent callbacks or lost close events. */
    for (;;) {
        bool send_closed = false;
        {
            tt::NoSuspend ns;
            {
                tt::SysvScopedLock l(ctx->mu);
                if ((ctx->flags & DQ_FLAG_ASYNC_CLOSE) && ctx->state == DQ_STATE_CLOSED && !ctx->close_notified) {
                    ctx->close_notified = true;
                    send_closed = true;
                } else {
                    tt_pin_drop(&ctx->worker_tid);
                    ctx->worker_tid = 0;
                    ctx->worker_done = true;
                    pthread_cond_broadcast(&ctx->cv);
                    worker_undo.end();
                }
            }
            if (!send_closed) {
                /* worker_undo already disarmed; release outside NoSuspend */
            }
        }
        if (!send_closed) {
            dq_release(ctx);
            return;
        }
        if (tt_code_callable((const void *)ctx->callback)) {
            tt::GuestScratch<DEV_QUERY_RESULT_ACTION_DATA_> act;
            if (act) {
                tt::UnwindUndo act_u(act.heap ? (void *)act.get() : nullptr, tt_heap_free);
                act->Action = DQ_ACTION_STATE_CHANGE;
                act->Data.State = DQ_STATE_CLOSED;
                tt::AppCall ac;
                ctx->callback((HANDLE)ctx, ctx->user_data, act.get());
            }
        }
    }
}

static void WINAPI dq_close_notify_cb(void *tp_instance, void *data)
{
    (void)tp_instance;
    auto *ctx = (DevQueryCtx *)data;
    tt::UnwindUndo undo(ctx, dq_close_notify_unwind);
    if (tt_code_callable((const void *)ctx->callback)) {
        tt::GuestScratch<DEV_QUERY_RESULT_ACTION_DATA_> act;
        if (act) {
            tt::UnwindUndo act_u(act.heap ? (void *)act.get() : nullptr, tt_heap_free);
            act->Action = DQ_ACTION_STATE_CHANGE;
            act->Data.State = DQ_STATE_CLOSED;
            tt::AppCall ac;
            ctx->callback((HANDLE)ctx, ctx->user_data, act.get());
        }
    }
    {
        tt::NoSuspend ns;
        undo.end();
    }
    dq_release(ctx);
}

static HRESULT create_object_query_impl(DWORD type, std::vector<std::u16string> *restrict_ids,
                                        ULONG flags, ULONG props_len, const DEVPROPCOMPKEY_ *props,
                                        ULONG filters_len, const DEVPROP_FILTER_EXPRESSION_ *filters,
                                        ULONG params_len, const DEV_QUERY_PARAMETER_ *params,
                                        PDEV_QUERY_RESULT_CALLBACK_ callback, void *user_data, HANDLE *devquery)
{
    dq_drain_retired();
    if (!devquery) return E_INVALIDARG;
    {
        HANDLE zh = nullptr;
        if (!tt_probe_poke_copy(devquery, &zh, sizeof zh)) return E_INVALIDARG;
    }
    if (!callback || !tt_code_callable((const void *)callback) || (flags & ~DQ_FLAG_VALID_QUERY) || (!!props_len != !!props) ||
        (!!filters_len != !!filters) || (!!params_len != !!params) ||
        (props_len && (flags & DQ_FLAG_ALL_PROPERTIES)))
        return E_INVALIDARG;
    if (params_len && !tt_probe_read_array(params, params_len, sizeof(DEV_QUERY_PARAMETER_)))
        return E_INVALIDARG;

    auto *ctx = new (std::nothrow) DevQueryCtx();
    if (!ctx) return E_OUTOFMEMORY;
    ctx->type = type;
    ctx->flags = flags;
    ctx->callback = callback;
    ctx->user_data = user_data;
    if (restrict_ids) { ctx->has_restrict_ids = true; ctx->restrict_ids = std::move(*restrict_ids); }
    HRESULT hr = copy_compkeys_from_guest(props_len, props, ctx->req_keys);
    if (hr == S_OK) hr = copy_filters_from_guest(filters_len, filters, ctx->filters);
    if (hr != S_OK) {
        delete ctx;
        return hr;
    }

    {
        tt::SysvScopedLock l(g_dq_handles_lock);
        if (!tt::try_hash_insert_probe(g_dq_handles)) {
            l.unlock();
            delete ctx;
            return E_OUTOFMEMORY;
        }
        g_dq_handles.insert(ctx);
    }
    HANDLE out_h = (HANDLE)ctx;
    if (!tt_probe_poke_copy(devquery, &out_h, sizeof out_h)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_dq_handles_lock);
            owned = g_dq_handles.erase(ctx) != 0;
        }
        if (owned) delete ctx;
        return E_INVALIDARG;
    }

    typedef BOOL (WINAPI *submit_t)(void (WINAPI *)(void *, void *), void *, const void *);
    auto pSubmit = CFGMGR_API("kernel32", "TrySubmitThreadpoolCallback", submit_t);
    ctx->refcount.fetch_add(1, std::memory_order_relaxed);
    if (pSubmit && pSubmit(dq_worker_cb, ctx, nullptr)) {
        return S_OK;
    }
    /* Fallback: deliver synchronously if threadpool unavailable */
    dq_worker_cb(nullptr, ctx);
    return S_OK;
}

static WINAPI HRESULT tt_DevCreateObjectQueryEx(DWORD type, ULONG flags, ULONG props_len, const DEVPROPCOMPKEY_ *props,
                                                ULONG filters_len, const DEVPROP_FILTER_EXPRESSION_ *filters,
                                                ULONG params_len, const DEV_QUERY_PARAMETER_ *params,
                                                PDEV_QUERY_RESULT_CALLBACK_ callback, void *user_data, HANDLE *devquery)
{
    return create_object_query_impl(type, nullptr, flags, props_len, props, filters_len, filters,
                                    params_len, params, callback, user_data, devquery);
}

static WINAPI HRESULT tt_DevCreateObjectQuery(DWORD type, ULONG flags, ULONG props_len, const DEVPROPCOMPKEY_ *props,
                                              ULONG filters_len, const DEVPROP_FILTER_EXPRESSION_ *filters,
                                              PDEV_QUERY_RESULT_CALLBACK_ callback, void *user_data, HANDLE *devquery)
{
    return create_object_query_impl(type, nullptr, flags, props_len, props, filters_len, filters,
                                    0, nullptr, callback, user_data, devquery);
}

static WINAPI HRESULT tt_DevCreateObjectQueryFromIdEx(DWORD type, const WCHAR *id, ULONG flags, ULONG props_len,
                                                      const DEVPROPCOMPKEY_ *props, ULONG filters_len,
                                                      const DEVPROP_FILTER_EXPRESSION_ *filters, ULONG params_len,
                                                      const DEV_QUERY_PARAMETER_ *params,
                                                      PDEV_QUERY_RESULT_CALLBACK_ callback, void *user_data, HANDLE *devquery)
{
    dq_drain_retired();
    if (!devquery) return E_INVALIDARG;
    {
        HANDLE zh = nullptr;
        if (!tt_probe_poke_copy(devquery, &zh, sizeof zh)) return E_INVALIDARG;
    }
    std::u16string s;
    if (!id || !probe_read_wstr(id, s) || s.empty()) return E_INVALIDARG;
    std::vector<std::u16string> ids = { std::move(s) };
    return create_object_query_impl(type, &ids, flags, props_len, props, filters_len, filters,
                                    params_len, params, callback, user_data, devquery);
}

static WINAPI HRESULT tt_DevCreateObjectQueryFromId(DWORD type, const WCHAR *id, ULONG flags, ULONG props_len,
                                                    const DEVPROPCOMPKEY_ *props, ULONG filters_len,
                                                    const DEVPROP_FILTER_EXPRESSION_ *filters,
                                                    PDEV_QUERY_RESULT_CALLBACK_ callback, void *user_data, HANDLE *devquery)
{
    return tt_DevCreateObjectQueryFromIdEx(type, id, flags, props_len, props, filters_len, filters,
                                           0, nullptr, callback, user_data, devquery);
}

static WINAPI HRESULT tt_DevCreateObjectQueryFromIdsEx(DWORD type, const WCHAR *id_sz, ULONG flags, ULONG props_len,
                                                       const DEVPROPCOMPKEY_ *props, ULONG filters_len,
                                                       const DEVPROP_FILTER_EXPRESSION_ *filters, ULONG params_len,
                                                       const DEV_QUERY_PARAMETER_ *params,
                                                       PDEV_QUERY_RESULT_CALLBACK_ callback, void *user_data, HANDLE *devquery)
{
    dq_drain_retired();
    if (!devquery) return E_INVALIDARG;
    {
        HANDLE zh = nullptr;
        if (!tt_probe_poke_copy(devquery, &zh, sizeof zh)) return E_INVALIDARG;
    }
    if (!id_sz) return E_INVALIDARG;
    std::vector<std::u16string> ids;
    const WCHAR *p = id_sz;
    for (;;) {
        WCHAR ch = 0;
        if (!tt_peek_copy(&ch, p, sizeof(ch))) return E_INVALIDARG;
        if (ch == 0) break;
        std::u16string one;
        if (!probe_read_wstr(p, one)) return E_INVALIDARG;
        p += one.size() + 1;
        if (!tt::try_vec_grow(ids, ids.size() + 1u))
            return E_OUTOFMEMORY;
        ids.push_back(std::move(one));
    }
    return create_object_query_impl(type, &ids, flags, props_len, props, filters_len, filters,
                                    params_len, params, callback, user_data, devquery);
}

static WINAPI HRESULT tt_DevCreateObjectQueryFromIds(DWORD type, const WCHAR *id_sz, ULONG flags, ULONG props_len,
                                                     const DEVPROPCOMPKEY_ *props, ULONG filters_len,
                                                     const DEVPROP_FILTER_EXPRESSION_ *filters,
                                                     PDEV_QUERY_RESULT_CALLBACK_ callback, void *user_data, HANDLE *devquery)
{
    return tt_DevCreateObjectQueryFromIdsEx(type, id_sz, flags, props_len, props, filters_len, filters,
                                            0, nullptr, callback, user_data, devquery);
}

static WINAPI void tt_DevCloseObjectQuery(HANDLE query)
{
    dq_drain_retired();
    if (!query) return;
    tt_undo_left();
    auto *ctx = (DevQueryCtx *)query;
    {
        tt::SysvScopedLock l(g_dq_handles_lock);
        auto it = g_dq_handles.find(ctx);
        if (it == g_dq_handles.end()) return;
        g_dq_handles.erase(it);
    }
    bool async_close = (ctx->flags & DQ_FLAG_ASYNC_CLOSE) != 0;
    bool need_close_cb = false;
    {
        tt::SysvScopedLock l(ctx->mu);
        ctx->state = DQ_STATE_CLOSED;
        if (!async_close) {
            while (!ctx->worker_done && !tt_pin_count(&ctx->worker_tid) && !tt_process_only_exiter())
                tt_cond_wait_look(&ctx->cv, &ctx->mu);
        } else if (ctx->worker_done && !ctx->close_notified) {
            ctx->close_notified = true;
            need_close_cb = true;
        }
    }
    if (need_close_cb) {
        typedef BOOL (WINAPI *submit_t)(void (WINAPI *)(void *, void *), void *, const void *);
        auto pSubmit = CFGMGR_API("kernel32", "TrySubmitThreadpoolCallback", submit_t);
        if (pSubmit && pSubmit(dq_close_notify_cb, ctx, nullptr)) return;
        dq_close_notify_cb(nullptr, ctx);
        return;
    }
    dq_release(ctx);
}

/* ============================================================================
 *  SwDevice* Software Device APIs
 * ============================================================================ */

struct SwDeviceEntry {
    std::u16string enumerator;
    std::u16string instance_id;
    DWORD          lifetime = 0; /* SWDeviceLifetimeHandle */
    DWORD          attributes = 0;
};

static pthread_mutex_t g_sw_lock = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_sw_next = 0x53570001u;
static uint32_t g_sw_seq = 1;
static std::unordered_map<HANDLE, SwDeviceEntry> g_sw_devices;
static std::unordered_set<void *> g_sw_allocs;

static WINAPI HRESULT tt_SwDeviceCreate(const WCHAR *enumerator, const WCHAR *parent_id, const void *create_info,
                                        ULONG prop_count, const DEVPROPERTY_ *props, void *callback, void *context,
                                        HANDLE *out_handle)
{
    if (!out_handle || !tt_mem_writable(out_handle, sizeof(*out_handle))) return E_INVALIDARG;
    *out_handle = nullptr;
    HANDLE h = nullptr;
    std::u16string *inst_box = nullptr;
    {
        std::u16string en, par;
        if (!enumerator || !probe_read_wstr(enumerator, en) || en.empty()) return E_INVALIDARG;
        if (!parent_id || !probe_read_wstr(parent_id, par) || par.empty()) return E_INVALIDARG;
        if (!create_info || !tt_mem_readable(create_info, sizeof(ULONG))) return E_INVALIDARG;
        if (callback && !tt_code_callable(callback)) return E_INVALIDARG;
        std::vector<StoredDevProp> staged;
        HRESULT hr = stage_dev_props_from_guest(prop_count, props, staged);
        if (hr != S_OK) return hr;

        if (callback) {
            inst_box = new (std::nothrow) std::u16string();
            if (!inst_box) return E_OUTOFMEMORY;
        }
        SwDeviceEntry e;
        e.enumerator = std::move(en);
        std::u16string inst_id_local;
        const size_t est_len = 4u + e.enumerator.size() + 4u + 16u;
        if (!tt::try_str_reserve(e.instance_id, est_len) ||
            !tt::try_str_reserve(inst_id_local, est_len)) {
            delete inst_box;
            return E_OUTOFMEMORY;
        }
        {
            tt::SysvScopedLock l(g_sw_lock);
            if (!tt::try_hash_insert_probe(g_sw_devices)) {
                l.unlock();
                delete inst_box;
                return E_OUTOFMEMORY;
            }
            h = (HANDLE)(g_sw_next++);
            char suffix[32];
            snprintf(suffix, sizeof suffix, "%u", (unsigned)(g_sw_seq++));
            inst_id_local.assign(u"SWD\\");
            inst_id_local.append(e.enumerator);
            inst_id_local.append(u"\\TT_");
            for (const char *p = suffix; *p; p++) inst_id_local.push_back((char16_t)(unsigned char)*p);
            e.instance_id.assign(inst_id_local);
            g_sw_devices.emplace(h, std::move(e));
        }
        if (!staged.empty()) {
            std::u16string id_low = u16_lower_ascii(inst_id_local);
            tt::SysvScopedLock l(g_dq_lock);
            for (auto &sp : staged) {
                set_custom_prop_locked(3 /* DevObjectTypeDevice */, id_low, sp.key, sp.store, sp.locale, sp.type,
                                       nullptr, 0, &sp.data);
            }
        }
        if (inst_box) *inst_box = std::move(inst_id_local);
    }
    struct InstGuard { std::u16string *p; ~InstGuard() { delete p; } } inst_guard{ inst_box };
    if (!tt_poke(out_handle, h)) {
        tt::SysvScopedLock l(g_sw_lock);
        g_sw_devices.erase(h);
        return E_INVALIDARG;
    }
    if (callback && tt_code_callable(callback)) {
        tt::UnwindUndo undo(inst_box, [](void *p) { delete (std::u16string *)p; });
        typedef void (WINAPI *sw_cb_t)(HANDLE, HRESULT, void *, const WCHAR *);
        tt::AppCall ac;
        ((sw_cb_t)callback)(h, S_OK, context, (const WCHAR *)inst_box->c_str());
    }
    return S_OK;
}

static WINAPI void tt_SwDeviceClose(HANDLE hSwDevice)
{
    if (!hSwDevice) return;
    tt::ScopedLock l(g_sw_lock);
    g_sw_devices.erase(hSwDevice);
}

static WINAPI HRESULT tt_SwDeviceGetLifetime(HANDLE hSwDevice, DWORD *pLifetime)
{
    if (!pLifetime || !tt_mem_writable(pLifetime, sizeof(*pLifetime))) return E_INVALIDARG;
    tt::ScopedLock l(g_sw_lock);
    auto it = g_sw_devices.find(hSwDevice);
    if (it == g_sw_devices.end()) return E_HANDLE;
    DWORD lt = it->second.lifetime;
    l.unlock();
    *pLifetime = lt;
    return S_OK;
}

static WINAPI HRESULT tt_SwDeviceSetLifetime(HANDLE hSwDevice, DWORD lifetime)
{
    if (lifetime > 1u) return E_INVALIDARG;
    tt::ScopedLock l(g_sw_lock);
    auto it = g_sw_devices.find(hSwDevice);
    if (it == g_sw_devices.end()) return E_HANDLE;
    it->second.lifetime = lifetime;
    return S_OK;
}

static WINAPI HRESULT tt_SwDevicePropertySet(HANDLE hSwDevice, ULONG prop_count, const DEVPROPERTY_ *props)
{
    size_t pbytes = 0;
    if (prop_count && (!props || !tt::checked_mul((size_t)prop_count, sizeof(DEVPROPERTY_), &pbytes) ||
                       !tt_mem_readable(props, pbytes)))
        return E_INVALIDARG;
    std::u16string id;
    {
        tt::SysvScopedLock l(g_sw_lock);
        auto it = g_sw_devices.find(hSwDevice);
        if (it == g_sw_devices.end()) return E_HANDLE;
        id = it->second.instance_id;
    }
    return tt_DevSetObjectProperties(3 /* DevObjectTypeDevice */, (const WCHAR *)id.c_str(), prop_count, props);
}

static WINAPI HRESULT tt_SwDeviceInterfaceRegister(HANDLE hSwDevice, const GUID_ *iface_guid, const WCHAR *ref_str,
                                                   ULONG prop_count, const DEVPROPERTY_ *props, BOOL enabled,
                                                   WCHAR **out_iface_id)
{
    if (out_iface_id) {
        if (!tt_mem_writable(out_iface_id, sizeof(*out_iface_id))) return E_INVALIDARG;
        *out_iface_id = nullptr;
    }
    if (!iface_guid || !tt_mem_readable(iface_guid, sizeof(*iface_guid))) return E_INVALIDARG;
    std::u16string ref;
    if (ref_str && !probe_read_wstr(ref_str, ref)) return E_INVALIDARG;
    std::vector<StoredDevProp> staged;
    HRESULT hr = stage_dev_props_from_guest(prop_count, props, staged);
    if (hr != S_OK) return hr;

    std::u16string inst;
    {
        tt::SysvScopedLock l(g_sw_lock);
        auto it = g_sw_devices.find(hSwDevice);
        if (it == g_sw_devices.end()) return E_HANDLE;
        inst = it->second.instance_id;
    }
    GUID_ g{};
    memcpy(&g, iface_guid, sizeof g);
    for (auto &c : inst) if (c == u'\\') c = u'#';
    std::u16string path = u"\\\\?\\" + inst + u"#" + format_guid_u16(g);
    if (!ref.empty()) { path.push_back(u'\\'); path += ref; }
    WCHAR *mem = nullptr;
    if (out_iface_id) {
        mem = (WCHAR *)malloc((path.size() + 1) * sizeof(WCHAR));
        if (!mem) return E_OUTOFMEMORY;
        memcpy(mem, path.data(), path.size() * sizeof(WCHAR));
        mem[path.size()] = 0;
    }
    {
        std::u16string path_low = u16_lower_ascii(path);
        tt::SysvScopedLock l(g_dq_lock);
        if (g_reg_interfaces.find(path_low) == g_reg_interfaces.end() &&
            !tt::try_alloc_probe(sizeof(RegisteredDevIface) + (path_low.size() + 1u) * sizeof(char16_t) + 128u)) {
            l.unlock();
            free(mem);
            return E_OUTOFMEMORY;
        }
        g_reg_interfaces[path_low] = RegisteredDevIface{ 0, g, std::move(path), enabled != FALSE };
        for (auto &sp : staged) {
            set_custom_prop_locked(1 /* DevObjectTypeDeviceInterface */, path_low, sp.key, sp.store, sp.locale, sp.type,
                                   nullptr, 0, &sp.data);
        }
    }
    if (out_iface_id) {
        bool tracked = false;
        {
            tt::SysvScopedLock l(g_sw_lock);
            if (tt::try_hash_insert_probe(g_sw_allocs)) {
                g_sw_allocs.insert(mem);
                tracked = true;
            }
        }
        if (!tracked) {
            free(mem);
            return E_OUTOFMEMORY;
        }
        if (!tt_poke(out_iface_id, mem)) {
            bool owned = false;
            {
                tt::SysvScopedLock l(g_sw_lock);
                owned = g_sw_allocs.erase(mem) != 0;
            }
            if (owned) free(mem);
            return (HRESULT)0x80004003u /* E_POINTER */;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_SwDeviceInterfaceSetState(HANDLE hSwDevice, const WCHAR *iface_id, BOOL enabled)
{
    std::u16string path;
    if (!iface_id || !probe_read_wstr(iface_id, path) || path.empty()) return E_INVALIDARG;
    {
        tt::SysvScopedLock l(g_sw_lock);
        if (g_sw_devices.find(hSwDevice) == g_sw_devices.end()) return E_HANDLE;
    }
    tt::SysvScopedLock l(g_dq_lock);
    auto it = g_reg_interfaces.find(u16_lower_ascii(path));
    if (it == g_reg_interfaces.end()) return (HRESULT)0x80070002u;
    it->second.enabled = (enabled != FALSE);
    return S_OK;
}

static WINAPI HRESULT tt_SwDeviceInterfacePropertySet(HANDLE hSwDevice, const WCHAR *iface_id,
                                                      ULONG prop_count, const DEVPROPERTY_ *props)
{
    {
        tt::ScopedLock l(g_sw_lock);
        if (g_sw_devices.find(hSwDevice) == g_sw_devices.end()) return E_HANDLE;
    }
    return tt_DevSetObjectProperties(1 /* DevObjectTypeDeviceInterface */, iface_id, prop_count, props);
}

static WINAPI void tt_SwMemFree(void *pMem)
{
    if (!pMem) return;
    tt::SysvScopedLock l(g_sw_lock);
    auto it = g_sw_allocs.find(pMem);
    if (it != g_sw_allocs.end()) {
        g_sw_allocs.erase(it);
        free(pMem);
    }
}

static WINAPI HRESULT tt_SwDeviceGetAttributes(HANDLE hSwDevice, DWORD *pAttributes)
{
    if (!pAttributes || !tt_mem_writable(pAttributes, sizeof(*pAttributes))) return E_INVALIDARG;
    tt::ScopedLock l(g_sw_lock);
    auto it = g_sw_devices.find(hSwDevice);
    if (it == g_sw_devices.end()) return E_HANDLE;
    DWORD attrs = it->second.attributes;
    l.unlock();
    *pAttributes = attrs;
    return S_OK;
}

static WINAPI HRESULT tt_SwDeviceSetAttributes(HANDLE hSwDevice, DWORD attributes)
{
    tt::ScopedLock l(g_sw_lock);
    auto it = g_sw_devices.find(hSwDevice);
    if (it == g_sw_devices.end()) return E_HANDLE;
    it->second.attributes = attributes;
    return S_OK;
}

static WINAPI DWORD tt_CMP_Get_Device_ID_List(const WCHAR *pszFilter, WCHAR *Buffer, ULONG BufferLen, ULONG ulFlags)
{
    static void *s_fn;
    auto fn = (DWORD (WINAPI *)(const WCHAR *, WCHAR *, ULONG, ULONG))tt_cached_builtin(&s_fn, "cfgmgr32", "CM_Get_Device_ID_ListW");
    return fn ? fn(pszFilter, Buffer, BufferLen, ulFlags) : CR_FAILURE;
}

static WINAPI DWORD tt_CMP_Get_Device_ID_List_Size(ULONG *pulLen, const WCHAR *pszFilter, ULONG ulFlags)
{
    static void *s_fn;
    auto fn = (DWORD (WINAPI *)(ULONG *, const WCHAR *, ULONG))tt_cached_builtin(&s_fn, "cfgmgr32", "CM_Get_Device_ID_List_SizeW");
    return fn ? fn(pulLen, pszFilter, ulFlags) : CR_FAILURE;
}

static WINAPI DWORD tt_CM_Export_Pnp_StateW(const WCHAR *pszFilePath, ULONG ulFlags,
                                            void *a3, void *a4, void *a5, void *a6, void *a7)
{
    (void)ulFlags; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    std::u16string path;
    if (!pszFilePath || !probe_read_wstr(pszFilePath, path) || path.empty()) return CR_INVALID_POINTER;
    return CR_CALL_NOT_IMPLEMENTED_;
}

static WINAPI DWORD tt_CM_Install_DriverW(const WCHAR *pszInfPath, const WCHAR *pszTargetDir, ULONG ulFlags,
                                          void *pCallback, void *pContext, BOOL *pbRebootRequired, ULONG reserved)
{
    (void)pszTargetDir; (void)ulFlags; (void)pCallback; (void)pContext; (void)reserved;
    if (pbRebootRequired) {
        if (!tt_mem_writable(pbRebootRequired, sizeof(BOOL))) return CR_INVALID_POINTER;
        *pbRebootRequired = FALSE;
    }
    std::u16string path;
    if (!pszInfPath || !probe_read_wstr(pszInfPath, path) || path.empty()) return CR_INVALID_POINTER;
    return CR_ACCESS_DENIED;
}

static WINAPI DWORD tt_CM_Uninstall_DriverW(const WCHAR *pszInfPath, ULONG ulFlags, void *pCallback, void *pContext,
                                            BOOL *pbRebootRequired, ULONG r1, ULONG r2)
{
    (void)ulFlags; (void)pCallback; (void)pContext; (void)r1; (void)r2;
    if (pbRebootRequired) {
        if (!tt_mem_writable(pbRebootRequired, sizeof(BOOL))) return CR_INVALID_POINTER;
        *pbRebootRequired = FALSE;
    }
    std::u16string path;
    if (!pszInfPath || !probe_read_wstr(pszInfPath, path) || path.empty()) return CR_INVALID_POINTER;
    return CR_ACCESS_DENIED;
}

} // namespace

/* Internal bridge for devenum.cpp: read custom DevNode properties stored by CM_Set_DevNode_PropertyW */
bool tt_cfgmgr_get_custom_devnode_prop(const char *inst_id_utf8, const void *fmtid_16, DWORD pid,
                                       DWORD *out_type, std::vector<uint8_t> *out_data)
{
    if (!inst_id_utf8 || !*inst_id_utf8 || !fmtid_16 || !out_type || !out_data) return false;
    std::u16string id_low = u16_lower_ascii(utf8_to_u16(inst_id_utf8));
    if (id_low.empty()) return false;
    DEVPROPKEY_ want{};
    memcpy(&want.fmtid, fmtid_16, sizeof(want.fmtid));
    want.pid = pid;
    tt::SysvScopedLock l(g_dq_lock);
    auto it = g_custom_obj_props.find({ 3u /* DevObjectTypeDevice */, id_low });
    if (it == g_custom_obj_props.end()) return false;
    for (const auto &cp : it->second) {
        if (cp.store == 0 && cp.locale.empty() && devpropkey_eq(cp.key, want)) {
            *out_type = cp.type;
            *out_data = cp.data;
            return true;
        }
    }
    return false;
}

void tt_cfgmgr_collect_custom_devnode_prop_keys(const char *inst_id_utf8,
                                                void (*cb)(void *ctx, const void *fmtid_16, DWORD pid),
                                                void *ctx)
{
    if (!inst_id_utf8 || !*inst_id_utf8 || !cb) return;
    std::u16string id_low = u16_lower_ascii(utf8_to_u16(inst_id_utf8));
    if (id_low.empty()) return;
    std::vector<DEVPROPKEY_> keys;
    {
        tt::SysvScopedLock l(g_dq_lock);
        auto it = g_custom_obj_props.find({ 3u /* DevObjectTypeDevice */, id_low });
        if (it == g_custom_obj_props.end()) return;
        for (const auto &cp : it->second) {
            if (cp.store == 0 && cp.locale.empty()) {
                if (!tt::try_vec_grow(keys, keys.size() + 1u)) break;
                keys.push_back(cp.key);
            }
        }
    }
    for (const auto &k : keys) cb(ctx, &k.fmtid, k.pid);
}

bool tt_cfgmgr_delete_custom_devnode_prop(const char *inst_id_utf8, const void *fmtid_16, DWORD pid)
{
    if (!inst_id_utf8 || !*inst_id_utf8 || !fmtid_16) return false;
    std::u16string id_low = u16_lower_ascii(utf8_to_u16(inst_id_utf8));
    if (id_low.empty()) return false;
    DEVPROPKEY_ want{};
    memcpy(&want.fmtid, fmtid_16, sizeof(want.fmtid));
    want.pid = pid;
    tt::SysvScopedLock l(g_dq_lock);
    auto mit = g_custom_obj_props.find({ 3u /* DevObjectTypeDevice */, id_low });
    if (mit == g_custom_obj_props.end()) return false;
    auto &vec = mit->second;
    for (auto it = vec.begin(); it != vec.end(); ++it) {
        if (it->store == 0 && it->locale.empty() && devpropkey_eq(it->key, want)) {
            vec.erase(it);
            if (vec.empty()) g_custom_obj_props.erase(mit);
            return true;
        }
    }
    return false;
}

#define CM_EXT_EXPORTS \
    TT_X(CM_Create_Range_List), TT_X(CM_Free_Range_List), \
    TT_X(CM_Add_Range), TT_X(CM_Delete_Range), TT_X(CM_Dup_Range_List), \
    TT_X(CM_First_Range), TT_X(CM_Next_Range), TT_X(CM_Find_Range), \
    TT_X(CM_Intersect_Range_List), TT_X(CM_Invert_Range_List), \
    TT_X(CM_Merge_Range_List), TT_X(CM_Test_Range_Available), \
    TT_X(CM_Add_Empty_Log_Conf), TT_X(CM_Add_Empty_Log_Conf_Ex), \
    TT_X(CM_Free_Log_Conf), TT_X(CM_Free_Log_Conf_Ex), TT_X(CM_Free_Log_Conf_Handle), \
    TT_X(CM_Get_First_Log_Conf), TT_X(CM_Get_First_Log_Conf_Ex), \
    TT_X(CM_Get_Next_Log_Conf), TT_X(CM_Get_Next_Log_Conf_Ex), \
    TT_X(CM_Get_Log_Conf_Priority), TT_X(CM_Get_Log_Conf_Priority_Ex), \
    TT_X(CM_Add_Res_Des), TT_X(CM_Add_Res_Des_Ex), \
    TT_X(CM_Modify_Res_Des), TT_X(CM_Modify_Res_Des_Ex), \
    TT_X(CM_Free_Res_Des), TT_X(CM_Free_Res_Des_Ex), TT_X(CM_Free_Res_Des_Handle), \
    TT_X(CM_Get_Next_Res_Des), TT_X(CM_Get_Next_Res_Des_Ex), \
    TT_X(CM_Get_Res_Des_Data), TT_X(CM_Get_Res_Des_Data_Ex), \
    TT_X(CM_Get_Res_Des_Data_Size), TT_X(CM_Get_Res_Des_Data_Size_Ex), \
    TT_X(CM_Detect_Resource_Conflict), TT_X(CM_Detect_Resource_Conflict_Ex), \
    TT_X(CM_Query_Resource_Conflict_List), TT_X(CM_Free_Resource_Conflict_Handle), \
    TT_X(CM_Get_Resource_Conflict_Count), \
    TT_X(CM_Get_Resource_Conflict_DetailsA), TT_X(CM_Get_Resource_Conflict_DetailsW), \
    TT_X(CM_Get_Global_State), TT_X(CM_Get_Global_State_Ex), \
    TT_X(CM_Get_Hardware_Profile_InfoA), TT_X(CM_Get_Hardware_Profile_InfoW), \
    TT_X(CM_Get_Hardware_Profile_Info_ExA), TT_X(CM_Get_Hardware_Profile_Info_ExW), \
    TT_X(CM_Get_HW_Prof_FlagsA), TT_X(CM_Get_HW_Prof_FlagsW), \
    TT_X(CM_Get_HW_Prof_Flags_ExA), TT_X(CM_Get_HW_Prof_Flags_ExW), \
    TT_X(CM_Set_HW_Prof_FlagsA), TT_X(CM_Set_HW_Prof_FlagsW), \
    TT_X(CM_Set_HW_Prof_Flags_ExA), TT_X(CM_Set_HW_Prof_Flags_ExW), \
    TT_X(CM_Add_IDA), TT_X(CM_Add_IDW), TT_X(CM_Add_ID_ExA), TT_X(CM_Add_ID_ExW), \
    TT_X(CM_Enable_DevNode), TT_X(CM_Enable_DevNode_Ex), \
    TT_X(CM_Disable_DevNode), TT_X(CM_Disable_DevNode_Ex), \
    TT_X(CM_Setup_DevNode), TT_X(CM_Setup_DevNode_Ex), \
    TT_X(CM_Query_And_Remove_SubTreeA), TT_X(CM_Query_And_Remove_SubTreeW), \
    TT_X(CM_Query_And_Remove_SubTree_ExA), TT_X(CM_Query_And_Remove_SubTree_ExW), \
    TT_X(CM_Request_Device_EjectA), TT_X(CM_Request_Device_EjectW), \
    TT_X(CM_Request_Device_Eject_ExA), TT_X(CM_Request_Device_Eject_ExW), \
    TT_X(CM_Delete_DevNode_Key), TT_X(CM_Delete_DevNode_Key_Ex), \
    TT_X(CM_Delete_Class_Key), TT_X(CM_Delete_Class_Key_Ex), \
    TT_X(CM_Delete_Device_Interface_KeyA), TT_X(CM_Delete_Device_Interface_KeyW), \
    TT_X(CM_Delete_Device_Interface_Key_ExA), TT_X(CM_Delete_Device_Interface_Key_ExW), \
    TT_X(CM_Get_Device_Interface_Alias_ExA), TT_X(CM_Get_Device_Interface_Alias_ExW), \
    TT_X(CM_Is_Version_Available), TT_X(CM_Is_Version_Available_Ex), \
    TT_X(CM_Is_Dock_Station_Present), TT_X(CM_Is_Dock_Station_Present_Ex), \
    TT_X(CM_Set_DevNode_Problem), TT_X(CM_Set_DevNode_Problem_Ex), \
    TT_X(CM_Run_Detection), TT_X(CM_Run_Detection_Ex), \
    TT_X(CM_Query_Arbitrator_Free_Data), TT_X(CM_Query_Arbitrator_Free_Data_Ex), \
    TT_X(CM_Query_Arbitrator_Free_Size), TT_X(CM_Query_Arbitrator_Free_Size_Ex), \
    TT_X(CM_Register_Device_Driver), TT_X(CM_Register_Device_Driver_Ex), \
    TT_X(CMP_Init_Detection), TT_X(CMP_Report_LogOn), \
    TT_X(CM_Move_DevNode), TT_X(CM_Move_DevNode_Ex), \
    TT_X(CM_Query_Remove_SubTree), TT_X(CM_Query_Remove_SubTree_Ex), \
    TT_X(CM_Register_Device_InterfaceA), TT_X(CM_Register_Device_InterfaceW), \
    TT_X(CM_Register_Device_Interface_ExA), TT_X(CM_Register_Device_Interface_ExW), \
    TT_X(CM_Remove_SubTree), TT_X(CM_Remove_SubTree_Ex), \
    TT_X(CM_Request_Eject_PC), \
    TT_X(CM_Set_HW_Prof), TT_X(CM_Set_HW_Prof_Ex), \
    TT_X(CM_Uninstall_DevNode), TT_X(CM_Uninstall_DevNode_Ex), \
    TT_X(CM_Unregister_Device_InterfaceA), TT_X(CM_Unregister_Device_InterfaceW), \
    TT_X(CM_Unregister_Device_Interface_ExA), TT_X(CM_Unregister_Device_Interface_ExW)

TT_EXPORTS("cfgmgr32", cfgmgr32_ext, CM_EXT_EXPORTS)
TT_EXPORTS("setupapi", setupapi_cm_ext, CM_EXT_EXPORTS)
TT_EXPORTS("setupapi", setupapi_cm_legacy,
    TT_X(CMP_RegisterNotification),
    TT_X(CMP_UnregisterNotification),
    TT_X(CMP_WaitServices),
    TT_X(CM_Remove_Unmarked_Children),
    TT_X(CM_Remove_Unmarked_Children_Ex),
    TT_X(CM_Reset_Children_Marks),
    TT_X(CM_Reset_Children_Marks_Ex),
    /* cfgmgr32 forwarders also exported by setupapi.dll on Windows 10.0.26100 */
    TT_X(CMP_GetBlockedDriverInfo),
    TT_X(CMP_GetServerSideDeviceInstallFlags),
    TT_X(CMP_WaitServicesAvailable),
    TT_X(CM_Add_Driver_PackageW),
    TT_X(CM_Apply_PowerScheme),
    TT_X(CM_Delete_Driver_PackageW),
    TT_X(CM_Delete_PowerScheme),
    TT_X(CM_Duplicate_PowerScheme),
    TT_X(CM_Import_PowerScheme),
    TT_X(CM_Install_DevNodeW),
    TT_X(CM_Install_DevNode_ExW),
    TT_X(CM_Request_Eject_PC_Ex),
    TT_X(CM_RestoreAll_DefaultPowerSchemes),
    TT_X(CM_Restore_DefaultPowerScheme),
    TT_X(CM_Set_ActiveScheme),
    TT_X(CM_Write_UserPowerKey))

TT_EXPORTS("cfgmgr32", cfgmgr32_devquery_ext,
    TT_X(CMP_Get_Device_ID_List),
    TT_X(CMP_Get_Device_ID_List_Size),
    TT_X(CM_Export_Pnp_StateW),
    TT_X(CM_Install_DriverW),
    TT_X(CM_Uninstall_DriverW),
    TT_X(SwDeviceGetAttributes),
    TT_X(SwDeviceSetAttributes),
    TT_X(CMP_GetBlockedDriverInfo),
    TT_X(CMP_GetServerSideDeviceInstallFlags),
    TT_X(CMP_RegisterServiceNotification),
    TT_X(CMP_Register_Notification),
    TT_X(CMP_WaitServicesAvailable),
    TT_X(CM_Add_Driver_PackageW),
    TT_X(CM_Add_Driver_Package_ExW),
    TT_X(CM_Apply_PowerScheme),
    TT_X(CM_Delete_Driver_PackageW),
    TT_X(CM_Delete_Driver_Package_ExW),
    TT_X(CM_Delete_PowerScheme),
    TT_X(CM_Duplicate_PowerScheme),
    TT_X(CM_Import_PowerScheme),
    TT_X(CM_Install_DevNodeW),
    TT_X(CM_Install_DevNode_ExW),
    TT_X(CM_MapCrToSpErr),
    TT_X(CM_Request_Eject_PC_Ex),
    TT_X(CM_RestoreAll_DefaultPowerSchemes),
    TT_X(CM_Restore_DefaultPowerScheme),
    TT_X(CM_Set_ActiveScheme),
    TT_X(CM_Set_Class_PropertyW),
    TT_X(CM_Set_Class_Property_ExW),
    TT_X(CM_Set_DevNode_PropertyW),
    TT_X(CM_Set_DevNode_Property_ExW),
    TT_X(CM_Set_Device_Interface_PropertyW),
    TT_X(CM_Set_Device_Interface_Property_ExW),
    TT_X(CM_Write_UserPowerKey),
    TT_X(DevCloseObjectQuery),
    TT_X(DevCreateObjectQuery),
    TT_X(DevCreateObjectQueryEx),
    TT_X(DevCreateObjectQueryFromId),
    TT_X(DevCreateObjectQueryFromIdEx),
    TT_X(DevCreateObjectQueryFromIds),
    TT_X(DevCreateObjectQueryFromIdsEx),
    TT_X(DevFindProperty),
    TT_X(DevFreeObjectProperties),
    TT_X(DevFreeObjects),
    TT_X(DevGetObjectProperties),
    TT_X(DevGetObjectPropertiesEx),
    TT_X(DevGetObjects),
    TT_X(DevGetObjectsEx),
    TT_X(DevSetObjectProperties),
    TT_X(SwDeviceClose),
    TT_X(SwDeviceCreate),
    TT_X(SwDeviceGetLifetime),
    TT_X(SwDeviceInterfacePropertySet),
    TT_X(SwDeviceInterfaceRegister),
    TT_X(SwDeviceInterfaceSetState),
    TT_X(SwDevicePropertySet),
    TT_X(SwDeviceSetLifetime),
    TT_X(SwMemFree))
