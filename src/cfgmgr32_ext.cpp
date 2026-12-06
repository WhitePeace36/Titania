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
#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

typedef DWORD CONFIGRET;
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
constexpr ULONG MAX_RESDES_LEN                  = 16u << 20;
constexpr ULONG MAX_CM_STR_LEN                  = 4096;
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

template <class F>
F lookup_fn(const char *dll, const char *name)
{
    return (F)tt_builtin_lookup(dll, name);
}

bool probe_read_astr(const char *s, size_t max_len, std::string &out)
{
    if (!s) return false;
    size_t n = 0;
    if (!tt_safe_strnlen(s, 1, max_len, &n)) return false;
    if (n >= max_len) return false;
    out.assign(s, n);
    return true;
}

bool probe_read_wstr(const WCHAR *s, size_t max_len, std::u16string &out)
{
    if (!s) return false;
    size_t n = 0;
    if (!tt_safe_wcsnlen(s, max_len, &n)) return false;
    if (n >= max_len) return false;
    out.assign((const char16_t *)s, n);
    return true;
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
    for (char &c : r) if ((unsigned char)c < 128) c = (char)toupper((unsigned char)c);
    return r;
}

std::u16string upper_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) if (c < 128) c = (char16_t)toupper((int)c);
    return r;
}

std::string guid_to_str(const GUID_ &g)
{
    char b[48];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
             g.d1, g.d2, g.d3, g.d4[0], g.d4[1], g.d4[2], g.d4[3],
             g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
    return b;
}

/* Validate DEVINST against devenum.cpp via CM_Get_Device_ID_Size */
bool validate_devinst(DEVINST dn)
{
    if (!dn) return false;
    typedef CONFIGRET (WINAPI *fn_t)(ULONG *, DEVINST, ULONG);
    auto fn = lookup_fn<fn_t>("cfgmgr32", "CM_Get_Device_ID_Size");
    if (!fn) return false;
    ULONG sz = 0;
    return fn(&sz, dn, 0) == CR_SUCCESS;
}

bool get_devinst_id_w(DEVINST dn, std::u16string &id_out)
{
    typedef CONFIGRET (WINAPI *sz_t)(ULONG *, DEVINST, ULONG);
    typedef CONFIGRET (WINAPI *get_t)(DEVINST, WCHAR *, ULONG, ULONG);
    auto fn_sz = lookup_fn<sz_t>("cfgmgr32", "CM_Get_Device_ID_Size");
    auto fn_get = lookup_fn<get_t>("cfgmgr32", "CM_Get_Device_IDW");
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

std::mutex g_range_lock;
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
    std::lock_guard<std::mutex> l(g_range_lock);
    uint32_t id = 0;
    for (uint32_t tries = 0; tries < 0xFFFFu; tries++) {
        uint32_t cand = g_next_range_id++;
        if (g_next_range_id == 0 || g_next_range_id > 0xFFFFu) g_next_range_id = 1;
        if (cand >= 1 && cand <= 0xFFFFu && !g_ranges.count(cand)) { id = cand; break; }
    }
    if (!id) return CR_OUT_OF_MEMORY;
    RangeListObj *obj = new (std::nothrow) RangeListObj;
    if (!obj) return CR_OUT_OF_MEMORY;
    g_ranges[id] = obj;
    *prlh = (RANGE_LIST)id;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Free_Range_List(RANGE_LIST rlh, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    RangeListObj *obj = nullptr;
    {
        std::lock_guard<std::mutex> l(g_range_lock);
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
    std::lock_guard<std::mutex> l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;
    if ((ulFlags & CM_ADD_RANGE_DONOTADDIFCONFLICT) && intervals_overlap(obj->ranges, ullStartValue, ullEndValue))
        return CR_FAILURE;
    obj->ranges.push_back({ ullStartValue, ullEndValue });
    canonicalize_intervals(obj->ranges);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Delete_Range(DWORDLONG ullStartValue, DWORDLONG ullEndValue, RANGE_LIST rlh, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    if (ullStartValue > ullEndValue) return CR_INVALID_RANGE;
    std::lock_guard<std::mutex> l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;
    std::vector<Interval> out;
    out.reserve(obj->ranges.size() + 1);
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
    std::lock_guard<std::mutex> l(g_range_lock);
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
    std::lock_guard<std::mutex> l(g_range_lock);
    RangeListObj *obj = range_of_locked(rlh);
    if (!obj) return CR_INVALID_RANGE_LIST;
    if (obj->ranges.empty()) {
        *preElement = 0;
        return CR_FAILURE;
    }
    *pullStart = obj->ranges[0].start;
    *pullEnd = obj->ranges[0].end;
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
    std::lock_guard<std::mutex> l(g_range_lock);
    RangeListObj *obj = range_of_locked((RANGE_LIST)id);
    if (!obj) {
        *preElement = 0;
        return CR_INVALID_RANGE_LIST;
    }
    if (idx >= obj->ranges.size()) {
        *preElement = 0;
        return CR_FAILURE;
    }
    *pullStart = obj->ranges[idx].start;
    *pullEnd = obj->ranges[idx].end;
    *preElement = encode_range_elem(id, idx + 1);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Test_Range_Available(DWORDLONG ullStartValue, DWORDLONG ullEndValue,
                                                   RANGE_LIST rlh, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    if (ullStartValue > ullEndValue) return CR_INVALID_RANGE;
    std::lock_guard<std::mutex> l(g_range_lock);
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
    std::lock_guard<std::mutex> l(g_range_lock);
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
            *pullStart = cand;
            return CR_SUCCESS;
        }
        if (iv.end == UINT64_MAX) return CR_FAILURE;
        if (!align_up_range(iv.end + 1, ullAlignment, cand)) return CR_FAILURE;
    }
    DWORDLONG cand_end = 0;
    if (__builtin_add_overflow(cand, span, &cand_end) || cand_end > ullEnd)
        return CR_FAILURE;
    *pullStart = cand;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Intersect_Range_List(RANGE_LIST rlhOld1, RANGE_LIST rlhOld2,
                                                   RANGE_LIST rlhNew, ULONG ulFlags)
{
    if (ulFlags) return CR_INVALID_FLAG;
    std::lock_guard<std::mutex> l(g_range_lock);
    RangeListObj *a = range_of_locked(rlhOld1);
    RangeListObj *b = range_of_locked(rlhOld2);
    RangeListObj *dst = range_of_locked(rlhNew);
    if (!a || !b || !dst) return CR_INVALID_RANGE_LIST;
    std::vector<Interval> out;
    size_t i = 0, j = 0;
    while (i < a->ranges.size() && j < b->ranges.size()) {
        DWORDLONG lo = std::max(a->ranges[i].start, b->ranges[j].start);
        DWORDLONG hi = std::min(a->ranges[i].end, b->ranges[j].end);
        if (lo <= hi) out.push_back({ lo, hi });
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
    std::lock_guard<std::mutex> l(g_range_lock);
    RangeListObj *src = range_of_locked(rlhOld);
    RangeListObj *dst = range_of_locked(rlhNew);
    if (!src || !dst) return CR_INVALID_RANGE_LIST;
    std::vector<Interval> out;
    DWORDLONG cur = 0;
    bool exhausted = false;
    for (const Interval &iv : src->ranges) {
        if (iv.start > ullMaxValue) break;
        if (cur < iv.start) out.push_back({ cur, iv.start - 1 });
        if (iv.end >= ullMaxValue) { exhausted = true; break; }
        cur = iv.end + 1;
    }
    if (!exhausted && cur <= ullMaxValue) out.push_back({ cur, ullMaxValue });
    dst->ranges.swap(out);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Merge_Range_List(RANGE_LIST rlhOld1, RANGE_LIST rlhOld2,
                                               RANGE_LIST rlhNew, ULONG ulFlags)
{
    if (ulFlags & ~CM_ADD_RANGE_BITS) return CR_INVALID_FLAG;
    std::lock_guard<std::mutex> l(g_range_lock);
    RangeListObj *a = range_of_locked(rlhOld1);
    RangeListObj *b = range_of_locked(rlhOld2);
    RangeListObj *dst = range_of_locked(rlhNew);
    if (!a || !b || !dst) return CR_INVALID_RANGE_LIST;
    if ((ulFlags & CM_ADD_RANGE_DONOTADDIFCONFLICT) && lists_overlap(a->ranges, b->ranges))
        return CR_FAILURE;
    std::vector<Interval> out;
    out.reserve(a->ranges.size() + b->ranges.size());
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

std::mutex g_lc_lock;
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

LOG_CONF alloc_lc_handle_locked(LogConfObj *obj)
{
    LOG_CONF h = LC_HANDLE_BASE | (g_next_lc_handle++ & 0x0FFFFFFFu);
    while (h == LC_HANDLE_BASE || g_lc_handles.count(h))
        h = LC_HANDLE_BASE | (g_next_lc_handle++ & 0x0FFFFFFFu);
    g_lc_handles[h] = obj;
    obj->handles++;
    return h;
}

RES_DES alloc_rd_handle_locked(ResDesObj *obj)
{
    RES_DES h = RD_HANDLE_BASE | (g_next_rd_handle++ & 0x0FFFFFFFu);
    while (h == RD_HANDLE_BASE || g_rd_handles.count(h))
        h = RD_HANDLE_BASE | (g_next_rd_handle++ & 0x0FFFFFFFu);
    g_rd_handles[h] = obj;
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

    std::lock_guard<std::mutex> l(g_lc_lock);
    auto &vec = g_dev_logconfs[{ dnDevInst, type }];
    auto pos = vec.end();
    if (ulFlags & PRIORITY_EQUAL_FIRST) {
        pos = std::lower_bound(vec.begin(), vec.end(), Priority,
                               [](const LogConfObj *c, PRIORITY p) { return c->priority < p; });
    } else {
        pos = std::upper_bound(vec.begin(), vec.end(), Priority,
                               [](PRIORITY p, const LogConfObj *c) { return p < c->priority; });
    }
    vec.insert(pos, obj);
    *plcLogConf = alloc_lc_handle_locked(obj);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto dit = g_dev_logconfs.find({ dnDevInst, ulFlags });
    if (dit == g_dev_logconfs.end() || dit->second.empty()) return CR_NO_MORE_LOG_CONF;
    if (plcLogConf) *plcLogConf = alloc_lc_handle_locked(dit->second[0]);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_First_Log_Conf(LOG_CONF *plcLogConf, DEVINST dnDevInst, ULONG ulFlags)
{
    return tt_CM_Get_First_Log_Conf_Ex(plcLogConf, dnDevInst, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Get_Next_Log_Conf_Ex(LOG_CONF *plcLogConf, LOG_CONF lcLogConf,
                                                   ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (plcLogConf && !tt_mem_writable(plcLogConf, sizeof(*plcLogConf))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConf);
    if (it == g_lc_handles.end() || it->second->removed) return CR_INVALID_LOG_CONF;
    LogConfObj *cur = it->second;
    auto dit = g_dev_logconfs.find({ cur->devinst, cur->type });
    if (dit == g_dev_logconfs.end()) return CR_NO_MORE_LOG_CONF;
    const auto &vec = dit->second;
    for (size_t i = 0; i < vec.size(); i++) {
        if (vec[i] == cur) {
            if (i + 1 >= vec.size()) return CR_NO_MORE_LOG_CONF;
            if (plcLogConf) *plcLogConf = alloc_lc_handle_locked(vec[i + 1]);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConf);
    if (it == g_lc_handles.end() || it->second->removed) return CR_INVALID_LOG_CONF;
    *pPriority = it->second->priority;
    return CR_SUCCESS;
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
    if (ResourceLen == 0 || ResourceLen > MAX_RESDES_LEN) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;

    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_lc_handles.find(lcLogConf);
    if (it == g_lc_handles.end() || it->second->removed) return CR_INVALID_LOG_CONF;
    LogConfObj *lc = it->second;

    ResDesObj *rd = new (std::nothrow) ResDesObj;
    if (!rd) return CR_OUT_OF_MEMORY;
    rd->parent = lc;
    rd->res_id = ResourceID;
    rd->data.resize(ResourceLen);
    memcpy(rd->data.data(), ResourceData, ResourceLen);
    lc->res_list.push_back(rd);
    if (prdResDes) *prdResDes = alloc_rd_handle_locked(rd);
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
    if (ResourceLen == 0 || ResourceLen > MAX_RESDES_LEN) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;

    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_rd_handles.find(rdResDes);
    if (it == g_rd_handles.end() || it->second->removed) return CR_INVALID_RES_DES;
    ResDesObj *rd = it->second;
    rd->res_id = ResourceID;
    rd->data.resize(ResourceLen);
    memcpy(rd->data.data(), ResourceData, ResourceLen);
    *prdResDes = alloc_rd_handle_locked(rd);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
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
    list.erase(list.begin() + (ptrdiff_t)idx);
    rd->removed = true;
    rd->parent = nullptr;
    if (idx > 0) *prdResDes = alloc_rd_handle_locked(list[idx - 1]);
    else *prdResDes = (RES_DES)alloc_lc_handle_locked(lc);
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Free_Res_Des(RES_DES *prdResDes, RES_DES rdResDes, ULONG ulFlags)
{
    return tt_CM_Free_Res_Des_Ex(prdResDes, rdResDes, ulFlags, NULL);
}

static WINAPI CONFIGRET tt_CM_Free_Res_Des_Handle(RES_DES rdResDes)
{
    std::lock_guard<std::mutex> l(g_lc_lock);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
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
            if (pResourceID) *pResourceID = cand->res_id;
            if (prdResDes) *prdResDes = alloc_rd_handle_locked(cand);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_rd_handles.find(rdResDes);
    if (it == g_rd_handles.end() || it->second->removed) return CR_INVALID_RES_DES;
    *pulSize = (ULONG)it->second->data.size();
    return CR_SUCCESS;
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
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_rd_handles.find(rdResDes);
    if (it == g_rd_handles.end() || it->second->removed) return CR_INVALID_RES_DES;
    const auto &d = it->second->data;
    if (BufferLen < d.size()) return CR_BUFFER_SMALL;
    if (!d.empty()) {
        if (!tt_mem_writable(Buffer, d.size())) return CR_INVALID_POINTER;
        memcpy(Buffer, d.data(), d.size());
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

std::vector<DEVINST> find_conflicting_devnodes(DEVINST self_dn, RESOURCEID id, const BYTE *data, ULONG len)
{
    std::vector<DEVINST> hits;
    std::lock_guard<std::mutex> l(g_lc_lock);
    for (const auto &kv : g_dev_logconfs) {
        DEVINST other_dn = kv.first.first;
        ULONG lc_type = kv.first.second;
        if (other_dn == self_dn) continue;
        if (lc_type != ALLOC_LOG_CONF && lc_type != FORCED_LOG_CONF && lc_type != BOOT_LOG_CONF) continue;
        bool matched = false;
        for (const LogConfObj *lc : kv.second) {
            for (const ResDesObj *rd : lc->res_list) {
                if (rd->res_id == id && res_des_conflicts(id, data, len, rd->data.data(), rd->data.size())) {
                    matched = true;
                    break;
                }
            }
            if (matched) break;
        }
        if (matched && std::find(hits.begin(), hits.end(), other_dn) == hits.end())
            hits.push_back(other_dn);
    }
    return hits;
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
    if (ResourceLen == 0 || ResourceLen > MAX_RESDES_LEN) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;

    auto hits = find_conflicting_devnodes(dnDevInst, ResourceID, (const BYTE *)ResourceData, ResourceLen);
    *pbConflictDetected = hits.empty() ? FALSE : TRUE;
    return CR_SUCCESS;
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
    if (ResourceLen == 0 || ResourceLen > MAX_RESDES_LEN) return CR_INVALID_DATA;
    if (!ResourceData || !tt_mem_readable(ResourceData, ResourceLen)) return CR_INVALID_POINTER;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;

    auto hits = find_conflicting_devnodes(dnDevInst, ResourceID, (const BYTE *)ResourceData, ResourceLen);
    ConflictListObj *cl = new (std::nothrow) ConflictListObj;
    if (!cl) return CR_OUT_OF_MEMORY;
    for (DEVINST dn : hits) {
        ConflictEntry e;
        e.devinst = dn;
        e.flags = CM_CDFLAGS_DRIVER;
        if (!get_devinst_id_w(dn, e.desc)) e.desc = u"Conflicting Device";
        cl->items.push_back(std::move(e));
    }
    std::lock_guard<std::mutex> l(g_lc_lock);
    CONFLICT_LIST h = CL_HANDLE_BASE | (g_next_cl_handle++ & 0x0FFFFFFFu);
    while (h == CL_HANDLE_BASE || g_conflict_handles.count(h))
        h = CL_HANDLE_BASE | (g_next_cl_handle++ & 0x0FFFFFFFu);
    g_conflict_handles[h] = cl;
    *pclConflictList = h;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Free_Resource_Conflict_Handle(CONFLICT_LIST clConflictList)
{
    ConflictListObj *cl = nullptr;
    {
        std::lock_guard<std::mutex> l(g_lc_lock);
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
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_conflict_handles.find(clConflictList);
    if (it == g_conflict_handles.end()) return CR_INVALID_CONFLICT_LIST;
    *pulCount = (ULONG)it->second->items.size();
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_Resource_Conflict_DetailsW(CONFLICT_LIST clConflictList, ULONG ulIndex,
                                                             CONFLICT_DETAILS_W_ *pDetails)
{
    if (!pDetails || !tt_mem_writable(pDetails, sizeof(*pDetails))) return CR_INVALID_POINTER;
    if (pDetails->CD_ulSize != sizeof(*pDetails)) return CR_INVALID_STRUCTURE_SIZE;
    if (pDetails->CD_ulMask & ~CM_CDMASK_VALID) return CR_INVALID_FLAG;
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_conflict_handles.find(clConflictList);
    if (it == g_conflict_handles.end()) return CR_INVALID_CONFLICT_LIST;
    if (ulIndex >= it->second->items.size()) return CR_INVALID_INDEX;
    const ConflictEntry &e = it->second->items[ulIndex];
    if (pDetails->CD_ulMask & CM_CDMASK_DEVINST) pDetails->CD_dnDevInst = e.devinst;
    if (pDetails->CD_ulMask & CM_CDMASK_RESDES) pDetails->CD_rdResDes = 0;
    if (pDetails->CD_ulMask & CM_CDMASK_FLAGS) pDetails->CD_ulFlags = e.flags;
    if (pDetails->CD_ulMask & CM_CDMASK_DESCRIPTION) {
        size_t n = std::min(e.desc.size(), (size_t)(MAX_PATH_ - 1));
        if (n) memcpy(pDetails->CD_szDescription, e.desc.data(), n * sizeof(WCHAR));
        pDetails->CD_szDescription[n] = 0;
    }
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_Resource_Conflict_DetailsA(CONFLICT_LIST clConflictList, ULONG ulIndex,
                                                             CONFLICT_DETAILS_A_ *pDetails)
{
    if (!pDetails || !tt_mem_writable(pDetails, sizeof(*pDetails))) return CR_INVALID_POINTER;
    if (pDetails->CD_ulSize != sizeof(*pDetails)) return CR_INVALID_STRUCTURE_SIZE;
    if (pDetails->CD_ulMask & ~CM_CDMASK_VALID) return CR_INVALID_FLAG;
    std::lock_guard<std::mutex> l(g_lc_lock);
    auto it = g_conflict_handles.find(clConflictList);
    if (it == g_conflict_handles.end()) return CR_INVALID_CONFLICT_LIST;
    if (ulIndex >= it->second->items.size()) return CR_INVALID_INDEX;
    const ConflictEntry &e = it->second->items[ulIndex];
    if (pDetails->CD_ulMask & CM_CDMASK_DEVINST) pDetails->CD_dnDevInst = e.devinst;
    if (pDetails->CD_ulMask & CM_CDMASK_RESDES) pDetails->CD_rdResDes = 0;
    if (pDetails->CD_ulMask & CM_CDMASK_FLAGS) pDetails->CD_ulFlags = e.flags;
    if (pDetails->CD_ulMask & CM_CDMASK_DESCRIPTION) {
        std::string a = u16_to_acp(e.desc);
        size_t n = std::min(a.size(), (size_t)(MAX_PATH_ - 1));
        if (n) memcpy(pDetails->CD_szDescription, a.data(), n);
        pDetails->CD_szDescription[n] = 0;
    }
    return CR_SUCCESS;
}

/* ================================================================== 3. Profiles, State & DevNode APIs */

static WINAPI CONFIGRET tt_CM_Get_Global_State_Ex(ULONG *pulState, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pulState || !tt_mem_writable(pulState, sizeof(*pulState))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    *pulState = CM_GLOBAL_STATE_CAN_DO_UI | CM_GLOBAL_STATE_SERVICES_AVAILABLE;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_Global_State(ULONG *pulState, ULONG ulFlags)
{
    return tt_CM_Get_Global_State_Ex(pulState, ulFlags, NULL);
}

void ensure_hwprofile_reg_key()
{
    static std::once_flag once;
    std::call_once(once, []() {
        typedef LONG (WINAPI *create_t)(HKEY_, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY_ *, DWORD *);
        typedef LONG (WINAPI *setv_t)(HKEY_, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
        typedef LONG (WINAPI *close_t)(HKEY_);
        auto rcreate = lookup_fn<create_t>("advapi32", "RegCreateKeyExW");
        auto rset = lookup_fn<setv_t>("advapi32", "RegSetValueExW");
        auto rclose = lookup_fn<close_t>("advapi32", "RegCloseKey");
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
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->HWPI_ulHWProfile = 1;
    static const char16_t kName[] = u"Profile 0001";
    memcpy(pInfo->HWPI_szFriendlyName, kName, sizeof(kName));
    pInfo->HWPI_dwFlags = CM_HWPI_NOT_DOCKABLE;
    return CR_SUCCESS;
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
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->HWPI_ulHWProfile = 1;
    static const char kName[] = "Profile 0001";
    memcpy(pInfo->HWPI_szFriendlyName, kName, sizeof(kName));
    pInfo->HWPI_dwFlags = CM_HWPI_NOT_DOCKABLE;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_Hardware_Profile_InfoA(ULONG ulIndex, HWPROFILEINFO_A_ *pInfo, ULONG ulFlags)
{
    return tt_CM_Get_Hardware_Profile_Info_ExA(ulIndex, pInfo, ulFlags, NULL);
}

/* Per-(profile, instance_id) CSCONFIGFLAG storage */
std::mutex g_state_lock;
std::map<std::pair<ULONG, std::u16string>, ULONG> g_hwprof_flags;
std::unordered_map<DEVINST, ULONG> g_dev_problems;
std::unordered_map<DEVINST, bool> g_dev_disabled;

CONFIGRET get_hw_prof_flags_impl(const std::u16string &inst_id, ULONG profile, ULONG *pulValue, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (!pulValue || !tt_mem_writable(pulValue, sizeof(*pulValue))) return CR_INVALID_POINTER;
    if (ulFlags) return CR_INVALID_FLAG;
    if (inst_id.empty()) return CR_INVALID_DEVICE_ID;
    if (profile > MAX_CONFIG_VALUE) return CR_INVALID_DATA;
    ULONG eff_prof = profile ? profile : 1;
    std::lock_guard<std::mutex> l(g_state_lock);
    auto it = g_hwprof_flags.find({ eff_prof, upper_u16(inst_id) });
    *pulValue = (it != g_hwprof_flags.end()) ? it->second : 0;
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
    std::lock_guard<std::mutex> l(g_state_lock);
    g_hwprof_flags[{ eff_prof, upper_u16(inst_id) }] = ulValue;
    return CR_SUCCESS;
}

static WINAPI CONFIGRET tt_CM_Get_HW_Prof_Flags_ExW(WCHAR *szDevInstName, ULONG ulHardwareProfile,
                                                    ULONG *pulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::u16string id;
    if (!probe_read_wstr(szDevInstName, MAX_CM_STR_LEN, id)) return CR_INVALID_POINTER;
    return get_hw_prof_flags_impl(id, ulHardwareProfile, pulValue, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Get_HW_Prof_FlagsW(WCHAR *szDevInstName, ULONG ulHardwareProfile, ULONG *pulValue, ULONG ulFlags)
{ return tt_CM_Get_HW_Prof_Flags_ExW(szDevInstName, ulHardwareProfile, pulValue, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Get_HW_Prof_Flags_ExA(char *szDevInstName, ULONG ulHardwareProfile,
                                                    ULONG *pulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::string a;
    if (!probe_read_astr(szDevInstName, MAX_CM_STR_LEN, a)) return CR_INVALID_POINTER;
    return get_hw_prof_flags_impl(acp_to_u16(a), ulHardwareProfile, pulValue, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Get_HW_Prof_FlagsA(char *szDevInstName, ULONG ulHardwareProfile, ULONG *pulValue, ULONG ulFlags)
{ return tt_CM_Get_HW_Prof_Flags_ExA(szDevInstName, ulHardwareProfile, pulValue, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Set_HW_Prof_Flags_ExW(WCHAR *szDevInstName, ULONG ulConfig,
                                                    ULONG ulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::u16string id;
    if (!probe_read_wstr(szDevInstName, MAX_CM_STR_LEN, id)) return CR_INVALID_POINTER;
    return set_hw_prof_flags_impl(id, ulConfig, ulValue, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Set_HW_Prof_FlagsW(WCHAR *szDevInstName, ULONG ulConfig, ULONG ulValue, ULONG ulFlags)
{ return tt_CM_Set_HW_Prof_Flags_ExW(szDevInstName, ulConfig, ulValue, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Set_HW_Prof_Flags_ExA(char *szDevInstName, ULONG ulConfig,
                                                    ULONG ulValue, ULONG ulFlags, HMACHINE hMachine)
{
    std::string a;
    if (!probe_read_astr(szDevInstName, MAX_CM_STR_LEN, a)) return CR_INVALID_POINTER;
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
    auto getp = lookup_fn<getp_t>("cfgmgr32", "CM_Get_DevNode_Registry_PropertyW");
    auto setp = lookup_fn<setp_t>("cfgmgr32", "CM_Set_DevNode_Registry_PropertyW");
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
    if (!probe_read_wstr(pszID, MAX_CM_STR_LEN, id)) return CR_INVALID_POINTER;
    return add_id_impl(dn, id, ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Add_IDW(DEVINST dn, WCHAR *pszID, ULONG ulFlags)
{ return tt_CM_Add_ID_ExW(dn, pszID, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Add_ID_ExA(DEVINST dn, char *pszID, ULONG ulFlags, HMACHINE hMachine)
{
    std::string a;
    if (!probe_read_astr(pszID, MAX_CM_STR_LEN, a)) return CR_INVALID_POINTER;
    return add_id_impl(dn, acp_to_u16(a), ulFlags, hMachine);
}
static WINAPI CONFIGRET tt_CM_Add_IDA(DEVINST dn, char *pszID, ULONG ulFlags)
{ return tt_CM_Add_ID_ExA(dn, pszID, ulFlags, NULL); }

static WINAPI CONFIGRET tt_CM_Enable_DevNode_Ex(DEVINST dnDevInst, ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    if (ulFlags) return CR_INVALID_FLAG;
    if (!validate_devinst(dnDevInst)) return CR_INVALID_DEVNODE;
    std::lock_guard<std::mutex> l(g_state_lock);
    g_dev_disabled[dnDevInst] = false;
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
    std::lock_guard<std::mutex> l(g_state_lock);
    g_dev_disabled[dnDevInst] = true;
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
        auto getp = lookup_fn<getp_t>("cfgmgr32", "CM_Get_DevNode_Registry_PropertyW");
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
    auto deltree = lookup_fn<deltree_t>("advapi32", "RegDeleteTreeW");
    auto delkey = lookup_fn<delkey_t>("advapi32", "RegDeleteKeyW");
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
    if (!ClassGuid || !tt_mem_readable(ClassGuid, sizeof(*ClassGuid))) return CR_INVALID_POINTER;
    if (ulFlags & ~CM_DELETE_CLASS_BITS) return CR_INVALID_FLAG;
    GUID_ g{};
    memcpy(&g, ClassGuid, sizeof(g));
    std::string p8 = (ulFlags & CM_DELETE_CLASS_INTERFACE)
        ? "SYSTEM\\CurrentControlSet\\Control\\DeviceClasses\\" + guid_to_str(g)
        : "SYSTEM\\CurrentControlSet\\Control\\Class\\" + guid_to_str(g);
    std::u16string pw = utf8_to_u16(p8);

    typedef LONG (WINAPI *deltree_t)(HKEY_, const WCHAR *);
    typedef LONG (WINAPI *delkey_t)(HKEY_, const WCHAR *);
    auto deltree = lookup_fn<deltree_t>("advapi32", "RegDeleteTreeW");
    auto delkey = lookup_fn<delkey_t>("advapi32", "RegDeleteKeyW");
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
    if (!probe_read_wstr(pszDeviceInterface, MAX_CM_STR_LEN, iface)) return CR_INVALID_POINTER;
    if (iface.empty()) return CR_NO_SUCH_DEVICE_INTERFACE;

    /* Validate interface & check if its registry key exists via CM_Open_Device_Interface_Key_ExW */
    typedef CONFIGRET (WINAPI *open_t)(const WCHAR *, DWORD, DWORD, HKEY_ *, ULONG, HMACHINE);
    typedef LONG (WINAPI *close_t)(HKEY_);
    auto open_fn = lookup_fn<open_t>("cfgmgr32", "CM_Open_Device_Interface_Key_ExW");
    auto close_fn = lookup_fn<close_t>("advapi32", "RegCloseKey");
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
    auto deltree = lookup_fn<deltree_t>("advapi32", "RegDeleteTreeW");
    auto delkey = lookup_fn<delkey_t>("advapi32", "RegDeleteKeyW");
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
    if (!probe_read_astr(pszDeviceInterface, MAX_CM_STR_LEN, a)) return CR_INVALID_POINTER;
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
    if (!probe_read_wstr(pszDeviceInterface, MAX_CM_STR_LEN, iface)) return CR_INVALID_POINTER;
    if (!AliasInterfaceGuid || !tt_mem_readable(AliasInterfaceGuid, sizeof(*AliasInterfaceGuid))) return CR_INVALID_POINTER;
    if (!pulLength || !tt_mem_writable(pulLength, sizeof(*pulLength))) return CR_INVALID_POINTER;
    if (*pulLength > 0) {
        size_t bytes = 0;
        if (!pszAliasDeviceInterface || !tt::checked_mul((size_t)*pulLength, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(pszAliasDeviceInterface, bytes))
            return CR_INVALID_POINTER;
    }
    typedef CONFIGRET (WINAPI *fn_t)(const WCHAR *, GUID_ *, WCHAR *, ULONG *, ULONG);
    auto fn = lookup_fn<fn_t>("cfgmgr32", "CM_Get_Device_Interface_AliasW");
    return fn ? fn(pszDeviceInterface, AliasInterfaceGuid, pszAliasDeviceInterface, pulLength, ulFlags) : CR_FAILURE;
}

static WINAPI CONFIGRET tt_CM_Get_Device_Interface_Alias_ExA(const char *pszDeviceInterface, GUID_ *AliasInterfaceGuid,
                                                             char *pszAliasDeviceInterface, ULONG *pulLength,
                                                             ULONG ulFlags, HMACHINE hMachine)
{
    CM_LOCAL_ONLY(hMachine);
    std::string iface;
    if (!probe_read_astr(pszDeviceInterface, MAX_CM_STR_LEN, iface)) return CR_INVALID_POINTER;
    if (!AliasInterfaceGuid || !tt_mem_readable(AliasInterfaceGuid, sizeof(*AliasInterfaceGuid))) return CR_INVALID_POINTER;
    if (!pulLength || !tt_mem_writable(pulLength, sizeof(*pulLength))) return CR_INVALID_POINTER;
    if (*pulLength > 0 && (!pszAliasDeviceInterface || !tt_mem_writable(pszAliasDeviceInterface, *pulLength)))
        return CR_INVALID_POINTER;
    typedef CONFIGRET (WINAPI *fn_t)(const char *, GUID_ *, char *, ULONG *, ULONG);
    auto fn = lookup_fn<fn_t>("cfgmgr32", "CM_Get_Device_Interface_AliasA");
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
    std::lock_guard<std::mutex> l(g_state_lock);
    auto it = g_dev_problems.find(dnDevInst);
    if (it != g_dev_problems.end() && it->second != 0 && ulProblem != 0 && !(ulFlags & CM_SET_DEVNODE_PROBLEM_OVERRIDE))
        return CR_FAILURE;
    if (ulProblem == 0) g_dev_problems.erase(dnDevInst);
    else g_dev_problems[dnDevInst] = ulProblem;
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

} // namespace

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
    TT_X(CM_Register_Device_Driver), TT_X(CM_Register_Device_Driver_Ex)

TT_EXPORTS("cfgmgr32", cfgmgr32_ext, CM_EXT_EXPORTS)
TT_EXPORTS("setupapi", setupapi_cm_ext, CM_EXT_EXPORTS)
