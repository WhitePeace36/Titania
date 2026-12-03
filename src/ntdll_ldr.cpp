/*
 * ntdll's loader calls that sit on the kernel32 loader (tests/rtl.c test_ldr):
 *
 *   modules     LdrAddRefDll (PIN), LdrFindEntryForAddress, LdrEnumerateLoadedModules,
 *               LdrQueryProcessModuleInformation
 *   search      LdrAddDllDirectory/LdrRemoveDllDirectory, LdrSetDefaultDllDirectories,
 *               LdrSetDllDirectory/LdrGetDllDirectory
 *   images      LdrProcessRelocationBlock
 *   options     LdrQueryImageFileExecutionOptions (HKLM\...\Image File Execution Options\<exe>)
 * loader.cpp has the resource calls (LdrFindResource_U, LdrFindResourceDirectory_U,
 * LdrAccessResource), LdrLockLoaderLock/LdrUnlockLoaderLock and the DLL notifications.
 */
#include "titania.h"
#include <stdio.h>
#include <string>
#include <vector>

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_NO_MORE_ENTRIES = (NTSTATUS)0x8000001A, ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005,
    ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005,
    ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023,
    ST_DLL_NOT_FOUND = (NTSTATUS)0xC0000135;

template <class F> F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define API(var, dll, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t var = (name##_t)tt_cached_builtin(&var##_slot_, dll, #name)
struct KeepLastError { DWORD e; KeepLastError() : e(tt_get_last_error()) {} ~KeepLastError() { tt_set_last_error(e); } };

/* a NUL-terminated copy of a counted string */
std::u16string ustr(const UNICODE_STRING *u) { return u && u->Buffer ? std::u16string((const char16_t *)u->Buffer, u->Length / 2) : std::u16string(); }
/* "X:\..." or "\\server\..." */
bool absolute_path(const std::u16string &p)
{
    if (p.size() >= 3 && ((p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z') && p[1] == ':' && (p[2] == '\\' || p[2] == '/')) return true;
    return p.size() >= 2 && (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/');
}

} // namespace

/* ================================================================== modules */

/* flags: LDR_ADDREF_DLL_PIN (1); the handle must be a module's base */
static WINAPI NTSTATUS tt_LdrAddRefDll(ULONG flags, HMODULE h)
{
    if (flags & ~1u) return ST_INVALID_PARAMETER;
    {
        tt::ModListRead rd;
        tt_module *m = tt_find_module_by_addr(h);
        if (!m || m->base != (uint8_t *)h) return ST_DLL_NOT_FOUND;
    }
    API(gmh, "kernel32", GetModuleHandleExW, BOOL (WINAPI *GetModuleHandleExW_t)(DWORD, const void *, HMODULE *));
    KeepLastError keep;
    HMODULE out;
    return gmh(4 /* FROM_ADDRESS */ | (flags & 1 ? 1 /* PIN */ : 0), h, &out) ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
static WINAPI NTSTATUS tt_LdrFindEntryForAddress(const void *addr, LDR_DATA_TABLE_ENTRY **out)
{
    if (!out) return ST_ACCESS_VIOLATION;
    tt::ModListRead rd;
    tt_module *m = tt_find_module_by_addr(addr);
    if (!m || !m->ldr) return ST_NO_MORE_ENTRIES;
    *out = m->ldr;
    return ST_SUCCESS;
}
/* callback(entry, context, &stop) for each module in load order, the loader lock held (Windows) */
static WINAPI NTSTATUS tt_LdrEnumerateLoadedModules(void *reserved, void (WINAPI *cb)(LDR_DATA_TABLE_ENTRY *, void *, BOOLEAN *), void *ctx)
{
    if (reserved || !cb) return ST_INVALID_PARAMETER;
    tt::ScopedLock l(tt_loader_lock);
    PEB_LDR_DATA *ldr = *(PEB_LDR_DATA **)(tt_peb + PEB_Ldr);
    if (!ldr) return ST_SUCCESS;
    std::vector<LDR_DATA_TABLE_ENTRY *> all;
    for (LIST_ENTRY *e = ldr->InLoadOrderModuleList.Flink; e && e != &ldr->InLoadOrderModuleList; e = e->Flink) all.push_back((LDR_DATA_TABLE_ENTRY *)e);
    BOOLEAN stop = FALSE;
    for (LDR_DATA_TABLE_ENTRY *e : all) { tt::AppCall app; cb(e, ctx, &stop); if (stop) break; }
    return ST_SUCCESS;
}
/* RTL_PROCESS_MODULES { NumberOfModules; RTL_PROCESS_MODULE_INFORMATION Modules[] } */
struct RTL_PROCESS_MODULE_INFORMATION_ {
    HANDLE Section; void *MappedBaseAddress, *ImageBaseAddress; ULONG ImageSize, Flags;
    USHORT LoadOrderIndex, InitOrderIndex, LoadCount, NameOffset; char FullPathName[256];
};
TT_ASSERT64(sizeof(RTL_PROCESS_MODULE_INFORMATION_) == 296, "RTL_PROCESS_MODULE_INFORMATION");
static WINAPI NTSTATUS tt_LdrQueryProcessModuleInformation(void *info, ULONG size, ULONG *ret)
{
    const ULONG head = sizeof(void *), E = sizeof(RTL_PROCESS_MODULE_INFORMATION_);
    std::vector<RTL_PROCESS_MODULE_INFORMATION_> mods;
    {
        tt::ScopedLock l(tt_loader_lock);
        PEB_LDR_DATA *ldr = *(PEB_LDR_DATA **)(tt_peb + PEB_Ldr);
        USHORT i = 0;
        for (LIST_ENTRY *e = ldr ? ldr->InLoadOrderModuleList.Flink : NULL; e && e != &ldr->InLoadOrderModuleList; e = e->Flink, i++) {
            LDR_DATA_TABLE_ENTRY *d = (LDR_DATA_TABLE_ENTRY *)e;
            RTL_PROCESS_MODULE_INFORMATION_ m = {};
            m.MappedBaseAddress = m.ImageBaseAddress = d->DllBase; m.ImageSize = d->SizeOfImage;
            m.LoadOrderIndex = m.InitOrderIndex = i; m.LoadCount = d->LoadCount;
            tt::U8 p(d->FullDllName.Buffer);
            snprintf(m.FullPathName, sizeof m.FullPathName, "%s", p.c_str() ? p.c_str() : "");
            const char *bs = strrchr(m.FullPathName, '\\');
            m.NameOffset = (USHORT)(bs ? bs + 1 - m.FullPathName : 0);
            mods.push_back(m);
        }
    }
    ULONG need = head + E * (ULONG)mods.size();
    if (ret) *ret = need;
    if (size < need) return ST_INFO_LENGTH_MISMATCH;
    if (!info) return ST_ACCESS_VIOLATION;
    *(ULONG *)info = (ULONG)mods.size();
    if (!mods.empty()) memcpy((BYTE *)info + head, mods.data(), E * mods.size());
    return ST_SUCCESS;
}

/* ================================================================== DLL search */

static WINAPI NTSTATUS tt_LdrAddDllDirectory(const UNICODE_STRING *dir, void **cookie)
{
    if (!dir || !cookie) return ST_INVALID_PARAMETER;
    std::u16string d = ustr(dir);
    if (!absolute_path(d)) return ST_INVALID_PARAMETER;
    API(add, "kernel32", AddDllDirectory, void *(WINAPI *AddDllDirectory_t)(const WCHAR *));
    KeepLastError keep;
    void *c = add((const WCHAR *)d.c_str());
    if (!c) return ST_NO_MEMORY;
    *cookie = c;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_LdrRemoveDllDirectory(void *cookie)
{
    API(rm, "kernel32", RemoveDllDirectory, BOOL (WINAPI *RemoveDllDirectory_t)(void *));
    KeepLastError keep;
    return rm(cookie) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
static WINAPI NTSTATUS tt_LdrSetDefaultDllDirectories(ULONG flags)
{
    API(sd, "kernel32", SetDefaultDllDirectories, BOOL (WINAPI *SetDefaultDllDirectories_t)(DWORD));
    KeepLastError keep;
    return sd(flags) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
static WINAPI NTSTATUS tt_LdrSetDllDirectory(const UNICODE_STRING *dir)
{
    std::u16string d = ustr(dir);
    API(sd, "kernel32", SetDllDirectoryW, BOOL (WINAPI *SetDllDirectoryW_t)(const WCHAR *));
    KeepLastError keep;
    return sd(d.empty() ? NULL : (const WCHAR *)d.c_str()) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}
/* too small: Length is the size needed (with the NUL), STATUS_BUFFER_TOO_SMALL */
static WINAPI NTSTATUS tt_LdrGetDllDirectory(UNICODE_STRING *dir)
{
    if (!dir) return ST_ACCESS_VIOLATION;
    API(gd, "kernel32", GetDllDirectoryW, DWORD (WINAPI *GetDllDirectoryW_t)(DWORD, WCHAR *));
    KeepLastError keep;
    WCHAR buf[1024];
    DWORD n = gd(1024, buf);
    if (n >= 1024) n = 0;
    dir->Length = (USHORT)((n + 1) * 2);
    if (dir->MaximumLength < dir->Length) {
        if (dir->MaximumLength && dir->Buffer) dir->Buffer[0] = 0;
        return ST_BUFFER_TOO_SMALL;
    }
    memcpy(dir->Buffer, buf, n * 2);
    dir->Buffer[n] = 0;
    dir->Length = (USHORT)(n * 2);
    return ST_SUCCESS;
}

/* ================================================================== images */

/* applies one IMAGE_BASE_RELOCATION block's entries to page (also the loader's, loader.cpp); returns what follows them, NULL for a
 * relocation type it does not know (as Windows) */
WINAPI USHORT *tt_LdrProcessRelocationBlock(void *page, UINT count, USHORT *relocs, INT_PTR delta)
{
    BYTE *p = (BYTE *)page;
    while (count--) {
        USHORT off = *relocs & 0xFFF;
        switch (*relocs >> 12) {
        case 0: break;                                                                     /* ABSOLUTE */
        case 1: *(SHORT *)(p + off) += (SHORT)(((ULONG_PTR)delta >> 16) & 0xFFFF); break;  /* HIGH */
        case 2: *(SHORT *)(p + off) += (SHORT)(delta & 0xFFFF); break;                     /* LOW */
        case 3: *(LONG *)(p + off) += (LONG)delta; break;                                  /* HIGHLOW */
        case 4: {                                                                          /* HIGHADJ: the next entry is the low half */
            if (!count) return NULL;
            ULONG v = ((ULONG)*(USHORT *)(p + off) << 16) + (ULONG)(LONG)(SHORT)relocs[1] + (ULONG)delta + 0x8000;
            *(USHORT *)(p + off) = (USHORT)(v >> 16);
            relocs++; count--;
            break;
        }
        case 10: *(LONGLONG *)(p + off) += delta; break;                                   /* DIR64 */
        default: return NULL;
        }
        relocs++;
    }
    return relocs;
}

/* ================================================================== options */

/* key: the image path (its base name names the key); type REG_DWORD reads a number (a string value
 * as hex, as Windows), else the raw data */
static WINAPI NTSTATUS tt_LdrQueryImageFileExecutionOptions(const UNICODE_STRING *key, const WCHAR *value, ULONG type, void *data, ULONG in_size, ULONG *out_size)
{
    if (!key || !value) return ST_INVALID_PARAMETER;
    struct OA { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SD, *SQOS; };
    API(open, "ntdll", NtOpenKey, NTSTATUS (WINAPI *NtOpenKey_t)(HANDLE *, DWORD, const OA *));
    API(query, "ntdll", NtQueryValueKey, NTSTATUS (WINAPI *NtQueryValueKey_t)(HANDLE, const UNICODE_STRING *, int, void *, ULONG, ULONG *));
    API(close, "ntdll", NtClose, NTSTATUS (WINAPI *NtClose_t)(HANDLE));
    std::u16string k = ustr(key);
    size_t bs = k.find_last_of(u'\\');
    std::u16string path = u"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\" +
                          (bs == std::u16string::npos ? k : k.substr(bs + 1));
    UNICODE_STRING ps = {}; ps.Length = ps.MaximumLength = (USHORT)(path.size() * 2); ps.Buffer = (WCHAR *)path.c_str();
    OA oa = { sizeof oa, NULL, &ps, 0x40 /* OBJ_CASE_INSENSITIVE */, NULL, NULL };
    HANDLE hk = NULL;
    if (NTSTATUS st = open(&hk, 1 /* KEY_QUERY_VALUE */, &oa)) return st;
    size_t vn = 0; while (value[vn]) vn++;
    UNICODE_STRING vs = {}; vs.Length = vs.MaximumLength = (USHORT)(vn * 2); vs.Buffer = (WCHAR *)value;
    /* KEY_VALUE_PARTIAL_INFORMATION { TitleIndex, Type, DataLength, Data[] } */
    std::vector<BYTE> buf(12 + (type == 4 ? 128 : in_size) + 2);
    ULONG got = 0;
    NTSTATUS st;
    if (type == 4 /* REG_DWORD */) {
        if (out_size) *out_size = sizeof(ULONG);
        if (in_size < sizeof(ULONG)) st = ST_BUFFER_OVERFLOW;
        else if (!(st = query(hk, &vs, 2 /* KeyValuePartialInformation */, buf.data(), (ULONG)buf.size() - 2, &got))) {
            ULONG vt = *(ULONG *)(buf.data() + 4), len = *(ULONG *)(buf.data() + 8);
            ULONG v = 0;
            if (vt == 4 && len >= 4) memcpy(&v, buf.data() + 12, 4);
            else {   /* a string: hex digits */
                const char16_t *s = (const char16_t *)(buf.data() + 12);
                for (ULONG i = 0; i < len / 2 && s[i]; i++) {
                    char16_t c = s[i]; int d = c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1;
                    if (d < 0) break;
                    v = v * 16 + (ULONG)d;
                }
            }
            if (data) memcpy(data, &v, sizeof v); else st = ST_ACCESS_VIOLATION;
        }
    } else {
        st = query(hk, &vs, 2, buf.data(), (ULONG)buf.size() - 2, &got);
        if (!st || st == ST_BUFFER_OVERFLOW) {
            ULONG len = *(ULONG *)(buf.data() + 8);
            if (out_size) *out_size = len;
            if (!st && data) memcpy(data, buf.data() + 12, len);
        }
    }
    close(hk);
    return st;
}

TT_EXPORTS("ntdll", ntdll_ldr,
    TT_X(LdrAddRefDll), TT_X(LdrFindEntryForAddress), TT_X(LdrEnumerateLoadedModules), TT_X(LdrQueryProcessModuleInformation),
    TT_X(LdrAddDllDirectory), TT_X(LdrRemoveDllDirectory), TT_X(LdrSetDefaultDllDirectories), TT_X(LdrSetDllDirectory), TT_X(LdrGetDllDirectory),
    TT_X(LdrProcessRelocationBlock), TT_X(LdrQueryImageFileExecutionOptions))
