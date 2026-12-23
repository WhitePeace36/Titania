/* Topic 497 regression test:
 *  1. BDO: shell32.dll loads windows.storage.dll + GetModuleHandleW(L"windows.storage[.dll]") + SHGetKnownFolderPath
 *  2. BDO: module_base_by_path matches already-loaded builtin modules via system32 paths (never non-system paths)
 *  3. FragPunk / AION 2: NtQuerySystemInformation(11, SystemModuleInformation) & cls=77 exact x64/i386 ABI,
 *     OffsetToFileName, STATUS_INFO_LENGTH_MISMATCH semantics, and zero Linux/Titania/Wine names
 *  4. FragPunk: NtQueryInformationProcess(cls=30, ProcessDebugObjectHandle) 4-byte alignment -> STATUS_DATATYPE_MISALIGNMENT
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stddef.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef NTSTATUS_ (WINAPI *pNtQuerySystemInformation_t)(int, void *, ULONG, ULONG *);
typedef NTSTATUS_ (WINAPI *pNtQueryInformationProcess_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef HRESULT   (WINAPI *pSHGetKnownFolderPath_t)(const GUID *, DWORD, HANDLE, WCHAR **);
typedef void      (WINAPI *pCoTaskMemFree_t)(void *);

typedef struct {
    void *Section;
    void *MappedBase;
    void *ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    char FullPathName[256];
} RTL_PROCESS_MODULE_INFO_T;

typedef struct {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFO_T Modules[1];
} RTL_PROCESS_MODULES_T;

typedef struct {
    USHORT NextOffset;
    RTL_PROCESS_MODULE_INFO_T BaseInfo;
    ULONG ImageChecksum;
    ULONG TimeDateStamp;
    void *DefaultBase;
} RTL_PROCESS_MODULE_INFO_EX_T;

static int stristr_has(const char *hay, const char *needle)
{
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == nlen) return 1;
    }
    return 0;
}

static void test_bdo_shell32_windows_storage(void)
{
    HMODULE sh32 = LoadLibraryW(L"shell32.dll");
    CHECK(sh32 != NULL, "LoadLibraryW(shell32.dll) failed: %lu", GetLastError());

    HMODULE ws1 = GetModuleHandleW(L"windows.storage");
    HMODULE ws2 = GetModuleHandleW(L"windows.storage.dll");
    HMODULE ws3 = GetModuleHandleA("WINDOWS.STORAGE.DLL");
    CHECK(ws1 != NULL, "GetModuleHandleW(L\"windows.storage\") returned NULL after shell32 load");
    CHECK(ws2 != NULL && ws2 == ws1, "GetModuleHandleW(L\"windows.storage.dll\") mismatch: %p vs %p", (void *)ws2, (void *)ws1);
    CHECK(ws3 == ws1, "GetModuleHandleA(\"WINDOWS.STORAGE.DLL\") mismatch: %p vs %p", (void *)ws3, (void *)ws1);

    if (ws1) {
        pSHGetKnownFolderPath_t pKfp = (pSHGetKnownFolderPath_t)GetProcAddress(ws1, "SHGetKnownFolderPath");
        CHECK(pKfp != NULL, "GetProcAddress(windows.storage, SHGetKnownFolderPath) returned NULL");
        HMODULE ole32 = LoadLibraryW(L"ole32.dll");
        pCoTaskMemFree_t pFree = ole32 ? (pCoTaskMemFree_t)GetProcAddress(ole32, "CoTaskMemFree") : NULL;
        if (pKfp) {
            /* FOLDERID_Desktop {B4BFCC3A-DB2C-424C-B029-7FE99A87C641} */
            static const GUID kFolderDesktop = { 0xB4BFCC3Au, 0xDB2Cu, 0x424Cu, { 0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41 } };
            WCHAR *path = NULL;
            HRESULT hr = pKfp(&kFolderDesktop, 0, NULL, &path);
            CHECK(hr == S_OK && path != NULL && path[0] != 0, "windows.storage!SHGetKnownFolderPath(Desktop) hr=%#lx path=%p", (unsigned long)hr, (void *)path);
            if (path && pFree) pFree(path);
        }
        if (ole32) FreeLibrary(ole32);
    }

    /* module_base_by_path builtin lookup via full system32 paths */
    WCHAR sys[MAX_PATH], full[MAX_PATH + 64];
    UINT slen = GetSystemDirectoryW(sys, MAX_PATH);
    CHECK(slen > 0 && slen < MAX_PATH, "GetSystemDirectoryW failed");
    if (slen > 0) {
        swprintf(full, sizeof full / sizeof full[0], L"%ls\\shell32.dll", sys);
        CHECK(GetModuleHandleW(full) == sh32, "GetModuleHandleW(sys\\shell32.dll) mismatch: %p vs %p", (void *)GetModuleHandleW(full), (void *)sh32);

        swprintf(full, sizeof full / sizeof full[0], L"%ls\\windows.storage.dll", sys);
        CHECK(GetModuleHandleW(full) == ws1, "GetModuleHandleW(sys\\windows.storage.dll) mismatch");

        swprintf(full, sizeof full / sizeof full[0], L"%ls\\ntdll.dll", sys);
        CHECK(GetModuleHandleW(full) == GetModuleHandleW(L"ntdll.dll"), "GetModuleHandleW(sys\\ntdll.dll) mismatch");

        swprintf(full, sizeof full / sizeof full[0], L"%ls\\no_such_dll_497.dll", sys);
        SetLastError(0);
        CHECK(GetModuleHandleW(full) == NULL && GetLastError() == ERROR_MOD_NOT_FOUND,
              "GetModuleHandleW(sys\\no_such_dll_497.dll) unexpected result err=%lu", GetLastError());
    }
    /* Non-system path must NEVER match a loaded builtin */
    CHECK(GetModuleHandleW(L"C:\\nonexistent_dir_497\\shell32.dll") == NULL,
          "GetModuleHandleW(non-system\\shell32.dll) falsely matched builtin");

    if (sh32) FreeLibrary(sh32);
}

static void test_sysinfo_modules_and_debug_align(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtQuerySystemInformation_t pQsi = (pNtQuerySystemInformation_t)GetProcAddress(nt, "NtQuerySystemInformation");
    pNtQueryInformationProcess_t pQip = (pNtQueryInformationProcess_t)GetProcAddress(nt, "NtQueryInformationProcess");
    CHECK(pQsi != NULL && pQip != NULL, "missing ntdll exports");
    if (!pQsi || !pQip) return;

    /* ABI struct layout verification on both x64 and i386 */
#ifdef _WIN64
    CHECK(sizeof(RTL_PROCESS_MODULE_INFO_T) == 296, "x64 entry size=%zu want 296", sizeof(RTL_PROCESS_MODULE_INFO_T));
    CHECK(offsetof(RTL_PROCESS_MODULES_T, Modules) == 8, "x64 Modules offset=%zu want 8", offsetof(RTL_PROCESS_MODULES_T, Modules));
    CHECK(sizeof(RTL_PROCESS_MODULE_INFO_EX_T) == 320, "x64 ex entry size=%zu want 320", sizeof(RTL_PROCESS_MODULE_INFO_EX_T));
#else
    CHECK(sizeof(RTL_PROCESS_MODULE_INFO_T) == 284, "i386 entry size=%zu want 284", sizeof(RTL_PROCESS_MODULE_INFO_T));
    CHECK(offsetof(RTL_PROCESS_MODULES_T, Modules) == 4, "i386 Modules offset=%zu want 4", offsetof(RTL_PROCESS_MODULES_T, Modules));
    CHECK(sizeof(RTL_PROCESS_MODULE_INFO_EX_T) == 300, "i386 ex entry size=%zu want 300", sizeof(RTL_PROCESS_MODULE_INFO_EX_T));
#endif

    const NTSTATUS_ ST_INFO_LENGTH_MISMATCH = (NTSTATUS_)0xC0000004;
    const NTSTATUS_ ST_PORT_NOT_SET         = (NTSTATUS_)0xC0000353;
    const NTSTATUS_ ST_DATATYPE_MISALIGN    = (NTSTATUS_)0x80000002;
    const ULONG hdr = (ULONG)offsetof(RTL_PROCESS_MODULES_T, Modules);

    /* 1. cls=11 size query (NULL, 0) */
    ULONG need = 0;
    NTSTATUS_ st = pQsi(11, NULL, 0, &need);
    CHECK(st == ST_INFO_LENGTH_MISMATCH, "cls=11(NULL,0) st=%#lx want 0xC0000004", (unsigned long)st);
    CHECK(need > hdr && ((need - hdr) % sizeof(RTL_PROCESS_MODULE_INFO_T)) == 0,
          "cls=11 need=%lu invalid for hdr=%lu entry=%zu", (unsigned long)need, (unsigned long)hdr, sizeof(RTL_PROCESS_MODULE_INFO_T));
    ULONG expected_count = (need - hdr) / (ULONG)sizeof(RTL_PROCESS_MODULE_INFO_T);
    CHECK(expected_count >= 10, "cls=11 module count=%lu too small", (unsigned long)expected_count);

    /* 2. cls=11 4-byte buffer: STATUS_INFO_LENGTH_MISMATCH; NumberOfModules is written only when the header
     * fits (i386: 4 bytes; x64: 8, so the buffer stays untouched - Win11 26100 Sweep Pack 1) */
    ULONG small_count = 0xDEADBEEFu, ret2 = 0;
    st = pQsi(11, &small_count, sizeof small_count, &ret2);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && small_count == (hdr <= sizeof small_count ? expected_count : 0xDEADBEEFu) && ret2 == need,
          "cls=11(4B) st=%#lx count=%lu/%lu ret=%lu/%lu", (unsigned long)st, (unsigned long)small_count, (unsigned long)expected_count, (unsigned long)ret2, (unsigned long)need);

    /* 3. cls=11 1-entry buffer: writes NumberOfModules + Modules[0] (ntoskrnl.exe) + STATUS_INFO_LENGTH_MISMATCH */
    RTL_PROCESS_MODULES_T one;
    memset(&one, 0xCC, sizeof one);
    ULONG ret3 = 0;
    st = pQsi(11, &one, sizeof one, &ret3);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && one.NumberOfModules == expected_count && ret3 == need,
          "cls=11(1-entry) st=%#lx count=%lu ret=%lu", (unsigned long)st, (unsigned long)one.NumberOfModules, (unsigned long)ret3);
    CHECK(_stricmp(one.Modules[0].FullPathName + one.Modules[0].OffsetToFileName, "ntoskrnl.exe") == 0,
          "cls=11(1-entry) Modules[0]=%s", one.Modules[0].FullPathName);

    /* 4. cls=11 full query */
    BYTE *buf = (BYTE *)calloc(1, need + 64);
    CHECK(buf != NULL, "calloc failed");
    if (buf) {
        ULONG got = 0;
        st = pQsi(11, buf, need, &got);
        CHECK(st == 0 && got == need, "cls=11(full) st=%#lx got=%lu want=%lu", (unsigned long)st, (unsigned long)got, (unsigned long)need);
        RTL_PROCESS_MODULES_T *mods = (RTL_PROCESS_MODULES_T *)buf;
        CHECK(mods->NumberOfModules == expected_count, "cls=11 NumberOfModules=%lu want %lu", (unsigned long)mods->NumberOfModules, (unsigned long)expected_count);
        for (ULONG i = 0; i < mods->NumberOfModules; i++) {
            const RTL_PROCESS_MODULE_INFO_T *m = &mods->Modules[i];
            /* Win11 24H2 KASLR restriction: ImageBase is NULL without SeDebugPrivilege */
            CHECK(m->ImageBase == NULL, "mod[%lu] leaked base %p without SeDebugPrivilege", (unsigned long)i, m->ImageBase);
            CHECK(m->ImageSize >= 0x1000u, "mod[%lu] ImageSize=%#lx", (unsigned long)i, (unsigned long)m->ImageSize);
            CHECK(m->LoadOrderIndex == (USHORT)i && m->LoadCount >= 1, "mod[%lu] idx=%u lc=%u", (unsigned long)i, m->LoadOrderIndex, m->LoadCount);
            size_t plen = strnlen(m->FullPathName, sizeof m->FullPathName);
            CHECK(plen > 0 && plen < sizeof m->FullPathName, "mod[%lu] unterminated path", (unsigned long)i);
            CHECK(m->OffsetToFileName > 0 && m->OffsetToFileName < plen && m->FullPathName[m->OffsetToFileName - 1] == '\\',
                  "mod[%lu] bad OffsetToFileName=%u for '%s'", (unsigned long)i, m->OffsetToFileName, m->FullPathName);
            CHECK(!stristr_has(m->FullPathName, "titania") &&
                  !stristr_has(m->FullPathName, "wine") &&
                  !stristr_has(m->FullPathName, "linux") &&
                  !stristr_has(m->FullPathName, "proton") &&
                  strchr(m->FullPathName, '/') == NULL,
                  "mod[%lu] leaked non-Windows name: '%s'", (unsigned long)i, m->FullPathName);
        }
        CHECK(_stricmp(mods->Modules[0].FullPathName + mods->Modules[0].OffsetToFileName, "ntoskrnl.exe") == 0,
              "Modules[0] is '%s' want ntoskrnl.exe", mods->Modules[0].FullPathName);

        /* Enable SeDebugPrivilege and verify real kernel bases appear */
        HANDLE hTok = NULL;
        TOKEN_PRIVILEGES tp = { 0 };
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok) &&
            LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof tp, NULL, NULL);
            if (GetLastError() == ERROR_SUCCESS) {
                ULONG got_dbg = 0;
                CHECK(pQsi(11, buf, need, &got_dbg) == 0 && got_dbg == need, "cls=11(SeDebugPrivilege) failed");
                for (ULONG i = 0; i < mods->NumberOfModules; i++) {
                    ULONG_PTR ib = (ULONG_PTR)mods->Modules[i].ImageBase;
#ifdef _WIN64
                    CHECK(ib >= (ULONG_PTR)0xFFFF800000000000ULL, "mod[%lu] non-kernel base %p", (unsigned long)i, mods->Modules[i].ImageBase);
#else
                    CHECK(ib >= (ULONG_PTR)0x80000000u, "mod[%lu] non-kernel base %p", (unsigned long)i, mods->Modules[i].ImageBase);
#endif
                }
                tp.Privileges[0].Attributes = 0;
                AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof tp, NULL, NULL);
            }
            CloseHandle(hTok);
        }
        free(buf);
    }

    /* 5. cls=77 SystemModuleInformationEx */
    ULONG need_ex = 0;
    st = pQsi(77, NULL, 0, &need_ex);
    CHECK(st == ST_INFO_LENGTH_MISMATCH && need_ex == expected_count * sizeof(RTL_PROCESS_MODULE_INFO_EX_T) + sizeof(USHORT),
          "cls=77(NULL,0) st=%#lx need=%lu", (unsigned long)st, (unsigned long)need_ex);
    BYTE *buf_ex = (BYTE *)calloc(1, need_ex + 16);
    if (buf_ex) {
        ULONG got_ex = 0;
        st = pQsi(77, buf_ex, need_ex, &got_ex);
        CHECK(st == 0 && got_ex == need_ex, "cls=77(full) st=%#lx got=%lu want=%lu", (unsigned long)st, (unsigned long)got_ex, (unsigned long)need_ex);
        ULONG walked = 0, off = 0;
        while (off + sizeof(USHORT) <= need_ex) {
            USHORT nxt = *(const USHORT *)(buf_ex + off);
            if (!nxt) break;
            const RTL_PROCESS_MODULE_INFO_EX_T *ex = (const RTL_PROCESS_MODULE_INFO_EX_T *)(buf_ex + off);
            if (walked == 0) {
                CHECK(_stricmp(ex->BaseInfo.FullPathName + ex->BaseInfo.OffsetToFileName, "ntoskrnl.exe") == 0,
                      "cls=77[0]='%s'", ex->BaseInfo.FullPathName);
            }
            CHECK(ex->DefaultBase == NULL, "cls=77[%lu] DefaultBase=%p, want 0", (unsigned long)walked, ex->DefaultBase);   /* 0 in all 257 entries (Windows 11 26100, RUN18 CE a) */
            off += nxt;
            walked++;
        }
        CHECK(walked == expected_count, "cls=77 walked=%lu want %lu", (unsigned long)walked, (unsigned long)expected_count);
        free(buf_ex);
    }

    /* 6. NtQueryInformationProcess(cls=30, ProcessDebugObjectHandle) 4-byte alignment parity */
    BYTE raw[32];
    BYTE *aligned = (BYTE *)(((ULONG_PTR)raw + 7u) & ~(ULONG_PTR)7u);
    ULONG rlen = 0;

    memset(aligned, 0xAA, 16);
    rlen = 0xdeadbeefu;
    /* not debugged: x64 writes a NULL handle, WoW64 leaves the buffer as it was (Win11 26100 Sweep Pack 1) */
#ifdef _WIN64
    const HANDLE h_none = NULL;
#else
    const HANDLE h_none = (HANDLE)(ULONG_PTR)0xAAAAAAAAu;
#endif
    st = pQip((HANDLE)(LONG_PTR)-1, 30, aligned, sizeof(HANDLE), &rlen);
    CHECK(st == ST_PORT_NOT_SET && rlen == sizeof(HANDLE) && *(HANDLE *)aligned == h_none,
          "cls=30(aligned) st=%#lx rlen=%lu", (unsigned long)st, (unsigned long)rlen);

    /* 4-byte aligned (buf + 4): valid on BOTH x64 and i386! */
    memset(aligned + 4, 0xAA, sizeof(HANDLE));
    rlen = 0xdeadbeefu;
    st = pQip((HANDLE)(LONG_PTR)-1, 30, aligned + 4, sizeof(HANDLE), &rlen);
    HANDLE h4 = (HANDLE)(ULONG_PTR)1;
    memcpy(&h4, aligned + 4, sizeof h4);
    CHECK(st == ST_PORT_NOT_SET && rlen == sizeof(HANDLE) && h4 == h_none,
          "cls=30(+4) st=%#lx rlen=%lu h=%p", (unsigned long)st, (unsigned long)rlen, (void *)h4);

    /* Misaligned (+1, +2, +3) and unwritable misaligned ((void *)1): STATUS_DATATYPE_MISALIGNMENT (0x80000002) on x64; a 32-bit
     * program gets STATUS_PORT_NOT_SET for all four (WOW64; Windows 11 26100, run 5) */
#ifdef _WIN64
    const NTSTATUS misaligned = ST_DATATYPE_MISALIGN;
#else
    const NTSTATUS misaligned = ST_PORT_NOT_SET;
#endif
    for (int off = 1; off <= 3; off++) {
        st = pQip((HANDLE)(LONG_PTR)-1, 30, aligned + off, sizeof(HANDLE), &rlen);
        CHECK(st == misaligned, "cls=30(+%d) st=%#lx want %#lx", off, (unsigned long)st, (unsigned long)misaligned);
    }
    st = pQip((HANDLE)(LONG_PTR)-1, 30, (void *)(ULONG_PTR)1, sizeof(HANDLE), &rlen);
    CHECK(st == misaligned, "cls=30((void*)1) st=%#lx want %#lx", (unsigned long)st, (unsigned long)misaligned);
}

int main(void)
{
    test_bdo_shell32_windows_storage();
    test_sysinfo_modules_and_debug_align();
    if (g_fail) {
        printf("REALGAME_AION2_BDO_FP_497 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("REALGAME_AION2_BDO_FP_497 OK\n");
    return 0;
}
