/*
 * Regression tests for Hunt-8 Wave 4 Batch 4C:
 *   H8U-3:  LdrFindResourceEx_U / LdrEnumResources / LdrAccessOutOfProcessResource on
 *           LOAD_LIBRARY_AS_DATAFILE (RVA->file offset translation), "#N" numeric-string IDs,
 *           and named resources without TOCTOU.
 *   H8S-4:  NtLoadKeyEx(REG_APP_HIVE | REG_PROCESS_PRIVATE) exclusive app-hive lock
 *           (same-process + cross-process), REG_APP_HIVE_OPEN_READ_ONLY (no file creation,
 *           refuse write access, cap MAXIMUM_ALLOWED to read-only), and NtUnloadKeyEx Event
 *           signaling on success (and not on failure).
 *   H8S-9:  NtRestoreKey propagates chunk-0 ReadFile error (write-only handle ->
 *           STATUS_ACCESS_DENIED, not masked as STATUS_REGISTRY_CORRUPT).
 *   H8V-3:  PathMakeUniqueName supports >260-char paths when caller provides larger cchMax.
 *   H8U-12: NtFlushVirtualMemory preserves x64 IO_STATUS_BLOCK padding bytes +4..+7.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} USTR_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

typedef struct {
    union {
        ULONG_PTR NameOrId;
        void *Name;
        struct {
            USHORT Id;
            USHORT NameIsPresent;
        };
    } Path[3];
    void *Data;
    ULONG Size;
    ULONG Reserved;
} LDR_ENUM_RES_ENTRY_;

typedef struct {
    BYTE *Buffer;
    BYTE *StaticBuffer;
    SIZE_T Size;
    SIZE_T StaticSize;
    SIZE_T ReservedForAllocatedSize;
    void *ReservedForIMalloc;
} RTL_BUF_;

typedef struct {
    RTL_BUF_ HeadersBuffer;
    HANDLE ProcessHandle;
    ULONGLONG DllHandle;
    ULONG Flags;
} LDR_OOP_IMG_;

typedef NTSTATUS_ (WINAPI *LdrFindResourceEx_U_t)(ULONG, HMODULE, const ULONG_PTR *, ULONG, void **);
typedef NTSTATUS_ (WINAPI *LdrEnumResources_t)(HMODULE, const ULONG_PTR *, ULONG, ULONG *, LDR_ENUM_RES_ENTRY_ *);
typedef NTSTATUS_ (WINAPI *LdrAccessResource_t)(HMODULE, const void *, void **, ULONG *);
typedef NTSTATUS_ (WINAPI *LdrCreateOutOfProcessImage_t)(ULONG, HANDLE, ULONGLONG, LDR_OOP_IMG_ *);
typedef void      (WINAPI *LdrDestroyOutOfProcessImage_t)(LDR_OOP_IMG_ *);
typedef NTSTATUS_ (WINAPI *LdrAccessOutOfProcessResource_t)(ULONG, LDR_OOP_IMG_ *, const void *, ULONGLONG *, ULONG *);
typedef NTSTATUS_ (WINAPI *NtLoadKey_t)(OA_ *, OA_ *);
typedef NTSTATUS_ (WINAPI *NtLoadKeyEx_t)(OA_ *, OA_ *, ULONG, HANDLE, HANDLE, DWORD, HANDLE *, void *);
typedef NTSTATUS_ (WINAPI *NtUnloadKeyEx_t)(OA_ *, HANDLE);
typedef NTSTATUS_ (WINAPI *NtRestoreKey_t)(HANDLE, HANDLE, ULONG);
typedef NTSTATUS_ (WINAPI *NtFlushVirtualMemory_t)(HANDLE, void **, SIZE_T *, void *);
typedef BOOL      (WINAPI *PathMakeUniqueName_t)(WCHAR *, UINT, const WCHAR *, const WCHAR *, const WCHAR *);

static const NTSTATUS_ ST_SUCCESS               = 0x00000000;
static const NTSTATUS_ ST_ACCESS_DENIED         = (NTSTATUS_)0xC0000022;
static const NTSTATUS_ ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS_)0xC0000034;
static const NTSTATUS_ ST_SHARING_VIOLATION     = (NTSTATUS_)0xC0000043;
static const NTSTATUS_ ST_RES_TYPE_NOT_FOUND    = (NTSTATUS_)0xC000008A;
static const NTSTATUS_ ST_RES_LANG_NOT_FOUND    = (NTSTATUS_)0xC0000204;
static const NTSTATUS_ ST_REGISTRY_CORRUPT      = (NTSTATUS_)0xC000014C;

static void init_ustr(USTR_ *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static void init_oa(OA_ *oa, USTR_ *u)
{
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->ObjectName = u;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

static void put16(BYTE *p, WORD v)  { memcpy(p, &v, 2); }
static void put32(BYTE *p, DWORD v) { memcpy(p, &v, 4); }

static BOOL write_test_res_pe(const WCHAR *path)
{
    static const char kNamedData[] = "H8U3_NAMED_DATA";     /* 15 bytes */
    static const char kNumericData[] = "H8U3_NUMERIC_DATA"; /* 17 bytes */
    static const WCHAR kTypeStr[] = L"CUSTOM";              /* 6 chars */
    static const WCHAR kNameStr[] = L"HELLO";               /* 5 chars */

    BYTE buf[0x0800];
    memset(buf, 0, sizeof(buf));
    buf[0] = 'M'; buf[1] = 'Z';
    put32(buf + 0x3C, 0x80);

    BYTE *nt = buf + 0x80;
    memcpy(nt, "PE\0\0", 4);
#ifdef _WIN64
    const WORD machine = 0x8664;
    const WORD opt_sz = 0xF0;
    const WORD magic = 0x020B;
    const size_t dd_off = 112;
#else
    const WORD machine = 0x014C;
    const WORD opt_sz = 0xE0;
    const WORD magic = 0x010B;
    const size_t dd_off = 96;
#endif
    put16(nt + 4, machine);
    put16(nt + 6, 1);        /* NumberOfSections */
    put16(nt + 20, opt_sz);  /* SizeOfOptionalHeader */
    put16(nt + 22, 0x2002);  /* DLL | EXECUTABLE_IMAGE */

    BYTE *opt = nt + 24;
    put16(opt + 0, magic);
    put32(opt + 32, 0x1000); /* SectionAlignment */
    put32(opt + 36, 0x0200); /* FileAlignment */
    put16(opt + 40, 6);      /* MajorOSVersion */
    put16(opt + 48, 6);      /* MajorSubsystemVersion */
    put32(opt + 56, 0x3000); /* SizeOfImage */
    put32(opt + 60, 0x0400); /* SizeOfHeaders */
    put16(opt + 68, 3);      /* Subsystem: CUI */
    put32(opt + dd_off - 4, 16);
    /* DataDirectory[2] = Resource Directory at RVA 0x2000 (raw file offset 0x0400) */
    put32(opt + dd_off + 16, 0x2000);
    put32(opt + dd_off + 20, 0x0400);

    BYTE *sec = opt + opt_sz;
    memcpy(sec, ".rsrc\0\0\0", 8);
    put32(sec + 8,  0x0400); /* VirtualSize */
    put32(sec + 12, 0x2000); /* VirtualAddress (intentionally != PointerToRawData) */
    put32(sec + 16, 0x0400); /* SizeOfRawData */
    put32(sec + 20, 0x0400); /* PointerToRawData */
    put32(sec + 36, 0x40000040);

    BYTE *rsrc = buf + 0x0400;
    /* Root dir at 0x000: 1 named ("CUSTOM"), 1 ID (10) */
    put16(rsrc + 0x000 + 12, 1);
    put16(rsrc + 0x000 + 14, 1);
    put32(rsrc + 0x010 + 0, 0x80000000u | 0x200u);
    put32(rsrc + 0x010 + 4, 0x80000000u | 0x020u);
    put32(rsrc + 0x018 + 0, 10u);
    put32(rsrc + 0x018 + 4, 0x80000000u | 0x040u);

    /* Type "CUSTOM" name dir at 0x020: 1 named ("HELLO") */
    put16(rsrc + 0x020 + 12, 1);
    put32(rsrc + 0x030 + 0, 0x80000000u | 0x220u);
    put32(rsrc + 0x030 + 4, 0x80000000u | 0x060u);

    /* Type 10 name dir at 0x040: 1 ID (42) */
    put16(rsrc + 0x040 + 14, 1);
    put32(rsrc + 0x050 + 0, 42u);
    put32(rsrc + 0x050 + 4, 0x80000000u | 0x080u);

    /* Lang dir 0 at 0x060: 0x0409 -> data entry 0x0A0 */
    put16(rsrc + 0x060 + 14, 1);
    put32(rsrc + 0x070 + 0, 0x0409u);
    put32(rsrc + 0x070 + 4, 0x0A0u);

    /* Lang dir 1 at 0x080: 0x0409 -> data entry 0x0B0 */
    put16(rsrc + 0x080 + 14, 1);
    put32(rsrc + 0x090 + 0, 0x0409u);
    put32(rsrc + 0x090 + 4, 0x0B0u);

    /* Data entry 0 at 0x0A0 (RVA 0x2240) */
    put32(rsrc + 0x0A0 + 0, 0x2000u + 0x240u);
    put32(rsrc + 0x0A0 + 4, (DWORD)(sizeof(kNamedData) - 1));

    /* Data entry 1 at 0x0B0 (RVA 0x2260) */
    put32(rsrc + 0x0B0 + 0, 0x2000u + 0x260u);
    put32(rsrc + 0x0B0 + 4, (DWORD)(sizeof(kNumericData) - 1));

    /* Resource strings */
    put16(rsrc + 0x200, 6);
    memcpy(rsrc + 0x202, kTypeStr, 6 * sizeof(WCHAR));
    put16(rsrc + 0x220, 5);
    memcpy(rsrc + 0x222, kNameStr, 5 * sizeof(WCHAR));

    /* Resource payloads */
    memcpy(rsrc + 0x240, kNamedData, sizeof(kNamedData) - 1);
    memcpy(rsrc + 0x260, kNumericData, sizeof(kNumericData) - 1);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, sizeof(buf), &wr, NULL) && wr == sizeof(buf);
    CloseHandle(hf);
    return ok;
}

static void test_h8u3_ldr_res_datafile(HMODULE nt, const WCHAR *tmp_dir)
{
    LdrFindResourceEx_U_t pFindEx = (LdrFindResourceEx_U_t)(void *)GetProcAddress(nt, "LdrFindResourceEx_U");
    LdrEnumResources_t pEnumRes = (LdrEnumResources_t)(void *)GetProcAddress(nt, "LdrEnumResources");
    LdrAccessResource_t pAccess = (LdrAccessResource_t)(void *)GetProcAddress(nt, "LdrAccessResource");
    LdrCreateOutOfProcessImage_t pCreateOOP = (LdrCreateOutOfProcessImage_t)(void *)GetProcAddress(nt, "LdrCreateOutOfProcessImage");
    LdrDestroyOutOfProcessImage_t pDestroyOOP = (LdrDestroyOutOfProcessImage_t)(void *)GetProcAddress(nt, "LdrDestroyOutOfProcessImage");
    LdrAccessOutOfProcessResource_t pAccessOOP = (LdrAccessOutOfProcessResource_t)(void *)GetProcAddress(nt, "LdrAccessOutOfProcessResource");
    CHECK(pFindEx && pEnumRes && pAccess && pCreateOOP && pDestroyOOP && pAccessOOP, "H8U-3: resolve ntdll exports");
    if (!pFindEx || !pEnumRes || !pAccess) return;

    WCHAR pe_path[MAX_PATH];
    swprintf(pe_path, MAX_PATH, L"%ls\\h8u3_res.dll", tmp_dir);
    CHECK(write_test_res_pe(pe_path), "H8U-3: write test PE");

    HMODULE h = LoadLibraryExW(pe_path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    CHECK(h != NULL && (((uintptr_t)h & 3u) == 1u), "H8U-3: LOAD_LIBRARY_AS_DATAFILE handle=%p", (void *)h);
    if (!h) { DeleteFileW(pe_path); return; }

    /* 1. Numeric ID lookup on datafile handle (RVA 0x2000 -> file off 0x0400) */
    ULONG_PTR p_num[3] = { 10, 42, 0x0409 };
    void *ent_num = NULL;
    NTSTATUS_ st = pFindEx(0, h, p_num, 3, &ent_num);
    CHECK(st == ST_SUCCESS && ent_num != NULL, "H8U-3: LdrFindResourceEx_U datafile numeric st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS && ent_num) {
        void *data = NULL; ULONG sz = 0;
        NTSTATUS_ ast = pAccess(h, ent_num, &data, &sz);
        CHECK(ast == ST_SUCCESS && sz == 17 && data && memcmp(data, "H8U3_NUMERIC_DATA", 17) == 0,
              "H8U-3: LdrAccessResource datafile numeric ast=0x%lx sz=%lu", (unsigned long)ast, (unsigned long)sz);
    }

    /* 2. "#N" numeric-string IDs in LdrFindResourceEx_U */
    ULONG_PTR p_hash[3] = { (ULONG_PTR)L"#10", (ULONG_PTR)L"#42", 0x0409 };
    void *ent_hash = NULL;
    st = pFindEx(0, h, p_hash, 3, &ent_hash);
    CHECK(st == ST_SUCCESS && ent_hash == ent_num, "H8U-3: LdrFindResourceEx_U '#10'/'#42' st=0x%lx", (unsigned long)st);

    /* Invalid "#N" strings must fail cleanly */
    ULONG_PTR p_bad1[3] = { (ULONG_PTR)L"#99999", 42, 0x0409 };
    ULONG_PTR p_bad2[3] = { (ULONG_PTR)L"#abc", 42, 0x0409 };
    void *ent_bad = NULL;
    CHECK(pFindEx(0, h, p_bad1, 3, &ent_bad) == ST_RES_TYPE_NOT_FOUND, "H8U-3: '#99999' rejected");
    CHECK(pFindEx(0, h, p_bad2, 3, &ent_bad) == ST_RES_TYPE_NOT_FOUND, "H8U-3: '#abc' rejected");

    /* Exact language mismatch with flag 4 */
    ULONG_PTR p_lang[3] = { (ULONG_PTR)L"#10", (ULONG_PTR)L"#42", 0x040C };
    CHECK(pFindEx(4, h, p_lang, 3, &ent_bad) == ST_RES_LANG_NOT_FOUND, "H8U-3: exact lang mismatch");

    /* 3. Case-insensitive named lookup on datafile handle */
    ULONG_PTR p_str[3] = { (ULONG_PTR)L"custom", (ULONG_PTR)L"hello", 0x0409 };
    void *ent_str = NULL;
    st = pFindEx(0, h, p_str, 3, &ent_str);
    CHECK(st == ST_SUCCESS && ent_str != NULL, "H8U-3: LdrFindResourceEx_U datafile named st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS && ent_str) {
        void *data = NULL; ULONG sz = 0;
        NTSTATUS_ ast = pAccess(h, ent_str, &data, &sz);
        CHECK(ast == ST_SUCCESS && sz == 15 && data && memcmp(data, "H8U3_NAMED_DATA", 15) == 0,
              "H8U-3: LdrAccessResource datafile named ast=0x%lx sz=%lu", (unsigned long)ast, (unsigned long)sz);
    }

    /* 4. LdrEnumResources on datafile handle: must translate Data RVA -> raw file offset */
    LDR_ENUM_RES_ENTRY_ ents[4];
    memset(ents, 0, sizeof(ents));
    ULONG cnt = 4;
    st = pEnumRes(h, NULL, 0, &cnt, ents);
    CHECK(st == ST_SUCCESS && cnt == 2, "H8U-3: LdrEnumResources datafile st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
    if (st == ST_SUCCESS && cnt == 2) {
        int saw_named = 0, saw_num = 0;
        for (ULONG i = 0; i < cnt; i++) {
            if (ents[i].Size == 15 && ents[i].Data && memcmp(ents[i].Data, "H8U3_NAMED_DATA", 15) == 0) saw_named++;
            if (ents[i].Size == 17 && ents[i].Data && memcmp(ents[i].Data, "H8U3_NUMERIC_DATA", 17) == 0) saw_num++;
        }
        CHECK(saw_named == 1 && saw_num == 1, "H8U-3: LdrEnumResources datafile translated payloads named=%d num=%d", saw_named, saw_num);
    }

    /* 5. LdrEnumResources filtered by "#10" */
    ULONG_PTR f_hash[1] = { (ULONG_PTR)L"#10" };
    memset(ents, 0, sizeof(ents));
    cnt = 4;
    st = pEnumRes(h, f_hash, 1, &cnt, ents);
    CHECK(st == ST_SUCCESS && cnt == 1 && ents[0].Size == 17 && ents[0].Data &&
          memcmp(ents[0].Data, "H8U3_NUMERIC_DATA", 17) == 0,
          "H8U-3: LdrEnumResources '#10' filter st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);

    /* 6. LdrAccessOutOfProcessResource on datafile handle */
    if (pCreateOOP && pDestroyOOP && pAccessOOP && ent_num) {
        LDR_OOP_IMG_ oop;
        memset(&oop, 0, sizeof(oop));
        st = pCreateOOP(0, GetCurrentProcess(), (ULONGLONG)(uintptr_t)h, &oop);
        CHECK(st == ST_SUCCESS, "H8U-3: LdrCreateOutOfProcessImage datafile st=0x%lx", (unsigned long)st);
        if (st == ST_SUCCESS) {
            ULONGLONG raddr = 0; ULONG rsz = 0;
            st = pAccessOOP(0, &oop, ent_num, &raddr, &rsz);
            CHECK(st == ST_SUCCESS && rsz == 17 && raddr &&
                  memcmp((const void *)(uintptr_t)raddr, "H8U3_NUMERIC_DATA", 17) == 0,
                  "H8U-3: LdrAccessOutOfProcessResource datafile st=0x%lx sz=%lu", (unsigned long)st, (unsigned long)rsz);
            pDestroyOOP(&oop);
        }
    }

    FreeLibrary(h);
    DeleteFileW(pe_path);
}

static int run_child_app_hive_probe(const WCHAR *hive_path)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NtLoadKeyEx_t pLoadEx = (NtLoadKeyEx_t)(void *)GetProcAddress(nt, "NtLoadKeyEx");
    if (!pLoadEx) return 10;
    WCHAR ntpath[MAX_PATH + 16];
    swprintf(ntpath, MAX_PATH + 16, L"\\??\\%ls", hive_path);
    USTR_ fu; init_ustr(&fu, ntpath);
    OA_ foa; init_oa(&foa, &fu);
    HANDLE h = NULL;
    NTSTATUS_ st = pLoadEx(NULL, &foa, 0x10u /* REG_APP_HIVE */, NULL, NULL, KEY_READ, &h, NULL);
    if (h) RegCloseKey((HKEY)h);
    return (st == ST_SHARING_VIOLATION) ? 0 : 20;
}

static void test_h8s4_load_unload_key_ex(HMODULE nt, const WCHAR *tmp_dir)
{
    NtLoadKey_t pLoad = (NtLoadKey_t)(void *)GetProcAddress(nt, "NtLoadKey");
    NtLoadKeyEx_t pLoadEx = (NtLoadKeyEx_t)(void *)GetProcAddress(nt, "NtLoadKeyEx");
    NtUnloadKeyEx_t pUnloadEx = (NtUnloadKeyEx_t)(void *)GetProcAddress(nt, "NtUnloadKeyEx");
    CHECK(pLoad && pLoadEx && pUnloadEx, "H8S-4: resolve NtLoadKey/NtLoadKeyEx/NtUnloadKeyEx");
    if (!pLoad || !pLoadEx || !pUnloadEx) return;

    WCHAR hive_path[MAX_PATH], nt_hive[MAX_PATH + 16];
    swprintf(hive_path, MAX_PATH, L"%ls\\h8s4_app.hiv", tmp_dir);
    swprintf(nt_hive, MAX_PATH + 16, L"\\??\\%ls", hive_path);
    DeleteFileW(hive_path);

    USTR_ fu; init_ustr(&fu, nt_hive);
    OA_ foa; init_oa(&foa, &fu);

    /* 1. REG_APP_HIVE | REG_PROCESS_PRIVATE (0x10 | 0x20) enforces exclusive lock */
    HANDLE h1 = NULL;
    NTSTATUS_ st = pLoadEx(NULL, &foa, 0x10u | 0x20u, NULL, NULL, KEY_ALL_ACCESS, &h1, NULL);
    CHECK(st == ST_SUCCESS && h1 != NULL, "H8S-4: NtLoadKeyEx(REG_APP_HIVE|REG_PROCESS_PRIVATE) st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS && h1) {
        DWORD marker = 0x51A5A123u;
        LONG rc = RegSetValueExW((HKEY)h1, L"Marker", 0, REG_DWORD, (const BYTE *)&marker, sizeof(marker));
        CHECK(rc == ERROR_SUCCESS, "H8S-4: write Marker to app hive rc=%ld", (long)rc);

        /* Same-process second load must fail with STATUS_SHARING_VIOLATION */
        HANDLE h2 = NULL;
        NTSTATUS_ st2 = pLoadEx(NULL, &foa, 0x10u, NULL, NULL, KEY_READ, &h2, NULL);
        CHECK(st2 == ST_SHARING_VIOLATION && h2 == NULL,
              "H8S-4: same-proc second load blocked st2=0x%lx", (unsigned long)st2);
        if (h2) RegCloseKey((HKEY)h2);

        /* Cross-process second load must also fail with STATUS_SHARING_VIOLATION */
        WCHAR exe[MAX_PATH], cmd[MAX_PATH * 2 + 32];
        GetModuleFileNameW(NULL, exe, MAX_PATH);
        swprintf(cmd, MAX_PATH * 2 + 32, L"\"%ls\" --child-app-hive \"%ls\"", exe, hive_path);
        STARTUPINFOW si; PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        BOOL spawned = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(spawned, "H8S-4: spawn cross-process probe err=%lu", (unsigned long)GetLastError());
        if (spawned) {
            DWORD w = WaitForSingleObject(pi.hProcess, 4000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "H8S-4: cross-process exclusive app-hive lock w=%lu ec=%lu", (unsigned long)w, (unsigned long)ec);
        }
        RegCloseKey((HKEY)h1);
    }

    /* 2. REG_APP_HIVE_OPEN_READ_ONLY (0x2000) on nonexistent file: must fail and NOT create file */
    WCHAR miss_path[MAX_PATH], nt_miss[MAX_PATH + 16];
    swprintf(miss_path, MAX_PATH, L"%ls\\h8s4_missing.hiv", tmp_dir);
    swprintf(nt_miss, MAX_PATH + 16, L"\\??\\%ls", miss_path);
    DeleteFileW(miss_path);
    USTR_ mu; init_ustr(&mu, nt_miss);
    OA_ moa; init_oa(&moa, &mu);
    HANDLE h_miss = NULL;
    st = pLoadEx(NULL, &moa, 0x10u | 0x2000u, NULL, NULL, KEY_READ, &h_miss, NULL);
    CHECK(st == ST_OBJECT_NAME_NOT_FOUND && h_miss == NULL,
          "H8S-4: OPEN_READ_ONLY on missing file st=0x%lx", (unsigned long)st);
    CHECK(GetFileAttributesW(miss_path) == INVALID_FILE_ATTRIBUTES,
          "H8S-4: OPEN_READ_ONLY must not create missing file");
    if (h_miss) RegCloseKey((HKEY)h_miss);
    DeleteFileW(miss_path);

    /* 3. REG_APP_HIVE_OPEN_READ_ONLY with write access rejected with STATUS_ACCESS_DENIED */
    HANDLE h_wr = NULL;
    st = pLoadEx(NULL, &foa, 0x10u | 0x2000u, NULL, NULL, KEY_ALL_ACCESS, &h_wr, NULL);
    CHECK(st == ST_ACCESS_DENIED && h_wr == NULL,
          "H8S-4: OPEN_READ_ONLY with KEY_ALL_ACCESS st=0x%lx", (unsigned long)st);
    if (h_wr) RegCloseKey((HKEY)h_wr);

    /* 4. REG_APP_HIVE_OPEN_READ_ONLY with MAXIMUM_ALLOWED succeeds read-only */
    HANDLE h_ro = NULL;
    st = pLoadEx(NULL, &foa, 0x10u | 0x2000u, NULL, NULL, MAXIMUM_ALLOWED, &h_ro, NULL);
    CHECK(st == ST_SUCCESS && h_ro != NULL,
          "H8S-4: OPEN_READ_ONLY with MAXIMUM_ALLOWED st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS && h_ro) {
        DWORD got = 0, gsz = sizeof(got), type = 0;
        LONG rc = RegQueryValueExW((HKEY)h_ro, L"Marker", NULL, &type, (BYTE *)&got, &gsz);
        CHECK(rc == ERROR_SUCCESS && type == REG_DWORD && got == 0x51A5A123u,
              "H8S-4: OPEN_READ_ONLY read Marker rc=%ld got=0x%lx", (long)rc, (unsigned long)got);
        DWORD v2 = 99;
        LONG wrc = RegSetValueExW((HKEY)h_ro, L"Denied", 0, REG_DWORD, (const BYTE *)&v2, sizeof(v2));
        CHECK(wrc == ERROR_ACCESS_DENIED, "H8S-4: OPEN_READ_ONLY blocks RegSetValueExW wrc=%ld", (long)wrc);
        RegCloseKey((HKEY)h_ro);
    }

    /* 5. NtUnloadKeyEx signals Event on success, and does NOT signal Event on failure */
    WCHAR key_name[128];
    swprintf(key_name, 128, L"\\Registry\\Machine\\TitaniaH8S4_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ ku; init_ustr(&ku, key_name);
    OA_ koa; init_oa(&koa, &ku);
    st = pLoad(&koa, &foa);
    CHECK(st == ST_SUCCESS, "H8S-4: NtLoadKey for unload test st=0x%lx", (unsigned long)st);
    if (st == ST_SUCCESS) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL && WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "H8S-4: event starts unsignaled");
        st = pUnloadEx(&koa, ev);
        CHECK(st == ST_SUCCESS, "H8S-4: NtUnloadKeyEx st=0x%lx", (unsigned long)st);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "H8S-4: NtUnloadKeyEx signaled Event");
        ResetEvent(ev);
        /* Second unload fails -> Event must remain unsignaled */
        st = pUnloadEx(&koa, ev);
        CHECK(st == ST_OBJECT_NAME_NOT_FOUND, "H8S-4: second NtUnloadKeyEx st=0x%lx", (unsigned long)st);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "H8S-4: failed NtUnloadKeyEx must not signal Event");
        CloseHandle(ev);
    }

    DeleteFileW(hive_path);
}

static void test_h8s9_restore_key_err(HMODULE nt, const WCHAR *tmp_dir)
{
    NtRestoreKey_t pRestore = (NtRestoreKey_t)(void *)GetProcAddress(nt, "NtRestoreKey");
    CHECK(pRestore != NULL, "H8S-9: resolve NtRestoreKey");
    if (!pRestore) return;

    WCHAR subkey[128];
    swprintf(subkey, 128, L"Software\\TitaniaH8S9_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "H8S-9: create temp key rc=%ld", (long)rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\h8s9_wo.hiv", tmp_dir);

    /* Write-only file handle (no FILE_READ_DATA): ReadFile fails on chunk 0 with ERROR_ACCESS_DENIED */
    HANDLE hwo = CreateFileW(fpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hwo != INVALID_HANDLE_VALUE, "H8S-9: open write-only file");
    if (hwo != INVALID_HANDLE_VALUE) {
        NTSTATUS_ st = pRestore((HANDLE)hk, hwo, 0);
        CHECK(st == ST_ACCESS_DENIED, "H8S-9: NtRestoreKey write-only handle st=0x%lx (expected STATUS_ACCESS_DENIED)", (unsigned long)st);
        CloseHandle(hwo);
    }

    /* Empty readable file still returns STATUS_REGISTRY_CORRUPT */
    HANDLE hro = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hro != INVALID_HANDLE_VALUE, "H8S-9: open empty readable file");
    if (hro != INVALID_HANDLE_VALUE) {
        NTSTATUS_ st = pRestore((HANDLE)hk, hro, 0);
        CHECK(st == ST_REGISTRY_CORRUPT, "H8S-9: NtRestoreKey empty readable file st=0x%lx (expected STATUS_REGISTRY_CORRUPT)", (unsigned long)st);
        CloseHandle(hro);
    }

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
    DeleteFileW(fpath);
}

static void test_h8v3_path_make_unique_long(const WCHAR *tmp_dir)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    PathMakeUniqueName_t pMake = sh ? (PathMakeUniqueName_t)(void *)GetProcAddress(sh, "PathMakeUniqueName") : NULL;
    CHECK(pMake != NULL, "H8V-3: resolve shell32!PathMakeUniqueName");
    if (!pMake) { if (sh) FreeLibrary(sh); return; }

    /* Build a nested directory path > 270 characters inside tmp_dir */
    WCHAR dirs[6][512];
    int depth = 0;
    swprintf(dirs[0], 512, L"%ls\\longdir_segment_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", tmp_dir);
    CreateDirectoryW(dirs[0], NULL);
    depth = 1;
    while (wcslen(dirs[depth - 1]) < 275 && depth < 6) {
        swprintf(dirs[depth], 512, L"%ls\\segment_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb_%d", dirs[depth - 1], depth);
        CreateDirectoryW(dirs[depth], NULL);
        depth++;
    }
    const WCHAR *long_dir = dirs[depth - 1];
    CHECK(wcslen(long_dir) >= 275, "H8V-3: built >275-char dir len=%lu", (unsigned long)wcslen(long_dir));

    WCHAR out1[512] = { 0 };
    BOOL ok1 = pMake(out1, 512, L"short.txt", L"longfile.txt", long_dir);
    WCHAR exp1[512];
    swprintf(exp1, 512, L"%ls\\longfile.txt", long_dir);
    CHECK(ok1 && wcscmp(out1, exp1) == 0, "H8V-3: PathMakeUniqueName >260 chars ok=%d len=%lu", (int)ok1, (unsigned long)wcslen(out1));

    /* Create out1 and verify collision increments to "longfile (2).txt" past 260 chars */
    HANDLE hf = CreateFileW(exp1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H8V-3: create >260-char file err=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        WCHAR out2[512] = { 0 };
        BOOL ok2 = pMake(out2, 512, L"short.txt", L"longfile.txt", long_dir);
        WCHAR exp2[512];
        swprintf(exp2, 512, L"%ls\\longfile (2).txt", long_dir);
        CHECK(ok2 && wcscmp(out2, exp2) == 0, "H8V-3: PathMakeUniqueName >260 collision ok=%d", (int)ok2);
        DeleteFileW(exp1);
    }

    /* Smaller cchMax than needed must fail cleanly */
    WCHAR small_out[200] = { 0 };
    CHECK(!pMake(small_out, 200, L"short.txt", L"longfile.txt", long_dir), "H8V-3: small cchMax returns FALSE");

    for (int i = depth - 1; i >= 0; i--) RemoveDirectoryW(dirs[i]);
    FreeLibrary(sh);
}

static void test_h8u12_flush_vm_iosb_pad(HMODULE nt, const WCHAR *tmp_dir)
{
    NtFlushVirtualMemory_t pFlush = (NtFlushVirtualMemory_t)(void *)GetProcAddress(nt, "NtFlushVirtualMemory");
    CHECK(pFlush != NULL, "H8U-12: resolve NtFlushVirtualMemory");
    if (!pFlush) return;

    WCHAR fpath[MAX_PATH];
    swprintf(fpath, MAX_PATH, L"%ls\\h8u12_map.dat", tmp_dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H8U-12: create map file");
    if (hf == INVALID_HANDLE_VALUE) return;

    BYTE page[4096];
    memset(page, 0x42, sizeof(page));
    DWORD wr = 0;
    WriteFile(hf, page, sizeof(page), &wr, NULL);

    HANDLE hm = CreateFileMappingW(hf, NULL, PAGE_READWRITE, 0, sizeof(page), NULL);
    CHECK(hm != NULL, "H8U-12: CreateFileMappingW");
    if (hm) {
        void *view = MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(page));
        CHECK(view != NULL, "H8U-12: MapViewOfFile");
        if (view) {
            unsigned char iosb[16];
            memset(iosb, 0xDD, sizeof(iosb));
            void *base = view;
            SIZE_T sz = sizeof(page);
            NTSTATUS_ st = pFlush(GetCurrentProcess(), &base, &sz, iosb);
            CHECK(st == ST_SUCCESS, "H8U-12: NtFlushVirtualMemory st=0x%lx", (unsigned long)st);
            NTSTATUS_ io_st = -1;
            ULONG_PTR io_info = 12345;
            memcpy(&io_st, iosb, sizeof(io_st));
            memcpy(&io_info, iosb + sizeof(void *), sizeof(io_info));
            CHECK(io_st == 0 && io_info == 0, "H8U-12: IOSB Status=0x%lx Info=%lu", (unsigned long)io_st, (unsigned long)io_info);
#ifdef _WIN64
            CHECK(iosb[4] == 0xDD && iosb[5] == 0xDD && iosb[6] == 0xDD && iosb[7] == 0xDD,
                  "H8U-12: x64 IOSB +4..+7 padding clobbered: %02X %02X %02X %02X",
                  iosb[4], iosb[5], iosb[6], iosb[7]);
#endif
            UnmapViewOfFile(view);
        }
        CloseHandle(hm);
    }
    CloseHandle(hf);
    DeleteFileW(fpath);
}

int main(void)
{
    int argc = 0;
    LPWSTR *argv = NULL;
    typedef LPWSTR *(WINAPI *CmdLineToArgvW_t)(LPCWSTR, int *);
    HMODULE sh = LoadLibraryA("shell32.dll");
    CmdLineToArgvW_t pArgv = sh ? (CmdLineToArgvW_t)(void *)GetProcAddress(sh, "CommandLineToArgvW") : NULL;
    if (pArgv) argv = pArgv(GetCommandLineW(), &argc);
    if (argv && argc >= 3 && wcscmp(argv[1], L"--child-app-hive") == 0) {
        int rc = run_child_app_hive_probe(argv[2]);
        LocalFree(argv);
        if (sh) FreeLibrary(sh);
        return rc;
    }
    if (argv) LocalFree(argv);
    if (sh) FreeLibrary(sh);

    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    if (!nt) return 1;

    WCHAR base_tmp[MAX_PATH], tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, base_tmp);
    swprintf(tmp_dir, MAX_PATH, L"%lsh8_w4c_%lu", base_tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmp_dir, NULL);

    test_h8u3_ldr_res_datafile(nt, tmp_dir);
    test_h8s4_load_unload_key_ex(nt, tmp_dir);
    test_h8s9_restore_key_err(nt, tmp_dir);
    test_h8v3_path_make_unique_long(tmp_dir);
    test_h8u12_flush_vm_iosb_pad(nt, tmp_dir);

    RemoveDirectoryW(tmp_dir);

    if (g_fails) {
        fprintf(stderr, "TEST_H8_W4C_LDR_NTDLL_FS_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H8_W4C_LDR_NTDLL_FS_1440 OK\n");
    return 0;
}
