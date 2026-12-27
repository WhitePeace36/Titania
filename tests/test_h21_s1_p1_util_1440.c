/*
 * Regression tests for Bug Hunt 21 Slice 1 remaining P1/P2 core & util fixes:
 *  - Sec 18 src/kernelbase_win10_sec.cpp (H21-S1-21): SetProtectedPolicy (>4096),
 *    RegisterBadMemoryNotification (>1024), SubscribeEdpEnabledStateChange (>1024)
 *  - Sec 19 src/ntdll_ldr.cpp (H21-S1-22): LdrEnumResources (>65536 entries)
 *  - Sec 26 src/proton_ntdll.cpp (H21-S1-32): wine_get_unix_file_name &
 *    wine_nt_to_unix_file_name on paths >1024 WCHARs
 *  - Sec 29 src/util/gdeflate.h (H21-S1-35): multi-tile GDeflate compress/decompress
 *  - Sec 30 src/util/ldr_walk.h (H21-S1-36): EnumProcessModules >4096 modules & cycle guard
 *  - Sec 31 src/iocp.cpp (H21-S1-37): shared cross-process IOCP under SIGUSR1 noise
 *  - Sec 32 src/ntdll_rtl_str_ext.cpp (H21-S1-38): bootstat.dat open/write/truncate round-trip
 *  - Sec 33 src/ntdll_syscalls_ext.cpp (H21-S1-39): NtWow64{Read,Write}VirtualMemory64 (i386)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL L%d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ---- Sec 18: kernelbase_win10_sec.cpp ---- */
static void dummy_cb(void) {}

static void test_kernelbase_win10_sec(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    if (!kb) kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "load kernelbase.dll");
    if (!kb) return;

    BOOL (WINAPI *pSetPolicy)(const GUID *, ULONG_PTR, ULONG_PTR *) =
        (void *)GetProcAddress(kb, "SetProtectedPolicy");
    BOOL (WINAPI *pQueryPolicy)(const GUID *, ULONG_PTR *) =
        (void *)GetProcAddress(kb, "QueryProtectedPolicy");
    void *(WINAPI *pRegBadMem)(void *) =
        (void *)GetProcAddress(kb, "RegisterBadMemoryNotification");
    BOOL (WINAPI *pUnregBadMem)(void *) =
        (void *)GetProcAddress(kb, "UnregisterBadMemoryNotification");
    LONG (WINAPI *pSubEdp)(void *, void *, void **) =
        (void *)GetProcAddress(kb, "SubscribeEdpEnabledStateChange");
    LONG (WINAPI *pUnsubEdp)(void *) =
        (void *)GetProcAddress(kb, "UnsubscribeEdpEnabledStateChange");

    CHECK(pSetPolicy && pQueryPolicy && pRegBadMem && pUnregBadMem && pSubEdp && pUnsubEdp,
          "resolve kernelbase win10 sec exports");
    if (!(pSetPolicy && pQueryPolicy && pRegBadMem && pUnregBadMem && pSubEdp && pUnsubEdp)) return;

    /* 1a. SetProtectedPolicy / QueryProtectedPolicy > 4096 entries */
    int pol_fail = 0;
    for (uint32_t i = 0; i < 4100u; i++) {
        GUID g = { 0x51A00000u + i, 0x1440u, 0x4000u, { 0x80, 0x01, 0, 0, 0, 0, 0, 1 } };
        ULONG_PTR oldv = 0xDEADu;
        if (!pSetPolicy(&g, (ULONG_PTR)(0x10000u + i), &oldv) || oldv != 0) {
            pol_fail++;
            if (pol_fail == 1) CHECK(0, "SetProtectedPolicy failed at i=%u", i);
        }
    }
    CHECK(pol_fail == 0, "SetProtectedPolicy 4100 entries (failed=%d)", pol_fail);
    for (uint32_t idx = 0; idx < 4u; idx++) {
        uint32_t i = (idx == 0) ? 0u : (idx == 1) ? 4095u : (idx == 2) ? 4096u : 4099u;
        GUID g = { 0x51A00000u + i, 0x1440u, 0x4000u, { 0x80, 0x01, 0, 0, 0, 0, 0, 1 } };
        ULONG_PTR got = 0;
        CHECK(pQueryPolicy(&g, &got) && got == (ULONG_PTR)(0x10000u + i),
              "QueryProtectedPolicy i=%u got=%lu", i, (unsigned long)got);
    }

    /* 1b. RegisterBadMemoryNotification > 1024 entries (crosses 1109->2357 prime rehash) */
    void *bm[1200];
    memset(bm, 0, sizeof bm);
    int bm_fail = 0;
    for (int i = 0; i < 1200; i++) {
        bm[i] = pRegBadMem((void *)dummy_cb);
        if (!bm[i]) {
            bm_fail++;
            if (bm_fail == 1) CHECK(0, "RegisterBadMemoryNotification failed at i=%d", i);
        }
    }
    CHECK(bm_fail == 0, "RegisterBadMemoryNotification 1200 entries (failed=%d)", bm_fail);
    CHECK(bm[0] && bm[1199] && bm[0] != bm[1199], "BadMem handles distinct");
    int bm_unreg_fail = 0;
    for (int i = 0; i < 1200; i++) {
        if (bm[i] && !pUnregBadMem(bm[i])) bm_unreg_fail++;
    }
    CHECK(bm_unreg_fail == 0, "UnregisterBadMemoryNotification 1200 entries (failed=%d)", bm_unreg_fail);

    /* 1c. SubscribeEdpEnabledStateChange > 1024 entries (crosses 1109->2357 prime rehash) */
    void *edp[1200];
    memset(edp, 0, sizeof edp);
    int edp_fail = 0;
    for (int i = 0; i < 1200; i++) {
        LONG rc = pSubEdp((void *)dummy_cb, (void *)(uintptr_t)i, &edp[i]);
        if (rc != ERROR_SUCCESS || !edp[i]) {
            edp_fail++;
            if (edp_fail == 1) CHECK(0, "SubscribeEdpEnabledStateChange failed at i=%d rc=%ld", i, (long)rc);
        }
    }
    CHECK(edp_fail == 0, "SubscribeEdpEnabledStateChange 1200 entries (failed=%d)", edp_fail);
    CHECK(edp[0] && edp[1199] && edp[0] != edp[1199], "EDP handles distinct");
    int edp_unsub_fail = 0;
    for (int i = 0; i < 1200; i++) {
        if (edp[i] && pUnsubEdp(edp[i]) != ERROR_SUCCESS) edp_unsub_fail++;
    }
    CHECK(edp_unsub_fail == 0, "UnsubscribeEdpEnabledStateChange 1200 entries (failed=%d)", edp_unsub_fail);
}

/* ---- Sec 19: ntdll_ldr.cpp LdrEnumResources (>65536) ---- */
typedef struct {
    union {
        ULONG_PTR NameOrId;
        void *Name;
        struct { USHORT Id; USHORT NameIsPresent; };
    } Path[3];
    void *Data;
    ULONG Size;
    ULONG Reserved;
} LDR_ENUM_RES_ENTRY_T;

static void test_ldr_enum_resources_uncapped(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pLdrEnumResources)(HMODULE, const ULONG_PTR *, ULONG, ULONG *, LDR_ENUM_RES_ENTRY_T *) =
        (void *)GetProcAddress(nt, "LdrEnumResources");
    CHECK(pLdrEnumResources != NULL, "resolve LdrEnumResources");
    if (!pLdrEnumResources) return;

    /* Build a minimal in-memory PE with 2 Types x 32800 Names x 1 Lang = 65600 resources */
    const uint32_t kNamesPerType = 32800u;
    const uint32_t kTotalRes = kNamesPerType * 2u; /* 65600 > 65536 */
    const uint32_t kType1Off = 0x40u;
    const uint32_t kDirSize  = 16u + kNamesPerType * 8u; /* 262416 */
    const uint32_t kType2Off = kType1Off + kDirSize;
    const uint32_t kLangOff  = kType2Off + kDirSize;
    const uint32_t kDataOff  = kLangOff + 32u;
    const uint32_t kPayOff   = kDataOff + 32u;
    const uint32_t kRsrcSize = (kPayOff + 0x1000u) & ~0xFFFu;
    const uint32_t kImgSize  = 0x1000u + kRsrcSize;

    uint8_t *img = (uint8_t *)VirtualAlloc(NULL, kImgSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(img != NULL, "VirtualAlloc synthetic PE (%u B)", kImgSize);
    if (!img) return;
    memset(img, 0, kImgSize);

    /* DOS + PE32/PE32+ header */
    img[0] = 'M'; img[1] = 'Z';
    *(uint32_t *)(img + 0x3C) = 0x80u;
    uint8_t *peh = img + 0x80u;
    memcpy(peh, "PE\0\0", 4);
#ifdef _WIN64
    *(uint16_t *)(peh + 4)  = 0x8664u;
    *(uint16_t *)(peh + 20) = 0xF0u;
#else
    *(uint16_t *)(peh + 4)  = 0x014Cu;
    *(uint16_t *)(peh + 20) = 0xE0u;
#endif
    *(uint16_t *)(peh + 6)  = 1u;
    *(uint16_t *)(peh + 22) = 0x2022u;

    uint8_t *opt = peh + 24;
#ifdef _WIN64
    *(uint16_t *)(opt + 0)   = 0x020Bu;
    *(uint32_t *)(opt + 108) = 16u;
    uint8_t *dd = opt + 112;
    uint8_t *sec = opt + 0xF0u;
#else
    *(uint16_t *)(opt + 0)   = 0x010Bu;
    *(uint32_t *)(opt + 92)  = 16u;
    uint8_t *dd = opt + 96;
    uint8_t *sec = opt + 0xE0u;
#endif
    *(uint32_t *)(opt + 32) = 0x1000u; /* SectionAlignment */
    *(uint32_t *)(opt + 36) = 0x1000u; /* FileAlignment */
    *(uint32_t *)(opt + 56) = kImgSize;
    *(uint32_t *)(opt + 60) = 0x1000u;
    *(uint32_t *)(dd + 16)  = 0x1000u;   /* DataDirectory[2] Resource RVA */
    *(uint32_t *)(dd + 20)  = kRsrcSize; /* DataDirectory[2] Resource Size */

    memcpy(sec, ".rsrc\0\0\0", 8);
    *(uint32_t *)(sec + 8)  = kRsrcSize;
    *(uint32_t *)(sec + 12) = 0x1000u;
    *(uint32_t *)(sec + 16) = kRsrcSize;
    *(uint32_t *)(sec + 20) = 0x1000u;

    uint8_t *rs = img + 0x1000u;
    /* Root: 2 types (10 and 11) */
    *(uint16_t *)(rs + 14) = 2u;
    *(uint32_t *)(rs + 16) = 10u; *(uint32_t *)(rs + 20) = 0x80000000u | kType1Off;
    *(uint32_t *)(rs + 24) = 11u; *(uint32_t *)(rs + 28) = 0x80000000u | kType2Off;

    /* Type 10 and Type 11 Name dirs: 32800 ID entries each -> shared Lang dir */
    *(uint16_t *)(rs + kType1Off + 14) = (uint16_t)kNamesPerType;
    *(uint16_t *)(rs + kType2Off + 14) = (uint16_t)kNamesPerType;
    for (uint32_t i = 0; i < kNamesPerType; i++) {
        *(uint32_t *)(rs + kType1Off + 16u + i * 8u)      = i + 1u;
        *(uint32_t *)(rs + kType1Off + 16u + i * 8u + 4u) = 0x80000000u | kLangOff;
        *(uint32_t *)(rs + kType2Off + 16u + i * 8u)      = i + 1u;
        *(uint32_t *)(rs + kType2Off + 16u + i * 8u + 4u) = 0x80000000u | kLangOff;
    }

    /* Shared Lang dir: 1 entry (0x0409) -> DataEntry */
    *(uint16_t *)(rs + kLangOff + 14) = 1u;
    *(uint32_t *)(rs + kLangOff + 16) = 0x0409u;
    *(uint32_t *)(rs + kLangOff + 20) = kDataOff;

    /* Shared DataEntry + 4-byte payload */
    *(uint32_t *)(rs + kDataOff)     = 0x1000u + kPayOff;
    *(uint32_t *)(rs + kDataOff + 4) = 4u;
    memcpy(rs + kPayOff, "H21!", 4);

    ULONG cnt = 0;
    NTSTATUS st = pLdrEnumResources((HMODULE)img, NULL, 0, &cnt, NULL);
    CHECK(st == (NTSTATUS)0xC0000004 && cnt == kTotalRes,
          "LdrEnumResources count query: st=0x%lx cnt=%lu (want %u)",
          (unsigned long)st, (unsigned long)cnt, kTotalRes);

    LDR_ENUM_RES_ENTRY_T *ents = (LDR_ENUM_RES_ENTRY_T *)VirtualAlloc(
        NULL, (size_t)kTotalRes * sizeof(*ents), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ents != NULL, "VirtualAlloc LdrEnumResources out array");
    if (ents) {
        cnt = kTotalRes;
        st = pLdrEnumResources((HMODULE)img, NULL, 0, &cnt, ents);
        CHECK(st == 0 && cnt == kTotalRes,
              "LdrEnumResources full: st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
        if (st == 0 && cnt == kTotalRes) {
            CHECK(ents[0].Path[0].NameOrId == 10 && ents[0].Path[1].NameOrId == 1 && ents[0].Size == 4,
                  "LdrEnumResources entry[0]");
            CHECK(ents[kTotalRes - 1u].Path[0].NameOrId == 11 &&
                  ents[kTotalRes - 1u].Path[1].NameOrId == kNamesPerType &&
                  ents[kTotalRes - 1u].Size == 4,
                  "LdrEnumResources entry[last]");
        }
        VirtualFree(ents, 0, MEM_RELEASE);
    }

    VirtualFree(img, 0, MEM_RELEASE);
}

/* ---- Sec 26: proton_ntdll.cpp long paths (>1024 WCHARs) ---- */
static void test_proton_long_paths(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    char *(__cdecl *pWineGetUnix)(const WCHAR *) =
        (void *)GetProcAddress(k32, "wine_get_unix_file_name");
    NTSTATUS (WINAPI *pWineNtToUnix)(const OBJECT_ATTRIBUTES *, char *, ULONG *, UINT) =
        (void *)GetProcAddress(nt, "wine_nt_to_unix_file_name");
    CHECK(pWineGetUnix && pWineNtToUnix, "resolve wine path helpers");
    if (!pWineGetUnix || !pWineNtToUnix) return;

    WCHAR base[MAX_PATH];
    DWORD bn = GetTempPathW(MAX_PATH, base);
    CHECK(bn > 0 && bn < MAX_PATH, "GetTempPathW");
    if (!bn) return;

    /* Create nested directory chain so plain DOS path exceeds 1100 WCHARs */
    const int kDepth = 20;
    WCHAR *dirs[20];
    WCHAR cur[2048];
    swprintf(cur, 2048, L"\\\\?\\%sh21p_%lu", base, (unsigned long)GetCurrentProcessId());
    if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        CHECK(0, "CreateDirectoryW root");
        return;
    }
    int created = 0;
    for (int i = 0; i < kDepth; i++) {
        size_t len = wcslen(cur);
        swprintf(cur + len, 2048 - len, L"\\d%02d_0123456789abcdef0123456789abcdef0123456789abcdef", i);
        dirs[i] = _wcsdup(cur);
        if (!CreateDirectoryW(cur, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
            CHECK(0, "CreateDirectoryW depth %d", i);
            break;
        }
        created++;
    }
    CHECK(created == kDepth, "created deep dir tree (%d/%d)", created, kDepth);

    if (created == kDepth) {
        /* Plain DOS path (NO \\?\ prefix) > 1100 WCHARs -> hits GetFullPathNameW branch */
        const WCHAR *plain_dir = cur + 4; /* strip "\\?\" */
        WCHAR plain_file[2048];
        swprintf(plain_file, 2048, L"%s\\leaf.txt", plain_dir);
        CHECK(wcslen(plain_file) > 1100, "plain_file len=%u > 1100", (unsigned)wcslen(plain_file));

        char *ux = pWineGetUnix(plain_file);
        CHECK(ux != NULL, "wine_get_unix_file_name on >1100 WCHAR plain DOS path");
        if (ux) {
            size_t ulen = strlen(ux);
            CHECK(ulen > 9 && strcmp(ux + ulen - 9, "/leaf.txt") == 0,
                  "wine_get_unix_file_name suffix check");
            HeapFree(GetProcessHeap(), 0, ux);
        }

        /* Extended-length \\?\ path > 1100 WCHARs -> hits try_narrow direct branch */
        WCHAR verb_file[2048];
        swprintf(verb_file, 2048, L"%s\\leaf.txt", cur);
        char *uxv = pWineGetUnix(verb_file);
        CHECK(uxv != NULL, "wine_get_unix_file_name on >1100 WCHAR \\\\?\\ path");
        if (uxv) {
            size_t ulen = strlen(uxv);
            CHECK(ulen > 9 && strcmp(uxv + ulen - 9, "/leaf.txt") == 0,
                  "wine_get_unix_file_name \\\\?\\ suffix check");
            HeapFree(GetProcessHeap(), 0, uxv);
        }

        /* Open deep directory handle -> wine_nt_to_unix_file_name with RootDirectory > 1100 WCHARs */
        HANDLE hdir = CreateFileW(cur, FILE_LIST_DIRECTORY | SYNCHRONIZE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(hdir != INVALID_HANDLE_VALUE, "open deep directory handle");
        if (hdir != INVALID_HANDLE_VALUE) {
            WCHAR rel[] = L"leaf.txt";
            UNICODE_STRING us;
            us.Buffer = rel;
            us.Length = (USHORT)(wcslen(rel) * sizeof(WCHAR));
            us.MaximumLength = us.Length + sizeof(WCHAR);
            OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof oa);
            oa.Length = sizeof oa;
            oa.RootDirectory = hdir;
            oa.ObjectName = &us;
            char out[4096];
            ULONG out_sz = sizeof out;
            NTSTATUS st = pWineNtToUnix(&oa, out, &out_sz, 3 /* FILE_OPEN_IF */);
            CHECK(st == (NTSTATUS)0xC000000F /* STATUS_NO_SUCH_FILE */ || st == 0,
                  "wine_nt_to_unix_file_name deep RootDirectory st=0x%lx", (unsigned long)st);
            if (st == (NTSTATUS)0xC000000F || st == 0) {
                size_t olen = strlen(out);
                CHECK(olen > 9 && strcmp(out + olen - 9, "/leaf.txt") == 0,
                      "wine_nt_to_unix_file_name suffix check");
            }
            CloseHandle(hdir);
        }
    }

    /* Cleanup deep tree from bottom up */
    for (int i = created - 1; i >= 0; i--) {
        RemoveDirectoryW(dirs[i]);
        free(dirs[i]);
    }
    swprintf(cur, 2048, L"\\\\?\\%sh21p_%lu", base, (unsigned long)GetCurrentProcessId());
    RemoveDirectoryW(cur);
}

/* ---- Sec 29: util/gdeflate.h multi-tile round-trip ---- */
typedef struct IDStorageCompressionCodec_T {
    const struct {
        HRESULT (WINAPI *QueryInterface)(struct IDStorageCompressionCodec_T *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(struct IDStorageCompressionCodec_T *);
        ULONG   (WINAPI *Release)(struct IDStorageCompressionCodec_T *);
        HRESULT (WINAPI *CompressBuffer)(struct IDStorageCompressionCodec_T *, const void *, size_t, INT32, void *, size_t, size_t *);
        HRESULT (WINAPI *DecompressBuffer)(struct IDStorageCompressionCodec_T *, const void *, size_t, void *, size_t, size_t *);
        size_t  (WINAPI *CompressBufferBound)(struct IDStorageCompressionCodec_T *, size_t);
    } *lpVtbl;
} IDStorageCompressionCodec_T;

static void test_gdeflate_multitile(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    CHECK(ds != NULL, "load dstorage.dll");
    if (!ds) return;
    HRESULT (WINAPI *pCreate)(UINT8, UINT32, REFIID, void **) =
        (void *)GetProcAddress(ds, "DStorageCreateCompressionCodec");
    CHECK(pCreate != NULL, "resolve DStorageCreateCompressionCodec");
    if (!pCreate) return;

    GUID iid = { 0x84ef5121, 0x9b43, 0x4d03, { 0xb5, 0xc1, 0xcc, 0x34, 0x60, 0x6b, 0x26, 0x2d } };
    IDStorageCompressionCodec_T *codec = NULL;
    HRESULT hr = pCreate(1 /* GDEFLATE */, 2, &iid, (void **)&codec);
    CHECK(hr == S_OK && codec != NULL, "DStorageCreateCompressionCodec hr=0x%lx", (unsigned long)hr);
    if (!codec) return;

    /* 8 tiles + tail = 530 KiB: exercises multi-threaded decompress + both dynamic & stored tiles */
    const size_t kSrcLen = 8u * 65536u + 12345u;
    uint8_t *src = (uint8_t *)malloc(kSrcLen);
    uint8_t *dec = (uint8_t *)malloc(kSrcLen);
    size_t bound = codec->lpVtbl->CompressBufferBound(codec, kSrcLen);
    uint8_t *cmp = bound ? (uint8_t *)malloc(bound) : NULL;
    CHECK(src && dec && cmp && bound >= kSrcLen, "alloc gdeflate buffers");
    if (src && dec && cmp) {
        /* Mix compressible tiles (0..5) and incompressible pseudo-random tiles (6..8) */
        uint32_t rng = 0x12345678u;
        for (size_t i = 0; i < kSrcLen; i++) {
            if (i < 6u * 65536u) src[i] = (uint8_t)((i / 17u) ^ ((i % 29u) * 3u));
            else { rng = rng * 1664525u + 1013904223u; src[i] = (uint8_t)(rng >> 24); }
        }
        size_t cmp_sz = 0, dec_sz = 0;
        hr = codec->lpVtbl->CompressBuffer(codec, src, kSrcLen, 0, cmp, bound, &cmp_sz);
        CHECK(hr == S_OK && cmp_sz > 8 && cmp_sz <= bound,
              "GDeflate CompressBuffer 8+ tiles hr=0x%lx cmp_sz=%lu", (unsigned long)hr, (unsigned long)cmp_sz);
        if (hr == S_OK) {
            memset(dec, 0, kSrcLen);
            hr = codec->lpVtbl->DecompressBuffer(codec, cmp, cmp_sz, dec, kSrcLen, &dec_sz);
            CHECK(hr == S_OK && dec_sz == kSrcLen && memcmp(src, dec, kSrcLen) == 0,
                  "GDeflate DecompressBuffer 8+ tiles hr=0x%lx dec_sz=%lu", (unsigned long)hr, (unsigned long)dec_sz);
        }
    }
    free(src); free(dec); free(cmp);
    codec->lpVtbl->Release(codec);
}

/* ---- Sec 30: util/ldr_walk.h (>4096 modules + cycle guard) ---- */
typedef struct {
    LIST_ENTRY load, mem, init;
    void *base, *entry;
    ULONG size;
    UNICODE_STRING full, name;
} SYNTH_LDR_T;

static LIST_ENTRY *get_ldr_head(void)
{
#ifdef _WIN64
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    return (LIST_ENTRY *)(*(BYTE **)(peb + 0x18) + 0x10);
#else
    BYTE *peb = (BYTE *)__readfsdword(0x30);
    return (LIST_ENTRY *)(*(BYTE **)(peb + 0x0C) + 0x0C);
#endif
}

static void link_after(LIST_ENTRY *at, LIST_ENTRY *e)
{
    e->Flink = at->Flink;
    e->Blink = at;
    at->Flink->Blink = e;
    at->Flink = e;
}

static int run_child_many_mods(void)
{
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, getenv("TT_H21_READY"));
    HANDLE stop  = OpenEventA(SYNCHRONIZE, FALSE, getenv("TT_H21_STOP"));
    if (!ready || !stop) return 2;

    const int kCount = 4200;
    SYNTH_LDR_T *arr = (SYNTH_LDR_T *)calloc((size_t)kCount, sizeof(*arr));
    static WCHAR fname[] = L"C:\\h21\\m.dll";
    static WCHAR bname[] = L"m.dll";
    if (!arr) return 3;

    LIST_ENTRY *head = get_ldr_head();
    LIST_ENTRY *orig_last = head->Blink;
    for (int i = 0; i < kCount; i++) {
        arr[i].base = (void *)(uintptr_t)(0x10000000u + (uint32_t)i * 0x1000u);
        arr[i].size = 0x1000u;
        arr[i].full.Buffer = fname;
        arr[i].full.Length = arr[i].full.MaximumLength = (USHORT)(wcslen(fname) * 2u);
        arr[i].name.Buffer = bname;
        arr[i].name.Length = arr[i].name.MaximumLength = (USHORT)(wcslen(bname) * 2u);
        link_after(head->Blink, &arr[i].load);
    }

    SetEvent(ready);
    WaitForSingleObject(stop, 20000);
    head->Blink = orig_last;
    orig_last->Flink = head;
    free(arr);
    CloseHandle(ready);
    CloseHandle(stop);
    return 0;
}

static int run_child_cyclic_mods(void)
{
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, getenv("TT_H21_READY"));
    HANDLE stop  = OpenEventA(SYNCHRONIZE, FALSE, getenv("TT_H21_STOP"));
    if (!ready || !stop) return 2;

    SYNTH_LDR_T arr[6];
    memset(arr, 0, sizeof arr);
    static WCHAR fname[] = L"C:\\h21\\c.dll";
    static WCHAR bname[] = L"c.dll";
    LIST_ENTRY *head = get_ldr_head();
    LIST_ENTRY *orig_last = head->Blink;
    for (int i = 0; i < 6; i++) {
        arr[i].base = (void *)(uintptr_t)(0x20000000u + (uint32_t)i * 0x1000u);
        arr[i].size = 0x1000u;
        arr[i].full.Buffer = fname;
        arr[i].full.Length = arr[i].full.MaximumLength = (USHORT)(wcslen(fname) * 2u);
        arr[i].name.Buffer = bname;
        arr[i].name.Length = arr[i].name.MaximumLength = (USHORT)(wcslen(bname) * 2u);
        link_after(head->Blink, &arr[i].load);
    }
    /* Introduce a cycle: arr[5].Flink -> &arr[2].load */
    arr[5].load.Flink = &arr[2].load;

    SetEvent(ready);
    WaitForSingleObject(stop, 20000);
    head->Blink = orig_last;
    orig_last->Flink = head;
    CloseHandle(ready);
    CloseHandle(stop);
    return 0;
}

static void test_ldr_walk_uncapped_and_cycle(void)
{
    HMODULE psapi = LoadLibraryA("psapi.dll");
    BOOL (WINAPI *pEnumMods)(HANDLE, HMODULE *, DWORD, DWORD *) =
        psapi ? (void *)GetProcAddress(psapi, "EnumProcessModules") : NULL;
    CHECK(pEnumMods != NULL, "resolve EnumProcessModules");
    if (!pEnumMods) return;

    char ev_ready[64], ev_stop[64];
    snprintf(ev_ready, sizeof ev_ready, "tt_h21_rdy_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(ev_stop, sizeof ev_stop, "tt_h21_stp_%lu", (unsigned long)GetCurrentProcessId());
    SetEnvironmentVariableA("TT_H21_READY", ev_ready);
    SetEnvironmentVariableA("TT_H21_STOP", ev_stop);

    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, ev_ready);
    HANDLE stop  = CreateEventA(NULL, TRUE, FALSE, ev_stop);
    CHECK(ready && stop, "create sync events");
    if (!ready || !stop) return;

    char exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameA(NULL, exe, MAX_PATH);

    /* 5a. Child with 4200 synthetic LDR entries (> old 4096 cap) */
    {
        snprintf(cmd, sizeof cmd, "\"%s\" --many-mods", exe);
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn --many-mods");
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(ready, 15000) == WAIT_OBJECT_0, "wait --many-mods ready");
            HMODULE *buf = (HMODULE *)malloc(5000 * sizeof(HMODULE));
            DWORD need = 0;
            BOOL ok = buf && pEnumMods(pi.hProcess, buf, 5000 * (DWORD)sizeof(HMODULE), &need);
            DWORD count = need / (DWORD)sizeof(HMODULE);
            CHECK(ok && count >= 4200u,
                  "EnumProcessModules >4096 entries: ok=%d count=%lu (want >=4200)", (int)ok, (unsigned long)count);
            free(buf);
            SetEvent(stop);
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "join --many-mods");
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }

    /* 5b. Child with cyclic LDR list -> must terminate fast without hanging */
    ResetEvent(stop);
    {
        snprintf(cmd, sizeof cmd, "\"%s\" --cyclic-mods", exe);
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        CHECK(CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn --cyclic-mods");
        if (pi.hProcess) {
            CHECK(WaitForSingleObject(ready, 15000) == WAIT_OBJECT_0, "wait --cyclic-mods ready");
            HMODULE buf[256];
            DWORD need = 0;
            DWORD t0 = GetTickCount();
            BOOL ok = pEnumMods(pi.hProcess, buf, sizeof buf, &need);
            DWORD dt = GetTickCount() - t0;
            DWORD count = need / (DWORD)sizeof(HMODULE);
            CHECK(ok && count > 0 && count < 200 && dt < 5000,
                  "EnumProcessModules cyclic list terminates cleanly: ok=%d count=%lu dt=%lums",
                  (int)ok, (unsigned long)count, (unsigned long)dt);
            SetEvent(stop);
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "join --cyclic-mods");
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }

    CloseHandle(ready);
    CloseHandle(stop);
}

/* ---- Sec 31: iocp.cpp shared port under SIGUSR1 signal noise ---- */
static volatile LONG g_iocp_stop = 0;

static DWORD WINAPI suspend_noise_thread(void *arg)
{
    HANDLE target = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_iocp_stop, 0, 0)) {
        if (SuspendThread(target) != (DWORD)-1) ResumeThread(target);
        SwitchToThread();
    }
    return 0;
}

static int run_child_iocp(const char *arg)
{
    HANDLE port = (HANDLE)(uintptr_t)strtoull(arg, NULL, 16);
    for (ULONG_PTR i = 1; i <= 128; i++) {
        if (!PostQueuedCompletionStatus(port, (DWORD)i, 0x5100u + i, NULL)) return 1;
    }
    return 0;
}

static void test_shared_iocp_eintr(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "CreateIoCompletionPort");
    if (!port) return;
    CHECK(SetHandleInformation(port, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT), "make IOCP inheritable");
    (void)sa;

    HANDLE self_th = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_th,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    g_iocp_stop = 0;
    HANDLE noise = self_th ? CreateThread(NULL, 0, suspend_noise_thread, self_th, 0, NULL) : NULL;

    char exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --iocp-child %llx", exe, (unsigned long long)(uintptr_t)port);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi), "spawn --iocp-child");

    int got = 0;
    if (pi.hProcess) {
        for (int i = 0; i < 128; i++) {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED ov = NULL;
            if (GetQueuedCompletionStatus(port, &bytes, &key, &ov, 10000) &&
                key >= 0x5101u && key <= 0x5180u && bytes == (DWORD)(key - 0x5100u)) {
                got++;
            } else {
                break;
            }
        }
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "join --iocp-child");
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    InterlockedExchange(&g_iocp_stop, 1);
    if (noise) { WaitForSingleObject(noise, 5000); CloseHandle(noise); }
    if (self_th) CloseHandle(self_th);
    CloseHandle(port);
    CHECK(got == 128, "shared IOCP received all 128 packets under suspend noise (got=%d)", got);
}

/* ---- Sec 32: ntdll_rtl_str_ext.cpp bootstat.dat ftruncate EINTR ---- */
static void test_bootstat_roundtrip(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pOpen)(HANDLE *) = (void *)GetProcAddress(nt, "RtlOpenBootStatusData");
    NTSTATUS (WINAPI *pGetSet)(HANDLE, BOOLEAN, ULONG, void *, ULONG, ULONG *) =
        (void *)GetProcAddress(nt, "RtlGetSetBootStatusData");
    NTSTATUS (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(nt, "RtlCloseBootStatusData");
    if (!pOpen || !pGetSet || !pClose) return;

    HANDLE h = NULL;
    NTSTATUS st = pOpen(&h);
    CHECK(st == 0 && h != NULL, "RtlOpenBootStatusData st=0x%lx", (unsigned long)st);
    if (st == 0 && h) {
        uint8_t val = 0;
        ULONG ret = 0;
        st = pGetSet(h, TRUE /* Get */, 1 /* RtlBsdItemBootGood */, &val, sizeof val, &ret);
        CHECK(st == 0, "RtlGetSetBootStatusData get st=0x%lx", (unsigned long)st);
        uint8_t nv = val ^ 1u;
        st = pGetSet(h, FALSE /* Set */, 1, &nv, sizeof nv, &ret);
        CHECK(st == 0, "RtlGetSetBootStatusData set st=0x%lx", (unsigned long)st);
        st = pGetSet(h, FALSE /* Restore */, 1, &val, sizeof val, &ret);
        CHECK(st == 0, "RtlGetSetBootStatusData restore st=0x%lx", (unsigned long)st);
        pClose(h);
    }
}

/* ---- Sec 33: ntdll_syscalls_ext.cpp NtWow64{Read,Write}VirtualMemory64 (i386) ---- */
static void test_wow64_vm64(void)
{
#ifndef _WIN64
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    NTSTATUS (WINAPI *pRd64)(HANDLE, ULONGLONG, void *, ULONGLONG, ULONGLONG *) =
        (void *)GetProcAddress(nt, "NtWow64ReadVirtualMemory64");
    NTSTATUS (WINAPI *pWr64)(HANDLE, ULONGLONG, const void *, ULONGLONG, ULONGLONG *) =
        (void *)GetProcAddress(nt, "NtWow64WriteVirtualMemory64");
    CHECK(pRd64 && pWr64, "resolve NtWow64{Read,Write}VirtualMemory64");
    if (!pRd64 || !pWr64) return;

    uint32_t target = 0x11223344u, out = 0, next = 0x55667788u;
    ULONGLONG got = 0;
    NTSTATUS st = pRd64(GetCurrentProcess(), (ULONGLONG)(uintptr_t)&target, &out, sizeof out, &got);
    CHECK(st == 0 && got == sizeof out && out == 0x11223344u, "NtWow64ReadVirtualMemory64 self");
    st = pWr64(GetCurrentProcess(), (ULONGLONG)(uintptr_t)&target, &next, sizeof next, &got);
    CHECK(st == 0 && got == sizeof next && target == 0x55667788u, "NtWow64WriteVirtualMemory64 self");
#endif
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--many-mods") == 0) return run_child_many_mods();
    if (argc >= 2 && strcmp(argv[1], "--cyclic-mods") == 0) return run_child_cyclic_mods();
    if (argc >= 3 && strcmp(argv[1], "--iocp-child") == 0) return run_child_iocp(argv[2]);

    test_kernelbase_win10_sec();
    test_ldr_enum_resources_uncapped();
    test_proton_long_paths();
    test_gdeflate_multitile();
    test_ldr_walk_uncapped_and_cycle();
    test_shared_iocp_eintr();
    test_bootstat_roundtrip();
    test_wow64_vm64();

    if (g_fails) {
        printf("TEST_H21_S1_P1_UTIL_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H21_S1_P1_UTIL_1440 OK\n");
    return 0;
}
