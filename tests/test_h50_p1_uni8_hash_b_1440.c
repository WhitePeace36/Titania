#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

/* 1. atom (src/atom.cpp): t->by_name + g_atom_tables insert/rehash/lookup/erase */
static void test_atom_maps(void)
{
    ATOM atoms[32];
    for (int i = 0; i < 32; i++) {
        WCHAR name[64];
        swprintf(name, 64, L"H50Uni8HashB_Atom_%02d", i);
        atoms[i] = GlobalAddAtomW(name);
        CHECK(atoms[i] != 0, "GlobalAddAtomW[%d] failed err=%lu", i, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 32; i++) {
        WCHAR name[64], got[64];
        swprintf(name, 64, L"H50Uni8HashB_Atom_%02d", i);
        ATOM found = GlobalFindAtomW(name);
        CHECK(found == atoms[i], "GlobalFindAtomW[%d] got=%u exp=%u", i, (unsigned)found, (unsigned)atoms[i]);
        memset(got, 0, sizeof(got));
        UINT len = GlobalGetAtomNameW(atoms[i], got, 64);
        CHECK(len > 0 && wcscmp(got, name) == 0, "GlobalGetAtomNameW[%d] mismatch", i);
        GlobalDeleteAtom(atoms[i]);
    }

    typedef LONG (WINAPI *pfn_RtlCreateAtomTable)(ULONG, void **);
    typedef LONG (WINAPI *pfn_RtlAddAtomToAtomTable)(void *, const WCHAR *, USHORT *);
    typedef LONG (WINAPI *pfn_RtlLookupAtomInAtomTable)(void *, const WCHAR *, USHORT *);
    typedef LONG (WINAPI *pfn_RtlDestroyAtomTable)(void *);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_RtlCreateAtomTable      create_tbl  = nt ? (pfn_RtlCreateAtomTable)GetProcAddress(nt, "RtlCreateAtomTable") : NULL;
    pfn_RtlAddAtomToAtomTable   add_atom    = nt ? (pfn_RtlAddAtomToAtomTable)GetProcAddress(nt, "RtlAddAtomToAtomTable") : NULL;
    pfn_RtlLookupAtomInAtomTable lkp_atom   = nt ? (pfn_RtlLookupAtomInAtomTable)GetProcAddress(nt, "RtlLookupAtomInAtomTable") : NULL;
    pfn_RtlDestroyAtomTable     destroy_tbl = nt ? (pfn_RtlDestroyAtomTable)GetProcAddress(nt, "RtlDestroyAtomTable") : NULL;
    CHECK(create_tbl && add_atom && lkp_atom && destroy_tbl, "ntdll Rtl*AtomTable exports missing");
    if (!create_tbl || !add_atom || !lkp_atom || !destroy_tbl) return;

    void *tables[24];
    memset(tables, 0, sizeof(tables));
    for (int i = 0; i < 24; i++) {
        LONG st = create_tbl(37, &tables[i]);
        CHECK(st == 0 && tables[i] != NULL, "RtlCreateAtomTable[%d] st=0x%08lx", i, (unsigned long)st);
        if (tables[i]) {
            USHORT a = 0, b = 0;
            WCHAR w[32];
            swprintf(w, 32, L"tbl_atom_%02d", i);
            CHECK(add_atom(tables[i], w, &a) == 0 && a != 0, "RtlAddAtomToAtomTable[%d] failed", i);
            CHECK(lkp_atom(tables[i], w, &b) == 0 && b == a, "RtlLookupAtomInAtomTable[%d] mismatch", i);
        }
    }
    for (int i = 0; i < 24; i++) {
        if (tables[i]) CHECK(destroy_tbl(tables[i]) == 0, "RtlDestroyAtomTable[%d] failed", i);
    }
}

/* 2. crypt32 (src/crypt32_ext.cpp): g_lru_caches + g_lru_entries insert/rehash/lookup/erase */
typedef struct {
    DWORD dwFlags;
    void *pfnHash;
    void (WINAPI *pfnOnRemoval)(void *, void *);
    DWORD cBuckets;
    DWORD cMaxEntries;
} TEST_LRU_CONFIG;

static void test_crypt32_lru(void)
{
    typedef BOOL  (WINAPI *pfn_CreateCache)(void *, void **);
    typedef BOOL  (WINAPI *pfn_CreateEntry)(void *, const CRYPT_DATA_BLOB *, void *, void **);
    typedef BOOL  (WINAPI *pfn_InsertEntry)(void *, void *);
    typedef void *(WINAPI *pfn_FindData)(void *, const CRYPT_DATA_BLOB *, void **);
    typedef void  (WINAPI *pfn_RemoveEntry)(void *, DWORD, void *);
    typedef void  (WINAPI *pfn_ReleaseEntry)(void *);
    typedef void *(WINAPI *pfn_FreeCache)(void *, DWORD, void *);

    HMODULE c32 = LoadLibraryW(L"crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary(crypt32.dll) failed");
    if (!c32) return;

    pfn_CreateCache  create_cache  = (pfn_CreateCache)GetProcAddress(c32, "I_CryptCreateLruCache");
    pfn_CreateEntry  create_entry  = (pfn_CreateEntry)GetProcAddress(c32, "I_CryptCreateLruEntry");
    pfn_InsertEntry  insert_entry  = (pfn_InsertEntry)GetProcAddress(c32, "I_CryptInsertLruEntry");
    pfn_FindData     find_data     = (pfn_FindData)GetProcAddress(c32, "I_CryptFindLruEntryData");
    pfn_RemoveEntry  remove_entry  = (pfn_RemoveEntry)GetProcAddress(c32, "I_CryptRemoveLruEntry");
    pfn_ReleaseEntry release_entry = (pfn_ReleaseEntry)GetProcAddress(c32, "I_CryptReleaseLruEntry");
    pfn_FreeCache    free_cache    = (pfn_FreeCache)GetProcAddress(c32, "I_CryptFreeLruCache");
    CHECK(create_cache && create_entry && insert_entry && find_data && remove_entry && release_entry && free_cache,
          "crypt32 I_Crypt*Lru* exports missing");
    if (!create_cache || !create_entry || !insert_entry || !find_data || !remove_entry || !release_entry || !free_cache)
        return;

    TEST_LRU_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    void *caches[24];
    memset(caches, 0, sizeof(caches));
    for (int i = 0; i < 24; i++) {
        BOOL ok = create_cache(&cfg, &caches[i]);
        CHECK(ok && caches[i] != NULL, "I_CryptCreateLruCache[%d] failed", i);
    }
    if (caches[0]) {
        void *entries[32];
        memset(entries, 0, sizeof(entries));
        for (int i = 0; i < 32; i++) {
            char key[24];
            int klen = snprintf(key, sizeof(key), "h50-lru-key-%02d", i);
            CRYPT_DATA_BLOB id = { (DWORD)klen, (BYTE *)key };
            void *val = (void *)(uintptr_t)(0x1000u + (uintptr_t)i);
            CHECK(create_entry(caches[0], &id, val, &entries[i]) && entries[i] != NULL,
                  "I_CryptCreateLruEntry[%d] failed", i);
            if (entries[i]) {
                CHECK(insert_entry(entries[i], NULL), "I_CryptInsertLruEntry[%d] failed", i);
            }
        }
        for (int i = 0; i < 32; i++) {
            char key[24];
            int klen = snprintf(key, sizeof(key), "h50-lru-key-%02d", i);
            CRYPT_DATA_BLOB id = { (DWORD)klen, (BYTE *)key };
            void *got_e = NULL;
            void *got_v = find_data(caches[0], &id, &got_e);
            CHECK(got_v == (void *)(uintptr_t)(0x1000u + (uintptr_t)i) && got_e != NULL,
                  "I_CryptFindLruEntryData[%d] mismatch", i);
            if (got_e) release_entry(got_e);
            if (entries[i]) {
                remove_entry(entries[i], 0, NULL);
                release_entry(entries[i]);
            }
        }
    }
    for (int i = 0; i < 24; i++) {
        if (caches[i]) free_cache(caches[i], 0, NULL);
    }
}

/* 3. dnsapi (src/dnsapi.cpp): g_dns_cfg_dwords + g_dns_cfg_vals insert/rehash/erase */
static void test_dnsapi_maps(void)
{
    typedef DWORD (WINAPI *pfn_DnsSetConfigDword)(DWORD, const WCHAR *, DWORD);
    typedef DWORD (WINAPI *pfn_DnsSetConfigValue)(DWORD, const WCHAR *, const BYTE *, DWORD, DWORD);

    HMODULE dns = LoadLibraryW(L"dnsapi.dll");
    CHECK(dns != NULL, "LoadLibrary(dnsapi.dll) failed");
    if (!dns) return;

    pfn_DnsSetConfigDword set_dw  = (pfn_DnsSetConfigDword)GetProcAddress(dns, "DnsSetConfigDword");
    pfn_DnsSetConfigValue set_val = (pfn_DnsSetConfigValue)GetProcAddress(dns, "DnsSetConfigValue");
    CHECK(set_dw && set_val, "dnsapi DnsSetConfig* exports missing");
    if (!set_dw || !set_val) return;

    for (DWORD i = 0; i < 24; i++) {
        CHECK(set_dw(0x7000u + i, NULL, 100u + i) == 0, "DnsSetConfigDword[%lu] failed", (unsigned long)i);
        WCHAR ad[32];
        swprintf(ad, 32, L"h50-adapter-%02lu", (unsigned long)i);
        BYTE payload[16];
        memset(payload, (int)(0xA0 + i), sizeof(payload));
        CHECK(set_val(0x7100u + i, ad, payload, sizeof(payload), 0) == 0,
              "DnsSetConfigValue set[%lu] failed", (unsigned long)i);
    }
    for (DWORD i = 0; i < 24; i++) {
        WCHAR ad[32];
        swprintf(ad, 32, L"h50-adapter-%02lu", (unsigned long)i);
        CHECK(set_val(0x7100u + i, ad, NULL, 0, 0) == 0,
              "DnsSetConfigValue erase[%lu] failed", (unsigned long)i);
    }
}

/* 4. file (src/file.cpp): mode_extra_map, dyn_wt_set, time_freeze_map insert/rehash/erase */
static void test_file_maps(void)
{
    WCHAR tmp_dir[MAX_PATH];
    DWORD dlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(dlen > 0 && dlen < MAX_PATH - 40, "GetTempPathW failed");
    if (!dlen || dlen >= MAX_PATH - 40) return;

    HANDLE hs[24];
    WCHAR paths[24][MAX_PATH];
    FILETIME freeze_ft = { 0xFFFFFFFFu, 0xFFFFFFFFu };
    DWORD pid = GetCurrentProcessId();

    for (int i = 0; i < 24; i++) {
        swprintf(paths[i], MAX_PATH, L"%sh50_uni8_b_%lu_%02d.tmp", tmp_dir, (unsigned long)pid, i);
        hs[i] = CreateFileW(paths[i], GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, NULL);
        CHECK(hs[i] != INVALID_HANDLE_VALUE, "CreateFileW[%d] failed err=%lu", i, (unsigned long)GetLastError());
        if (hs[i] != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            CHECK(WriteFile(hs[i], "ok", 2, &written, NULL) && written == 2, "WriteFile[%d] failed", i);
            CHECK(SetFileTime(hs[i], NULL, &freeze_ft, &freeze_ft), "SetFileTime freeze[%d] failed", i);
        }
    }
    for (int i = 0; i < 24; i++) {
        if (hs[i] != INVALID_HANDLE_VALUE) CloseHandle(hs[i]);
        DeleteFileW(paths[i]);
    }
}

/* 5. httpapi (src/httpapi.cpp): q->fragment_cache insert/rehash/read/flush */
typedef struct {
    USHORT HttpApiMajorVersion;
    USHORT HttpApiMinorVersion;
} TEST_HTTPAPI_VER;

typedef struct {
    unsigned long long StartingOffset __attribute__((aligned(8)));
    unsigned long long Length __attribute__((aligned(8)));
} TEST_HTTP_BYTE_RANGE;

typedef struct {
    DWORD DataChunkType;
    union {
        struct {
            void *pBuffer;
            ULONG BufferLength;
        } FromMemory;
        struct {
            TEST_HTTP_BYTE_RANGE ByteRange;
            HANDLE FileHandle;
        } FromFileHandle;
    } u;
} TEST_HTTP_DATA_CHUNK;

typedef struct {
    DWORD Policy;
    ULONG SecondsToLive;
} TEST_HTTP_CACHE_POLICY;

static void test_httpapi_cache(void)
{
    typedef ULONG (WINAPI *pfn_HttpInitialize)(TEST_HTTPAPI_VER, ULONG, void *);
    typedef ULONG (WINAPI *pfn_HttpTerminate)(ULONG, void *);
    typedef ULONG (WINAPI *pfn_HttpCreateRequestQueue)(TEST_HTTPAPI_VER, const WCHAR *, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *pfn_HttpCloseRequestQueue)(HANDLE);
    typedef ULONG (WINAPI *pfn_HttpAddFragmentToCache)(HANDLE, const WCHAR *, void *, void *, void *);
    typedef ULONG (WINAPI *pfn_HttpReadFragmentFromCache)(HANDLE, const WCHAR *, void *, void *, ULONG, ULONG *, void *);
    typedef ULONG (WINAPI *pfn_HttpFlushResponseCache)(HANDLE, const WCHAR *, ULONG, void *);

    HMODULE hapi = LoadLibraryW(L"httpapi.dll");
    CHECK(hapi != NULL, "LoadLibrary(httpapi.dll) failed");
    if (!hapi) return;

    pfn_HttpInitialize            h_init  = (pfn_HttpInitialize)GetProcAddress(hapi, "HttpInitialize");
    pfn_HttpTerminate             h_term  = (pfn_HttpTerminate)GetProcAddress(hapi, "HttpTerminate");
    pfn_HttpCreateRequestQueue    h_crq   = (pfn_HttpCreateRequestQueue)GetProcAddress(hapi, "HttpCreateRequestQueue");
    pfn_HttpCloseRequestQueue     h_clq   = (pfn_HttpCloseRequestQueue)GetProcAddress(hapi, "HttpCloseRequestQueue");
    pfn_HttpAddFragmentToCache    h_add   = (pfn_HttpAddFragmentToCache)GetProcAddress(hapi, "HttpAddFragmentToCache");
    pfn_HttpReadFragmentFromCache h_read  = (pfn_HttpReadFragmentFromCache)GetProcAddress(hapi, "HttpReadFragmentFromCache");
    pfn_HttpFlushResponseCache    h_flush = (pfn_HttpFlushResponseCache)GetProcAddress(hapi, "HttpFlushResponseCache");
    CHECK(h_init && h_term && h_crq && h_clq && h_add && h_read && h_flush, "httpapi exports missing");
    if (!h_init || !h_term || !h_crq || !h_clq || !h_add || !h_read || !h_flush) return;

    TEST_HTTPAPI_VER ver = { 2, 0 };
    ULONG rc = h_init(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
    CHECK(rc == NO_ERROR, "HttpInitialize rc=%lu", (unsigned long)rc);
    if (rc != NO_ERROR) return;

    HANDLE q = NULL;
    rc = h_crq(ver, NULL, NULL, 0, &q);
    CHECK(rc == NO_ERROR && q != NULL, "HttpCreateRequestQueue rc=%lu", (unsigned long)rc);
    if (rc == NO_ERROR && q) {
        TEST_HTTP_CACHE_POLICY pol = { 1 /* UserInvalidates */, 0 };
        for (int i = 0; i < 28; i++) {
            WCHAR url[96];
            char body[32];
            swprintf(url, 96, L"http://localhost:80/h50_frag_%02d", i);
            int blen = snprintf(body, sizeof(body), "frag-payload-%02d", i);
            TEST_HTTP_DATA_CHUNK chunk;
            memset(&chunk, 0, sizeof(chunk));
            chunk.DataChunkType = 0; /* HttpDataChunkFromMemory */
            chunk.u.FromMemory.pBuffer = body;
            chunk.u.FromMemory.BufferLength = (ULONG)blen;
            rc = h_add(q, url, &chunk, &pol, NULL);
            CHECK(rc == NO_ERROR, "HttpAddFragmentToCache[%d] rc=%lu", i, (unsigned long)rc);
        }
        for (int i = 0; i < 28; i++) {
            WCHAR url[96];
            char exp[32], got[32];
            swprintf(url, 96, L"http://localhost:80/h50_frag_%02d", i);
            int elen = snprintf(exp, sizeof(exp), "frag-payload-%02d", i);
            ULONG nread = 0;
            memset(got, 0, sizeof(got));
            rc = h_read(q, url, NULL, got, sizeof(got), &nread, NULL);
            CHECK(rc == NO_ERROR && nread == (ULONG)elen && memcmp(got, exp, (size_t)elen) == 0,
                  "HttpReadFragmentFromCache[%d] rc=%lu nread=%lu", i, (unsigned long)rc, (unsigned long)nread);
        }
        rc = h_flush(q, L"http://localhost:80/", 1 /* HTTP_FLUSH_RESPONSE_FLAG_RECURSIVE */, NULL);
        CHECK(rc == NO_ERROR, "HttpFlushResponseCache rc=%lu", (unsigned long)rc);
        CHECK(h_clq(q) == NO_ERROR, "HttpCloseRequestQueue failed");
    }
    h_term(1, NULL);
}

/* 6. iphlpapi (src/iphlpapi.cpp): g_mib_tables + g_icmp_handles insert/rehash/erase */
static void test_iphlpapi_maps(void)
{
    typedef DWORD  (WINAPI *pfn_GetIfTable2)(void **);
    typedef void   (WINAPI *pfn_FreeMibTable)(void *);
    typedef HANDLE (WINAPI *pfn_IcmpCreateFile)(void);
    typedef BOOL   (WINAPI *pfn_IcmpCloseHandle)(HANDLE);

    HMODULE ip = LoadLibraryW(L"iphlpapi.dll");
    CHECK(ip != NULL, "LoadLibrary(iphlpapi.dll) failed");
    if (!ip) return;

    pfn_GetIfTable2     get_if2    = (pfn_GetIfTable2)GetProcAddress(ip, "GetIfTable2");
    pfn_FreeMibTable    free_mib   = (pfn_FreeMibTable)GetProcAddress(ip, "FreeMibTable");
    pfn_IcmpCreateFile  icmp_open  = (pfn_IcmpCreateFile)GetProcAddress(ip, "IcmpCreateFile");
    pfn_IcmpCloseHandle icmp_close = (pfn_IcmpCloseHandle)GetProcAddress(ip, "IcmpCloseHandle");
    CHECK(get_if2 && free_mib && icmp_open && icmp_close, "iphlpapi exports missing");
    if (!get_if2 || !free_mib || !icmp_open || !icmp_close) return;

    void *tables[24];
    memset(tables, 0, sizeof(tables));
    for (int i = 0; i < 24; i++) {
        DWORD rc = get_if2(&tables[i]);
        CHECK(rc == NO_ERROR && tables[i] != NULL, "GetIfTable2[%d] rc=%lu", i, (unsigned long)rc);
    }
    for (int i = 0; i < 24; i++) {
        if (tables[i]) free_mib(tables[i]);
    }

    HANDLE hs[24];
    for (int i = 0; i < 24; i++) {
        hs[i] = icmp_open();
        CHECK(hs[i] != INVALID_HANDLE_VALUE && hs[i] != NULL, "IcmpCreateFile[%d] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        if (hs[i] && hs[i] != INVALID_HANDLE_VALUE) CHECK(icmp_close(hs[i]), "IcmpCloseHandle[%d] failed", i);
    }
}

/* 7. kernel32 (src/kernel32_more.cpp, src/kernel32_console_vdm_ext.cpp): g_vol_iters + g_wer_strings */
static void test_kernel32_maps(void)
{
    HANDLE vh[24];
    WCHAR vname[MAX_PATH];
    for (int i = 0; i < 24; i++) {
        vh[i] = FindFirstVolumeW(vname, MAX_PATH);
        CHECK(vh[i] != INVALID_HANDLE_VALUE, "FindFirstVolumeW[%d] failed err=%lu", i, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 24; i++) {
        if (vh[i] != INVALID_HANDLE_VALUE) CHECK(FindVolumeClose(vh[i]), "FindVolumeClose[%d] failed", i);
    }

    typedef BOOL    (WINAPI *pfn_SetConNumW)(DWORD, const WCHAR *);
    typedef HRESULT (WINAPI *pfn_WerpNotify)(HMODULE, const WCHAR *, HANDLE, DWORD, void *);
    typedef HRESULT (WINAPI *pfn_WerpLookup)(void *, void *);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE kb  = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) kb = LoadLibraryW(L"kernelbase.dll");
    pfn_SetConNumW set_num = k32 ? (pfn_SetConNumW)GetProcAddress(k32, "SetConsoleNumberOfCommandsW") : NULL;
    CHECK(set_num != NULL, "SetConsoleNumberOfCommandsW export missing");
    if (set_num) {
        for (int i = 0; i < 24; i++) {
            WCHAR exe[32];
            swprintf(exe, 32, L"h50_app_%02d.exe", i);
            CHECK(set_num((DWORD)(16 + i), exe), "SetConsoleNumberOfCommandsW[%d] failed", i);
        }
    }
    pfn_WerpNotify wer_notify = k32 ? (pfn_WerpNotify)GetProcAddress(k32, "WerpNotifyLoadStringResourceEx") : NULL;
    if (!wer_notify && kb) wer_notify = (pfn_WerpNotify)GetProcAddress(kb, "WerpNotifyLoadStringResourceEx");
    pfn_WerpLookup wer_lookup = k32 ? (pfn_WerpLookup)GetProcAddress(k32, "WerpStringLookup") : NULL;
    if (!wer_lookup && kb) wer_lookup = (pfn_WerpLookup)GetProcAddress(kb, "WerpStringLookup");
    CHECK(wer_notify != NULL, "WerpNotifyLoadStringResourceEx export missing");
    if (wer_notify) {
        static WCHAR strs[24][32];
        HMODULE self = GetModuleHandleW(NULL);
        for (int i = 0; i < 24; i++) {
            swprintf(strs[i], 32, L"h50-wer-str-%02d", i);
            HRESULT hr = wer_notify(self, strs[i], NULL, 0, NULL);
            CHECK(SUCCEEDED(hr), "WerpNotifyLoadStringResourceEx[%d] hr=0x%08lx", i, (unsigned long)hr);
        }
        if (wer_lookup) {
            for (int i = 0; i < 24; i++) {
                HMODULE got = NULL;
                HRESULT hr = wer_lookup(strs[i], &got);
                CHECK(SUCCEEDED(hr) && got == self, "WerpStringLookup[%d] hr=0x%08lx", i, (unsigned long)hr);
            }
        }
    }
}

/* 8. dssenh (src/dssenh.cpp): g_provs + g_hashes insert/rehash/erase */
static void test_dssenh_maps(void)
{
    HCRYPTPROV prov = 0;
    BOOL ok = CryptAcquireContextA(&prov, NULL, NULL, PROV_DSS, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "CryptAcquireContextA(PROV_DSS) failed err=%lu", (unsigned long)GetLastError());
    if (!ok || !prov) return;

    HCRYPTHASH hs[24];
    memset(hs, 0, sizeof(hs));
    for (int i = 0; i < 24; i++) {
        CHECK(CryptCreateHash(prov, CALG_SHA1, 0, 0, &hs[i]) && hs[i] != 0,
              "CryptCreateHash[%d] failed err=%lu", i, (unsigned long)GetLastError());
    }
    for (int i = 0; i < 24; i++) {
        if (hs[i]) CHECK(CryptDestroyHash(hs[i]), "CryptDestroyHash[%d] failed", i);
    }
    CHECK(CryptReleaseContext(prov, 0), "CryptReleaseContext failed");
}

int main(void)
{
    test_atom_maps();
    test_crypt32_lru();
    test_dnsapi_maps();
    test_file_maps();
    test_httpapi_cache();
    test_iphlpapi_maps();
    test_kernel32_maps();
    test_dssenh_maps();

    if (failures) {
        fprintf(stderr, "TEST_H50_P1_UNI8_HASH_B_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_H50_P1_UNI8_HASH_B_1440 OK\n");
    return 0;
}
