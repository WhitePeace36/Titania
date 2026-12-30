/*
 * Regression test for Bug Hunt 50 P1 H50-UNI-08 (batch E):
 * Verifies insert/rehash (>16 entries)/lookup/erase paths after migrating the
 * final 27 files' hand-rolled bucket_count() OOM probes onto canonical
 * tt::try_hash_insert_probe / tt::hash_insert_probe_bytes across representative
 * subsystems: services, winhttp, wininet, wnf, rstrtmgr, rtworkq, wic, xmllite,
 * and winsqlite3.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* 1. services.cpp: g_resume hash insert/rehash/lookup/erase via EnumServicesStatusExW */
static void test_services_resume(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL, "OpenSCManagerW failed err=%lu", (unsigned long)GetLastError());
    if (!scm) return;

    /* Walk pages with small buffers of varying sizes to create/advance/retire resume handles. */
    BYTE buf[512];
    DWORD needed = 0, returned = 0, resume = 0;
    int pages = 0;
    for (;;) {
        DWORD sz = (pages % 2 == 0) ? 160u : 224u;
        SetLastError(0);
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                                        SERVICE_STATE_ALL, buf, sz, &needed, &returned,
                                        &resume, NULL);
        if (ok) {
            CHECK(resume == 0, "services final page non-zero resume=%lu", (unsigned long)resume);
            break;
        }
        DWORD err = GetLastError();
        if (err == ERROR_MORE_DATA) {
            if (returned == 0 && needed > sizeof(buf)) {
                BYTE *big = (BYTE *)malloc(needed);
                CHECK(big != NULL, "malloc(%lu) failed", (unsigned long)needed);
                if (!big) break;
                ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                                           SERVICE_STATE_ALL, big, needed, &needed, &returned,
                                           &resume, NULL);
                free(big);
                CHECK(ok, "services big-buf enum failed err=%lu", (unsigned long)GetLastError());
                break;
            }
            if (++pages > 64) {
                /* Drain remaining entries cleanly so cursor is retired */
                BYTE *drain = (BYTE *)malloc(needed ? needed : 65536u);
                if (drain) {
                    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
                                          SERVICE_STATE_ALL, drain, needed ? needed : 65536u,
                                          &needed, &returned, &resume, NULL);
                    free(drain);
                }
                break;
            }
            continue;
        }
        CHECK(0, "EnumServicesStatusExW unexpected err=%lu", (unsigned long)err);
        break;
    }
    CloseServiceHandle(scm);
}

/* 2. winhttp.cpp: hmap insert/rehash (>16)/close */
static void test_winhttp_handles(void)
{
    typedef void *HINTERNET_;
    typedef HINTERNET_ (WINAPI *pWinHttpOpen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef HINTERNET_ (WINAPI *pWinHttpConnect)(HINTERNET_, LPCWSTR, WORD, DWORD);
    typedef BOOL (WINAPI *pWinHttpCloseHandle)(HINTERNET_);

    HMODULE m = LoadLibraryA("winhttp.dll");
    CHECK(m != NULL, "LoadLibrary(winhttp.dll) failed");
    if (!m) return;
    pWinHttpOpen fn_open = (pWinHttpOpen)(void *)GetProcAddress(m, "WinHttpOpen");
    pWinHttpConnect fn_conn = (pWinHttpConnect)(void *)GetProcAddress(m, "WinHttpConnect");
    pWinHttpCloseHandle fn_close = (pWinHttpCloseHandle)(void *)GetProcAddress(m, "WinHttpCloseHandle");
    CHECK(fn_open && fn_conn && fn_close, "winhttp exports missing");
    if (!fn_open || !fn_conn || !fn_close) return;

    HINTERNET_ sess = fn_open(L"h50-uni8-e", 1 /* NO_PROXY */, NULL, NULL, 0);
    CHECK(sess != NULL, "WinHttpOpen failed");
    if (!sess) return;

    HINTERNET_ conns[24];
    memset(conns, 0, sizeof(conns));
    for (int i = 0; i < 24; i++) {
        conns[i] = fn_conn(sess, L"example.invalid", (WORD)(8000 + i), 0);
        CHECK(conns[i] != NULL, "WinHttpConnect[%d] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        if (conns[i]) CHECK(fn_close(conns[i]), "WinHttpCloseHandle[%d] failed", i);
    }
    CHECK(fn_close(sess), "WinHttpCloseHandle(sess) failed");
}

/* 3. wininet.cpp: hmap insert/rehash (>16)/close */
static void test_wininet_handles(void)
{
    typedef void *HINTERNET_;
    typedef HINTERNET_ (WINAPI *pInternetOpenW)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef HINTERNET_ (WINAPI *pInternetConnectW)(HINTERNET_, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *pInternetCloseHandle)(HINTERNET_);

    HMODULE m = LoadLibraryA("wininet.dll");
    CHECK(m != NULL, "LoadLibrary(wininet.dll) failed");
    if (!m) return;
    pInternetOpenW fn_open = (pInternetOpenW)(void *)GetProcAddress(m, "InternetOpenW");
    pInternetConnectW fn_conn = (pInternetConnectW)(void *)GetProcAddress(m, "InternetConnectW");
    pInternetCloseHandle fn_close = (pInternetCloseHandle)(void *)GetProcAddress(m, "InternetCloseHandle");
    CHECK(fn_open && fn_conn && fn_close, "wininet exports missing");
    if (!fn_open || !fn_conn || !fn_close) return;

    HINTERNET_ sess = fn_open(L"h50-uni8-e", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
    CHECK(sess != NULL, "InternetOpenW failed");
    if (!sess) return;

    HINTERNET_ conns[24];
    memset(conns, 0, sizeof(conns));
    for (int i = 0; i < 24; i++) {
        conns[i] = fn_conn(sess, L"example.invalid", (WORD)(8100 + i), NULL, NULL, 3 /* HTTP */, 0, 0);
        CHECK(conns[i] != NULL, "InternetConnectW[%d] failed", i);
    }
    for (int i = 0; i < 24; i++) {
        if (conns[i]) CHECK(fn_close(conns[i]), "InternetCloseHandle[%d] failed", i);
    }
    CHECK(fn_close(sess), "InternetCloseHandle(sess) failed");
}

/* 4. wnf.cpp: both stmap probe sites (NtCreateWnfStateName + RtlPublishWnfStateData) */
static void test_wnf_states(void)
{
    typedef LONG (WINAPI *pNtCreateWnfStateName)(uint64_t *, ULONG, ULONG, BOOLEAN, const void *, ULONG, const void *);
    typedef LONG (WINAPI *pNtUpdateWnfStateData)(const uint64_t *, const void *, ULONG, const void *, const void *, ULONG, ULONG);
    typedef LONG (WINAPI *pNtQueryWnfStateData)(const uint64_t *, const void *, const void *, ULONG *, void *, ULONG *);
    typedef LONG (WINAPI *pNtDeleteWnfStateName)(const uint64_t *);
    typedef LONG (WINAPI *pRtlPublishWnfStateData)(uint64_t, const void *, const void *, ULONG, const void *);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pNtCreateWnfStateName    fn_create  = nt ? (pNtCreateWnfStateName)(void *)GetProcAddress(nt, "NtCreateWnfStateName") : NULL;
    pNtUpdateWnfStateData    fn_update  = nt ? (pNtUpdateWnfStateData)(void *)GetProcAddress(nt, "NtUpdateWnfStateData") : NULL;
    pNtQueryWnfStateData     fn_query   = nt ? (pNtQueryWnfStateData)(void *)GetProcAddress(nt, "NtQueryWnfStateData") : NULL;
    pNtDeleteWnfStateName    fn_delete  = nt ? (pNtDeleteWnfStateName)(void *)GetProcAddress(nt, "NtDeleteWnfStateName") : NULL;
    pRtlPublishWnfStateData  fn_publish = nt ? (pRtlPublishWnfStateData)(void *)GetProcAddress(nt, "RtlPublishWnfStateData") : NULL;
    CHECK(fn_create && fn_update && fn_query && fn_delete && fn_publish, "ntdll WNF exports missing");
    if (!fn_create || !fn_update || !fn_query || !fn_delete || !fn_publish) return;

    SECURITY_DESCRIPTOR sd;
    CHECK(InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) &&
          SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE), "init WNF SD failed");

    uint64_t names[24];
    memset(names, 0, sizeof(names));
    for (int i = 0; i < 24; i++) {
        LONG st = fn_create(&names[i], 2 /* WnfPersistentStateName */, 3 /* WnfDataScopeProcess */,
                            FALSE, NULL, 256, &sd);
        CHECK(st == 0 && names[i] != 0, "NtCreateWnfStateName[%d] st=0x%lx", i, (unsigned long)st);
        uint32_t payload[2] = { 0x574E4600u | (uint32_t)i, (uint32_t)(i * 37 + 1) };
        st = fn_update(&names[i], payload, sizeof(payload), NULL, NULL, 0, 0);
        CHECK(st == 0, "NtUpdateWnfStateData[%d] st=0x%lx", i, (unsigned long)st);
    }
    for (int i = 0; i < 24; i++) {
        uint32_t got[2] = { 0, 0 };
        ULONG stamp = 0, len = sizeof(got);
        LONG st = fn_query(&names[i], NULL, NULL, &stamp, got, &len);
        CHECK(st == 0 && stamp == 1 && len == sizeof(got) &&
              got[0] == (0x574E4600u | (uint32_t)i) && got[1] == (uint32_t)(i * 37 + 1),
              "NtQueryWnfStateData[%d] mismatch st=0x%lx stamp=%lu", i, (unsigned long)st, (unsigned long)stamp);
        st = fn_delete(&names[i]);
        CHECK(st == 0, "NtDeleteWnfStateName[%d] st=0x%lx", i, (unsigned long)st);
    }

    /* Also exercise implicit stmap creation in tt_wnf_rtl_publish via RtlPublishWnfStateData. */
    uint64_t synth = 0x41C64E6DA3BC0074ULL ^ (1ULL | (2ULL << 4) | (3ULL << 6) | (0x5555ULL << 11));
    uint32_t v = 0xCAFEBABEu, outv = 0;
    ULONG stamp = 0, len = sizeof(outv);
    LONG st = fn_publish(synth, NULL, &v, sizeof(v), NULL);
    CHECK(st == 0, "RtlPublishWnfStateData(implicit) st=0x%lx", (unsigned long)st);
    if (st == 0) {
        st = fn_query(&synth, NULL, NULL, &stamp, &outv, &len);
        CHECK(st == 0 && outv == v, "NtQueryWnfStateData(implicit) st=0x%lx outv=0x%x", (unsigned long)st, outv);
        fn_delete(&synth);
    }
}

/* 5. rstrtmgr.cpp: file_keys, proc_keys, svc_keys insert/rehash/dedup/end */
static void test_rstrtmgr_sets(void)
{
    typedef struct { DWORD dwProcessId; FILETIME ProcessStartTime; } RM_UNIQUE_PROCESS_;
    typedef DWORD (WINAPI *pRmStartSession)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *pRmRegisterResources)(DWORD, UINT, LPCWSTR *, UINT, RM_UNIQUE_PROCESS_ *, UINT, LPCWSTR *);
    typedef DWORD (WINAPI *pRmEndSession)(DWORD);

    HMODULE m = LoadLibraryA("rstrtmgr.dll");
    CHECK(m != NULL, "LoadLibrary(rstrtmgr.dll) failed");
    if (!m) return;
    pRmStartSession fn_start = (pRmStartSession)(void *)GetProcAddress(m, "RmStartSession");
    pRmRegisterResources fn_reg = (pRmRegisterResources)(void *)GetProcAddress(m, "RmRegisterResources");
    pRmEndSession fn_end = (pRmEndSession)(void *)GetProcAddress(m, "RmEndSession");
    CHECK(fn_start && fn_reg && fn_end, "rstrtmgr exports missing");
    if (!fn_start || !fn_reg || !fn_end) return;

    DWORD sess = 0;
    WCHAR key[64];
    memset(key, 0, sizeof(key));
    DWORD rc = fn_start(&sess, 0, key);
    CHECK(rc == 0, "RmStartSession rc=%lu", (unsigned long)rc);
    if (rc != 0) return;

    WCHAR fbufs[24][64], sbufs[24][32];
    LPCWSTR files[24], svcs[24];
    RM_UNIQUE_PROCESS_ procs[24];
    for (int i = 0; i < 24; i++) {
        swprintf(fbufs[i], 64, L"C:\\h50_uni8_e\\file_%02d.dat", i);
        swprintf(sbufs[i], 32, L"H50Svc_%02d", i);
        files[i] = fbufs[i];
        svcs[i] = sbufs[i];
        procs[i].dwProcessId = 0x71000u + (DWORD)i;
        procs[i].ProcessStartTime.dwLowDateTime = (DWORD)(1000 + i);
        procs[i].ProcessStartTime.dwHighDateTime = 0x01D00000u;
    }
    rc = fn_reg(sess, 24, files, 24, procs, 24, svcs);
    CHECK(rc == 0, "RmRegisterResources(24 each) rc=%lu", (unsigned long)rc);
    /* Duplicate registration hits lookup/dedup paths cleanly */
    rc = fn_reg(sess, 4, files, 4, procs, 4, svcs);
    CHECK(rc == 0, "RmRegisterResources(dup) rc=%lu", (unsigned long)rc);
    rc = fn_end(sess);
    CHECK(rc == 0, "RmEndSession rc=%lu", (unsigned long)rc);
}

/* 6. rtworkq.cpp: user_queues insert/rehash (>16)/unlock */
static void test_rtworkq_queues(void)
{
    typedef HRESULT (WINAPI *pRtwqStartup)(void);
    typedef HRESULT (WINAPI *pRtwqShutdown)(void);
    typedef HRESULT (WINAPI *pRtwqAllocateWorkQueue)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *pRtwqUnlockWorkQueue)(DWORD);

    HMODULE m = LoadLibraryA("rtworkq.dll");
    CHECK(m != NULL, "LoadLibrary(rtworkq.dll) failed");
    if (!m) return;
    pRtwqStartup fn_up = (pRtwqStartup)(void *)GetProcAddress(m, "RtwqStartup");
    pRtwqShutdown fn_dn = (pRtwqShutdown)(void *)GetProcAddress(m, "RtwqShutdown");
    pRtwqAllocateWorkQueue fn_alloc = (pRtwqAllocateWorkQueue)(void *)GetProcAddress(m, "RtwqAllocateWorkQueue");
    pRtwqUnlockWorkQueue fn_unlock = (pRtwqUnlockWorkQueue)(void *)GetProcAddress(m, "RtwqUnlockWorkQueue");
    CHECK(fn_up && fn_dn && fn_alloc && fn_unlock, "rtworkq exports missing");
    if (!fn_up || !fn_dn || !fn_alloc || !fn_unlock) return;

    HRESULT hr = fn_up();
    CHECK(hr == S_OK, "RtwqStartup hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK) return;

    DWORD qids[24];
    memset(qids, 0, sizeof(qids));
    for (int i = 0; i < 24; i++) {
        hr = fn_alloc(1 /* RTWQ_STANDARD_WORKQUEUE */, &qids[i]);
        CHECK(hr == S_OK && qids[i] != 0, "RtwqAllocateWorkQueue[%d] hr=0x%lx id=%lu",
              i, (unsigned long)hr, (unsigned long)qids[i]);
    }
    for (int i = 0; i < 24; i++) {
        if (qids[i]) CHECK(fn_unlock(qids[i]) == S_OK, "RtwqUnlockWorkQueue[%d] failed", i);
    }
    CHECK(fn_dn() == S_OK, "RtwqShutdown failed");
}

/* 7. wic.cpp: wic_live_streams insert/rehash (>16)/release */
static void test_wic_streams(void)
{
    typedef HRESULT (WINAPI *pWICCreateImagingFactory_Proxy)(UINT, IWICImagingFactory **);
    HMODULE m = LoadLibraryA("windowscodecs.dll");
    CHECK(m != NULL, "LoadLibrary(windowscodecs.dll) failed");
    if (!m) return;
    pWICCreateImagingFactory_Proxy fn_fac =
        (pWICCreateImagingFactory_Proxy)(void *)GetProcAddress(m, "WICCreateImagingFactory_Proxy");
    CHECK(fn_fac != NULL, "WICCreateImagingFactory_Proxy missing");
    if (!fn_fac) return;

    IWICImagingFactory *fac = NULL;
    HRESULT hr = fn_fac(WINCODEC_SDK_VERSION, &fac);
    CHECK(hr == S_OK && fac != NULL, "WICCreateImagingFactory_Proxy hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !fac) return;

    BYTE seed[8] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 };
    IWICStream *streams[24];
    memset(streams, 0, sizeof(streams));
    for (int i = 0; i < 24; i++) {
        hr = IWICImagingFactory_CreateStream(fac, &streams[i]);
        CHECK(hr == S_OK && streams[i] != NULL, "WIC CreateStream[%d] hr=0x%lx", i, (unsigned long)hr);
        if (streams[i]) {
            hr = IWICStream_InitializeFromMemory(streams[i], seed, sizeof(seed));
            CHECK(hr == S_OK, "WIC InitializeFromMemory[%d] hr=0x%lx", i, (unsigned long)hr);
        }
    }
    for (int i = 0; i < 24; i++) {
        if (streams[i]) {
            BYTE got[4] = { 0 };
            ULONG rd = 0;
            hr = IWICStream_Read(streams[i], got, 4, &rd);
            CHECK(hr == S_OK && rd == 4 && memcmp(got, seed, 4) == 0,
                  "WIC Stream Read[%d] hr=0x%lx rd=%lu", i, (unsigned long)hr, (unsigned long)rd);
            IWICStream_Release(streams[i]);
        }
    }
    IWICImagingFactory_Release(fac);
}

/* 8. xmllite.cpp: XmlReaderInputObj live_set + XmlWriterOutputObj dual-key live_map insert/rehash/release */
static void test_xmllite_maps(void)
{
    typedef HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, IStream **);
    typedef HRESULT (WINAPI *pCreateXmlReaderInputCP)(IUnknown *, void *, UINT, BOOL, LPCWSTR, IUnknown **);
    typedef HRESULT (WINAPI *pCreateXmlWriterOutputCP)(IUnknown *, void *, UINT, IUnknown **);

    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE xml = LoadLibraryA("xmllite.dll");
    CHECK(ole && xml, "LoadLibrary(ole32/xmllite) failed");
    if (!ole || !xml) return;

    pCreateStreamOnHGlobal fn_stm = (pCreateStreamOnHGlobal)(void *)GetProcAddress(ole, "CreateStreamOnHGlobal");
    pCreateXmlReaderInputCP fn_in = (pCreateXmlReaderInputCP)(void *)GetProcAddress(xml, "CreateXmlReaderInputWithEncodingCodePage");
    pCreateXmlWriterOutputCP fn_out = (pCreateXmlWriterOutputCP)(void *)GetProcAddress(xml, "CreateXmlWriterOutputWithEncodingCodePage");
    CHECK(fn_stm && fn_in && fn_out, "xmllite/ole32 exports missing");
    if (!fn_stm || !fn_in || !fn_out) return;

    IStream *stm = NULL;
    HRESULT hr = fn_stm(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !stm) return;

    IUnknown *ins[24], *outs[24];
    memset(ins, 0, sizeof(ins));
    memset(outs, 0, sizeof(outs));
    for (int i = 0; i < 24; i++) {
        hr = fn_in((IUnknown *)stm, NULL, 65001, FALSE, NULL, &ins[i]);
        CHECK(hr == S_OK && ins[i] != NULL, "CreateXmlReaderInputCP[%d] hr=0x%lx", i, (unsigned long)hr);
        hr = fn_out((IUnknown *)stm, NULL, 65001, &outs[i]);
        CHECK(hr == S_OK && outs[i] != NULL, "CreateXmlWriterOutputCP[%d] hr=0x%lx", i, (unsigned long)hr);
    }
    for (int i = 0; i < 24; i++) {
        if (ins[i]) IUnknown_Release(ins[i]);
        if (outs[i]) IUnknown_Release(outs[i]);
    }
    IStream_Release(stm);
}

/* 9. winsqlite3.cpp: g_shadow_map (24 DBs) + combined g_dtor_map/g_dtor_tramp_set probe */
static volatile LONG g_sq_dtor_hits = 0;
static void WINAPI sq_custom_dtor(void *p)
{
    InterlockedIncrement(&g_sq_dtor_hits);
    free(p);
}

static void test_winsqlite3_maps(void)
{
    typedef struct sqlite3_s sqlite3_;
    typedef struct sqlite3_stmt_s sqlite3_stmt_;
    typedef int (WINAPI *p_open)(const char *, sqlite3_ **);
    typedef int (WINAPI *p_close)(sqlite3_ *);
    typedef int (WINAPI *p_prep)(sqlite3_ *, const char *, int, sqlite3_stmt_ **, const char **);
    typedef int (WINAPI *p_bind_text)(sqlite3_stmt_ *, int, const char *, int, void (WINAPI *)(void *));
    typedef int (WINAPI *p_step)(sqlite3_stmt_ *);
    typedef const unsigned char * (WINAPI *p_col_text)(sqlite3_stmt_ *, int);
    typedef int (WINAPI *p_fin)(sqlite3_stmt_ *);

    HMODULE m = LoadLibraryA("winsqlite3.dll");
    CHECK(m != NULL, "LoadLibrary(winsqlite3.dll) failed");
    if (!m) return;
    p_open fn_open = (p_open)(void *)GetProcAddress(m, "sqlite3_open");
    p_close fn_close = (p_close)(void *)GetProcAddress(m, "sqlite3_close");
    p_prep fn_prep = (p_prep)(void *)GetProcAddress(m, "sqlite3_prepare_v2");
    p_bind_text fn_bind = (p_bind_text)(void *)GetProcAddress(m, "sqlite3_bind_text");
    p_step fn_step = (p_step)(void *)GetProcAddress(m, "sqlite3_step");
    p_col_text fn_col = (p_col_text)(void *)GetProcAddress(m, "sqlite3_column_text");
    p_fin fn_fin = (p_fin)(void *)GetProcAddress(m, "sqlite3_finalize");
    CHECK(fn_open && fn_close && fn_prep && fn_bind && fn_step && fn_col && fn_fin, "winsqlite3 exports missing");
    if (!fn_open || !fn_close || !fn_prep || !fn_bind || !fn_step || !fn_col || !fn_fin) return;

    sqlite3_ *dbs[24];
    memset(dbs, 0, sizeof(dbs));
    for (int i = 0; i < 24; i++) {
        int rc = fn_open(":memory:", &dbs[i]);
        CHECK(rc == 0 && dbs[i] != NULL, "sqlite3_open[%d] rc=%d", i, rc);
    }
    if (dbs[0]) {
        sqlite3_stmt_ *st = NULL;
        int rc = fn_prep(dbs[0], "SELECT ?", -1, &st, NULL);
        CHECK(rc == 0 && st != NULL, "sqlite3_prepare_v2 rc=%d", rc);
        if (st) {
            char *buf = (char *)malloc(16);
            memcpy(buf, "h50-uni8-e", 11);
            rc = fn_bind(st, 1, buf, 10, sq_custom_dtor);
            CHECK(rc == 0, "sqlite3_bind_text rc=%d", rc);
            rc = fn_step(st);
            CHECK(rc == 100 /* SQLITE_ROW */, "sqlite3_step rc=%d", rc);
            const unsigned char *txt = fn_col(st, 0);
            CHECK(txt && strcmp((const char *)txt, "h50-uni8-e") == 0, "sqlite3_column_text mismatch");
            fn_fin(st);
            CHECK(g_sq_dtor_hits == 1, "sq_custom_dtor hits=%ld", (long)g_sq_dtor_hits);
        }
    }
    for (int i = 0; i < 24; i++) {
        if (dbs[i]) CHECK(fn_close(dbs[i]) == 0, "sqlite3_close[%d] failed", i);
    }
}

int main(void)
{
    test_services_resume();
    test_winhttp_handles();
    test_wininet_handles();
    test_wnf_states();
    test_rstrtmgr_sets();
    test_rtworkq_queues();
    test_wic_streams();
    test_xmllite_maps();
    test_winsqlite3_maps();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H50_P1_UNI8_HASH_E_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H50_P1_UNI8_HASH_E_1440 OK\n");
    return 0;
}
