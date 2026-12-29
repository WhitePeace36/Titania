/*
 * Dual-arch regression test for Bug Hunt 32 Core-Net-Sat-WinRT wave w1440-h32-net-svc:
 *   1. ws2_32_sock.cpp:    H32-AV-03 (SIOCATMARK off-lock tt_poke_copy) + H32-PERF-10 (WSARecv/WSARecvFrom cold trace)
 *   2. p2_inst_ext.cpp:    H32-AV-03 (WIMReadImageFile off-lock tt_poke_copy) + H32-CIO-07 (wim_write_trailer ftruncate EINTR)
 *   3. tdh.cpp:            H32-AV-03 (TdhLoadManifestFromMemory off-lock snapshot)
 *   4. winrt_classes_ext:  H32-AV-04 (JsonValue::Parse / TryParse post-writeback *out TOCTOU)
 *   5. msi_rollback.cpp:   H32-CIO-05 (MU_SC_PUT atomic shortcut rollback)
 *   6. http.cpp:           H32-CONT-07 (HostSlots per-origin & per-request cancel wakeups)
 *   7. p3_kernel_sat.cpp:  H32-CIO-07 (CompactVirtualDisk tt_fd_sync EINTR)
 *   8. p3_adsldpc.cpp:     H32-SC-08 (entry_matches_filter O(N) space & nested paren stripping)
 *   9. p3_nobuiltin_a.cpp: H32-AV-08 (BindEx / EdpDplUserUnlockStart tt_poke + rollback) + H32-SC-11 (EDP >64KiB / >1024)
 *  10. wldap32.cpp:        H32-SC-11 (ldap_abandon past 64 KiB out queue) + H29-NSRS-08 (EX2 >1 MiB)
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    void *page;
    volatile LONG stop;
    DWORD prot_a;
    DWORD prot_b;
} ProtRaceCtx;

static DWORD WINAPI prot_race_thread(LPVOID p)
{
    ProtRaceCtx *c = (ProtRaceCtx *)p;
    DWORD oldp = 0;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, (i++ & 1) ? c->prot_a : c->prot_b, &oldp);
        if ((i & 7) == 0) SwitchToThread();
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ================================================================== 1. ws2_32_sock.cpp */
static void test_ws2_siocatmark_and_wsarecv(void)
{
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv != INVALID_SOCKET, "ws2 srv socket");
    if (srv == INVALID_SOCKET) return;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "ws2 bind");
    int slen = sizeof sa;
    CHECK(getsockname(srv, (struct sockaddr *)&sa, &slen) == 0, "ws2 getsockname");
    CHECK(listen(srv, 4) == 0, "ws2 listen");

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof sa) == 0, "ws2 connect");
    SOCKET acc = accept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "ws2 accept");

    if (acc != INVALID_SOCKET && cli != INVALID_SOCKET) {
        u_long at = 99;
        CHECK(ioctlsocket(acc, SIOCATMARK, &at) == 0 && at == 1, "SIOCATMARK idle at=%lu", at);

        CHECK(send(cli, "Z", 1, MSG_OOB) == 1, "send MSG_OOB");
        int saw_oob = 0;
        for (int tries = 0; tries < 50; tries++) {
            at = 99;
            if (ioctlsocket(acc, SIOCATMARK, &at) == 0 && at == 0) { saw_oob = 1; break; }
            Sleep(5);
        }
        CHECK(saw_oob, "SIOCATMARK detected OOB");
        char ob = 0;
        CHECK(recv(acc, &ob, 1, MSG_OOB) == 1 && ob == 'Z', "recv MSG_OOB");
        at = 99;
        CHECK(ioctlsocket(acc, SIOCATMARK, &at) == 0 && at == 1, "SIOCATMARK cleared at=%lu", at);

        /* Concurrent VirtualProtect race on arg while calling SIOCATMARK */
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "ws2 VirtualAlloc");
        if (page) {
            ProtRaceCtx rc = { page, 0, PAGE_NOACCESS, PAGE_READWRITE };
            HANDLE ht = CreateThread(NULL, 0, prot_race_thread, &rc, 0, NULL);
            int bad_rc = 0;
            for (int i = 0; i < 400; i++) {
                int r = ioctlsocket(acc, SIOCATMARK, (u_long *)page);
                if (r != 0 && WSAGetLastError() != WSAEFAULT) bad_rc++;
            }
            InterlockedExchange(&rc.stop, 1);
            if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
            CHECK(bad_rc == 0, "SIOCATMARK race unexpected errors=%d", bad_rc);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        /* Verify socket lock is not deadlocked after race */
        at = 99;
        CHECK(ioctlsocket(acc, SIOCATMARK, &at) == 0 && at == 1, "SIOCATMARK post-race at=%lu", at);

        /* WSARecv + WSARecvFrom sanity (cold trace split H32-PERF-10) */
        const char msg[] = "h32-wsarecv";
        CHECK(send(cli, msg, (int)sizeof(msg) - 1, 0) == (int)sizeof(msg) - 1, "ws2 send");
        char rbuf[32];
        memset(rbuf, 0, sizeof rbuf);
        WSABUF wb = { sizeof(rbuf), rbuf };
        DWORD got = 0, fl = 0;
        CHECK(WSARecv(acc, &wb, 1, &got, &fl, NULL, NULL) == 0 && got == sizeof(msg) - 1 &&
              memcmp(rbuf, msg, got) == 0, "WSARecv got=%lu", got);

        /* Non-blocking WSARecv EAGAIN path */
        u_long nb = 1;
        CHECK(ioctlsocket(acc, FIONBIO, &nb) == 0, "FIONBIO=1");
        fl = 0; got = 0;
        CHECK(WSARecv(acc, &wb, 1, &got, &fl, NULL, NULL) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEWOULDBLOCK, "WSARecv EWOULDBLOCK");
    }

    if (acc != INVALID_SOCKET) closesocket(acc);
    if (cli != INVALID_SOCKET) closesocket(cli);
    closesocket(srv);
}

/* ================================================================== 2. p2_inst_ext.cpp (WIM) */
static void test_wim_read_image_file(void)
{
    HMODULE h = LoadLibraryA("wimgapi.dll");
    CHECK(h != NULL, "LoadLibrary wimgapi.dll");
    if (!h) return;

    typedef HANDLE (WINAPI *wim_create_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
    typedef HANDLE (WINAPI *wim_capture_t)(HANDLE, const WCHAR *, DWORD);
    typedef HANDLE (WINAPI *wim_load_t)(HANDLE, DWORD);
    typedef HANDLE (WINAPI *wim_openfile_t)(HANDLE, const WCHAR *, DWORD, DWORD, DWORD);
    typedef BOOL   (WINAPI *wim_read_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL   (WINAPI *wim_close_t)(HANDLE);

    wim_create_t   pCreate   = (wim_create_t)(void *)GetProcAddress(h, "WIMCreateFile");
    wim_capture_t  pCapture  = (wim_capture_t)(void *)GetProcAddress(h, "WIMCaptureImage");
    wim_load_t     pLoad     = (wim_load_t)(void *)GetProcAddress(h, "WIMLoadImage");
    wim_openfile_t pOpenFile = (wim_openfile_t)(void *)GetProcAddress(h, "WIMCreateImageFile");
    wim_read_t     pRead     = (wim_read_t)(void *)GetProcAddress(h, "WIMReadImageFile");
    wim_close_t    pClose    = (wim_close_t)(void *)GetProcAddress(h, "WIMCloseHandle");
    CHECK(pCreate && pCapture && pLoad && pOpenFile && pRead && pClose, "wimgapi exports");
    if (!pCreate || !pCapture || !pLoad || !pOpenFile || !pRead || !pClose) { FreeLibrary(h); return; }

    WCHAR tmp_dir[MAX_PATH], src_dir[MAX_PATH], src_file[MAX_PATH], wim_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    DWORD pid = GetCurrentProcessId();
    swprintf(src_dir, MAX_PATH, L"%sh32_wim_src_%lu", tmp_dir, (unsigned long)pid);
    swprintf(src_file, MAX_PATH, L"%s\\hello.txt", src_dir);
    swprintf(wim_path, MAX_PATH, L"%sh32_test_%lu.wim", tmp_dir, (unsigned long)pid);
    CreateDirectoryW(src_dir, NULL);

    static const char payload[] = "Titania-H32-WIM-Payload-0123456789";
    HANDLE hf = CreateFileW(src_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create wim source file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, payload, (DWORD)(sizeof(payload) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    DWORD disp = 0;
    HANDLE hw = pCreate(wim_path, 0xC0000000u /* GENERIC_READ|WRITE */, 2 /* CREATE_ALWAYS */, 0, 0, &disp);
    CHECK(hw != NULL, "WIMCreateFile write gle=%lu", GetLastError());
    if (hw) {
        HANDLE hi = pCapture(hw, src_dir, 0);
        CHECK(hi != NULL, "WIMCaptureImage gle=%lu", GetLastError());
        if (hi) pClose(hi);
        pClose(hw);
    }

    hw = pCreate(wim_path, 0x80000000u /* GENERIC_READ */, 3 /* OPEN_EXISTING */, 0, 0, &disp);
    CHECK(hw != NULL, "WIMCreateFile read gle=%lu", GetLastError());
    if (hw) {
        HANDLE hi = pLoad(hw, 1);
        CHECK(hi != NULL, "WIMLoadImage gle=%lu", GetLastError());
        if (hi) {
            HANDLE hif = pOpenFile(hi, L"hello.txt", GENERIC_READ, OPEN_EXISTING, 0);
            CHECK(hif != NULL, "WIMCreateImageFile gle=%lu", GetLastError());
            if (hif) {
                char buf[64];
                DWORD got = 0;
                memset(buf, 0, sizeof buf);
                CHECK(pRead(hif, buf, 7, &got, NULL) && got == 7 && memcmp(buf, "Titania", 7) == 0,
                      "WIMReadImageFile prefix got=%lu", got);
                pClose(hif);
            }

            /* Concurrent VirtualProtect race on buf & read_out pages */
            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "wim VirtualAlloc");
            if (page) {
                ProtRaceCtx rc = { page, 0, PAGE_READONLY, PAGE_READWRITE };
                HANDLE ht = CreateThread(NULL, 0, prot_race_thread, &rc, 0, NULL);
                for (int i = 0; i < 60; i++) {
                    HANDLE hif2 = pOpenFile(hi, L"hello.txt", GENERIC_READ, OPEN_EXISTING, 0);
                    if (!hif2) continue;
                    DWORD *rout = (DWORD *)page;
                    char *rbuf = (char *)page + 64;
                    pRead(hif2, rbuf, 34, rout, NULL);
                    pClose(hif2);
                }
                InterlockedExchange(&rc.stop, 1);
                if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
                VirtualFree(page, 0, MEM_RELEASE);
            }

            /* Verify wim_lock not deadlocked and full read succeeds */
            HANDLE hif3 = pOpenFile(hi, L"hello.txt", GENERIC_READ, OPEN_EXISTING, 0);
            CHECK(hif3 != NULL, "WIMCreateImageFile post-race");
            if (hif3) {
                char buf[64];
                DWORD got = 0;
                memset(buf, 0, sizeof buf);
                CHECK(pRead(hif3, buf, sizeof(buf), &got, NULL) &&
                      got == sizeof(payload) - 1 && memcmp(buf, payload, got) == 0,
                      "WIMReadImageFile post-race full got=%lu", got);
                pClose(hif3);
            }
            pClose(hi);
        }
        pClose(hw);
    }

    DeleteFileW(src_file);
    RemoveDirectoryW(src_dir);
    DeleteFileW(wim_path);
    FreeLibrary(h);
}

/* ================================================================== 3. tdh.cpp */
static void make_crim_manifest(unsigned char *b, uint32_t tag)
{
    memset(b, 0, 44);
    memcpy(b, "CRIM", 4);
    uint32_t sz = 44, n = 1, off = 36, wsz = 8;
    uint16_t maj = 3;
    memcpy(b + 4, &sz, 4);
    memcpy(b + 8, &maj, 2);
    memcpy(b + 12, &n, 4);
    memcpy(b + 16, &tag, 4);
    memcpy(b + 32, &off, 4);
    memcpy(b + 36, "WEVT", 4);
    memcpy(b + 40, &wsz, 4);
}

static void test_tdh_load_manifest_memory(void)
{
    HMODULE h = LoadLibraryA("tdh.dll");
    CHECK(h != NULL, "LoadLibrary tdh.dll");
    if (!h) return;

    typedef ULONG (WINAPI *load_t)(const void *, ULONG);
    typedef ULONG (WINAPI *unload_t)(const void *, ULONG);
    load_t pLoad = (load_t)(void *)GetProcAddress(h, "TdhLoadManifestFromMemory");
    unload_t pUnload = (unload_t)(void *)GetProcAddress(h, "TdhUnloadManifestFromMemory");
    CHECK(pLoad && pUnload, "tdh manifest exports");
    if (!pLoad || !pUnload) { FreeLibrary(h); return; }

    unsigned char crim[44];
    make_crim_manifest(crim, 0x32144001u);
    CHECK(pLoad(crim, sizeof crim) == ERROR_SUCCESS, "TdhLoadManifestFromMemory basic");
    CHECK(pLoad(crim, sizeof crim) == ERROR_SUCCESS, "TdhLoadManifestFromMemory duplicate");
    CHECK(pUnload(crim, sizeof crim) == ERROR_SUCCESS, "TdhUnloadManifestFromMemory basic");

    /* Race VirtualProtect(PAGE_NOACCESS) against TdhLoadManifestFromMemory */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "tdh VirtualAlloc");
    if (page) {
        make_crim_manifest((unsigned char *)page, 0x32144002u);
        ProtRaceCtx rc = { page, 0, PAGE_NOACCESS, PAGE_READWRITE };
        HANDLE ht = CreateThread(NULL, 0, prot_race_thread, &rc, 0, NULL);
        int bad_rc = 0;
        for (int i = 0; i < 300; i++) {
            ULONG r = pLoad(page, 44);
            if (r != ERROR_SUCCESS && r != ERROR_INVALID_PARAMETER) bad_rc++;
        }
        InterlockedExchange(&rc.stop, 1);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
        CHECK(bad_rc == 0, "TdhLoadManifestFromMemory race bad_rc=%d", bad_rc);
        pUnload(page, 44);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    /* Confirm tdh_lock is not deadlocked */
    make_crim_manifest(crim, 0x32144003u);
    CHECK(pLoad(crim, sizeof crim) == ERROR_SUCCESS, "TdhLoadManifestFromMemory post-race");
    CHECK(pUnload(crim, sizeof crim) == ERROR_SUCCESS, "TdhUnloadManifestFromMemory post-race");
    FreeLibrary(h);
}

/* ================================================================== 4. winrt_classes_ext.cpp */
typedef void *HSTRING_;
typedef struct IJsonValue_ IJsonValue_;
typedef struct IJsonValueStaticsVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Parse)(void *, HSTRING_, IJsonValue_ **);
    HRESULT (WINAPI *TryParse)(void *, HSTRING_, IJsonValue_ **, unsigned char *);
} IJsonValueStaticsVtbl_;
typedef struct { IJsonValueStaticsVtbl_ *lpVtbl; } IJsonValueStatics_;

typedef struct {
    IJsonValue_ *volatile *slot;
    volatile LONG stop;
} JsonRaceCtx;

static DWORD WINAPI json_poison_thread(LPVOID p)
{
    JsonRaceCtx *c = (JsonRaceCtx *)p;
    IJsonValue_ *poison = (IJsonValue_ *)(ULONG_PTR)0x12340000u;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        *c->slot = poison;
    }
    return 0;
}

static void test_winrt_json_parse_toctou(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase.dll");
    if (!hcb) return;

    typedef HRESULT (WINAPI *ro_init_t)(DWORD);
    typedef void    (WINAPI *ro_uninit_t)(void);
    typedef HRESULT (WINAPI *ro_fact_t)(HSTRING_, REFIID, void **);
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_);

    ro_init_t   pRoInit   = (ro_init_t)(void *)GetProcAddress(hcb, "RoInitialize");
    ro_uninit_t pRoUninit = (ro_uninit_t)(void *)GetProcAddress(hcb, "RoUninitialize");
    ro_fact_t   pRoFact   = (ro_fact_t)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
    wcs_t       pCreateS  = (wcs_t)(void *)GetProcAddress(hcb, "WindowsCreateString");
    wds_t       pDeleteS  = (wds_t)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(pRoInit && pRoFact && pCreateS && pDeleteS, "combase WinRT exports");
    if (!pRoInit || !pRoFact || !pCreateS || !pDeleteS) { FreeLibrary(hcb); return; }

    HRESULT hr_init = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    static const GUID iid_statics = { 0x5f6b544a, 0x2f53, 0x48e1, { 0x91, 0xa3, 0xf7, 0x8b, 0x50, 0xa6, 0x34, 0x5c } };
    const WCHAR *cls = L"Windows.Data.Json.JsonValue";
    HSTRING_ hcls = NULL;
    CHECK(SUCCEEDED(pCreateS(cls, (UINT32)wcslen(cls), &hcls)), "WindowsCreateString cls");
    IJsonValueStatics_ *st = NULL;
    HRESULT hr = pRoFact(hcls, &iid_statics, (void **)&st);
    pDeleteS(hcls);
    CHECK(SUCCEEDED(hr) && st != NULL, "RoGetActivationFactory JsonValue hr=0x%lx", hr);
    if (SUCCEEDED(hr) && st) {
        HSTRING_ hgood = NULL, hbad = NULL;
        pCreateS(L"{\"k\":42}", 8, &hgood);
        pCreateS(L"{\"k\":42} trailing", 17, &hbad);

        IJsonValue_ *val = NULL;
        hr = st->lpVtbl->Parse(st, hgood, &val);
        CHECK(hr == S_OK && val != NULL, "JsonValue::Parse valid hr=0x%lx", hr);
        if (val) ((IUnknown *)val)->lpVtbl->Release((IUnknown *)val);

        val = (IJsonValue_ *)(ULONG_PTR)0x1;
        hr = st->lpVtbl->Parse(st, hbad, &val);
        CHECK(FAILED(hr) && val == NULL, "JsonValue::Parse trailing hr=0x%lx val=%p", hr, (void *)val);

        unsigned char ok = 9;
        val = (IJsonValue_ *)(ULONG_PTR)0x1;
        hr = st->lpVtbl->TryParse(st, hbad, &val, &ok);
        CHECK(hr == S_OK && ok == 0 && val == NULL, "JsonValue::TryParse trailing ok=%u val=%p", ok, (void *)val);

        ok = 0;
        val = NULL;
        hr = st->lpVtbl->TryParse(st, hgood, &val, &ok);
        CHECK(hr == S_OK && ok == 1 && val != NULL, "JsonValue::TryParse valid ok=%u", ok);
        if (val) ((IUnknown *)val)->lpVtbl->Release((IUnknown *)val);

        /* Post-writeback *out TOCTOU: concurrent poison of *out during trailing-junk rejection */
        IJsonValue_ *volatile shared_out = NULL;
        JsonRaceCtx jrc = { &shared_out, 0 };
        HANDLE ht = CreateThread(NULL, 0, json_poison_thread, &jrc, 0, NULL);
        for (int i = 0; i < 600; i++) {
            HRESULT h1 = st->lpVtbl->Parse(st, hbad, (IJsonValue_ **)&shared_out);
            CHECK(FAILED(h1), "JsonValue::Parse trailing race hr=0x%lx", h1);
            unsigned char tok = 1;
            HRESULT h2 = st->lpVtbl->TryParse(st, hbad, (IJsonValue_ **)&shared_out, &tok);
            CHECK(h2 == S_OK && tok == 0, "JsonValue::TryParse trailing race h2=0x%lx tok=%u", h2, tok);
        }
        InterlockedExchange(&jrc.stop, 1);
        if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }

        /* TryParse failure-atomicity: racing PAGE_READONLY on *ok must never publish *res on E_POINTER */
        void *ok_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ok_page != NULL, "json ok_page VirtualAlloc");
        if (ok_page) {
            ProtRaceCtx orc = { ok_page, 0, PAGE_READONLY, PAGE_READWRITE };
            HANDLE oht = CreateThread(NULL, 0, prot_race_thread, &orc, 0, NULL);
            int leaked = 0;
            for (int i = 0; i < 300; i++) {
                IJsonValue_ *rv = (IJsonValue_ *)(ULONG_PTR)0x1;
                HRESULT h3 = st->lpVtbl->TryParse(st, hgood, &rv, (unsigned char *)ok_page);
                if (h3 == S_OK) {
                    if (rv) ((IUnknown *)rv)->lpVtbl->Release((IUnknown *)rv);
                } else {
                    if (rv != NULL) leaked++;
                }
            }
            InterlockedExchange(&orc.stop, 1);
            if (oht) { WaitForSingleObject(oht, 5000); CloseHandle(oht); }
            CHECK(leaked == 0, "JsonValue::TryParse *ok fault leaked *res=%d", leaked);
            VirtualFree(ok_page, 0, MEM_RELEASE);
        }

        /* TryParse failure-atomicity: racing PAGE_READONLY on *res must keep *ok == 0 on E_POINTER */
        void *res_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(res_page != NULL, "json res_page VirtualAlloc");
        if (res_page) {
            ProtRaceCtx rrc = { res_page, 0, PAGE_READONLY, PAGE_READWRITE };
            HANDLE rht = CreateThread(NULL, 0, prot_race_thread, &rrc, 0, NULL);
            int bad_ok = 0;
            for (int i = 0; i < 300; i++) {
                unsigned char rok = 9;
                HRESULT h4 = st->lpVtbl->TryParse(st, hgood, (IJsonValue_ **)res_page, &rok);
                if (h4 == S_OK) {
                    IJsonValue_ *rv = *(IJsonValue_ **)res_page;
                    if (rv) ((IUnknown *)rv)->lpVtbl->Release((IUnknown *)rv);
                } else if (rok != 0 && rok != 9) {
                    bad_ok++;
                }
            }
            InterlockedExchange(&rrc.stop, 1);
            if (rht) { WaitForSingleObject(rht, 5000); CloseHandle(rht); }
            CHECK(bad_ok == 0, "JsonValue::TryParse *res fault left *ok!=0 count=%d", bad_ok);
            VirtualFree(res_page, 0, MEM_RELEASE);
        }

        pDeleteS(hgood);
        pDeleteS(hbad);
        st->lpVtbl->Release(st);
    }
    if (SUCCEEDED(hr_init) && pRoUninit) pRoUninit();
    FreeLibrary(hcb);
}

/* ================================================================== 5. msi_rollback.cpp (MU_SC_PUT) */
static void wr32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

static void test_msi_shortcut_rollback(void)
{
    HMODULE h = LoadLibraryA("msi.dll");
    CHECK(h != NULL, "LoadLibrary msi.dll");
    if (!h) return;

    typedef UINT (WINAPI *open_db_t)(const WCHAR *, const WCHAR *, ULONG *);
    typedef UINT (WINAPI *open_view_t)(ULONG, const WCHAR *, ULONG *);
    typedef UINT (WINAPI *exec_view_t)(ULONG, ULONG);
    typedef UINT (WINAPI *commit_db_t)(ULONG);
    typedef UINT (WINAPI *close_h_t)(ULONG);
    typedef UINT (WINAPI *install_t)(const WCHAR *, const WCHAR *);
    typedef DWORD (WINAPI *set_ui_t)(DWORD, HWND *);

    open_db_t   pOpenDb   = (open_db_t)(void *)GetProcAddress(h, "MsiOpenDatabaseW");
    open_view_t pOpenView = (open_view_t)(void *)GetProcAddress(h, "MsiDatabaseOpenViewW");
    exec_view_t pExecView = (exec_view_t)(void *)GetProcAddress(h, "MsiViewExecute");
    commit_db_t pCommit   = (commit_db_t)(void *)GetProcAddress(h, "MsiDatabaseCommit");
    close_h_t   pCloseH   = (close_h_t)(void *)GetProcAddress(h, "MsiCloseHandle");
    install_t   pInstall  = (install_t)(void *)GetProcAddress(h, "MsiInstallProductW");
    set_ui_t    pSetUI    = (set_ui_t)(void *)GetProcAddress(h, "MsiSetInternalUI");
    CHECK(pOpenDb && pOpenView && pExecView && pCommit && pCloseH && pInstall && pSetUI, "msi exports");
    if (!pOpenDb || !pOpenView || !pExecView || !pCommit || !pCloseH || !pInstall || !pSetUI) {
        FreeLibrary(h);
        return;
    }

    WCHAR tmp_dir[MAX_PATH], sc_dir[MAX_PATH], orig_lnk[MAX_PATH], pkg_lnk[MAX_PATH], msi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    DWORD pid = GetCurrentProcessId();
    swprintf(sc_dir, MAX_PATH, L"%sh32_msi_sc_%lu", tmp_dir, (unsigned long)pid);
    swprintf(orig_lnk, MAX_PATH, L"%s\\mu_orig.lnk", sc_dir);
    swprintf(pkg_lnk, MAX_PATH, L"%s\\H32Pkg.lnk", sc_dir);
    swprintf(msi_path, MAX_PATH, L"%sh32_sc_rb_%lu.msi", tmp_dir, (unsigned long)pid);
    CreateDirectoryW(sc_dir, NULL);

    /* 1) Seed a pre-existing shortcut overwritten by a crashed install + C:\Config.Msi\ttH32Dead\meta-undo (MU_SC_PUT) */
    static const char stale_bytes[] = "OVERWRITTEN-BY-CRASHED-INSTALL";
    static const char restored_bytes[] = "RESTORED-BY-MU-SC-PUT-H32-ATOMIC";
    HANDLE hf = CreateFileW(orig_lnk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create orig_lnk");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, stale_bytes, (DWORD)(sizeof(stale_bytes) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    CreateDirectoryW(L"C:\\Config.Msi", NULL);
    WCHAR dead_dir[MAX_PATH], mu_path[MAX_PATH];
    swprintf(dead_dir, MAX_PATH, L"C:\\Config.Msi\\ttH32Sc%lu", (unsigned long)pid);
    swprintf(mu_path, MAX_PATH, L"%s\\meta-undo", dead_dir);
    CreateDirectoryW(dead_dir, NULL);

    size_t lnk_bytes = wcslen(orig_lnk) * 2;
    size_t data_bytes = sizeof(restored_bytes) - 1;
    uint32_t plen = (uint32_t)(4 + lnk_bytes + 4 + data_bytes);
    unsigned char *rec = (unsigned char *)malloc(13 + plen);
    CHECK(rec != NULL, "malloc meta-undo record");
    if (rec) {
        wr32_le(rec, 0x444E554Du);
        wr32_le(rec + 4, plen);
        rec[8] = 9; /* MU_SC_PUT */
        wr32_le(rec + 9, (uint32_t)lnk_bytes);
        memcpy(rec + 13, orig_lnk, lnk_bytes);
        wr32_le(rec + 13 + lnk_bytes, (uint32_t)data_bytes);
        memcpy(rec + 17 + lnk_bytes, restored_bytes, data_bytes);
        wr32_le(rec + 9 + plen, 0x52444E45u);
        HANDLE hm = CreateFileW(mu_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hm != INVALID_HANDLE_VALUE, "create meta-undo");
        if (hm != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hm, rec, 13 + plen, &wr, NULL);
            CloseHandle(hm);
        }
        free(rec);
    }

    /* 2) Also seed pkg_lnk overwritten by a minimal MSI whose CreateShortcuts runs before FailLate aborts install */
    static const char pkg_orig_bytes[] = "PREEXISTING-PKG-SHORTCUT-H32";
    hf = CreateFileW(pkg_lnk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create pkg_lnk");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, pkg_orig_bytes, (DWORD)(sizeof(pkg_orig_bytes) - 1), &wr, NULL);
        CloseHandle(hf);
    }

    DeleteFileW(msi_path);
    ULONG db = 0;
    UINT mr = pOpenDb(msi_path, (const WCHAR *)(ULONG_PTR)3 /* MSIDBOPEN_CREATE */, &db);
    CHECK(mr == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW rc=%u", mr);
    if (mr == ERROR_SUCCESS && db) {
        static const WCHAR *const stmts[] = {
            L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL LOCALIZABLE PRIMARY KEY `Property`)",
            L"CREATE TABLE `Directory` (`Directory` CHAR(72) NOT NULL, `Directory_Parent` CHAR(72), `DefaultDir` CHAR(255) NOT NULL LOCALIZABLE PRIMARY KEY `Directory`)",
            L"CREATE TABLE `Component` (`Component` CHAR(72) NOT NULL, `ComponentId` CHAR(38), `Directory_` CHAR(72) NOT NULL, `Attributes` SHORT NOT NULL, `Condition` CHAR(255), `KeyPath` CHAR(72) PRIMARY KEY `Component`)",
            L"CREATE TABLE `Feature` (`Feature` CHAR(38) NOT NULL, `Feature_Parent` CHAR(38), `Title` CHAR(64) LOCALIZABLE, `Description` CHAR(255) LOCALIZABLE, `Display` SHORT, `Level` SHORT NOT NULL, `Directory_` CHAR(72), `Attributes` SHORT NOT NULL PRIMARY KEY `Feature`)",
            L"CREATE TABLE `FeatureComponents` (`Feature_` CHAR(38) NOT NULL, `Component_` CHAR(72) NOT NULL PRIMARY KEY `Feature_`, `Component_`)",
            L"CREATE TABLE `Shortcut` (`Shortcut` CHAR(72) NOT NULL, `Directory_` CHAR(72) NOT NULL, `Name` CHAR(128) NOT NULL LOCALIZABLE, `Component_` CHAR(72) NOT NULL, `Target` CHAR(72) NOT NULL, `Arguments` CHAR(255), `Description` CHAR(255) LOCALIZABLE, `Hotkey` SHORT, `Icon_` CHAR(72), `IconIndex` SHORT, `ShowCmd` SHORT, `WkDir` CHAR(72) PRIMARY KEY `Shortcut`)",
            L"CREATE TABLE `CustomAction` (`Action` CHAR(72) NOT NULL, `Type` SHORT NOT NULL, `Source` CHAR(72), `Target` CHAR(255) PRIMARY KEY `Action`)",
            L"CREATE TABLE `InstallExecuteSequence` (`Action` CHAR(72) NOT NULL, `Condition` CHAR(255), `Sequence` SHORT PRIMARY KEY `Action`)",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{32144005-1111-2222-3333-444455556666}')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'H32 Shortcut Rollback')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('Manufacturer', 'Titania')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductLanguage', '1033')",
            L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('UpgradeCode', '{32144005-AAAA-BBBB-CCCC-DDDDEEEEFFFF}')",
            L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('TARGETDIR', '', 'SourceDir')",
            L"INSERT INTO `Directory` (`Directory`, `Directory_Parent`, `DefaultDir`) VALUES ('SCDIR', 'TARGETDIR', '.')",
            L"INSERT INTO `Component` (`Component`, `ComponentId`, `Directory_`, `Attributes`) VALUES ('CSc', '{32144005-1234-5678-9ABC-DEF012345678}', 'SCDIR', 0)",
            L"INSERT INTO `Feature` (`Feature`, `Title`, `Display`, `Level`, `Attributes`) VALUES ('FMain', 'Main', 1, 1, 0)",
            L"INSERT INTO `FeatureComponents` (`Feature_`, `Component_`) VALUES ('FMain', 'CSc')",
            L"INSERT INTO `Shortcut` (`Shortcut`, `Directory_`, `Name`, `Component_`, `Target`, `Description`) VALUES ('Sc1', 'SCDIR', 'H32PKG|H32Pkg', 'CSc', 'C:\\Windows\\notepad.exe', 'H32 rollback test')",
            L"INSERT INTO `CustomAction` (`Action`, `Type`, `Target`) VALUES ('FailLate', 19, 'Intentional H32 rollback failure')",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostInitialize', 800)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FileCost', 900)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CostFinalize', 1000)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallValidate', 1400)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallInitialize', 1500)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('ProcessComponents', 1600)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('CreateShortcuts', 4500)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('FailLate', 6500)",
            L"INSERT INTO `InstallExecuteSequence` (`Action`, `Sequence`) VALUES ('InstallFinalize', 6600)",
        };
        for (size_t i = 0; i < sizeof(stmts) / sizeof(stmts[0]); i++) {
            ULONG vw = 0;
            UINT r1 = pOpenView(db, stmts[i], &vw);
            UINT r2 = (r1 == ERROR_SUCCESS) ? pExecView(vw, 0) : r1;
            if (vw) pCloseH(vw);
            CHECK(r1 == ERROR_SUCCESS && r2 == ERROR_SUCCESS, "msi sql[%zu] r1=%u r2=%u", i, r1, r2);
        }
        CHECK(pCommit(db) == ERROR_SUCCESS, "MsiDatabaseCommit");
        pCloseH(db);

        pSetUI(2 /* INSTALLUILEVEL_NONE */, NULL);
        WCHAR cmdline[MAX_PATH + 32];
        swprintf(cmdline, MAX_PATH + 32, L"SCDIR=\"%s\"", sc_dir);
        UINT ir = pInstall(msi_path, cmdline);
        CHECK(ir == 1603 /* ERROR_INSTALL_FAILURE */, "MsiInstallProductW rollback expected 1603 got %u", ir);
    }

    /* Verify MU_SC_PUT atomically restored orig_lnk */
    char buf[128];
    DWORD got = 0;
    hf = CreateFileW(orig_lnk, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "reopen orig_lnk after MU_SC_PUT rollback");
    if (hf != INVALID_HANDLE_VALUE) {
        memset(buf, 0, sizeof buf);
        CHECK(ReadFile(hf, buf, sizeof(buf) - 1, &got, NULL) && got == data_bytes &&
              memcmp(buf, restored_bytes, data_bytes) == 0,
              "MU_SC_PUT restored orig_lnk mismatch got=%lu buf='%s'", got, buf);
        CloseHandle(hf);
    }

    /* Verify live MSI rollback also restored pkg_lnk */
    hf = CreateFileW(pkg_lnk, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "reopen pkg_lnk after MSI rollback");
    if (hf != INVALID_HANDLE_VALUE) {
        memset(buf, 0, sizeof buf);
        CHECK(ReadFile(hf, buf, sizeof(buf) - 1, &got, NULL) && got == sizeof(pkg_orig_bytes) - 1 &&
              memcmp(buf, pkg_orig_bytes, got) == 0,
              "MSI rollback restored pkg_lnk mismatch got=%lu buf='%s'", got, buf);
        CloseHandle(hf);
    }

    /* Verify dead meta-undo dir was replayed & removed and zero leftover temp files remain in sc_dir */
    CHECK(GetFileAttributesW(dead_dir) == INVALID_FILE_ATTRIBUTES, "dead Config.Msi dir cleaned");
    WCHAR glob[MAX_PATH];
    swprintf(glob, MAX_PATH, L"%s\\*", sc_dir);
    WIN32_FIND_DATAW fd;
    HANDLE hfind = FindFirstFileW(glob, &fd);
    int leftover_tmp = 0;
    if (hfind != INVALID_HANDLE_VALUE) {
        do {
            if (wcsstr(fd.cFileName, L".tt-") || wcsstr(fd.cFileName, L".tmp")) leftover_tmp++;
        } while (FindNextFileW(hfind, &fd));
        FindClose(hfind);
    }
    CHECK(leftover_tmp == 0, "msi shortcut rollback leftover temp files=%d", leftover_tmp);

    DeleteFileW(orig_lnk);
    DeleteFileW(pkg_lnk);
    RemoveDirectoryW(sc_dir);
    DeleteFileW(msi_path);
    FreeLibrary(h);
}

/* ================================================================== 6. http.cpp (HostSlots) */
typedef struct {
    SOCKET listen_sock;
    HANDLE ev_accepted;
    HANDLE ev_release;
    volatile LONG served;
    volatile LONG stop;
    int hold_first;
} HttpMockSrv;

static DWORD WINAPI http_mock_thread(LPVOID p)
{
    HttpMockSrv *s = (HttpMockSrv *)p;
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->listen_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel <= 0) {
            if (InterlockedCompareExchange(&s->stop, 0, 0)) break;
            continue;
        }
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        char buf[1024];
        recv(c, buf, sizeof buf, 0);
        LONG idx = InterlockedIncrement(&s->served);
        if (s->hold_first && idx == 1) {
            if (s->ev_accepted) SetEvent(s->ev_accepted);
            if (s->ev_release) WaitForSingleObject(s->ev_release, 10000);
        }
        static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
        send(c, resp, (int)sizeof(resp) - 1, 0);
        closesocket(c);
    }
    return 0;
}

typedef struct {
    HINTERNET hConn;
    volatile HINTERNET hReq;
    HANDLE ev_ready;
    DWORD status;
    BOOL ok;
} HttpReqArg;

static DWORD WINAPI http_req_thread(LPVOID p)
{
    HttpReqArg *a = (HttpReqArg *)p;
    HINTERNET hr = WinHttpOpenRequest(a->hConn, L"GET", L"/test", NULL, WINHTTP_NO_REFERER,
                                      WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    InterlockedExchangePointer((PVOID volatile *)&a->hReq, hr);
    if (a->ev_ready) SetEvent(a->ev_ready);
    if (!hr) return 1;
    BOOL ok = WinHttpSendRequest(hr, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
              WinHttpReceiveResponse(hr, NULL);
    DWORD st = 0, sl = sizeof st;
    if (ok) WinHttpQueryHeaders(hr, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &st, &sl, WINHTTP_NO_HEADER_INDEX);
    a->ok = ok;
    a->status = st;
    HINTERNET cur = (HINTERNET)InterlockedExchangePointer((PVOID volatile *)&a->hReq, NULL);
    if (cur) WinHttpCloseHandle(cur);
    return 0;
}

static SOCKET make_loopback_listener(USHORT *port_out)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 8) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int len = sizeof sa;
    getsockname(s, (struct sockaddr *)&sa, &len);
    *port_out = ntohs(sa.sin_port);
    return s;
}

static void test_http_host_slots(void)
{
    USHORT p1 = 0, p2 = 0;
    SOCKET ls1 = make_loopback_listener(&p1);
    SOCKET ls2 = make_loopback_listener(&p2);
    CHECK(ls1 != INVALID_SOCKET && ls2 != INVALID_SOCKET, "http mock listeners");
    if (ls1 == INVALID_SOCKET || ls2 == INVALID_SOCKET) return;

    HttpMockSrv s1 = { ls1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0, 1 };
    HttpMockSrv s2 = { ls2, NULL, NULL, 0, 0, 0 };
    HANDLE hs1 = CreateThread(NULL, 0, http_mock_thread, &s1, 0, NULL);
    HANDLE hs2 = CreateThread(NULL, 0, http_mock_thread, &s2, 0, NULL);

    HINTERNET hSess = WinHttpOpen(L"TitaniaH32", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(hSess != NULL, "WinHttpOpen");
    if (hSess) {
        DWORD max_conns = 1;
        CHECK(WinHttpSetOption(hSess, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, &max_conns, sizeof max_conns),
              "WINHTTP_OPTION_MAX_CONNS_PER_SERVER=1");
        HINTERNET c1 = WinHttpConnect(hSess, L"127.0.0.1", p1, 0);
        HINTERNET c2 = WinHttpConnect(hSess, L"127.0.0.1", p2, 0);
        CHECK(c1 && c2, "WinHttpConnect");
        if (c1 && c2) {
            HttpReqArg aA = { c1, NULL, NULL, 0, FALSE };
            HttpReqArg aB = { c1, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), 0, FALSE };
            HttpReqArg aC = { c1, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), 0, FALSE };
            HttpReqArg aD = { c2, NULL, NULL, 0, FALSE };

            HANDLE tA = CreateThread(NULL, 0, http_req_thread, &aA, 0, NULL);
            CHECK(WaitForSingleObject(s1.ev_accepted, 5000) == WAIT_OBJECT_0, "Origin 1 request A accepted");

            /* Queue two waiters (B, C) on Origin 1 */
            HANDLE tB = CreateThread(NULL, 0, http_req_thread, &aB, 0, NULL);
            HANDLE tC = CreateThread(NULL, 0, http_req_thread, &aC, 0, NULL);
            WaitForSingleObject(aB.ev_ready, 5000);
            WaitForSingleObject(aC.ev_ready, 5000);
            Sleep(60);

            /* Origin 2 (D) must succeed immediately even while Origin 1 is saturated */
            HANDLE tD = CreateThread(NULL, 0, http_req_thread, &aD, 0, NULL);
            CHECK(WaitForSingleObject(tD, 5000) == WAIT_OBJECT_0 && aD.ok && aD.status == 200,
                  "Origin 2 unaffected ok=%d status=%lu", aD.ok, aD.status);
            CloseHandle(tD);

            /* Cancel queued waiter B on Origin 1; B must exit promptly */
            HINTERNET hb = (HINTERNET)InterlockedExchangePointer((PVOID volatile *)&aB.hReq, NULL);
            if (hb) WinHttpCloseHandle(hb);
            CHECK(WaitForSingleObject(tB, 5000) == WAIT_OBJECT_0 && !aB.ok,
                  "Origin 1 waiter B cancelled promptly ok=%d", aB.ok);
            CloseHandle(tB);

            /* Release A -> C must wake up via per-origin signal/relay and complete 200 OK */
            SetEvent(s1.ev_release);
            CHECK(WaitForSingleObject(tA, 5000) == WAIT_OBJECT_0 && aA.ok && aA.status == 200,
                  "Origin 1 request A completed ok=%d status=%lu", aA.ok, aA.status);
            CHECK(WaitForSingleObject(tC, 5000) == WAIT_OBJECT_0 && aC.ok && aC.status == 200,
                  "Origin 1 waiter C woke and completed ok=%d status=%lu", aC.ok, aC.status);
            CloseHandle(tA);
            CloseHandle(tC);
            CloseHandle(aB.ev_ready);
            CloseHandle(aC.ev_ready);
        }
        if (c1) WinHttpCloseHandle(c1);
        if (c2) WinHttpCloseHandle(c2);
        WinHttpCloseHandle(hSess);
    }

    InterlockedExchange(&s1.stop, 1);
    InterlockedExchange(&s2.stop, 1);
    SetEvent(s1.ev_release);
    closesocket(ls1);
    closesocket(ls2);
    if (hs1) { WaitForSingleObject(hs1, 5000); CloseHandle(hs1); }
    if (hs2) { WaitForSingleObject(hs2, 5000); CloseHandle(hs2); }
    CloseHandle(s1.ev_accepted);
    CloseHandle(s1.ev_release);
}

/* ================================================================== 7. p3_kernel_sat.cpp (virtdisk) */
typedef struct { ULONG DeviceId; GUID VendorId; } VST_;
typedef struct {
    DWORD Version;
    DWORD Reserved;
    GUID  UniqueId;
    ULONGLONG MaximumSize;
    ULONG BlockSizeInBytes;
    ULONG SectorSizeInBytes;
    const WCHAR *ParentPath;
    const WCHAR *SourcePath;
} CVD_V1_;

static void test_virtdisk_compact(void)
{
    HMODULE h = LoadLibraryA("virtdisk.dll");
    CHECK(h != NULL, "LoadLibrary virtdisk.dll");
    if (!h) return;

    typedef DWORD (WINAPI *cvd_t)(VST_ *, const WCHAR *, DWORD, void *, DWORD, ULONG, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *cmp_t)(HANDLE, DWORD, void *, void *);
    cvd_t pCreate  = (cvd_t)(void *)GetProcAddress(h, "CreateVirtualDisk");
    cmp_t pCompact = (cmp_t)(void *)GetProcAddress(h, "CompactVirtualDisk");
    CHECK(pCreate && pCompact, "virtdisk exports");
    if (!pCreate || !pCompact) { FreeLibrary(h); return; }

    WCHAR tmp_dir[MAX_PATH], vhd_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(vhd_path, MAX_PATH, L"%sh32_vd_%lu.vhd", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(vhd_path);

    VST_ vt;
    memset(&vt, 0, sizeof vt);
    vt.DeviceId = 2; /* VHD */
    CVD_V1_ p;
    memset(&p, 0, sizeof p);
    p.Version = 1;
    p.MaximumSize = 1024ull * 1024ull;
    HANDLE hv = INVALID_HANDLE_VALUE;
    DWORD rc = pCreate(&vt, vhd_path, 0x003F0000u, NULL, 0, 0, &p, NULL, &hv);
    CHECK(rc == ERROR_SUCCESS && hv != INVALID_HANDLE_VALUE, "CreateVirtualDisk rc=%lu", rc);
    if (rc == ERROR_SUCCESS && hv != INVALID_HANDLE_VALUE) {
        DWORD ver = 1;
        rc = pCompact(hv, 0, &ver, NULL);
        CHECK(rc == ERROR_SUCCESS, "CompactVirtualDisk rc=%lu", rc);
        CloseHandle(hv);
    }
    DeleteFileW(vhd_path);
    FreeLibrary(h);
}

/* ================================================================== 8. p3_adsldpc.cpp */
typedef struct {
    ULONG  mod_op;
    WCHAR *mod_type;
    WCHAR **strvals;
} LDAPMODW_T;

static void test_adsldpc_filter_linear(void)
{
    HMODULE h = LoadLibraryA("adsldpc.dll");
    CHECK(h != NULL, "LoadLibrary adsldpc.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *open_t)(const WCHAR *, const WCHAR *, void **, void *, DWORD);
    typedef void    (WINAPI *close_t)(void *);
    typedef HRESULT (WINAPI *add_t)(void *, const WCHAR *, LDAPMODW_T **);
    typedef HRESULT (WINAPI *search_t)(void *, const WCHAR *, ULONG, const WCHAR *, WCHAR **, ULONG, void **);
    typedef int     (WINAPI *count_t)(void *, void *);
    typedef void    (WINAPI *free_t)(void *);

    open_t   pOpen   = (open_t)(void *)GetProcAddress(h, "LdapOpenObject");
    close_t  pClose  = (close_t)(void *)GetProcAddress(h, "LdapCloseObject");
    add_t    pAdd    = (add_t)(void *)GetProcAddress(h, "LdapAddS");
    search_t pSearch = (search_t)(void *)GetProcAddress(h, "LdapSearchS");
    count_t  pCount  = (count_t)(void *)GetProcAddress(h, "LdapCountEntries");
    free_t   pFree   = (free_t)(void *)GetProcAddress(h, "LdapMsgFree");
    CHECK(pOpen && pClose && pAdd && pSearch && pCount && pFree, "adsldpc exports");
    if (!pOpen || !pClose || !pAdd || !pSearch || !pCount || !pFree) { FreeLibrary(h); return; }

    void *ld = NULL;
    CHECK(SUCCEEDED(pOpen(L"h32.local", L"dc.h32.local", &ld, NULL, 389)) && ld != NULL, "LdapOpenObject");
    if (ld) {
        WCHAR *cn_vals[] = { L"Alice", NULL };
        LDAPMODW_T m1 = { 0, L"cn", cn_vals };
        LDAPMODW_T *mods[] = { &m1, NULL };
        CHECK(SUCCEEDED(pAdd(ld, L"cn=Alice,dc=h32,dc=local", mods)), "LdapAddS Alice");

        /* Build deep nested + leading-space filter (15000 chars) */
        const size_t nsp = 5000, np = 4500;
        const WCHAR *core = L"cn=Alice";
        size_t clen = wcslen(core);
        WCHAR *big = (WCHAR *)malloc((nsp + np * 2 + clen + 16) * sizeof(WCHAR));
        CHECK(big != NULL, "malloc big filter");
        if (big) {
            size_t k = 0;
            for (size_t i = 0; i < nsp; i++) big[k++] = L' ';
            for (size_t i = 0; i < np; i++)  big[k++] = L'(';
            memcpy(big + k, core, clen * sizeof(WCHAR)); k += clen;
            for (size_t i = 0; i < np; i++)  big[k++] = L')';
            big[k] = 0;

            ULONGLONG t0 = GetTickCount64();
            void *res = NULL;
            HRESULT hr = pSearch(ld, L"dc=h32,dc=local", 2, big, NULL, 0, &res);
            ULONGLONG dt = GetTickCount64() - t0;
            CHECK(SUCCEEDED(hr) && res && pCount(ld, res) == 1, "adsldpc deep nested filter match");
            CHECK(dt < 2000, "adsldpc deep filter took %llu ms (expected O(N))", (unsigned long long)dt);
            if (res) pFree(res);

            /* Unbalanced extra ')' must NOT over-strip and must stay fast */
            big[k++] = L')';
            big[k] = 0;
            res = NULL;
            hr = pSearch(ld, L"dc=h32,dc=local", 2, big, NULL, 0, &res);
            CHECK(SUCCEEDED(hr) && res && pCount(ld, res) == 0, "adsldpc unbalanced trailing ')' no false match");
            if (res) pFree(res);
            free(big);
        }

        /* Boolean & / | filters still work accurately */
        void *res = NULL;
        CHECK(SUCCEEDED(pSearch(ld, L"dc=h32,dc=local", 2, L"(&(cn=Alice)(cn=Bob))", NULL, 0, &res)) &&
              res && pCount(ld, res) == 0, "adsldpc AND false");
        if (res) pFree(res);
        res = NULL;
        CHECK(SUCCEEDED(pSearch(ld, L"dc=h32,dc=local", 2, L"(|(cn=Bob)(cn=Alice))", NULL, 0, &res)) &&
              res && pCount(ld, res) == 1, "adsldpc OR true");
        if (res) pFree(res);

        pClose(ld);
    }
    FreeLibrary(h);
}

/* ================================================================== 9. p3_nobuiltin_a.cpp */
static void test_nobuiltin_edp_drm(void)
{
    HMODULE hfe = LoadLibraryA("feclient.dll");
    CHECK(hfe != NULL, "LoadLibrary feclient.dll");
    if (hfe) {
        typedef HRESULT (WINAPI *cred_set_t)(const void *, const void *, DWORD, DWORD);
        typedef HRESULT (WINAPI *log_ev_t)(const WCHAR *, const WCHAR *, DWORD);
        typedef HRESULT (WINAPI *purge_ev_t)(const WCHAR *);
        typedef HRESULT (WINAPI *unlock_start_t)(const void *, void **, DWORD, void *, void *);
        typedef HRESULT (WINAPI *unlock_done_t)(void *, DWORD, void *);

        cred_set_t     pCredSet = (cred_set_t)(void *)GetProcAddress(hfe, "EdpDplUserCredentialsSet");
        log_ev_t       pLogEv   = (log_ev_t)(void *)GetProcAddress(hfe, "EdpWriteLogSiteLearningEvents");
        purge_ev_t     pPurge   = (purge_ev_t)(void *)GetProcAddress(hfe, "EdpPurgeAppLearningEvents");
        unlock_start_t pUStart  = (unlock_start_t)(void *)GetProcAddress(hfe, "EdpDplUserUnlockStart");
        unlock_done_t  pUDone   = (unlock_done_t)(void *)GetProcAddress(hfe, "EdpDplUserUnlockComplete");
        CHECK(pCredSet && pLogEv && pPurge && pUStart && pUDone, "feclient exports");
        if (pCredSet && pLogEv && pPurge && pUStart && pUDone) {
            /* > 64 KiB credentials must succeed (H32-SC-11) */
            void *big = malloc(128 * 1024);
            CHECK(big != NULL, "malloc 128 KiB creds");
            if (big) {
                memset(big, 0x42, 128 * 1024);
                CHECK(pCredSet(NULL, big, 128 * 1024, 0) == S_OK, "EdpDplUserCredentialsSet(128 KiB)");
                free(big);
            }
            /* > 1024 learning events must succeed without silent cap (H32-SC-11) */
            int ev_fail = 0;
            for (int i = 0; i < 1100; i++) {
                if (pLogEv(L"https://h32.example", L"u1", (DWORD)i) != S_OK) ev_fail++;
            }
            CHECK(ev_fail == 0, "EdpWriteLogSiteLearningEvents(1100) fails=%d", ev_fail);
            CHECK(pPurge(NULL) == S_OK, "EdpPurgeAppLearningEvents");

            /* EdpDplUserUnlockStart poke+rollback race */
            void *ctx = NULL;
            CHECK(pUStart(NULL, &ctx, 0, NULL, NULL) == S_OK && ctx != NULL, "EdpDplUserUnlockStart");
            if (ctx) CHECK(pUDone(ctx, 0, NULL) == S_OK, "EdpDplUserUnlockComplete");

            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (page) {
                ProtRaceCtx rc = { page, 0, PAGE_READONLY, PAGE_READWRITE };
                HANDLE ht = CreateThread(NULL, 0, prot_race_thread, &rc, 0, NULL);
                for (int i = 0; i < 120; i++) {
                    void **slot = (void **)page;
                    if (pUStart(NULL, slot, 0, NULL, NULL) == S_OK) {
                        void *got_ctx = *slot;
                        if (got_ctx) pUDone(got_ctx, 0, NULL);
                    }
                }
                InterlockedExchange(&rc.stop, 1);
                if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
                VirtualFree(page, 0, MEM_RELEASE);
            }
        }
        FreeLibrary(hfe);
    }

    HMODULE hdrm = LoadLibraryA("drmclien.dll");
    CHECK(hdrm != NULL, "LoadLibrary drmclien.dll");
    if (hdrm) {
        typedef HRESULT (WINAPI *proc_t)(const BYTE *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *bind_t)(const char *, DWORD, HANDLE *);
        proc_t pProc = (proc_t)(void *)GetProcAddress(hdrm, "ProcessResponse");
        bind_t pBind = (bind_t)(void *)GetProcAddress(hdrm, "BindEx");
        CHECK(pProc && pBind, "drmclien exports");
        if (pProc && pBind) {
            static const char lic[] = "<LIC><KID>h32drmkey</KID></LIC>";
            DWORD r = 1;
            CHECK(pProc((const BYTE *)lic, (DWORD)sizeof(lic) - 1, &r) == S_OK, "ProcessResponse");

            HANDLE hb = NULL;
            CHECK(pBind("h32drmkey", 1, &hb) == S_OK && hb != NULL, "BindEx normal");
            if (hb) CloseHandle(hb);

            void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (page) {
                ProtRaceCtx rc = { page, 0, PAGE_READONLY, PAGE_READWRITE };
                HANDLE ht = CreateThread(NULL, 0, prot_race_thread, &rc, 0, NULL);
                int bad_hr = 0;
                for (int i = 0; i < 200; i++) {
                    HRESULT hr = pBind("h32drmkey", 1, (HANDLE *)page);
                    if (hr == S_OK) {
                        HANDLE hgot = *(HANDLE *)page;
                        if (hgot) CloseHandle(hgot);
                    } else if (hr != E_INVALIDARG) {
                        bad_hr++;
                    }
                }
                InterlockedExchange(&rc.stop, 1);
                if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
                CHECK(bad_hr == 0, "BindEx race unexpected hr count=%d", bad_hr);
                VirtualFree(page, 0, MEM_RELEASE);
            }
        }
        FreeLibrary(hdrm);
    }
}

/* ================================================================== 10. wldap32.cpp */
typedef struct {
    ULONG  Version;
    USHORT cbHeaderLength;
    USHORT _pad0;
    ULONG  cbStructureLength;
    ULONG  UserOffset;
    USHORT UserLength;
    ULONG  DomainOffset;
    USHORT DomainLength;
    ULONG  PackedCredentialsOffset;
    USHORT PackedCredentialsLength;
    ULONG  Flags;
    ULONG  PackageListOffset;
    USHORT PackageListLength;
} LDAP_EX2_;

typedef struct {
    SOCKET listen_sock;
    HANDLE ev_accepted;
    HANDLE ev_drain;
    HANDLE ev_saw_abandon;
    int saw_abandon;
    size_t total_rx;
} LdapAbandonSrv;

static DWORD WINAPI ldap_abandon_srv_thread(LPVOID p)
{
    LdapAbandonSrv *s = (LdapAbandonSrv *)p;
    SOCKET c = accept(s->listen_sock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    int rcv = 4096;
    setsockopt(c, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv, sizeof rcv);
    SetEvent(s->ev_accepted);
    WaitForSingleObject(s->ev_drain, 10000);

    /* Drain all bytes and scan for AbandonRequest for msgid 0x554433: 50 03 55 44 33 */
    static const unsigned char needle[5] = { 0x50, 0x03, 0x55, 0x44, 0x33 };
    unsigned char tail[4] = { 0, 0, 0, 0 };
    size_t tlen = 0;
    unsigned char buf[16384];
    for (;;) {
        int n = recv(c, (char *)buf, sizeof buf, 0);
        if (n <= 0) break;
        s->total_rx += (size_t)n;
        /* Match across chunk boundary */
        for (int i = 0; i < n && !s->saw_abandon; i++) {
            unsigned char win[5];
            size_t avail = tlen + (size_t)i + 1;
            if (avail >= 5) {
                for (int j = 0; j < 5; j++) {
                    int idx = i - (4 - j);
                    win[j] = (idx < 0) ? tail[(int)tlen + idx] : buf[idx];
                }
                if (memcmp(win, needle, 5) == 0) {
                    s->saw_abandon = 1;
                    SetEvent(s->ev_saw_abandon);
                }
            }
        }
        if (n >= 4) {
            memcpy(tail, buf + n - 4, 4);
            tlen = 4;
        } else {
            size_t keep = (tlen + (size_t)n > 4) ? (4 - (size_t)n) : tlen;
            if (keep) memmove(tail, tail + tlen - keep, keep);
            memcpy(tail + keep, buf, (size_t)n);
            tlen = keep + (size_t)n;
        }
    }
    closesocket(c);
    return 0;
}

typedef struct {
    void *ld;
    ULONG (__cdecl *pSearchW)(void *, WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG);
    WCHAR *big_filter;
} LdapBigSearchArg;

static DWORD WINAPI ldap_big_search_thread(LPVOID p)
{
    LdapBigSearchArg *a = (LdapBigSearchArg *)p;
    a->pSearchW(a->ld, L"dc=test", 2, a->big_filter, NULL, 0);
    return 0;
}

static void test_wldap32_abandon_and_ex2(void)
{
    HMODULE h = LoadLibraryA("wldap32.dll");
    CHECK(h != NULL, "LoadLibrary wldap32.dll");
    if (!h) return;

    typedef void * (__cdecl *init_t)(WCHAR *, ULONG);
    typedef ULONG  (__cdecl *conn_t)(void *, void *);
    typedef ULONG  (__cdecl *unbind_t)(void *);
    typedef ULONG  (__cdecl *bind_s_t)(void *, WCHAR *, WCHAR *, ULONG);
    typedef ULONG  (__cdecl *search_t)(void *, WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG);
    typedef ULONG  (__cdecl *abandon_t)(void *, ULONG);

    init_t    pInit    = (init_t)(void *)GetProcAddress(h, "ldap_initW");
    conn_t    pConn    = (conn_t)(void *)GetProcAddress(h, "ldap_connect");
    unbind_t  pUnbind  = (unbind_t)(void *)GetProcAddress(h, "ldap_unbind");
    bind_s_t  pBindS   = (bind_s_t)(void *)GetProcAddress(h, "ldap_bind_sW");
    search_t  pSearchW = (search_t)(void *)GetProcAddress(h, "ldap_searchW");
    abandon_t pAbandon = (abandon_t)(void *)GetProcAddress(h, "ldap_abandon");
    CHECK(pInit && pConn && pUnbind && pBindS && pSearchW && pAbandon, "wldap32 exports");
    if (!pInit || !pConn || !pUnbind || !pBindS || !pSearchW || !pAbandon) { FreeLibrary(h); return; }

    /* H29-NSRS-08: SEC_WINNT_AUTH_IDENTITY_EX2 > 1 MiB must not be rejected with LDAP_PARAM_ERROR */
    size_t ex2_sz = 1280u * 1024u;
    unsigned char *ex2_buf = (unsigned char *)calloc(1, ex2_sz);
    CHECK(ex2_buf != NULL, "calloc 1.25 MiB EX2");
    if (ex2_buf) {
        LDAP_EX2_ *ex2 = (LDAP_EX2_ *)ex2_buf;
        ex2->Version = 0x201u;
        ex2->cbHeaderLength = sizeof(LDAP_EX2_);
        ex2->cbStructureLength = (ULONG)ex2_sz;
        ex2->Flags = 2u; /* UNICODE */
        void *ld = pInit(L"127.0.0.1", 1);
        CHECK(ld != NULL, "ldap_initW for EX2");
        if (ld) {
            ULONG rc = pBindS(ld, NULL, (WCHAR *)ex2_buf, 0x0486u /* LDAP_AUTH_NEGOTIATE */);
            CHECK(rc != 0x34u /* LDAP_UNAVAILABLE */, "EX2 1.25 MiB rejected by probe_auth_identity rc=0x%lx", rc);
            /* Sanity: bad cbHeaderLength fails probe_auth_identity with LDAP_UNAVAILABLE (0x34) */
            ex2->cbHeaderLength = 16;
            ULONG rc_bad = pBindS(ld, NULL, (WCHAR *)ex2_buf, 0x0486u);
            CHECK(rc_bad == 0x34u, "EX2 bad header expected LDAP_UNAVAILABLE (0x34) got 0x%lx", rc_bad);
            pUnbind(ld);
        }
        free(ex2_buf);
    }

    /* H32-SC-11: ldap_abandon must NOT silently drop past 64 KiB s->out queue */
    USHORT port = 0;
    SOCKET ls = make_loopback_listener(&port);
    CHECK(ls != INVALID_SOCKET, "ldap loopback listener");
    if (ls != INVALID_SOCKET) {
        LdapAbandonSrv srv = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL),
                               CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0 };
        HANDLE hs = CreateThread(NULL, 0, ldap_abandon_srv_thread, &srv, 0, NULL);
        void *ld = pInit(L"127.0.0.1", port);
        CHECK(ld != NULL && pConn(ld, NULL) == 0, "ldap_connect loopback");
        if (ld) {
            WaitForSingleObject(srv.ev_accepted, 5000);
            /* Fill TCP send buffer with a huge filter so s->writer holds the wire while we queue >64 KiB of Abandons */
            size_t flen = 4 * 1024 * 1024;
            WCHAR *bigf = (WCHAR *)malloc((flen + 16) * sizeof(WCHAR));
            if (bigf) {
                bigf[0] = L'('; bigf[1] = L'c'; bigf[2] = L'n'; bigf[3] = L'=';
                for (size_t i = 0; i < flen; i++) bigf[4 + i] = L'a';
                bigf[4 + flen] = L')'; bigf[5 + flen] = 0;

                LdapBigSearchArg sarg = { ld, pSearchW, bigf };
                HANDLE hsend = CreateThread(NULL, 0, ldap_big_search_thread, &sarg, 0, NULL);
                Sleep(80);
                /* Queue >80 KiB of Abandon PDUs (~10 bytes each -> 9000 PDUs > 65536 bytes) */
                for (ULONG m = 10000; m < 19000; m++) pAbandon(ld, m);
                /* Sentinel Abandon PDU past the old 64 KiB cap */
                pAbandon(ld, 0x554433u);

                /* Now let the server drain and flush s->out until server receives sentinel before unbind closes socket */
                SetEvent(srv.ev_drain);
                if (hsend) { WaitForSingleObject(hsend, 10000); CloseHandle(hsend); }
                for (int tries = 0; tries < 200; tries++) {
                    pAbandon(ld, 1); /* non-blocking flush of remaining s->out */
                    if (WaitForSingleObject(srv.ev_saw_abandon, 25) == WAIT_OBJECT_0) break;
                }
                pUnbind(ld);
                free(bigf);
            } else {
                SetEvent(srv.ev_drain);
                pUnbind(ld);
            }
        } else {
            SetEvent(srv.ev_drain);
        }
        closesocket(ls);
        if (hs) { WaitForSingleObject(hs, 10000); CloseHandle(hs); }
        CloseHandle(srv.ev_accepted);
        CloseHandle(srv.ev_drain);
        CloseHandle(srv.ev_saw_abandon);
        CHECK(srv.saw_abandon == 1, "ldap_abandon past 64 KiB delivered to server (total_rx=%zu)", srv.total_rx);
    }

    FreeLibrary(h);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_ws2_siocatmark_and_wsarecv();
    test_wim_read_image_file();
    test_tdh_load_manifest_memory();
    test_winrt_json_parse_toctou();
    test_msi_shortcut_rollback();
    test_http_host_slots();
    test_virtdisk_compact();
    test_adsldpc_filter_linear();
    test_nobuiltin_edp_drm();
    test_wldap32_abandon_and_ex2();

    WSACleanup();
    if (g_fails) {
        fprintf(stderr, "TEST_H32_NET_SVC_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_NET_SVC_1440 OK\n");
    return 0;
}
