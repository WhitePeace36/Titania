#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. wevtapi.cpp (H33-CIO-04 + H33-SC-12) ---- */
typedef BOOL   (WINAPI *pEvtClose_t)(HANDLE);
typedef HANDLE (WINAPI *pEvtIntCreateLocalLogfile_t)(LPCWSTR, DWORD);
typedef BOOL   (WINAPI *pEvtIntWriteXmlEvent_t)(HANDLE, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *pEvtOpenLog_t)(HANDLE, LPCWSTR, DWORD);
typedef BOOL   (WINAPI *pEvtGetLogInfo_t)(HANDLE, DWORD, DWORD, void *, DWORD *);
typedef HANDLE (WINAPI *pEvtQuery_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL   (WINAPI *pEvtNext_t)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
typedef BOOL   (WINAPI *pEvtExportLog_t)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
typedef BOOL   (WINAPI *pEvtClearLog_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);

typedef struct {
    HANDLE hLog;
    pEvtIntWriteXmlEvent_t fnWrite;
    int tid;
    int ok_count;
} EvtWriteCtx;

static DWORD WINAPI evt_writer_thread(LPVOID param)
{
    EvtWriteCtx *c = (EvtWriteCtx *)param;
    for (int i = 0; i < 10; i++) {
        WCHAR xml[512];
        _snwprintf(xml, 512,
                   L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                   L"<System><Provider Name='H33Test'/><EventID>%d</EventID><Level>4</Level></System></Event>",
                   1000 + c->tid * 100 + i);
        if (c->fnWrite(c->hLog, xml, 0)) c->ok_count++;
    }
    return 0;
}

static void test_wevtapi_evtx_durability(void)
{
    HMODULE hw = LoadLibraryA("wevtapi.dll");
    CHECK(hw != NULL, "LoadLibrary wevtapi.dll");
    if (!hw) return;

    pEvtClose_t fnClose = (pEvtClose_t)(void *)GetProcAddress(hw, "EvtClose");
    pEvtIntCreateLocalLogfile_t fnCreate = (pEvtIntCreateLocalLogfile_t)(void *)GetProcAddress(hw, "EvtIntCreateLocalLogfile");
    pEvtIntWriteXmlEvent_t fnWrite = (pEvtIntWriteXmlEvent_t)(void *)GetProcAddress(hw, "EvtIntWriteXmlEventToLocalLogfile");
    pEvtOpenLog_t fnOpen = (pEvtOpenLog_t)(void *)GetProcAddress(hw, "EvtOpenLog");
    pEvtGetLogInfo_t fnInfo = (pEvtGetLogInfo_t)(void *)GetProcAddress(hw, "EvtGetLogInfo");
    pEvtQuery_t fnQuery = (pEvtQuery_t)(void *)GetProcAddress(hw, "EvtQuery");
    pEvtNext_t fnNext = (pEvtNext_t)(void *)GetProcAddress(hw, "EvtNext");
    pEvtExportLog_t fnExport = (pEvtExportLog_t)(void *)GetProcAddress(hw, "EvtExportLog");
    pEvtClearLog_t fnClear = (pEvtClearLog_t)(void *)GetProcAddress(hw, "EvtClearLog");
    CHECK(fnClose && fnCreate && fnWrite && fnOpen && fnInfo && fnQuery && fnNext && fnExport && fnClear,
          "wevtapi exports missing");
    if (!fnClose || !fnCreate || !fnWrite || !fnOpen || !fnInfo || !fnQuery || !fnNext || !fnExport || !fnClear) return;

    WCHAR tmpdir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    WCHAR evtx[MAX_PATH], exp_evtx[MAX_PATH], clr_evtx[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    _snwprintf(evtx, MAX_PATH, L"%lsh33_local_%lu.evtx", tmpdir, (unsigned long)pid);
    _snwprintf(exp_evtx, MAX_PATH, L"%lsh33_exp_%lu.evtx", tmpdir, (unsigned long)pid);
    _snwprintf(clr_evtx, MAX_PATH, L"%lsh33_clr_%lu.evtx", tmpdir, (unsigned long)pid);
    DeleteFileW(evtx);
    DeleteFileW(exp_evtx);
    DeleteFileW(clr_evtx);

    /* Atomic create via temp + sync + renameat2(RENAME_NOREPLACE) */
    HANDLE hLog = fnCreate(evtx, 0);
    CHECK(hLog != NULL, "EvtIntCreateLocalLogfile failed gle=%lu", (unsigned long)GetLastError());

    /* Second create on same path must fail with ERROR_FILE_EXISTS and leave file intact */
    SetLastError(0);
    HANDLE hDup = fnCreate(evtx, 0);
    CHECK(hDup == NULL && GetLastError() == ERROR_FILE_EXISTS,
          "duplicate EvtIntCreateLocalLogfile expected ERROR_FILE_EXISTS got h=%p gle=%lu",
          hDup, (unsigned long)GetLastError());
    if (hDup) fnClose(hDup);

    /* Verify initial 4096-byte ElfFile header */
    HANDLE hf = CreateFileW(evtx, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open created evtx failed");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE hdr[8] = {0};
        DWORD rd = 0;
        LARGE_INTEGER fsz = {0};
        GetFileSizeEx(hf, &fsz);
        ReadFile(hf, hdr, 8, &rd, NULL);
        CloseHandle(hf);
        CHECK(fsz.QuadPart == 4096 && rd == 8 && memcmp(hdr, "ElfFile\0", 8) == 0,
              "empty evtx header invalid size=%lld", (long long)fsz.QuadPart);
    }

    /* Multi-threaded concurrent append under flock */
    if (hLog) {
        EvtWriteCtx ctx[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            ctx[i].hLog = hLog;
            ctx[i].fnWrite = fnWrite;
            ctx[i].tid = i;
            ctx[i].ok_count = 0;
            th[i] = CreateThread(NULL, 0, evt_writer_thread, &ctx[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread evt writer %d", i);
        }
        for (int i = 0; i < 4; i++) {
            if (th[i]) { WaitForSingleObject(th[i], 15000); CloseHandle(th[i]); }
            CHECK(ctx[i].ok_count == 10, "evt writer %d ok_count=%d", i, ctx[i].ok_count);
        }
        fnClose(hLog);
    }

    /* Verify EvtOpenLog + EvtGetLogInfo(EvtLogNumberOfLogRecords=5) sees exact 40 intact records */
    HANDLE hOpen = fnOpen(NULL, evtx, 2 /* EvtOpenFilePath */);
    CHECK(hOpen != NULL, "EvtOpenLog failed gle=%lu", (unsigned long)GetLastError());
    if (hOpen) {
        BYTE var[24] = {0};
        DWORD used = 0;
        BOOL ok = fnInfo(hOpen, 5 /* EvtLogNumberOfLogRecords */, sizeof(var), var, &used);
        ULONGLONG nrec = 0;
        memcpy(&nrec, var, sizeof(nrec));
        CHECK(ok && nrec == 40, "EvtGetLogInfo num_records expected 40 got ok=%d n=%llu", (int)ok, (unsigned long long)nrec);
        fnClose(hOpen);
    }

    /* Verify EvtQuery reads back all 40 records and leading-slash XPath (H33-SC-12) matches */
    HANDLE hQ = fnQuery(NULL, evtx, L"*", 2 /* EvtQueryFilePath */);
    CHECK(hQ != NULL, "EvtQuery(*) failed gle=%lu", (unsigned long)GetLastError());
    if (hQ) {
        DWORD total = 0;
        for (;;) {
            HANDLE evs[16] = {0};
            DWORD got = 0;
            if (!fnNext(hQ, 16, evs, 0, 0, &got) || got == 0) break;
            for (DWORD i = 0; i < got; i++) fnClose(evs[i]);
            total += got;
        }
        CHECK(total == 40, "EvtQuery(*) expected 40 records got %lu", (unsigned long)total);
        fnClose(hQ);
    }

    HANDLE hQ2 = fnQuery(NULL, evtx, L"*[System[(EventID=1205)]]", 2);
    CHECK(hQ2 != NULL, "EvtQuery EventID=1205 failed gle=%lu", (unsigned long)GetLastError());
    if (hQ2) {
        HANDLE evs[4] = {0};
        DWORD got = 0;
        CHECK(fnNext(hQ2, 4, evs, 0, 0, &got) && got == 1, "EvtQuery EventID=1205 got=%lu", (unsigned long)got);
        for (DWORD i = 0; i < got; i++) fnClose(evs[i]);
        fnClose(hQ2);
    }

    /* EvtExportLog + duplicate target ERROR_FILE_EXISTS + EvtClearLog */
    CHECK(fnExport(NULL, evtx, L"*", exp_evtx, 2 /* EvtExportLogFilePath */),
          "EvtExportLog failed gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!fnExport(NULL, evtx, L"*", exp_evtx, 2) && GetLastError() == ERROR_FILE_EXISTS,
          "duplicate EvtExportLog expected ERROR_FILE_EXISTS gle=%lu", (unsigned long)GetLastError());
    CHECK(fnClear(NULL, L"Application", clr_evtx, 0),
          "EvtClearLog failed gle=%lu", (unsigned long)GetLastError());

    /* Verify no leftover .evtx-tmp.* files */
    WCHAR pat[MAX_PATH];
    _snwprintf(pat, MAX_PATH, L"%lsh33_*evtx-tmp*", tmpdir);
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(pat, &fd);
    CHECK(hFind == INVALID_HANDLE_VALUE, "leftover evtx temp file found");
    if (hFind != INVALID_HANDLE_VALUE) FindClose(hFind);

    DeleteFileW(evtx);
    DeleteFileW(exp_evtx);
    DeleteFileW(clr_evtx);
}

/* ---- 2. msi_ext.cpp (H33-AV-03) ---- */
static void test_msi_tx_fault_safety(void)
{
    HMODULE hm = LoadLibraryA("msi.dll");
    CHECK(hm != NULL, "LoadLibrary msi.dll");
    if (!hm) return;

    typedef UINT (WINAPI *pBeginTxW)(LPCWSTR, DWORD, DWORD *, HANDLE *);
    typedef UINT (WINAPI *pJoinTx)(DWORD, DWORD, HANDLE *);
    typedef UINT (WINAPI *pEndTx)(DWORD);
    typedef UINT (WINAPI *pCloseH)(DWORD);
    typedef UINT (WINAPI *pPreview)(DWORD, DWORD *);

    pBeginTxW fnBegin = (pBeginTxW)(void *)GetProcAddress(hm, "MsiBeginTransactionW");
    pJoinTx fnJoin = (pJoinTx)(void *)GetProcAddress(hm, "MsiJoinTransaction");
    pEndTx fnEnd = (pEndTx)(void *)GetProcAddress(hm, "MsiEndTransaction");
    pCloseH fnClose = (pCloseH)(void *)GetProcAddress(hm, "MsiCloseHandle");
    pPreview fnPreview = (pPreview)(void *)GetProcAddress(hm, "MsiEnableUIPreview");
    CHECK(fnBegin && fnJoin && fnEnd && fnClose && fnPreview, "msi tx exports missing");
    if (!fnBegin || !fnJoin || !fnEnd || !fnClose || !fnPreview) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "VirtualAlloc ro/na pages");
    if (!ro_page || !na_page) return;

    /* Bad out pointers on MsiBeginTransactionW must fail cleanly without wedging active_tx */
    DWORD htx = 0;
    HANDLE hev = NULL;
    CHECK(fnBegin(L"H33TxBad", 0, (DWORD *)ro_page, &hev) == ERROR_INVALID_PARAMETER,
          "MsiBeginTransactionW ro ph_tx");
    CHECK(fnBegin(L"H33TxBad", 0, &htx, (HANDLE *)na_page) == ERROR_INVALID_PARAMETER,
          "MsiBeginTransactionW na ph_event");
    CHECK(fnPreview(0, (DWORD *)ro_page) == ERROR_INVALID_PARAMETER,
          "MsiEnableUIPreview ro ph_preview");

    /* Valid begin */
    UINT rc = fnBegin(L"H33TxGood", 0, &htx, &hev);
    CHECK(rc == ERROR_SUCCESS && htx != 0 && hev != NULL, "MsiBeginTransactionW failed rc=%u", rc);
    if (rc == ERROR_SUCCESS) {
        /* Bad ph_event on MsiJoinTransaction must NOT fault, NOT deadlock tx_lock, and NOT signal hev */
        CHECK(fnJoin(htx, 0, (HANDLE *)ro_page) == ERROR_INVALID_PARAMETER, "MsiJoinTransaction ro ph_event");
        CHECK(fnJoin(htx, 0, (HANDLE *)na_page) == ERROR_INVALID_PARAMETER, "MsiJoinTransaction na ph_event");
        CHECK(WaitForSingleObject(hev, 0) == WAIT_TIMEOUT, "hev must remain unsignaled after failed join");

        /* Valid join must still work (proves tx_lock was not leaked/deadlocked) and signal old hev */
        HANDLE hev2 = NULL;
        rc = fnJoin(htx, 0, &hev2);
        CHECK(rc == ERROR_SUCCESS && hev2 != NULL, "MsiJoinTransaction valid failed rc=%u", rc);
        CHECK(WaitForSingleObject(hev, 0) == WAIT_OBJECT_0, "old hev should be signaled after valid join");
        if (hev2) CloseHandle(hev2);
        if (hev) CloseHandle(hev);
        CHECK(fnEnd(0 /* ROLLBACK */) == ERROR_SUCCESS, "MsiEndTransaction failed");
        fnClose(htx);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
}

/* ---- 3. p4_satellites.cpp (H33-AV-06 + H33-AV-07 + H33-SC-08) ---- */
static const GUID kIID_IStream_ = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *ps[25];
    void *body_pre[8];
    HRESULT (WINAPI *GetData)(void *, DWORD, IStream **);
    HRESULT (WINAPI *SetData)(void *, DWORD, LPCSTR, LPCSTR, const GUID *, void *);
} IMimeBodyV_;
typedef struct { IMimeBodyV_ *v; } IMimeBodyObj_;

static void test_p4_satellites(void)
{
    /* 3a: inetcomm MimeBody::GetData base64/qp/raw round-trip (H33-AV-06) */
    HMODULE hi = LoadLibraryA("inetcomm.dll");
    CHECK(hi != NULL, "LoadLibrary inetcomm.dll");
    if (hi) {
        typedef HRESULT (WINAPI *pCreateBody)(void **);
        pCreateBody fnBody = (pCreateBody)(void *)GetProcAddress(hi, "MimeOleCreateBody");
        CHECK(fnBody != NULL, "MimeOleCreateBody missing");
        if (fnBody) {
            IMimeBodyObj_ *body = NULL;
            HRESULT hr = fnBody((void **)&body);
            CHECK(SUCCEEDED(hr) && body != NULL, "MimeOleCreateBody hr=0x%08lx", (unsigned long)hr);
            if (body) {
                /* 128 KiB binary payload -> SetData(IET_BINARY=0) -> GetData(IET_BASE64=1) -> SetData(IET_BASE64=1) -> GetData(IET_BINARY=0) */
                const ULONG kRawLen = 96 * 1024;
                HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, kRawLen);
                CHECK(hg != NULL, "GlobalAlloc raw");
                if (hg) {
                    BYTE *p = (BYTE *)GlobalLock(hg);
                    for (ULONG i = 0; i < kRawLen; i++) p[i] = (BYTE)((i * 37u + 11u) & 0xFFu);
                    GlobalUnlock(hg);
                    IStream *src = NULL;
                    hr = CreateStreamOnHGlobal(hg, TRUE, &src);
                    CHECK(SUCCEEDED(hr) && src != NULL, "CreateStreamOnHGlobal raw");
                    if (src) {
                        hr = body->v->SetData(body, 0 /* IET_BINARY */, "application", "octet-stream", &kIID_IStream_, src);
                        CHECK(SUCCEEDED(hr), "MimeBody::SetData(BINARY) hr=0x%08lx", (unsigned long)hr);
                        IStream *b64s = NULL;
                        hr = body->v->GetData(body, 1 /* IET_BASE64 */, &b64s);
                        CHECK(SUCCEEDED(hr) && b64s != NULL, "MimeBody::GetData(BASE64) hr=0x%08lx", (unsigned long)hr);
                        if (b64s) {
                            /* Feed base64 stream back and decode to binary */
                            hr = body->v->SetData(body, 1 /* IET_BASE64 */, "application", "octet-stream", &kIID_IStream_, b64s);
                            CHECK(SUCCEEDED(hr), "MimeBody::SetData(BASE64) hr=0x%08lx", (unsigned long)hr);
                            IStream *decs = NULL;
                            hr = body->v->GetData(body, 0 /* IET_BINARY */, &decs);
                            CHECK(SUCCEEDED(hr) && decs != NULL, "MimeBody::GetData(BINARY) hr=0x%08lx", (unsigned long)hr);
                            if (decs) {
                                BYTE *got = (BYTE *)malloc(kRawLen);
                                ULONG rd = 0;
                                hr = decs->lpVtbl->Read(decs, got, kRawLen, &rd);
                                CHECK(SUCCEEDED(hr) && rd == kRawLen, "decoded len expected %lu got %lu",
                                      (unsigned long)kRawLen, (unsigned long)rd);
                                int bad = 0;
                                for (ULONG i = 0; i < rd; i++) {
                                    if (got[i] != (BYTE)((i * 37u + 11u) & 0xFFu)) { bad = 1; break; }
                                }
                                CHECK(!bad, "base64 round-trip bytes mismatch");
                                free(got);
                                decs->lpVtbl->Release(decs);
                            }
                            b64s->lpVtbl->Release(b64s);
                        }
                        src->lpVtbl->Release(src);
                    }
                }

                /* Quoted-Printable decode test */
                const char *qp = "Hello=20World=3D42=\r\n!End";
                HGLOBAL hqp = GlobalAlloc(GMEM_MOVEABLE, strlen(qp));
                if (hqp) {
                    memcpy(GlobalLock(hqp), qp, strlen(qp));
                    GlobalUnlock(hqp);
                    IStream *qps = NULL;
                    if (SUCCEEDED(CreateStreamOnHGlobal(hqp, TRUE, &qps)) && qps) {
                        hr = body->v->SetData(body, 3 /* IET_QP */, "text", "plain", &kIID_IStream_, qps);
                        CHECK(SUCCEEDED(hr), "MimeBody::SetData(QP)");
                        IStream *out = NULL;
                        hr = body->v->GetData(body, 0 /* IET_BINARY */, &out);
                        CHECK(SUCCEEDED(hr) && out != NULL, "MimeBody::GetData(QP->BINARY)");
                        if (out) {
                            char buf[64] = {0};
                            ULONG rd = 0;
                            out->lpVtbl->Read(out, buf, sizeof(buf) - 1, &rd);
                            CHECK(rd == 18 && strcmp(buf, "Hello World=42!End") == 0,
                                  "QP decode mismatch got='%s' rd=%lu", buf, (unsigned long)rd);
                            out->lpVtbl->Release(out);
                        }
                        qps->lpVtbl->Release(qps);
                    }
                }

                body->v->Release(body);
            }
        }
    }

    /* 3b: capi2032 CAPI_REGISTER bad pointer / valid call (H33-AV-07) */
    HMODULE hc = LoadLibraryA("capi2032.dll");
    CHECK(hc != NULL, "LoadLibrary capi2032.dll");
    if (hc) {
        typedef DWORD (WINAPI *pCapiReg)(DWORD, DWORD, DWORD, DWORD, DWORD *);
        typedef DWORD (WINAPI *pCapiRel)(DWORD);
        pCapiReg fnReg = (pCapiReg)(void *)GetProcAddress(hc, "CAPI_REGISTER");
        pCapiRel fnRel = (pCapiRel)(void *)GetProcAddress(hc, "CAPI_RELEASE");
        CHECK(fnReg && fnRel, "capi2032 exports missing");
        if (fnReg && fnRel) {
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            CHECK(fnReg(1024, 1, 2, 128, NULL) == 0x1004u, "CAPI_REGISTER NULL -> 0x1004");
            if (ro) {
                CHECK(fnReg(1024, 1, 2, 128, (DWORD *)ro) == 0x1004u, "CAPI_REGISTER ro -> 0x1004");
                VirtualFree(ro, 0, MEM_RELEASE);
            }
            DWORD app = 0xDEADBEEFu;
            DWORD cr = fnReg(1024, 1, 2, 128, &app);
            CHECK(cr == 0x0000u || cr == 0x1009u, "CAPI_REGISTER valid got 0x%lx", (unsigned long)cr);
            if (cr == 0x0000u) fnRel(app);
            else CHECK(app == 0u, "CAPI_REGISTER NOT_INST should zero *pApplID");
        }
    }

    /* 3c: winbrand BrandingFormatString O(N) & >32768 chars (H33-SC-08) */
    HMODULE hwb = LoadLibraryA("winbrand.dll");
    CHECK(hwb != NULL, "LoadLibrary winbrand.dll");
    if (hwb) {
        typedef LPWSTR (WINAPI *pBFS)(LPCWSTR);
        pBFS fnBFS = (pBFS)(void *)GetProcAddress(hwb, "BrandingFormatString");
        CHECK(fnBFS != NULL, "BrandingFormatString missing");
        if (fnBFS) {
            CHECK(fnBFS(NULL) == NULL, "BrandingFormatString(NULL) == NULL");
            void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            if (na) {
                CHECK(fnBFS((LPCWSTR)na) == NULL, "BrandingFormatString(NOACCESS) == NULL");
                VirtualFree(na, 0, MEM_RELEASE);
            }
            LPWSTR s = fnBFS(L"[%WINDOWS_LONG%|%WINDOWS_SHORT%|%WINDOWS_PRODUCT%|%WINDOWS_GENERIC%|%WINDOWS_COPYRIGHT%|%KEEP%]");
            CHECK(s != NULL && wcscmp(s, L"[Microsoft Windows 11 Pro|Windows 11|Windows 11|Windows|Copyright Microsoft Corporation. All rights reserved.|%KEEP%]") == 0,
                  "BrandingFormatString basic tokens mismatch");
            if (s) GlobalFree(s);

            /* >32768 WCHARs with 2500 tokens: proves O(N) linear pass & no 32768 cap */
            const size_t nrep = 2500;
            const WCHAR *tok = L"%WINDOWS_SHORT%_"; /* 16 WCHARs -> 2500*16 = 40000 WCHARs */
            WCHAR *big = (WCHAR *)malloc((nrep * 16 + 1) * sizeof(WCHAR));
            CHECK(big != NULL, "malloc big brand fmt");
            if (big) {
                for (size_t i = 0; i < nrep; i++) memcpy(big + i * 16, tok, 16 * sizeof(WCHAR));
                big[nrep * 16] = 0;
                LPWSTR out = fnBFS(big);
                CHECK(out != NULL, "BrandingFormatString(40000 WCHARs) failed");
                if (out) {
                    /* Each "%WINDOWS_SHORT%_" (16) -> "Windows 11_" (11) */
                    CHECK(wcslen(out) == nrep * 11 && wcsncmp(out, L"Windows 11_Windows 11_", 22) == 0,
                          "BrandingFormatString large len=%u", (unsigned)wcslen(out));
                    GlobalFree(out);
                }
                free(big);
            }
        }
    }
}

/* ---- 4. xinput.cpp (H33-CIO-08) ---- */
static void test_xinput_basic(void)
{
    HMODULE hx = LoadLibraryA("xinput1_4.dll");
    CHECK(hx != NULL, "LoadLibrary xinput1_4.dll");
    if (!hx) return;
    typedef DWORD (WINAPI *pGetState)(DWORD, void *);
    typedef DWORD (WINAPI *pSetState)(DWORD, void *);
    pGetState fnGet = (pGetState)(void *)GetProcAddress(hx, "XInputGetState");
    pSetState fnSet = (pSetState)(void *)GetProcAddress(hx, "XInputSetState");
    CHECK(fnGet && fnSet, "xinput1_4 exports missing");
    if (fnGet && fnSet) {
        BYTE st[16] = {0};
        WORD vib[2] = {0, 0};
        DWORD r1 = fnGet(0, st);
        DWORD r2 = fnSet(0, vib);
        CHECK(r1 == ERROR_SUCCESS || r1 == ERROR_DEVICE_NOT_CONNECTED, "XInputGetState rc=%lu", (unsigned long)r1);
        CHECK(r2 == ERROR_SUCCESS || r2 == ERROR_DEVICE_NOT_CONNECTED, "XInputSetState rc=%lu", (unsigned long)r2);
    }
}

/* ---- 5. p4_tail_w4.cpp (H33-SC-08: WIA endorser O(N) + no 65536 cap) ---- */
static void test_p4_tail_w4_endorser(void)
{
    HMODULE hwia = LoadLibraryA("wiaservc.dll");
#if defined(_WIN64)
    CHECK(hwia != NULL, "LoadLibrary wiaservc.dll (x64)");
#else
    CHECK(hwia == NULL, "wiaservc.dll absent on i386");
#endif
    if (!hwia) return;

    typedef HRESULT (WINAPI *pCreateChild)(BYTE *, LONG, BSTR, BSTR, BYTE **);
    typedef HRESULT (WINAPI *pWritePropStr)(BYTE *, ULONG, BSTR);
    typedef struct { LPWSTR wszTokenName; LPWSTR wszValue; } WIA_EV_;
    typedef struct { ULONG ulPageCount; ULONG ulNumEndorserValues; WIA_EV_ *pEndorserValues; } WIA_EI_;
    typedef HRESULT (WINAPI *pParseEndorser)(BYTE *, LONG, WIA_EI_ *, BSTR *);

    pCreateChild fnChild = (pCreateChild)(void *)GetProcAddress(hwia, "wiasCreateChildAppItem");
    pWritePropStr fnWStr = (pWritePropStr)(void *)GetProcAddress(hwia, "wiasWritePropStr");
    pParseEndorser fnParse = (pParseEndorser)(void *)GetProcAddress(hwia, "wiasParseEndorserString");
    CHECK(fnChild && fnWStr && fnParse, "wiaservc exports missing");
    if (!fnChild || !fnWStr || !fnParse) return;

    BSTR bn = SysAllocString(L"H33WiaItem");
    BYTE *ctx = NULL;
    HRESULT hr = fnChild(NULL, 0, bn, bn, &ctx);
    SysFreeString(bn);
    CHECK(SUCCEEDED(hr) && ctx != NULL, "wiasCreateChildAppItem hr=0x%08lx", (unsigned long)hr);
    if (!ctx) return;

    /* 2000 copies of "$A$" (6000 WCHARs) expanded by 40-char value -> 80,000 WCHARs (> 65536 old cap) */
    WCHAR *tmpl = (WCHAR *)malloc((2000 * 3 + 1) * sizeof(WCHAR));
    for (int i = 0; i < 2000; i++) { tmpl[i * 3] = L'$'; tmpl[i * 3 + 1] = L'A'; tmpl[i * 3 + 2] = L'$'; }
    tmpl[6000] = 0;
    BSTR bt = SysAllocString(tmpl);
    free(tmpl);
    CHECK(SUCCEEDED(fnWStr(ctx, 3092 /* WIA_DPS_ENDORSER_STRING */, bt)), "wiasWritePropStr");
    SysFreeString(bt);

    WCHAR val[41];
    for (int i = 0; i < 40; i++) val[i] = L'X';
    val[40] = 0;
    WIA_EV_ ev[1] = { { L"$A$", val } };
    WIA_EI_ ei = { 7, 1, ev };
    BSTR out = NULL;
    hr = fnParse(ctx, 0, &ei, &out);
    CHECK(SUCCEEDED(hr) && out != NULL && SysStringLen(out) == 80000u && out[0] == L'X' && out[79999] == L'X',
          "wiasParseEndorserString >64KiB hr=0x%08lx len=%u", (unsigned long)hr, out ? (unsigned)SysStringLen(out) : 0u);
    if (out) SysFreeString(out);

    /* Unwritable pOutputString returns E_POINTER cleanly */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    if (ro) {
        CHECK(fnParse(ctx, 0, &ei, (BSTR *)ro) == E_POINTER, "wiasParseEndorserString ro -> E_POINTER");
        VirtualFree(ro, 0, MEM_RELEASE);
    }
}

/* ---- 6. kernel32_ext.cpp (H33-UNIFY-05: WerSetFlags atomic write) ---- */
static void test_wer_flags(void)
{
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    typedef HRESULT (WINAPI *pWerSet)(DWORD);
    typedef HRESULT (WINAPI *pWerGet)(HANDLE, DWORD *);
    pWerSet fnSet = (pWerSet)(void *)GetProcAddress(hk, "WerSetFlags");
    pWerGet fnGet = (pWerGet)(void *)GetProcAddress(hk, "WerGetFlags");
    CHECK(fnSet && fnGet, "WerSetFlags/WerGetFlags missing");
    if (fnSet && fnGet) {
        DWORD f = 0;
        CHECK(fnSet(0x1357u) == S_OK, "WerSetFlags failed");
        CHECK(fnGet(GetCurrentProcess(), &f) == S_OK && f == 0x1357u,
              "WerGetFlags expected 0x1357 got 0x%lx", (unsigned long)f);
        fnSet(0);
    }
}

/* ---- 7. activeds.cpp (H33-UNIFY-07: ConvertSecDescriptorToVariant + ads_alloc_bstr) ---- */
static const GUID kIID_IADsSD_ = { 0xb8c787ca, 0x9bdd, 0x11d0, { 0x85,0x2c,0x00,0xc0,0x4f,0xd8,0xd5,0x03 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_Revision)(void *, LONG *);
    HRESULT (WINAPI *put_Revision)(void *, LONG);
    HRESULT (WINAPI *get_Control)(void *, LONG *);
    HRESULT (WINAPI *put_Control)(void *, LONG);
    HRESULT (WINAPI *get_Owner)(void *, BSTR *);
    HRESULT (WINAPI *put_Owner)(void *, BSTR);
    HRESULT (WINAPI *get_OwnerDefaulted)(void *, SHORT *);
    HRESULT (WINAPI *put_OwnerDefaulted)(void *, SHORT);
    HRESULT (WINAPI *get_Group)(void *, BSTR *);
} IADsSDV_;
typedef struct { IADsSDV_ *v; } IADsSDObj_;

static void test_activeds_sd(void)
{
    HMODULE ha = LoadLibraryA("activeds.dll");
    CHECK(ha != NULL, "LoadLibrary activeds.dll");
    if (!ha) return;

    typedef HRESULT (WINAPI *pConvSD)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *);
    pConvSD fnConv = (pConvSD)(void *)GetProcAddress(ha, "ConvertSecDescriptorToVariant");
    CHECK(fnConv != NULL, "ConvertSecDescriptorToVariant missing");
    if (!fnConv) return;

    /* Build self-relative SD with owner S-1-5-21-1-2-3-1000 and group S-1-5-21-1-2-3-513 */
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID ownSid = NULL, grpSid = NULL;
    CHECK(AllocateAndInitializeSid(&ntAuth, 5, 21, 1, 2, 3, 1000, 0, 0, 0, &ownSid), "alloc owner SID");
    CHECK(AllocateAndInitializeSid(&ntAuth, 5, 21, 1, 2, 3, 513, 0, 0, 0, &grpSid), "alloc group SID");
    if (!ownSid || !grpSid) return;

    SECURITY_DESCRIPTOR absSd;
    CHECK(InitializeSecurityDescriptor(&absSd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorOwner(&absSd, ownSid, FALSE), "SetSDOwner");
    CHECK(SetSecurityDescriptorGroup(&absSd, grpSid, FALSE), "SetSDGroup");

    DWORD sdLen = 0;
    MakeSelfRelativeSD(&absSd, NULL, &sdLen);
    BYTE *srSd = (BYTE *)malloc(sdLen);
    CHECK(srSd && MakeSelfRelativeSD(&absSd, srSd, &sdLen), "MakeSelfRelativeSD len=%lu", (unsigned long)sdLen);

    if (srSd) {
        /* Bad pointers must fail cleanly */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        VARIANT v;
        VariantInit(&v);
        if (ro) CHECK(FAILED(fnConv(NULL, NULL, 0, srSd, sdLen, (VARIANT *)ro)), "ConvSD ro out_var");
        if (na) CHECK(FAILED(fnConv(NULL, NULL, 0, (BYTE *)na, sdLen, &v)), "ConvSD na sd");
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        if (na) VirtualFree(na, 0, MEM_RELEASE);

        /* Valid self-relative SD must format owner & group SIDs properly on BOTH x64 and i386 */
        VariantInit(&v);
        HRESULT hr = fnConv(NULL, NULL, 0, srSd, sdLen, &v);
        CHECK(SUCCEEDED(hr) && v.vt == VT_DISPATCH && v.pdispVal != NULL,
              "ConvertSecDescriptorToVariant hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)v.vt);
        if (SUCCEEDED(hr) && v.vt == VT_DISPATCH && v.pdispVal) {
            IADsSDObj_ *sdObj = NULL;
            hr = v.pdispVal->lpVtbl->QueryInterface(v.pdispVal, &kIID_IADsSD_, (void **)&sdObj);
            CHECK(SUCCEEDED(hr) && sdObj != NULL, "QI IADsSecurityDescriptor hr=0x%08lx", (unsigned long)hr);
            if (sdObj) {
                BSTR own = NULL, grp = NULL;
                CHECK(SUCCEEDED(sdObj->v->get_Owner(sdObj, &own)) && own && wcscmp(own, L"S-1-5-21-1-2-3-1000") == 0,
                      "get_Owner mismatch got=%ls", own ? own : L"(null)");
                CHECK(SUCCEEDED(sdObj->v->get_Group(sdObj, &grp)) && grp && wcscmp(grp, L"S-1-5-21-1-2-3-513") == 0,
                      "get_Group mismatch got=%ls", grp ? grp : L"(null)");
                if (own) SysFreeString(own);
                if (grp) SysFreeString(grp);
                sdObj->v->Release(sdObj);
            }
            VariantClear(&v);
        }
        free(srSd);
    }

    FreeSid(ownSid);
    FreeSid(grpSid);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_wevtapi_evtx_durability();
    test_msi_tx_fault_safety();
    test_p4_satellites();
    test_xinput_basic();
    test_p4_tail_w4_endorser();
    test_wer_flags();
    test_activeds_sd();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H33_P1_WEVT_MSI_SAT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H33_P1_WEVT_MSI_SAT_1440 OK\n");
    return 0;
}
