/* Wave 913 regression test: Matrix OK->EXC / OK->TIMEOUT zero-kill & conformance carryovers */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <urlmon.h>
#include <rpcndr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s\n", __LINE__, msg); fails++; } \
} while (0)

/* 1. GetNumberFormatA/W & GetCurrencyFormatA/W unmapped pointer probing */
static void test_num_curr_unmapped(void)
{
    char bufA[64] = {0};
    WCHAR bufW[64] = {0};
    const void *bad = (const void *)(ULONG_PTR)0x40;

    SetLastError(0);
    CHECK(GetNumberFormatA(16, 16, (const char *)bad, (const NUMBERFMTA *)bad, (char *)bad, 16) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA unmapped_ptr");
    SetLastError(0);
    CHECK(GetCurrencyFormatA(16, 16, (const char *)bad, (const CURRENCYFMTA *)bad, (char *)bad, 16) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrencyFormatA unmapped_ptr");

    /* Valid LCID with unmapped value, format struct, nested format string pointers, and output buffer */
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, (const char *)bad, NULL, bufA, sizeof(bufA)) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA unmapped value");
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, "123", (const NUMBERFMTA *)bad, bufA, sizeof(bufA)) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA unmapped fmt");
    NUMBERFMTA nf = { 2, 1, 3, (char *)bad, ",", 1 };
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, "123", &nf, bufA, sizeof(bufA)) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA unmapped lpDecimalSep");
    SetLastError(0);
    CHECK(GetNumberFormatA(0x0409, 0, "123", NULL, (char *)bad, 16) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatA unmapped out");

    CURRENCYFMTA cf = { 2, 1, 3, ".", ",", 0, 0, (char *)bad };
    SetLastError(0);
    CHECK(GetCurrencyFormatA(0x0409, 0, "123", &cf, bufA, sizeof(bufA)) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrencyFormatA unmapped lpCurrencySymbol");

    /* W siblings */
    SetLastError(0);
    CHECK(GetNumberFormatW(0x0409, 0, (const WCHAR *)bad, NULL, bufW, 64) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetNumberFormatW unmapped value");
    CURRENCYFMTW cfw = { 2, 1, 3, L".", L",", 0, 0, (WCHAR *)bad };
    SetLastError(0);
    CHECK(GetCurrencyFormatW(0x0409, 0, L"123", &cfw, bufW, 64) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "GetCurrencyFormatW unmapped lpCurrencySymbol");

    /* Valid calls still work */
    CHECK(GetNumberFormatA(0x0409, 0, "1234.5", NULL, bufA, sizeof(bufA)) > 0 &&
          strcmp(bufA, "1,234.50") == 0, "GetNumberFormatA valid");
    CHECK(GetCurrencyFormatA(0x0409, 0, "12.5", NULL, bufA, sizeof(bufA)) > 0 &&
          strcmp(bufA, "$12.50") == 0, "GetCurrencyFormatA valid");
}

/* 2. RtlAcquireSRWLockShared / AcquireSRWLockShared on bad_cbsize (0xDEAD0001) */
static void test_srw_bad_cbsize(void)
{
    typedef void (WINAPI *fn_srw)(SRWLOCK *);
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    fn_srw pRtlAcqShared = (fn_srw)GetProcAddress(hnt, "RtlAcquireSRWLockShared");
    fn_srw pRtlRelShared = (fn_srw)GetProcAddress(hnt, "RtlReleaseSRWLockShared");
    CHECK(pRtlAcqShared != NULL && pRtlRelShared != NULL, "ntdll SRW exports present");

    SRWLOCK l;
    memset(&l, 0, sizeof(l));
    *(DWORD *)&l = 0xDEAD0001u;
    if (pRtlAcqShared) {
        pRtlAcqShared(&l);
        CHECK(1, "RtlAcquireSRWLockShared(0xDEAD0001) returned without timeout");
        pRtlRelShared(&l);
    }

    *(DWORD *)&l = 0xDEAD0001u;
    CHECK(TryAcquireSRWLockShared(&l) != 0, "TryAcquireSRWLockShared(0xDEAD0001) succeeds");
    ReleaseSRWLockShared(&l);

    *(DWORD *)&l = 0xDEAD0001u;
    AcquireSRWLockShared(&l);
    ReleaseSRWLockShared(&l);

    /* Normal exclusive lock still blocks shared try-acquire */
    InitializeSRWLock(&l);
    AcquireSRWLockExclusive(&l);
    CHECK(TryAcquireSRWLockShared(&l) == 0, "TryAcquireSRWLockShared fails while exclusively held");
    ReleaseSRWLockExclusive(&l);
    CHECK(TryAcquireSRWLockShared(&l) != 0, "TryAcquireSRWLockShared succeeds after exclusive release");
    ReleaseSRWLockShared(&l);
}

/* 3. GetOverlappedResult positive NTSTATUS (STATUS_NOTIFY_ENUM_DIR) & ReadDirectoryChangesW */
static void test_overlapped_positive_status(void)
{
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.Internal = 0x0000010Cu; /* STATUS_NOTIFY_ENUM_DIR */
    ov.InternalHigh = 0;
    DWORD n = 123;
    SetLastError(ERROR_INVALID_FUNCTION);
    CHECK(GetOverlappedResult(NULL, &ov, &n, FALSE) && n == 0 && GetLastError() == 0,
          "GetOverlappedResult(STATUS_NOTIFY_ENUM_DIR) returns TRUE with 0 bytes");

    /* Negative warning NTSTATUS (STATUS_BUFFER_OVERFLOW = 0x80000005) still fails */
    ov.Internal = (ULONG_PTR)0x80000005u;
    ov.InternalHigh = 16;
    n = 0;
    CHECK(!GetOverlappedResult(NULL, &ov, &n, FALSE) && GetLastError() == ERROR_MORE_DATA,
          "GetOverlappedResult(STATUS_BUFFER_OVERFLOW) returns FALSE + ERROR_MORE_DATA");

    /* Real ReadDirectoryChangesW with tiny buffer produces STATUS_NOTIFY_ENUM_DIR */
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], sub[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%ls\\w913_chg_%lu", tmp, (unsigned long)GetCurrentProcessId());
    swprintf(sub, MAX_PATH, L"%ls\\sub", dir);
    RemoveDirectoryW(sub);
    RemoveDirectoryW(dir);
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW dir");
    HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY | GENERIC_READ | SYNCHRONIZE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open dir overlapped");
    if (hd != INVALID_HANDLE_VALUE) {
        char tiny[16] = {0};
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ReadDirectoryChangesW(hd, tiny, sizeof(tiny), FALSE, FILE_NOTIFY_CHANGE_DIR_NAME, NULL, &ov, NULL),
              "ReadDirectoryChangesW tiny buf");
        CHECK(CreateDirectoryW(sub, NULL), "CreateDirectoryW sub");
        CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0, "dirwatch signaled");
        CHECK((DWORD)ov.Internal == 0x0000010Cu && ov.InternalHigh == 0,
              "ov.Internal == STATUS_NOTIFY_ENUM_DIR && InternalHigh == 0");
        DWORD got = 99;
        CHECK(GetOverlappedResult(hd, &ov, &got, FALSE) && got == 0,
              "GetOverlappedResult succeeds after STATUS_NOTIFY_ENUM_DIR");
        CloseHandle(ov.hEvent);
        CloseHandle(hd);
    }
    RemoveDirectoryW(sub);

    /* IOCP-bound ReadDirectoryChangesW overflow dequeued via GetQueuedCompletionStatus -> TRUE + 0 bytes */
    hd = CreateFileW(dir, FILE_LIST_DIRECTORY | GENERIC_READ | SYNCHRONIZE,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open dir for IOCP overflow");
    if (hd != INVALID_HANDLE_VALUE) {
        HANDLE port = CreateIoCompletionPort(hd, NULL, 0x913u, 1);
        CHECK(port != NULL, "CreateIoCompletionPort for dirwatch");
        if (port) {
            char tiny[16] = {0};
            memset(&ov, 0, sizeof(ov));
            CHECK(ReadDirectoryChangesW(hd, tiny, sizeof(tiny), FALSE, FILE_NOTIFY_CHANGE_DIR_NAME, NULL, &ov, NULL),
                  "ReadDirectoryChangesW tiny buf on IOCP");
            CHECK(CreateDirectoryW(sub, NULL), "CreateDirectoryW sub for IOCP");
            DWORD bytes = 99;
            ULONG_PTR key = 0;
            LPOVERLAPPED out_ov = NULL;
            CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &out_ov, 2000) &&
                  bytes == 0 && key == 0x913u && out_ov == &ov && (DWORD)ov.Internal == 0x0000010Cu,
                  "GetQueuedCompletionStatus(STATUS_NOTIFY_ENUM_DIR) returns TRUE + 0 bytes");
            CloseHandle(port);
        }
        CloseHandle(hd);
    }
    RemoveDirectoryW(sub);
    RemoveDirectoryW(dir);
}

/* 4. ole32:dragdrop mismatched cleanup */
static HRESULT WINAPI dt_qi(IDropTarget *t, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDropTarget)) { *p = t; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dt_ar(IDropTarget *t) { (void)t; return 2; }
static ULONG WINAPI dt_rel(IDropTarget *t) { (void)t; return 1; }
static HRESULT WINAPI dt_enter(IDropTarget *t, IDataObject *d, DWORD k, POINTL pt, DWORD *e) { (void)t;(void)d;(void)k;(void)pt;(void)e; return S_OK; }
static HRESULT WINAPI dt_over(IDropTarget *t, DWORD k, POINTL pt, DWORD *e) { (void)t;(void)k;(void)pt;(void)e; return S_OK; }
static HRESULT WINAPI dt_leave(IDropTarget *t) { (void)t; return S_OK; }
static HRESULT WINAPI dt_drop(IDropTarget *t, IDataObject *d, DWORD k, POINTL pt, DWORD *e) { (void)t;(void)d;(void)k;(void)pt;(void)e; return S_OK; }
static IDropTargetVtbl dt_vtbl = { dt_qi, dt_ar, dt_rel, dt_enter, dt_over, dt_leave, dt_drop };
static IDropTarget g_dt = { &dt_vtbl };

static DWORD WINAPI dragdrop_thread(void *arg)
{
    (void)arg;
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = DefWindowProcA;
    wc.lpszClassName = "W913DropCls";
    RegisterClassA(&wc);

    CHECK(OleInitialize(NULL) == S_OK, "OleInitialize");
    CoUninitialize(); /* mismatched cleanup */

    HWND w1 = CreateWindowExA(0, "W913DropCls", "t", 0, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(w1 != NULL, "CreateWindow w1");
    CHECK(RegisterDragDrop(w1, &g_dt) == CO_E_NOTINITIALIZED,
          "RegisterDragDrop after OleInit+CoUninit returns CO_E_NOTINITIALIZED");
    DestroyWindow(w1);

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx(MTA)");
    HWND w2 = CreateWindowExA(0, "W913DropCls", "t", 0, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    CHECK(w2 != NULL, "CreateWindow w2");
    CHECK(RegisterDragDrop(w2, &g_dt) == S_OK,
          "RegisterDragDrop after mismatched CoUninit+CoInit(MTA) returns S_OK");
    CHECK(RevokeDragDrop(w2) == S_OK, "RevokeDragDrop");
    DestroyWindow(w2);
    CoUninitialize();
    return 0;
}

/* 5. ole32:usrmarshal HBITMAP remote wire layout + WdtpInterfacePointer reuse */
typedef struct { IUnknown iface; LONG refs; } TestUnk;
static HRESULT WINAPI tu_qi(IUnknown *u, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown)) { *p = u; IUnknown_AddRef(u); return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tu_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((TestUnk *)u)->refs); }
static ULONG WINAPI tu_rel(IUnknown *u) { return (ULONG)InterlockedDecrement(&((TestUnk *)u)->refs); }
static IUnknownVtbl tu_vtbl = { tu_qi, tu_ar, tu_rel };

typedef ULONG (WINAPI *fn_hbmp_sz)(ULONG *, ULONG, HBITMAP *);
typedef unsigned char *(WINAPI *fn_hbmp_ma)(ULONG *, unsigned char *, HBITMAP *);
typedef unsigned char *(WINAPI *fn_hbmp_un)(ULONG *, unsigned char *, HBITMAP *);
typedef void (WINAPI *fn_hbmp_fr)(ULONG *, HBITMAP *);
typedef ULONG (WINAPI *fn_wdtp_sz)(ULONG *, ULONG, ULONG, IUnknown *, REFIID);
typedef unsigned char *(WINAPI *fn_wdtp_ma)(ULONG *, ULONG, unsigned char *, IUnknown *, REFIID);
typedef unsigned char *(WINAPI *fn_wdtp_un)(ULONG *, unsigned char *, IUnknown **, REFIID);

static void test_usrmarshal(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    fn_hbmp_sz pBmpSz = (fn_hbmp_sz)GetProcAddress(hOle, "HBITMAP_UserSize");
    fn_hbmp_ma pBmpMa = (fn_hbmp_ma)GetProcAddress(hOle, "HBITMAP_UserMarshal");
    fn_hbmp_un pBmpUn = (fn_hbmp_un)GetProcAddress(hOle, "HBITMAP_UserUnmarshal");
    fn_hbmp_fr pBmpFr = (fn_hbmp_fr)GetProcAddress(hOle, "HBITMAP_UserFree");
    fn_wdtp_sz pWdtpSz = (fn_wdtp_sz)GetProcAddress(hOle, "WdtpInterfacePointer_UserSize");
    fn_wdtp_ma pWdtpMa = (fn_wdtp_ma)GetProcAddress(hOle, "WdtpInterfacePointer_UserMarshal");
    fn_wdtp_un pWdtpUn = (fn_wdtp_un)GetProcAddress(hOle, "WdtpInterfacePointer_UserUnmarshal");
    CHECK(pBmpSz && pBmpMa && pBmpUn && pBmpFr && pWdtpSz && pWdtpMa && pWdtpUn, "usrmarshal exports");

    static BYTE bits[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    HBITMAP hb = CreateBitmap(16, 16, 1, 1, bits);
    CHECK(hb != NULL, "CreateBitmap 16x16");
    BITMAP bm = {0};
    GetObjectA(hb, sizeof(bm), &bm);
    ULONG flags = MAKELONG(MSHCTX_LOCAL, NDR_LOCAL_DATA_REPRESENTATION);
    ULONG sz = pBmpSz(&flags, 1, &hb);
    /* Win11 26100 (windows-26100-x86_64.tsv ole32:usrmarshal:1247): +4 unused userBITMAP pad bytes */
    CHECK(sz == 0x14 + 20 + 32, "HBITMAP_UserSize(MSHCTX_LOCAL, start=1) == 72");
    unsigned char *buf = (unsigned char *)calloc(1, sz + 16);
    unsigned char *end = pBmpMa(&flags, buf + 1, &hb);
    CHECK(end == buf + 0x10 + 20 + 32, "HBITMAP_UserMarshal end == buf + 68");
    CHECK(*(ULONG *)(buf + 0x04) == 0x52746457u, "HBITMAP WDT_REMOTE_CALL");
    CHECK(*(ULONG *)(buf + 0x08) == (ULONG)(ULONG_PTR)hb, "HBITMAP referent == handle");
    CHECK(*(ULONG *)(buf + 0x0c) == 32u, "HBITMAP cbSize == 32");
    CHECK(memcmp(buf + 0x10, &bm, 20) == 0, "HBITMAP header matches");
    CHECK(memcmp(buf + 0x10 + 20, bits, 32) == 0, "HBITMAP bits directly after header");
    HBITMAP hb2 = NULL;
    unsigned char *uend = pBmpUn(&flags, buf + 1, &hb2);
    CHECK(uend == end && hb2 != NULL && hb2 != hb, "HBITMAP_UserUnmarshal round-trip");
    pBmpFr(&flags, &hb2);
    DeleteObject(hb);
    free(buf);

    /* WdtpInterfacePointer_UserMarshal MSHCTX_INPROC: identical OBJREF & single refcount */
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInit for Wdtp");
    TestUnk tu = { { &tu_vtbl }, 1 };
    IStream *stm = NULL;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 0);
    CHECK(CreateStreamOnHGlobal(hg, TRUE, &stm) == S_OK, "CreateStreamOnHGlobal");
    CHECK(CoMarshalInterface(stm, &IID_IUnknown, &tu.iface, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL) == S_OK,
          "CoMarshalInterface(INPROC)");
    CHECK(tu.refs == 2, "refs == 2 after first marshal");
    LARGE_INTEGER z = {{0}};
    ULARGE_INTEGER pos = {{0}};
    IStream_Seek(stm, z, STREAM_SEEK_CUR, &pos);
    DWORD msz = pos.LowPart;
    void *mdata = GlobalLock(hg);

    ULONG inproc_f = MAKELONG(MSHCTX_INPROC, NDR_LOCAL_DATA_REPRESENTATION);
    ULONG wsz = pWdtpSz(&inproc_f, inproc_f, 0, &tu.iface, &IID_IUnknown);
    unsigned char *wbuf = (unsigned char *)calloc(1, wsz + 16);
    unsigned char *wend = pWdtpMa(&inproc_f, inproc_f, wbuf, &tu.iface, &IID_IUnknown);
    CHECK(tu.refs == 2, "refs still == 2 after WdtpInterfacePointer_UserMarshal");
    CHECK(wend == wbuf + msz + 8, "Wdtp wire end");
    CHECK(memcmp(mdata, wbuf + 8, msz) == 0, "Wdtp OBJREF matches CoMarshalInterface");
    GlobalUnlock(hg);
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    CHECK(CoReleaseMarshalData(stm) == S_OK, "CoReleaseMarshalData");
    IStream_Release(stm);

    IUnknown *u2 = NULL;
    pWdtpUn(&inproc_f, wbuf, &u2, &IID_IUnknown);
    CHECK(u2 != NULL && tu.refs == 2, "Wdtp unmarshal succeeds and keeps ref");
    if (u2) IUnknown_Release(u2);
    CHECK(tu.refs == 1, "refs back to 1 after release");
    free(wbuf);
    CoUninitialize();
}

/* 6. CLSID_FileProtocol basics */
typedef struct {
    IInternetProtocolSink iface;
    int got_sending, got_cache, got_mime, got_data, got_res;
    DWORD last_bscf;
    HRESULT last_hr;
} TestSink;
static HRESULT WINAPI ts_qi(IInternetProtocolSink *s, REFIID r, void **p) {
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocolSink)) { *p = s; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_ar(IInternetProtocolSink *s) { (void)s; return 2; }
static ULONG WINAPI ts_rel(IInternetProtocolSink *s) { (void)s; return 1; }
static HRESULT WINAPI ts_sw(IInternetProtocolSink *s, PROTOCOLDATA *d) { (void)s;(void)d; return S_OK; }
static HRESULT WINAPI ts_prog(IInternetProtocolSink *s, ULONG code, LPCWSTR txt) {
    TestSink *ts = (TestSink *)s;
    (void)txt;
    if (code == BINDSTATUS_SENDINGREQUEST) ts->got_sending++;
    else if (code == BINDSTATUS_CACHEFILENAMEAVAILABLE) ts->got_cache++;
    else if (code == BINDSTATUS_MIMETYPEAVAILABLE || code == BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE) ts->got_mime++;
    return S_OK;
}
static HRESULT WINAPI ts_data(IInternetProtocolSink *s, DWORD bscf, ULONG p, ULONG m) {
    TestSink *ts = (TestSink *)s;
    (void)p;(void)m;
    ts->got_data++;
    ts->last_bscf = bscf;
    return S_OK;
}
static HRESULT WINAPI ts_res(IInternetProtocolSink *s, HRESULT hr, DWORD err, LPCWSTR res) {
    TestSink *ts = (TestSink *)s;
    (void)err;(void)res;
    ts->got_res++;
    ts->last_hr = hr;
    return S_OK;
}
static IInternetProtocolSinkVtbl ts_vtbl = { ts_qi, ts_ar, ts_rel, ts_sw, ts_prog, ts_data, ts_res };

static void test_file_protocol(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED) == S_OK, "CoInit for FileProtocol");
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH], url[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(fpath, MAX_PATH, L"%ls\\w913_fp_%lu.html", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp html");
    DWORD wr = 0;
    const char doc[] = "<HTML></HTML>";
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, doc, sizeof(doc) - 1, &wr, NULL); CloseHandle(hf); }

    IInternetProtocol *prot = NULL;
    CHECK(CoCreateInstance(&CLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&prot) == S_OK,
          "CoCreateInstance(CLSID_FileProtocol)");
    if (prot) {
        TestSink sink = { { &ts_vtbl }, 0, 0, 0, 0, 0, 0, E_FAIL };
        swprintf(url, MAX_PATH + 32, L"file:///%ls#frag", fpath);
        HRESULT hr = IInternetProtocol_Start(prot, url, &sink.iface, NULL, 0, 0);
        CHECK(hr == S_OK, "FileProtocol::Start(file:///...#frag) == S_OK");
        CHECK(sink.got_sending == 1 && sink.got_cache == 1 && sink.got_mime == 1 &&
              sink.got_data == 1 && sink.got_res == 1 && sink.last_hr == S_OK,
              "FileProtocol sink notifications");
        CHECK(sink.last_bscf == (BSCF_FIRSTDATANOTIFICATION | BSCF_LASTDATANOTIFICATION),
              "FileProtocol BSCF flags");
        char rb[64] = {0};
        ULONG got = 0;
        CHECK(IInternetProtocol_Read(prot, rb, 2, &got) == S_OK && got == 2 && memcmp(rb, "<H", 2) == 0,
              "FileProtocol::Read first 2 bytes");
        CHECK(IInternetProtocol_Read(prot, rb, sizeof(rb), &got) == S_FALSE && got == 11,
              "FileProtocol::Read remainder returns S_FALSE");
        CHECK(IInternetProtocol_Read(prot, rb, sizeof(rb), &got) == S_FALSE && got == 0,
              "FileProtocol::Read at EOF returns S_FALSE + 0");
        IInternetProtocol_Release(prot);
    }

    /* Missing file & invalid URLs */
    prot = NULL;
    if (CoCreateInstance(&CLSID_FileProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&prot) == S_OK) {
        TestSink sink = { { &ts_vtbl }, 0, 0, 0, 0, 0, 0, S_OK };
        CHECK(IInternetProtocol_Start(prot, L"index.html", &sink.iface, NULL, 0, 0) == E_INVALIDARG,
              "FileProtocol::Start(no scheme) == E_INVALIDARG");
        CHECK(IInternetProtocol_Start(prot, L"", &sink.iface, NULL, 0, 0) == E_INVALIDARG,
              "FileProtocol::Start(empty) == E_INVALIDARG");
        CHECK(IInternetProtocol_Start(prot, L"file://no_such_w913_host_file.html", &sink.iface, NULL, 0, 0) == INET_E_RESOURCE_NOT_FOUND,
              "FileProtocol::Start(missing) == INET_E_RESOURCE_NOT_FOUND");
        CHECK(sink.got_res == 1 && sink.last_hr == INET_E_RESOURCE_NOT_FOUND,
              "FileProtocol::Start(missing) reports INET_E_RESOURCE_NOT_FOUND");
        IInternetProtocol_Release(prot);
    }

    DeleteFileW(fpath);
    CoUninitialize();
}

int main(void)
{
    test_num_curr_unmapped();
    test_srw_bad_cbsize();
    test_overlapped_positive_status();
    HANDLE ht = CreateThread(NULL, 0, dragdrop_thread, NULL, 0, NULL);
    if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
    test_usrmarshal();
    test_file_protocol();

    if (fails) { printf("WAVE_913 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_913 OK\n");
    return 0;
}
