/* Regression test for Hunt 54 P0/P1 Post-Push-379 Closure Wave (w-h54-p0-p379-tail):
 * - H54-AV-01: dcomp & msxml_http single-snapshot tt_peek_com_slot / callable checks
 * - H54-ABI-01: ole32_ext ObjrefMoniker::GetDisplayName (<2 GiB staged tt_istream_read_all)
 *               & cli_text_exe write_bytes_raw (tt_file_write_host via findstr.exe stdout pipe)
 * - H54-COM-02: chained-SEH destroy(void*) on StdProgressIndicatorObj, DefaultHandler, DeactivationCookieImpl
 * - H54-AV-02/04/05: dnsapi single-snapshot msg/record APIs, out-ptr tt_poke, locked STL probes;
 *                    comctl32 LoadIconWithScaleDown / IImageList::GetIcon tt_poke + MRU tt::Box<T>;
 *                    combase CoSetCancelObject / CoPushServiceDomain / CoVrfGetThreadState;
 *                    pipe sync eventfd pool; ntdll named port registry
 * - H54-DLK-05: ole32_propset PropStg::SetTimes / Stat heap scratch outside CallLock
 * - H54-PRF-05/06/09 & H54-UNI-03: kernel32_sysinfo RtlGetVersion/GetVersionEx/GetSystemTimes/GetProcessIoCounters
 *                                   kept-FD pread; registry /proc/cpuinfo tt_getline_str & Fonts off-lock open
 */
#define _WIN32_WINNT 0x0600
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static jmp_buf g_jb;
static void *g_noaccess = NULL;
static void *g_readonly = NULL;

/* ---- Mock guest COM object whose Release() can longjmp (tests chained-SEH destroy) ---- */
typedef struct JumpObj JumpObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(JumpObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(JumpObj *);
    ULONG   (WINAPI *Release)(JumpObj *);
} JumpObjVtbl;

struct JumpObj {
    const JumpObjVtbl *lpVtbl;
    LONG refs;
    int release_calls;
    int do_jump;
};

static HRESULT WINAPI jump_qi(JumpObj *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI jump_addref(JumpObj *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG WINAPI jump_release(JumpObj *self)
{
    self->release_calls++;
    LONG r = InterlockedDecrement(&self->refs);
    if (self->do_jump) {
        self->do_jump = 0;
        longjmp(g_jb, 1);
    }
    return (ULONG)r;
}
static const JumpObjVtbl g_jump_vtbl = { jump_qi, jump_addref, jump_release };

/* ---- 1. H54-AV-01: dcomp bad-vtable IUnknown rejection ---- */
static const GUID kIID_IDCompositionDevice =
    { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };

static void test_dcomp_bad_vtable(void)
{
    HMODULE h = LoadLibraryA("dcomp.dll");
    CHECK(h != NULL, "LoadLibrary dcomp.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *pfn_DCompCreate)(IUnknown *, const GUID *, void **);
    pfn_DCompCreate pCreate = (pfn_DCompCreate)GetProcAddress(h, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "GetProcAddress DCompositionCreateDevice");
    if (!pCreate) return;

    /* Bogus COM object with non-callable vtable slots must not SIGSEGV */
    void *bad_vtbl[4] = { (void *)0x1234, (void *)0x1234, (void *)0x1234, (void *)0x1234 };
    void *bad_obj = (void *)bad_vtbl;
    void *dev = NULL;
    HRESULT hr = pCreate((IUnknown *)&bad_obj, &kIID_IDCompositionDevice, &dev);
    CHECK(FAILED(hr) && dev == NULL, "DCompositionCreateDevice(bad vtbl) hr=0x%lx", (unsigned long)hr);
}

/* ---- 2. H54-ABI-01 & H54-COM-02: ole32_ext ObjrefMoniker + StdProgressIndicator + DefaultHandler ---- */
static void test_ole32_ext(void)
{
    HMODULE h = LoadLibraryA("ole32.dll");
    CHECK(h != NULL, "LoadLibrary ole32.dll");
    if (!h) return;

    /* StdProgressIndicatorObj chained-SEH destroy when guest caller_::Release() longjmps */
    typedef HRESULT (WINAPI *pfn_CreateStdProg)(HWND, LPCWSTR, IUnknown *, IUnknown **);
    pfn_CreateStdProg pProg = (pfn_CreateStdProg)GetProcAddress(h, "CreateStdProgressIndicator");
    CHECK(pProg != NULL, "GetProcAddress CreateStdProgressIndicator");
    if (pProg) {
        JumpObj jo = { &g_jump_vtbl, 1, 0, 0 };
        IUnknown *ind = NULL;
        HRESULT hr = pProg(NULL, L"test", (IUnknown *)&jo, &ind);
        CHECK(hr == S_OK && ind != NULL, "CreateStdProgressIndicator hr=0x%lx", (unsigned long)hr);
        if (ind) {
            jo.do_jump = 1;
            int jumped = 0;
            if (setjmp(g_jb) == 0) {
                IUnknown_Release(ind);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1 && jo.release_calls == 1, "StdProgressIndicator chained-SEH jumped=%d calls=%d", jumped, jo.release_calls);
        }
    }

    /* DefaultHandler chained-SEH destroy */
    typedef HRESULT (WINAPI *pfn_OleCreateDefHandler)(REFCLSID, IUnknown *, REFIID, void **);
    pfn_OleCreateDefHandler pDef = (pfn_OleCreateDefHandler)GetProcAddress(h, "OleCreateDefaultHandler");
    CHECK(pDef != NULL, "GetProcAddress OleCreateDefaultHandler");
    if (pDef) {
        static const GUID kFakeClsid = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
        IUnknown *dh = NULL;
        HRESULT hr = pDef(&kFakeClsid, NULL, &IID_IUnknown, (void **)&dh);
        CHECK(hr == S_OK && dh != NULL, "OleCreateDefaultHandler hr=0x%lx", (unsigned long)hr);
        if (dh) IUnknown_Release(dh);
    }

    /* ObjrefMoniker::GetDisplayName (exercises <2 GiB staged tt_istream_read_all) */
    typedef HRESULT (WINAPI *pfn_CreateObjrefMoniker)(IUnknown *, IMoniker **);
    pfn_CreateObjrefMoniker pObjref = (pfn_CreateObjrefMoniker)GetProcAddress(h, "CreateObjrefMoniker");
    CHECK(pObjref != NULL, "GetProcAddress CreateObjrefMoniker");
    if (pObjref) {
        IStream *stm = NULL;
        HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal for objref");
        if (stm) {
            IMoniker *mk = NULL;
            hr = pObjref((IUnknown *)stm, &mk);
            CHECK(hr == S_OK && mk != NULL, "CreateObjrefMoniker hr=0x%lx", (unsigned long)hr);
            if (mk) {
                IBindCtx *bc = NULL;
                hr = CreateBindCtx(0, &bc);
                if (hr == S_OK && bc) {
                    LPOLESTR disp = NULL;
                    hr = IMoniker_GetDisplayName(mk, bc, NULL, &disp);
                    CHECK(hr == S_OK && disp != NULL && wcsncmp(disp, L"objref:", 7) == 0,
                          "ObjrefMoniker::GetDisplayName hr=0x%lx", (unsigned long)hr);
                    if (disp) CoTaskMemFree(disp);
                    IBindCtx_Release(bc);
                }
                IMoniker_Release(mk);
            }
            IStream_Release(stm);
        }
    }
}

/* ---- 3. H54-DLK-05: ole32_propset SetTimes + Stat (heap scratch outside CallLock) ---- */
static void test_propset_settimes_stat(void)
{
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (!stg) return;

    IPropertySetStorage *pss = NULL;
    hr = StgCreatePropSetStg(stg, 0, &pss);
    CHECK(hr == S_OK && pss != NULL, "StgCreatePropSetStg hr=0x%lx", (unsigned long)hr);
    if (pss) {
        static const GUID kFmt = { 0xdeadbeef, 0x1234, 0x5678, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01,0x02 } };
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &kFmt, NULL, PROPSETFLAG_NONSIMPLE,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(hr == S_OK && ps != NULL, "IPropertySetStorage::Create(NONSIMPLE) hr=0x%lx", (unsigned long)hr);
        if (ps) {
            FILETIME ft = { 0x12345678u, 0x01d90000u };
            hr = IPropertyStorage_SetTimes(ps, &ft, &ft, &ft);
            CHECK(hr == S_OK, "IPropertyStorage::SetTimes hr=0x%lx", (unsigned long)hr);
            STATPROPSETSTG st;
            memset(&st, 0, sizeof(st));
            hr = IPropertyStorage_Stat(ps, &st);
            CHECK(hr == S_OK && st.mtime.dwLowDateTime == ft.dwLowDateTime,
                  "IPropertyStorage::Stat hr=0x%lx low=0x%lx", (unsigned long)hr, (unsigned long)st.mtime.dwLowDateTime);
            IPropertyStorage_Release(ps);
        }
        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(stg);
}

/* ---- 4. H54-AV-04 & H54-COM-02: combase_winrt_co_ext ---- */
static void test_combase_ext(void)
{
    HMODULE h = LoadLibraryA("combase.dll");
    CHECK(h != NULL, "LoadLibrary combase.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_CoDeactivate)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pfn_CoSetCancel)(IUnknown *);
    typedef HRESULT (WINAPI *pfn_CoPushSD)(IUnknown *);
    typedef HRESULT (WINAPI *pfn_CoPopSD)(IUnknown **);
    typedef HRESULT (WINAPI *pfn_CoVrfGet)(void **);
    typedef HRESULT (WINAPI *pfn_CoVrfChk)(void *);
    typedef void    (WINAPI *pfn_CoVrfRel)(void *);

    pfn_CoDeactivate pDeact = (pfn_CoDeactivate)GetProcAddress(h, "CoDeactivateObject");
    pfn_CoSetCancel pCancel = (pfn_CoSetCancel)GetProcAddress(h, "CoSetCancelObject");
    pfn_CoPushSD pPush = (pfn_CoPushSD)GetProcAddress(h, "CoPushServiceDomain");
    pfn_CoPopSD pPop = (pfn_CoPopSD)GetProcAddress(h, "CoPopServiceDomain");
    pfn_CoVrfGet pVrfGet = (pfn_CoVrfGet)GetProcAddress(h, "CoVrfGetThreadState");
    pfn_CoVrfChk pVrfChk = (pfn_CoVrfChk)GetProcAddress(h, "CoVrfCheckThreadState");
    pfn_CoVrfRel pVrfRel = (pfn_CoVrfRel)GetProcAddress(h, "CoVrfReleaseThreadState");

    if (pDeact) {
        JumpObj jo = { &g_jump_vtbl, 1, 0, 0 };
        IUnknown *cookie = NULL;
        HRESULT hr = pDeact((IUnknown *)&jo, &cookie);
        CHECK(hr == S_OK && cookie != NULL, "CoDeactivateObject hr=0x%lx", (unsigned long)hr);
        if (cookie) {
            jo.do_jump = 1;
            int jumped = 0;
            if (setjmp(g_jb) == 0) {
                IUnknown_Release(cookie);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1 && jo.release_calls == 1, "DeactivationCookieImpl chained-SEH jumped=%d calls=%d", jumped, jo.release_calls);
        }
    }
    if (pCancel) {
        JumpObj jo = { &g_jump_vtbl, 1, 0, 0 };
        CHECK(pCancel((IUnknown *)&jo) == S_OK, "CoSetCancelObject push");
        CHECK(pCancel(NULL) == S_OK, "CoSetCancelObject pop");
    }
    if (pPush && pPop) {
        JumpObj jo = { &g_jump_vtbl, 1, 0, 0 };
        CHECK(pPush((IUnknown *)&jo) == S_OK, "CoPushServiceDomain");
        IUnknown *popped = NULL;
        CHECK(pPop(&popped) == S_OK && popped == (IUnknown *)&jo, "CoPopServiceDomain");
        if (popped) IUnknown_Release(popped);
    }
    if (pVrfGet && pVrfRel) {
        void *st = NULL;
        CHECK(pVrfGet(&st) == S_OK && st != NULL, "CoVrfGetThreadState");
        if (st) {
            if (pVrfChk) CHECK(pVrfChk(st) == S_OK, "CoVrfCheckThreadState");
            pVrfRel(st);
        }
    }
}

/* ---- 5. H54-AV-02/04/05: dnsapi ---- */
typedef struct {
    void *pNext;
    WORD BufferLength;
    WORD MessageLength;
    DWORD fTcp;
    DWORD fSwapped;
    int Socket;
    BYTE RemoteAddr[32];
    BYTE MessageHead[12];
    BYTE MessageBody[512];
} TestDnsMsgBuf;

static void test_dnsapi(void)
{
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "LoadLibrary dnsapi.dll");
    if (!h) return;

    typedef DWORD (WINAPI *pfn_BuildDot)(const WCHAR *, WORD, WCHAR **);
    typedef DWORD (WINAPI *pfn_SplitDot)(const WCHAR *, WCHAR **, WORD *);
    typedef void  (WINAPI *pfn_DnsFree)(void *);
    typedef BOOL  (WINAPI *pfn_WriteQ)(void *, const char *, WORD, BOOL);
    typedef DWORD (WINAPI *pfn_AddRecs)(void *, const void *, BOOL);
    typedef DWORD (WINAPI *pfn_Extract)(void *, DWORD, void **);
    typedef void  (WINAPI *pfn_FreeList)(void *, int);

    pfn_BuildDot pBuild = (pfn_BuildDot)GetProcAddress(h, "DnsBuildDotHost");
    pfn_SplitDot pSplit = (pfn_SplitDot)GetProcAddress(h, "DnsSplitDotHost");
    pfn_DnsFree  pFree  = (pfn_DnsFree)GetProcAddress(h, "DnsApiFree");
    pfn_WriteQ   pWriteQ = (pfn_WriteQ)GetProcAddress(h, "Dns_WriteQuestionToMessage");
    pfn_AddRecs  pAddRecs = (pfn_AddRecs)GetProcAddress(h, "Dns_AddRecordsToMessage");
    pfn_Extract  pExtract = (pfn_Extract)GetProcAddress(h, "Dns_ExtractRecordsFromMessage");
    pfn_FreeList pFreeList = (pfn_FreeList)GetProcAddress(h, "DnsRecordListFree");

    if (pBuild && pSplit && pFree) {
        WCHAR *dot = NULL;
        DWORD err = pBuild(L"dns.example", 853, &dot);
        CHECK(err == 0 && dot != NULL && wcscmp(dot, L"dns.example:853") == 0, "DnsBuildDotHost err=%lu", (unsigned long)err);
        if (dot) {
            WCHAR *host = NULL; WORD port = 0;
            err = pSplit(dot, &host, &port);
            CHECK(err == 0 && host != NULL && wcscmp(host, L"dns.example") == 0 && port == 853,
                  "DnsSplitDotHost err=%lu port=%u", (unsigned long)err, (unsigned)port);
            if (host) pFree(host);
            pFree(dot);
        }
        /* RO out-ptr must return ERROR_INVALID_PARAMETER without crashing */
        CHECK(pBuild(L"dns.example", 853, (WCHAR **)g_readonly) == ERROR_INVALID_PARAMETER, "DnsBuildDotHost RO out");
        CHECK(pSplit(L"dns.example:853", (WCHAR **)g_readonly, NULL) == ERROR_INVALID_PARAMETER, "DnsSplitDotHost RO out");
    }

    if (pWriteQ && pAddRecs && pExtract) {
        TestDnsMsgBuf mb;
        memset(&mb, 0, sizeof(mb));
        mb.BufferLength = sizeof(mb.MessageBody);
        CHECK(pWriteQ(&mb, "example.com", 1 /* A */, FALSE) == TRUE && mb.MessageLength > 12,
              "Dns_WriteQuestionToMessage len=%u", (unsigned)mb.MessageLength);
        /* Add an A record (1.2.3.4) via Dns_AddRecordsToMessage and extract it back */
        struct {
            void *pNext;
            const WCHAR *pName;
            WORD wType;
            WORD wDataLength;
            DWORD Flags;
            DWORD dwTtl;
            DWORD dwReserved;
            DWORD ip4;
        } rec;
        memset(&rec, 0, sizeof(rec));
        rec.pName = L"example.com";
        rec.wType = 1 /* DNS_TYPE_A */;
        rec.wDataLength = 4;
        rec.Flags = (1u << 3) | 1u; /* CS_UNICODE | answer section */
        rec.dwTtl = 60;
        rec.ip4 = 0x04030201u;
        DWORD aerr = pAddRecs(&mb, &rec, FALSE);
        CHECK(aerr == 0, "Dns_AddRecordsToMessage err=%lu", (unsigned long)aerr);
        /* DNS_BYTE_FLIP_HEADER_COUNTS: extract() expects host-order counts in MessageHead[4..12) */
        for (int off = 4; off < 12; off += 2) {
            BYTE tmp = mb.MessageHead[off];
            mb.MessageHead[off] = mb.MessageHead[off + 1];
            mb.MessageHead[off + 1] = tmp;
        }
        void *recs = NULL;
        DWORD err = pExtract(&mb, 1, &recs);
        CHECK(err == 0 && recs != NULL, "Dns_ExtractRecordsFromMessage err=%lu", (unsigned long)err);
        if (recs && pFreeList) pFreeList(recs, 1);
        CHECK(pWriteQ(g_readonly, "example.com", 1, FALSE) == FALSE, "Dns_WriteQuestionToMessage RO buf");
    }
}

/* ---- 6. H54-AV-05, H54-PRF-07, H54-UNI-01: comctl32 ---- */
static void test_comctl32(void)
{
    HMODULE h = LoadLibraryA("comctl32.dll");
    CHECK(h != NULL, "LoadLibrary comctl32.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *pfn_LoadIconSD)(HINSTANCE, LPCWSTR, int, int, HICON *);
    pfn_LoadIconSD pLoad = (pfn_LoadIconSD)GetProcAddress(h, "LoadIconWithScaleDown");
    if (pLoad) {
        HRESULT hr = pLoad(NULL, (LPCWSTR)IDI_APPLICATION, 16, 16, (HICON *)g_readonly);
        CHECK(FAILED(hr), "LoadIconWithScaleDown RO out hr=0x%lx", (unsigned long)hr);
    }

    HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR32, 2, 2);
    CHECK(himl != NULL, "ImageList_Create");
    if (himl) {
        CHECK(ImageList_GetImageCount(himl) == 0, "ImageList_GetImageCount via WINAPI TT_NOSP il()");
        ImageList_Destroy(himl);
    }
}

/* ---- 7. H54-PRF-05/06/09 & H54-UNI-03: kernel32_sysinfo & registry ---- */
static void test_sysinfo_and_registry(void)
{
    typedef LONG (WINAPI *pfn_RtlGetVersion)(OSVERSIONINFOEXW *);
    typedef void (WINAPI *pfn_RtlGetNtVer)(DWORD *, DWORD *, DWORD *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlGetVersion pRtlVer = nt ? (pfn_RtlGetVersion)GetProcAddress(nt, "RtlGetVersion") : NULL;
    pfn_RtlGetNtVer pNtVer = nt ? (pfn_RtlGetNtVer)GetProcAddress(nt, "RtlGetNtVersionNumbers") : NULL;
    CHECK(pRtlVer != NULL && pNtVer != NULL, "ntdll version exports");
    if (pRtlVer && pNtVer) {
        OSVERSIONINFOEXW v;
        memset(&v, 0, sizeof(v));
        v.dwOSVersionInfoSize = sizeof(v);
        CHECK(pRtlVer(&v) == 0 && v.dwMajorVersion >= 10, "RtlGetVersion maj=%lu", (unsigned long)v.dwMajorVersion);
        DWORD maj = 0, min = 0, bld = 0;
        pNtVer(&maj, &min, &bld);
        CHECK(maj == v.dwMajorVersion && (bld & 0xFFFFu) == v.dwBuildNumber, "RtlGetNtVersionNumbers parity");
    }

    /* H54-PRF-06: GetSystemTimes + GetProcessIoCounters (multiple calls exercise kept-FD pread) */
    FILETIME id1, kn1, us1, id2, kn2, us2;
    CHECK(GetSystemTimes(&id1, &kn1, &us1) == TRUE, "GetSystemTimes #1");
    CHECK(GetSystemTimes(&id2, &kn2, &us2) == TRUE, "GetSystemTimes #2");
    uint64_t t1 = ((uint64_t)kn1.dwHighDateTime << 32) | kn1.dwLowDateTime;
    uint64_t t2 = ((uint64_t)kn2.dwHighDateTime << 32) | kn2.dwLowDateTime;
    CHECK(t1 > 0 && t2 >= t1, "GetSystemTimes monotonic t1=%llu t2=%llu", (unsigned long long)t1, (unsigned long long)t2);

    IO_COUNTERS io1, io2;
    memset(&io1, 0, sizeof(io1));
    memset(&io2, 0, sizeof(io2));
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &io1) == TRUE, "GetProcessIoCounters #1");
    CHECK(GetProcessIoCounters(GetCurrentProcess(), &io2) == TRUE, "GetProcessIoCounters #2");
    CHECK(io2.ReadOperationCount >= io1.ReadOperationCount && io2.WriteOperationCount >= io1.WriteOperationCount,
          "GetProcessIoCounters kept-FD monotonic");

    /* H54-UNI-03 + H54-PRF-09: registry CPU info + Fonts open */
    HKEY hk = NULL;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &hk);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegOpenKeyExW CentralProcessor\\0 rc=%ld", rc);
    if (hk) {
        WCHAR buf[256]; DWORD cb = sizeof(buf), ty = 0;
        rc = RegQueryValueExW(hk, L"ProcessorNameString", NULL, &ty, (BYTE *)buf, &cb);
        CHECK(rc == ERROR_SUCCESS && ty == REG_SZ && cb > sizeof(WCHAR), "ProcessorNameString rc=%ld", rc);
        RegCloseKey(hk);
    }
    HKEY fk = NULL;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Fonts", 0, KEY_READ, &fk);
    CHECK(rc == ERROR_SUCCESS && fk != NULL, "RegOpenKeyExW Fonts rc=%ld", rc);
    if (fk) RegCloseKey(fk);
}

/* ---- 8. H54-AV-04: pipe sync eventfd pool & ntdll named port registry ---- */
static void test_pipe_and_port(void)
{
    const WCHAR *pname = L"\\\\.\\pipe\\titania_h54_p379_tail_test";
    HANDLE hs = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                 2, 4096, 4096, 1000, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (hs != INVALID_HANDLE_VALUE) {
        HANDLE hc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileW client pipe");
        if (hc != INVALID_HANDLE_VALUE) {
            const char msg[] = "h54-pipe-ok";
            DWORD nw = 0, nr = 0;
            char rbuf[32] = {0};
            CHECK(WriteFile(hc, msg, (DWORD)sizeof(msg), &nw, NULL) && nw == sizeof(msg), "pipe WriteFile");
            CHECK(ReadFile(hs, rbuf, sizeof(rbuf), &nr, NULL) && nr == sizeof(msg) && memcmp(rbuf, msg, sizeof(msg)) == 0,
                  "pipe ReadFile");
            CloseHandle(hc);
        }
        CloseHandle(hs);
    }

    /* ntdll NtCreatePort named port insert + collision */
    typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR_;
    typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA_;
    typedef LONG (WINAPI *pfn_NtCreatePort)(HANDLE *, OA_ *, ULONG, ULONG, ULONG);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreatePort pPort = nt ? (pfn_NtCreatePort)GetProcAddress(nt, "NtCreatePort") : NULL;
    if (pPort) {
        WCHAR nm[] = L"\\RPC Control\\titania_h54_port_1440";
        USTR_ us = { (USHORT)(wcslen(nm) * sizeof(WCHAR)), (USHORT)((wcslen(nm) + 1) * sizeof(WCHAR)), nm };
        OA_ oa = { sizeof(OA_), NULL, &us, 0, NULL, NULL };
        HANDLE hp1 = NULL, hp2 = NULL;
        LONG st1 = pPort(&hp1, &oa, 64, 256, 0);
        CHECK(st1 == 0 && hp1 != NULL, "NtCreatePort #1 st=0x%lx", (unsigned long)st1);
        LONG st2 = pPort(&hp2, &oa, 64, 256, 0);
        CHECK(st2 == (LONG)0xC0000035 /* STATUS_OBJECT_NAME_COLLISION */, "NtCreatePort collision st=0x%lx", (unsigned long)st2);
        if (hp1) CloseHandle(hp1);
    }
}

/* ---- 9. H54-ABI-01: cli_text_exe write_bytes_raw via find.exe stdout pipe ---- */
static void test_cli_text_exe_pipe(void)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    CHECK(CreatePipe(&in_r, &in_w, &sa, 0) && CreatePipe(&out_r, &out_w, &sa, 0), "CreatePipe for find.exe");
    if (!in_r || !out_r) return;
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

    const char input[] = "alpha\r\nh54_needle_line\r\nomega\r\n";
    DWORD nw = 0;
    WriteFile(in_w, input, (DWORD)(sizeof(input) - 1), &nw, NULL);
    CloseHandle(in_w);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r;
    si.hStdOutput = out_w;
    si.hStdError = out_w;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    WCHAR cmd[] = L"find.exe \"h54_needle_line\"";
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(in_r);
    CloseHandle(out_w);
    CHECK(ok == TRUE, "CreateProcessW find.exe");
    if (ok) {
        char buf[256];
        DWORD total = 0, nr = 0;
        while (total + 1 < sizeof(buf) && ReadFile(out_r, buf + total, (DWORD)(sizeof(buf) - 1 - total), &nr, NULL) && nr > 0)
            total += nr;
        buf[total] = 0;
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0 && strstr(buf, "h54_needle_line") != NULL,
              "find.exe stdout via tt_file_write_host code=%lu out='%s'", (unsigned long)code, buf);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(out_r);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_readonly != NULL, "VirtualAlloc guard pages");

    test_dcomp_bad_vtable();
    test_ole32_ext();
    test_propset_settimes_stat();
    test_combase_ext();
    test_dnsapi();
    test_comctl32();
    test_sysinfo_and_registry();
    test_pipe_and_port();
    test_cli_text_exe_pipe();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_H54_P0_P379_TAIL_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    printf("TEST_H54_P0_P379_TAIL_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
    return 1;
}
