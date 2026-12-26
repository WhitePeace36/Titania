/*
 * Hunt-15 Priority #5A UI/Print/DWrite/UIA/RichEdit/MLang/MSCTF regression test:
 *   - H15K-1:  StartDocPrinterW("XPS_PASS") & StartXpsPrintJob(outputFileName==NULL)
 *   - H15K-2:  SeekPrinter on non-LAA i386 (host-stack &pos into tt_ws_seek_handle)
 *   - H15K-7:  winspool_ext.cpp 5 enum_*_impl + guest WCHAR* pointer probing
 *   - H15K-8:  DirectWrite unprobed guest COM/strings/arrays (GetAlphaBlendParams,
 *              FontDownloadQueue, FontSet4, FontSet::GetPropertyValues,
 *              RemoteFontFileLoader, TextAnalyzer1/2)
 *   - H15K-9:  uiautomation.cpp compare_bstr probe, ComCacheRequest concurrency,
 *              CreateAnd/OrConditionFromArray SEH SAFEARRAY unlock & COM release,
 *              invoke_provider_callback bad SAFEARRAY
 *   - H15K-10: CUIAutomation8 event handlers deliver IUIAutomationElement2..9
 *              (is_v8_sub) + Add*EventHandler SEH unwind cleanup
 *   - H15K-11: richedit.cpp DeadOleGuard in EM_REPLACESEL / TomRange::Delete /
 *              ole_InsertObject across guest EN_CHANGE SEH unwind
 *   - H15K-12: richedit.cpp TomPara setters & TomRange::SetPara write back to doc
 *   - H15K-13: richedit.cpp PFM_LINESPACING rule 5 overflow/zero clamp &
 *              INT32_MIN yOffset RTF export without signed negation UB
 *   - H15K-14: FindNextPrinterChangeNotification ABA check & probe before reset
 *   - H15K-15: prntvpt.cpp custom media size clamping to [1, 32767] & SEH unwind
 *   - H15K-19: FontSetBuilder::AddFont preserves explicit WSS with non-WSS axes
 *              & NaN-safe dwrite_axes_to_wss
 *   - H15K-20: DrawGlyphRunWithColorSupport propagates DrawGlyphRun error &
 *              SEH unwind safety; FaceRefTearOff::GetFileTime probe
 *   - H15K-24: IMLangFontLink2::GetScriptFontInfo with FIXED | PROPORTIONAL
 *   - H15K-25: msctf.cpp SetInputScopeXML invalid HWND + SEH unwind COM ref cleanup
 *              (SinkTable::snapshot, TfObjEnum::Next, LangBarItemMgr::GetItems)
 *   - H15K-26: uiautomation.cpp NaN/Inf VariantToRect & SafeArrayToRectNativeArray,
 *              GetClickablePoint signed 32-bit midpoint overflow
 *   - H15K-28: FormatImpl::SetAutomaticFontAxes invalid enum &
 *              CreateFontCollectionFromFontSet TYPOGRAPHIC family model
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LONG g_fails = 0;
static LONG g_checks = 0;
#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s -- " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Cross-arch SEH helper ---- */
struct seh_ctx {
    DWORD code;
};

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    volatile int caught = 0;
    volatile struct seh_frame32 f;
    f.prev = (struct seh_frame32 *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.ctx = ctx;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

typedef struct { const void **vtbl; } T_Obj;
#define VT(o, idx, ty) ((ty)(((T_Obj *)(o))->vtbl[(idx)]))

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnAddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);

static HRESULT com_qi(void *o, const GUID *iid, void **out) { return VT(o, 0, FnQI)(o, iid, out); }
static ULONG   com_rel(void *o) { return VT(o, 2, FnRelease)(o); }

static void *g_noaccess = NULL;

/* =========================================================================
 * Group A: Printing / XPS (H15K-1, H15K-2, H15K-7, H15K-14, H15K-15)
 * ========================================================================= */

typedef struct {
    LPWSTR pDocName;
    LPWSTR pOutputFile;
    LPWSTR pDatatype;
} DOC_INFO_1W_;

typedef struct {
    DWORD Flags;
    LPWSTR pDescription;
    LPWSTR pName;
    LPWSTR pComment;
} PRINTER_INFO_1W_;

typedef BOOL   (WINAPI *FnEnumPrintersW)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef BOOL   (WINAPI *FnOpenPrinterW)(LPWSTR, LPHANDLE, void *);
typedef BOOL   (WINAPI *FnClosePrinter)(HANDLE);
typedef DWORD  (WINAPI *FnStartDocPrinterW)(HANDLE, DWORD, LPBYTE);
typedef BOOL   (WINAPI *FnEndDocPrinter)(HANDLE);
typedef BOOL   (WINAPI *FnWritePrinter)(HANDLE, LPVOID, DWORD, LPDWORD);
typedef BOOL   (WINAPI *FnSeekPrinter)(HANDLE, LARGE_INTEGER, PLARGE_INTEGER, DWORD, BOOL);
typedef BOOL   (WINAPI *FnEnumMonitorsW)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef BOOL   (WINAPI *FnEnumPortsW)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef BOOL   (WINAPI *FnEnumPrintProcessorsW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef BOOL   (WINAPI *FnEnumPrintProcessorDatatypesW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef BOOL   (WINAPI *FnEnumPrinterDriversW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef BOOL   (WINAPI *FnDeleteMonitorW)(LPWSTR, LPWSTR, LPWSTR);
typedef BOOL   (WINAPI *FnAddPortW)(LPWSTR, HWND, LPWSTR);
typedef BOOL   (WINAPI *FnDeletePortW)(LPWSTR, HWND, LPWSTR);
typedef BOOL   (WINAPI *FnDeletePrintProcessorW)(LPWSTR, LPWSTR, LPWSTR);
typedef BOOL   (WINAPI *FnDeletePrintProvidorW)(LPWSTR, LPWSTR, LPWSTR);
typedef BOOL   (WINAPI *FnDeletePrinterDriverW)(LPWSTR, LPWSTR, LPWSTR);
typedef BOOL   (WINAPI *FnAddPrinterConnectionW)(LPWSTR);
typedef BOOL   (WINAPI *FnDeletePrinterConnectionW)(LPWSTR);
typedef DWORD  (WINAPI *FnEnumPrinterDataExW)(HANDLE, LPCWSTR, LPBYTE, DWORD, LPDWORD, LPDWORD);
typedef DWORD  (WINAPI *FnEnumPrinterKeyW)(HANDLE, LPCWSTR, LPWSTR, DWORD, LPDWORD);
typedef BOOL   (WINAPI *FnGetPrintProcessorDirectoryW)(LPWSTR, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD);
typedef HANDLE (WINAPI *FnFindFirstPrinterChangeNotification)(HANDLE, DWORD, DWORD, LPVOID);
typedef BOOL   (WINAPI *FnFindNextPrinterChangeNotification)(HANDLE, PDWORD, LPVOID, LPVOID *);
typedef BOOL   (WINAPI *FnFindClosePrinterChangeNotification)(HANDLE);
typedef BOOL   (WINAPI *FnFreePrinterNotifyInfo)(LPVOID);
typedef HRESULT (WINAPI *FnStartXpsPrintJob)(LPCWSTR, LPCWSTR, LPCWSTR, HANDLE, HANDLE, UINT8 *, UINT32, void **, void **, void **);

static WCHAR g_printer_name[256];

static int find_any_printer(HMODULE hws)
{
    FnEnumPrintersW pEnum = (FnEnumPrintersW)GetProcAddress(hws, "EnumPrintersW");
    if (!pEnum) return 0;
    DWORD need = 0, ret = 0;
    pEnum(2 /* PRINTER_ENUM_LOCAL */, NULL, 1, NULL, 0, &need, &ret);
    if (!need) return 0;
    BYTE *buf = (BYTE *)calloc(1, need);
    if (!buf) return 0;
    BOOL ok = pEnum(2, NULL, 1, buf, need, &need, &ret);
    int found = 0;
    if (ok && ret > 0) {
        PRINTER_INFO_1W_ *pi = (PRINTER_INFO_1W_ *)buf;
        if (pi[0].pName && pi[0].pName[0]) {
            wcsncpy(g_printer_name, pi[0].pName, 255);
            g_printer_name[255] = 0;
            found = 1;
        }
    }
    free(buf);
    return found;
}

typedef struct {
    HMODULE hws;
    HANDLE hp;
} ProbePrintCtx;

static void run_h15k7_probes(void *arg)
{
    ProbePrintCtx *c = (ProbePrintCtx *)arg;
    FnEnumMonitorsW pEM = (FnEnumMonitorsW)GetProcAddress(c->hws, "EnumMonitorsW");
    FnEnumPortsW pEP = (FnEnumPortsW)GetProcAddress(c->hws, "EnumPortsW");
    FnEnumPrintProcessorsW pEPP = (FnEnumPrintProcessorsW)GetProcAddress(c->hws, "EnumPrintProcessorsW");
    FnEnumPrintProcessorDatatypesW pEDT = (FnEnumPrintProcessorDatatypesW)GetProcAddress(c->hws, "EnumPrintProcessorDatatypesW");
    FnEnumPrinterDriversW pED = (FnEnumPrinterDriversW)GetProcAddress(c->hws, "EnumPrinterDriversW");
    FnDeleteMonitorW pDM = (FnDeleteMonitorW)GetProcAddress(c->hws, "DeleteMonitorW");
    FnAddPortW pAP = (FnAddPortW)GetProcAddress(c->hws, "AddPortW");
    FnDeletePortW pDP = (FnDeletePortW)GetProcAddress(c->hws, "DeletePortW");
    FnDeletePrintProcessorW pDPP = (FnDeletePrintProcessorW)GetProcAddress(c->hws, "DeletePrintProcessorW");
    FnDeletePrintProvidorW pDPrv = (FnDeletePrintProvidorW)GetProcAddress(c->hws, "DeletePrintProvidorW");
    FnDeletePrinterDriverW pDDrv = (FnDeletePrinterDriverW)GetProcAddress(c->hws, "DeletePrinterDriverW");
    FnAddPrinterConnectionW pAPC = (FnAddPrinterConnectionW)GetProcAddress(c->hws, "AddPrinterConnectionW");
    FnDeletePrinterConnectionW pDPC = (FnDeletePrinterConnectionW)GetProcAddress(c->hws, "DeletePrinterConnectionW");
    FnEnumPrinterKeyW pEPK = (FnEnumPrinterKeyW)GetProcAddress(c->hws, "EnumPrinterKeyW");
    FnGetPrintProcessorDirectoryW pGPPD = (FnGetPrintProcessorDirectoryW)GetProcAddress(c->hws, "GetPrintProcessorDirectoryW");

    DWORD need = 0, ret = 0;
    BYTE buf[64];
    WCHAR *badw = (WCHAR *)g_noaccess;
    DWORD *baddw = (DWORD *)g_noaccess;
    BYTE *badb = (BYTE *)g_noaccess;

    SetLastError(0);
    CHECK(!pEM(NULL, 1, buf, sizeof buf, baddw, &ret), "H15K-7 EnumMonitorsW bad needed");
    CHECK(!pEM(NULL, 1, badb, 64, &need, &ret), "H15K-7 EnumMonitorsW bad buf");
    CHECK(!pEP(NULL, 1, badb, 64, &need, &ret), "H15K-7 EnumPortsW bad buf");
    CHECK(!pEPP(NULL, NULL, 1, badb, 64, &need, &ret), "H15K-7 EnumPrintProcessorsW bad buf");
    CHECK(!pEPP(NULL, badw, 1, buf, sizeof buf, &need, &ret), "H15K-7 EnumPrintProcessorsW bad env");
    CHECK(!pEDT(NULL, L"winprint", 1, badb, 64, &need, &ret), "H15K-7 EnumPrintProcessorDatatypesW bad buf");
    CHECK(!pEDT(NULL, badw, 1, buf, sizeof buf, &need, &ret), "H15K-7 EnumPrintProcessorDatatypesW bad proc");
    CHECK(!pED(NULL, NULL, 1, badb, 64, &need, &ret), "H15K-7 EnumPrinterDriversW bad buf");
    CHECK(!pED(NULL, badw, 1, buf, sizeof buf, &need, &ret), "H15K-7 EnumPrinterDriversW bad env");

    CHECK(!pDM(NULL, NULL, badw), "H15K-7 DeleteMonitorW bad name");
    CHECK(!pAP(NULL, NULL, badw), "H15K-7 AddPortW bad monitor");
    CHECK(!pDP(NULL, NULL, badw), "H15K-7 DeletePortW bad port");
    CHECK(!pDPP(NULL, NULL, badw), "H15K-7 DeletePrintProcessorW bad name");
    CHECK(!pDPrv(NULL, NULL, badw), "H15K-7 DeletePrintProvidorW bad name");
    CHECK(!pDDrv(NULL, NULL, badw), "H15K-7 DeletePrinterDriverW bad name");
    CHECK(!pAPC(badw), "H15K-7 AddPrinterConnectionW bad name");
    CHECK(!pDPC(badw), "H15K-7 DeletePrinterConnectionW bad name");
    CHECK(!pGPPD(NULL, badw, 1, buf, sizeof buf, &need), "H15K-7 GetPrintProcessorDirectoryW bad env");
    if (c->hp) {
        DWORD r2 = pEPK(c->hp, badw, (LPWSTR)buf, sizeof buf, &need);
        CHECK(r2 != 0, "H15K-7 EnumPrinterKeyW bad key r=%lu", (unsigned long)r2);
    }
}

static void run_epde_bad_key(void *arg)
{
    ProbePrintCtx *c = (ProbePrintCtx *)arg;
    FnEnumPrinterDataExW pEPDE = (FnEnumPrinterDataExW)GetProcAddress(c->hws, "EnumPrinterDataExW");
    DWORD need = 0, ret = 0;
    BYTE buf[64];
    pEPDE(c->hp, (LPCWSTR)g_noaccess, buf, sizeof buf, &need, &ret);
}

/* Mock IStream for H15K-15 */
typedef struct {
    const void **vtbl;
    LONG refs;
    const char *rdata;
    size_t rlen;
    size_t rpos;
    int throw_on_read;
    int throw_on_write;
} PtMockStream;

static HRESULT STDMETHODCALLTYPE ptms_qi(void *s, const GUID *iid, void **out) { (void)iid; *out = s; return S_OK; }
static ULONG STDMETHODCALLTYPE ptms_add(void *s) { return (ULONG)InterlockedIncrement(&((PtMockStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE ptms_rel(void *s) { return (ULONG)InterlockedDecrement(&((PtMockStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE ptms_read(void *s, void *pv, ULONG cb, ULONG *got)
{
    PtMockStream *m = (PtMockStream *)s;
    if (m->throw_on_read) {
        m->throw_on_read = 0;
        RaiseException(0xE0151501u, 0, 0, NULL);
    }
    size_t rem = m->rpos < m->rlen ? m->rlen - m->rpos : 0;
    ULONG take = cb < rem ? cb : (ULONG)rem;
    if (take) { memcpy(pv, m->rdata + m->rpos, take); m->rpos += take; }
    if (got) *got = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT STDMETHODCALLTYPE ptms_write(void *s, const void *pv, ULONG cb, ULONG *wr)
{
    PtMockStream *m = (PtMockStream *)s;
    (void)pv;
    if (m->throw_on_write) {
        m->throw_on_write = 0;
        RaiseException(0xE0151502u, 0, 0, NULL);
    }
    if (wr) *wr = cb;
    return S_OK;
}
static const void *g_ptms_vtbl[] = {
    (void *)ptms_qi, (void *)ptms_add, (void *)ptms_rel, (void *)ptms_read, (void *)ptms_write
};

typedef HRESULT (WINAPI *FnPTOpenProvider)(LPCWSTR, DWORD, void **);
typedef HRESULT (WINAPI *FnPTCloseProvider)(void *);
typedef HRESULT (WINAPI *FnPTConvertPrintTicketToDevMode)(void *, void *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *);
typedef HRESULT (WINAPI *FnPTMergeAndValidatePrintTicket)(void *, void *, void *, DWORD, void *, BSTR *);
typedef HRESULT (WINAPI *FnPTReleaseMemory)(void *);

typedef struct {
    FnPTMergeAndValidatePrintTicket fn;
    void *prov;
    void *base_s;
    void *delta_s;
    void *res_s;
} PtSehCtx;

static void call_pt_merge_seh(void *arg)
{
    PtSehCtx *c = (PtSehCtx *)arg;
    BSTR err = NULL;
    c->fn(c->prov, c->base_s, c->delta_s, 2, c->res_s, &err);
    if (err) SysFreeString(err);
}

static void test_print_xps_prntvpt(void)
{
    HMODULE hws = LoadLibraryW(L"winspool.drv");
    CHECK(hws != NULL, "LoadLibraryW(winspool.drv)");
    if (!hws) return;

    int have_prn = find_any_printer(hws);
    CHECK(have_prn, "Need at least one local printer");
    if (!have_prn) return;

    FnOpenPrinterW pOpen = (FnOpenPrinterW)GetProcAddress(hws, "OpenPrinterW");
    FnClosePrinter pClose = (FnClosePrinter)GetProcAddress(hws, "ClosePrinter");
    FnStartDocPrinterW pStartDoc = (FnStartDocPrinterW)GetProcAddress(hws, "StartDocPrinterW");
    FnEndDocPrinter pEndDoc = (FnEndDocPrinter)GetProcAddress(hws, "EndDocPrinter");
    FnWritePrinter pWrite = (FnWritePrinter)GetProcAddress(hws, "WritePrinter");
    FnSeekPrinter pSeek = (FnSeekPrinter)GetProcAddress(hws, "SeekPrinter");

    /* H15K-1: StartDocPrinterW with XPS_PASS + StartXpsPrintJob(outputFileName==NULL) */
    HANDLE hp = NULL;
    CHECK(pOpen(g_printer_name, &hp, NULL) && hp != NULL, "OpenPrinterW");
    if (hp) {
        DOC_INFO_1W_ di = { (LPWSTR)L"H15K1Doc", (LPWSTR)L"NUL", (LPWSTR)L"XPS_PASS" };
        SetLastError(0);
        DWORD jid = pStartDoc(hp, 1, (LPBYTE)&di);
        CHECK(jid != 0, "H15K-1 StartDocPrinterW(XPS_PASS) failed gle=%lu", (unsigned long)GetLastError());
        if (jid) pEndDoc(hp);

        /* H15K-2: SeekPrinter with both valid &pos and NULL new_ptr (independent seekable temp spool file) */
        WCHAR tmp_dir[MAX_PATH], tmp_spl[MAX_PATH];
        GetTempPathW(MAX_PATH, tmp_dir);
        GetTempFileNameW(tmp_dir, L"h15", 0, tmp_spl);
        DOC_INFO_1W_ di_raw = { (LPWSTR)L"H15K2Doc", tmp_spl, (LPWSTR)L"RAW" };
        DWORD jid_raw = pStartDoc(hp, 1, (LPBYTE)&di_raw);
        CHECK(jid_raw != 0, "StartDocPrinterW(RAW) for H15K-2 gle=%lu", (unsigned long)GetLastError());
        if (jid_raw) {
            DWORD written = 0;
            const char msg[] = "H15K2-DATA";
            CHECK(pWrite(hp, (void *)msg, (DWORD)sizeof(msg), &written) && written == sizeof(msg), "WritePrinter");
            LARGE_INTEGER dist = {0}, newp = {0};
            dist.QuadPart = 4;
            SetLastError(0);
            BOOL sk1 = pSeek(hp, dist, &newp, FILE_BEGIN, FALSE);
            CHECK(sk1 && newp.QuadPart == 4, "H15K-2 SeekPrinter(&newp) sk=%d pos=%lld gle=%lu",
                  (int)sk1, (long long)newp.QuadPart, (unsigned long)GetLastError());
            dist.QuadPart = 0;
            SetLastError(0);
            BOOL sk2 = pSeek(hp, dist, NULL, FILE_BEGIN, FALSE);
            CHECK(sk2, "H15K-2 SeekPrinter(NULL) failed gle=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            BOOL sk_bad = pSeek(hp, dist, (PLARGE_INTEGER)g_noaccess, FILE_BEGIN, FALSE);
            CHECK(!sk_bad && GetLastError() == 1784 /* ERROR_INVALID_USER_BUFFER */,
                  "H15K-2 SeekPrinter(bad) ok=%d gle=%lu", (int)sk_bad, (unsigned long)GetLastError());
            pEndDoc(hp);
        }
        DeleteFileW(tmp_spl);

        /* H15K-7: Probe all 5 enum_*_impl and unprobed guest WCHAR* pointers */
        ProbePrintCtx pctx = { hws, hp };
        struct seh_ctx sctx = {0};
        int faulted = seh_call(run_h15k7_probes, &pctx, &sctx);
        CHECK(!faulted, "H15K-7 unprobed guest pointer faulted code=0x%08lX", (unsigned long)sctx.code);
        memset(&sctx, 0, sizeof sctx);
        int av = seh_call(run_epde_bad_key, &pctx, &sctx);
        CHECK(av && sctx.code == 0xC0000005u, "H15K-7 EnumPrinterDataExW(bad key) expected clean guest AV av=%d code=0x%08lX",
              av, (unsigned long)sctx.code);

        /* H15K-14: FindNextPrinterChangeNotification probe-before-reset & handle-slot ABA */
        FnFindFirstPrinterChangeNotification pFFN =
            (FnFindFirstPrinterChangeNotification)GetProcAddress(hws, "FindFirstPrinterChangeNotification");
        FnFindNextPrinterChangeNotification pFNN =
            (FnFindNextPrinterChangeNotification)GetProcAddress(hws, "FindNextPrinterChangeNotification");
        FnFindClosePrinterChangeNotification pFCN =
            (FnFindClosePrinterChangeNotification)GetProcAddress(hws, "FindClosePrinterChangeNotification");
        FnFreePrinterNotifyInfo pFNI = (FnFreePrinterNotifyInfo)GetProcAddress(hws, "FreePrinterNotifyInfo");
        if (pFFN && pFNN && pFCN) {
            HANDLE hchg = pFFN(hp, 0x100 /* PRINTER_CHANGE_ADD_JOB */, 0, NULL);
            CHECK(hchg != INVALID_HANDLE_VALUE, "FindFirstPrinterChangeNotification");
            if (hchg != INVALID_HANDLE_VALUE) {
                DOC_INFO_1W_ di2 = { (LPWSTR)L"H15K14Doc", (LPWSTR)L"NUL", (LPWSTR)L"RAW" };
                DWORD j2 = pStartDoc(hp, 1, (LPBYTE)&di2);
                if (j2) pEndDoc(hp);
                /* Bad pdwChange must fail WITHOUT clearing pending_changes or resetting event */
                SetLastError(0);
                BOOL r_bad = pFNN(hchg, (PDWORD)g_noaccess, NULL, NULL);
                CHECK(!r_bad && GetLastError() == 1784, "H15K-14 bad pdwChange r=%d gle=%lu",
                      (int)r_bad, (unsigned long)GetLastError());
                CHECK(WaitForSingleObject(hchg, 0) == WAIT_OBJECT_0,
                      "H15K-14 event was reset despite bad pdwChange!");
                DWORD chg = 0;
                void *info = NULL;
                BOOL r_ok = pFNN(hchg, &chg, NULL, &info);
                CHECK(r_ok && (chg & 0x100) != 0,
                      "H15K-14 pending_changes lost after failed probe! r=%d chg=0x%lx",
                      (int)r_ok, (unsigned long)chg);
                if (info && pFNI) pFNI(info);
                pFCN(hchg);
            }
            /* ABA: CloseHandle bypassing FindClosePrinterChangeNotification, recycle slot */
            HANDLE haba = pFFN(hp, 0x100, 0, NULL);
            if (haba != INVALID_HANDLE_VALUE) {
                CloseHandle(haba);
                HANDLE rec = NULL;
                HANDLE held[32];
                int nheld = 0;
                for (int k = 0; k < 32; k++) {
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    if (ev == haba) { rec = ev; break; }
                    held[nheld++] = ev;
                }
                for (int k = 0; k < nheld; k++) if (held[k]) CloseHandle(held[k]);
                if (rec) {
                    DWORD chg = 0;
                    SetLastError(0);
                    BOOL r_aba = pFNN(rec, &chg, NULL, NULL);
                    CHECK(!r_aba && GetLastError() == ERROR_INVALID_HANDLE,
                          "H15K-14 ABA matched recycled handle! r=%d gle=%lu",
                          (int)r_aba, (unsigned long)GetLastError());
                    CloseHandle(rec);
                }
            }
        }
        pClose(hp);
    }

    /* H15K-1 via StartXpsPrintJob(outputFileName == NULL) on a non-PDF printer (NUL: port) */
    HMODULE hxps = LoadLibraryW(L"xpsprint.dll");
    if (hxps) {
        typedef HANDLE (WINAPI *FnAddPrinterW)(LPWSTR, DWORD, LPBYTE);
        typedef BOOL (WINAPI *FnDeletePrinter)(HANDLE);
        typedef struct {
            LPWSTR pServerName, pPrinterName, pShareName, pPortName, pDriverName;
            LPWSTR pComment, pLocation;
            void *pDevMode;
            LPWSTR pSepFile, pPrintProcessor, pDatatype, pParameters;
            void *pSecurityDescriptor;
            DWORD Attributes, Priority, DefaultPriority, StartTime, UntilTime, Status, cJobs, AveragePPM;
        } PRINTER_INFO_2W_;
        FnAddPrinterW pAddPrn = (FnAddPrinterW)GetProcAddress(hws, "AddPrinterW");
        FnDeletePrinter pDelPrn = (FnDeletePrinter)GetProcAddress(hws, "DeletePrinter");
        FnStartXpsPrintJob pStartXps = (FnStartXpsPrintJob)GetProcAddress(hxps, "StartXpsPrintJob");
        if (pStartXps && pAddPrn && pDelPrn) {
            PRINTER_INFO_2W_ p2;
            memset(&p2, 0, sizeof p2);
            p2.pPrinterName = (LPWSTR)L"H15K1XpsNullPrinter";
            p2.pPortName = (LPWSTR)L"NUL:";
            p2.pDriverName = (LPWSTR)L"Microsoft XPS Document Writer v4";
            p2.pPrintProcessor = (LPWSTR)L"winprint";
            p2.pDatatype = (LPWSTR)L"RAW";
            HANDLE hdyn = pAddPrn(NULL, 2, (LPBYTE)&p2);
            CHECK(hdyn != NULL, "AddPrinterW(H15K1XpsNullPrinter) gle=%lu", (unsigned long)GetLastError());
            if (hdyn) {
                void *job = NULL, *doc = NULL, *ticket = NULL;
                HRESULT hr = pStartXps(L"H15K1XpsNullPrinter", L"H15K1Xps", NULL, NULL, NULL, NULL, 0, &job, &doc, &ticket);
                CHECK(SUCCEEDED(hr) && job != NULL, "H15K-1 StartXpsPrintJob(outputFileName=NULL) hr=0x%08lX", (unsigned long)hr);
                if (doc) com_rel(doc);
                if (ticket) com_rel(ticket);
                if (job) {
                    typedef HRESULT (STDMETHODCALLTYPE *FnCancel)(void *);
                    VT(job, 3, FnCancel)(job);
                    com_rel(job);
                }
                pDelPrn(hdyn);
                pClose(hdyn);
            }
        }
    }

    /* H15K-15: prntvpt custom media size clamp & SEH unwind */
    HMODULE hpt = LoadLibraryW(L"prntvpt.dll");
    if (hpt) {
        FnPTOpenProvider pOpenProv = (FnPTOpenProvider)GetProcAddress(hpt, "PTOpenProvider");
        FnPTCloseProvider pCloseProv = (FnPTCloseProvider)GetProcAddress(hpt, "PTCloseProvider");
        FnPTConvertPrintTicketToDevMode pPT2DM = (FnPTConvertPrintTicketToDevMode)GetProcAddress(hpt, "PTConvertPrintTicketToDevMode");
        FnPTMergeAndValidatePrintTicket pMerge = (FnPTMergeAndValidatePrintTicket)GetProcAddress(hpt, "PTMergeAndValidatePrintTicket");
        FnPTReleaseMemory pRel = (FnPTReleaseMemory)GetProcAddress(hpt, "PTReleaseMemory");
        void *prov = NULL;
        if (pOpenProv && SUCCEEDED(pOpenProv(g_printer_name, 1, &prov)) && prov) {
            static const char kBigPaperXml[] =
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                "<psf:PrintTicket xmlns:psf=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemaframework\" "
                "xmlns:psk=\"http://schemas.microsoft.com/windows/2003/08/printing/printschemakeywords\" version=\"1\">"
                "<psf:Feature name=\"psk:PageMediaSize\"><psf:Option name=\"psk:CustomMediaSize\">"
                "<psf:ScoredProperty name=\"psk:MediaSizeWidth\"><psf:Value>5000000</psf:Value></psf:ScoredProperty>"
                "<psf:ScoredProperty name=\"psk:MediaSizeHeight\"><psf:Value>5000000</psf:Value></psf:ScoredProperty>"
                "</psf:Option></psf:Feature></psf:PrintTicket>";
            PtMockStream ms = { g_ptms_vtbl, 1, kBigPaperXml, sizeof(kBigPaperXml) - 1, 0, 0, 0 };
            ULONG cb_dm = 0;
            DEVMODEW *dm = NULL;
            BSTR err = NULL;
            HRESULT hr = pPT2DM(prov, &ms, 0, 2, &cb_dm, &dm, &err);
            CHECK(SUCCEEDED(hr) && dm != NULL, "H15K-15 PTConvertPrintTicketToDevMode hr=0x%08lX", (unsigned long)hr);
            if (dm) {
                CHECK(dm->dmPaperWidth == 32767 && dm->dmPaperLength == 32767,
                      "H15K-15 paper size not clamped: w=%d h=%d", (int)dm->dmPaperWidth, (int)dm->dmPaperLength);
                if (pRel) pRel(dm);
            }
            if (err) SysFreeString(err);

            /* SEH unwind in delta read and result write */
            if (pMerge) {
                PtMockStream base_s = { g_ptms_vtbl, 1, kBigPaperXml, sizeof(kBigPaperXml) - 1, 0, 0, 0 };
                PtMockStream delta_s = { g_ptms_vtbl, 1, kBigPaperXml, sizeof(kBigPaperXml) - 1, 0, 1, 0 };
                PtMockStream res_s = { g_ptms_vtbl, 1, NULL, 0, 0, 0, 0 };
                PtSehCtx psc = { pMerge, prov, &base_s, &delta_s, &res_s };
                struct seh_ctx sctx = {0};
                int caught = seh_call(call_pt_merge_seh, &psc, &sctx);
                CHECK(caught && sctx.code == 0xE0151501u, "H15K-15 delta SEH unwind caught=%d code=0x%08lX", caught, (unsigned long)sctx.code);

                base_s.rpos = 0;
                res_s.throw_on_write = 1;
                psc.delta_s = NULL;
                sctx.code = 0;
                caught = seh_call(call_pt_merge_seh, &psc, &sctx);
                CHECK(caught && sctx.code == 0xE0151502u, "H15K-15 write SEH unwind caught=%d code=0x%08lX", caught, (unsigned long)sctx.code);
            }
            if (pCloseProv) pCloseProv(prov);
        }
    }
}

/* =========================================================================
 * Group B: DirectWrite (H15K-8, H15K-19, H15K-20, H15K-28)
 * ========================================================================= */

static const GUID kIID_IDWriteFactory6        = { 0xf3744d80,0x21f7,0x42eb,{0xb3,0x5d,0x99,0x5b,0xc7,0x2f,0xc2,0x23} };
static const GUID kIID_IDWriteFontSet4        = { 0xeec175fc,0xbea9,0x4c86,{0x8b,0x53,0xcc,0xbd,0xd7,0xdf,0x0c,0x82} };
static const GUID kIID_IDWriteTextAnalyzer2   = { 0x553a9ff3,0x5693,0x4df7,{0xb5,0x2b,0x74,0x80,0x6f,0x7f,0x2e,0xb9} };
static const GUID kIID_IDWriteBitmapRenderTarget3 = { 0xaeec37db,0xc337,0x40f1,{0x8e,0x2a,0x9a,0x41,0xb1,0x67,0xb2,0x38} };

typedef struct { UINT32 axisTag; float value; } DW_AXIS_VAL;
typedef struct { int propertyId; const WCHAR *propertyValue; const WCHAR *localeName; } DW_FONT_PROP;
typedef struct { UINT16 script; int shapes; } DW_SA;
typedef struct { float m11, m12, m21, m22, dx, dy; } DW_MAT;
typedef struct { void *fontFace; float fontEmSize; UINT32 glyphCount; const UINT16 *glyphIndices; const float *glyphAdvances; const void *glyphOffsets; BOOL isSideways; UINT32 bidiLevel; } DW_GLYPH_RUN;

typedef HRESULT (WINAPI *FnDWriteCreateFactory)(int, const GUID *, void **);

typedef struct {
    void *f6;
} DWriteProbeCtx;

static void run_h15k8_dwrite_probes(void *arg)
{
    void *f6 = ((DWriteProbeCtx *)arg)->f6;
    /* FontDownloadQueue::AddListener with bogus listener */
    typedef HRESULT (STDMETHODCALLTYPE *FnGetQueue)(void *, void **);
    void *q = NULL;
    HRESULT hr = VT(f6, 39, FnGetQueue)(f6, &q);
    CHECK(SUCCEEDED(hr) && q != NULL, "GetFontDownloadQueue hr=0x%08lX", (unsigned long)hr);
    if (q) {
        typedef HRESULT (STDMETHODCALLTYPE *FnAddL)(void *, void *, UINT32 *);
        UINT32 tok = 99;
        hr = VT(q, 3, FnAddL)(q, g_noaccess, &tok);
        CHECK(hr == E_INVALIDARG, "H15K-8 AddListener(bad) hr=0x%08lX", (unsigned long)hr);
        com_rel(q);
    }

    /* RemoteFontFileLoader: CreateHttpFontFileLoader(bad) and CreateFontFileReferenceFromUrl(bad) */
    typedef HRESULT (STDMETHODCALLTYPE *FnHttpLoader)(void *, const WCHAR *, const WCHAR *, void **);
    void *loader = NULL;
    hr = VT(f6, 45, FnHttpLoader)(f6, (const WCHAR *)g_noaccess, NULL, &loader);
    CHECK(hr == E_INVALIDARG, "H15K-8 CreateHttpFontFileLoader(bad ref) hr=0x%08lX", (unsigned long)hr);
    hr = VT(f6, 45, FnHttpLoader)(f6, NULL, NULL, &loader);
    if (SUCCEEDED(hr) && loader) {
        typedef HRESULT (STDMETHODCALLTYPE *FnRefUrl)(void *, void *, const WCHAR *, const WCHAR *, void **);
        void *ff = NULL;
        hr = VT(loader, 6, FnRefUrl)(loader, f6, (const WCHAR *)g_noaccess, L"http://example.com/a.ttf", &ff);
        CHECK(hr == E_INVALIDARG, "H15K-8 CreateFontFileReferenceFromUrl(bad base) hr=0x%08lX", (unsigned long)hr);
        hr = VT(loader, 6, FnRefUrl)(loader, f6, NULL, (const WCHAR *)g_noaccess, &ff);
        CHECK(hr == E_INVALIDARG, "H15K-8 CreateFontFileReferenceFromUrl(bad file) hr=0x%08lX", (unsigned long)hr);
        com_rel(loader);
    }

    /* FontSet / FontSet4 probes */
    typedef HRESULT (STDMETHODCALLTYPE *FnGetSysFS)(void *, BOOL, void **);
    void *fs1 = NULL;
    hr = VT(f6, 50, FnGetSysFS)(f6, FALSE, &fs1);
    if (SUCCEEDED(hr) && fs1) {
        typedef HRESULT (STDMETHODCALLTYPE *FnGetPVLoc)(void *, int, const WCHAR *, void **);
        void *sl = NULL;
        hr = VT(fs1, 8, FnGetPVLoc)(fs1, 1, (const WCHAR *)g_noaccess, &sl);
        CHECK(hr == E_INVALIDARG, "H15K-8 FontSet::GetPropertyValues(bad locales) hr=0x%08lX", (unsigned long)hr);

        void *fs4 = NULL;
        if (SUCCEEDED(com_qi(fs1, &kIID_IDWriteFontSet4, &fs4)) && fs4) {
            typedef HRESULT (STDMETHODCALLTYPE *FnMatch4)(void *, const WCHAR *, const DW_AXIS_VAL *, UINT32, int, void **);
            void *out4 = NULL;
            hr = VT(fs4, 31, FnMatch4)(fs4, (const WCHAR *)g_noaccess, NULL, 0, 0, &out4);
            CHECK(hr == E_INVALIDARG, "H15K-8 FontSet4::GetMatchingFonts(bad fam) hr=0x%08lX", (unsigned long)hr);
            hr = VT(fs4, 31, FnMatch4)(fs4, L"Arial", (const DW_AXIS_VAL *)g_noaccess, 1, 0, &out4);
            CHECK(hr == E_INVALIDARG, "H15K-8 FontSet4::GetMatchingFonts(bad axes) hr=0x%08lX", (unsigned long)hr);
            hr = VT(fs4, 31, FnMatch4)(fs4, L"Arial", NULL, 0, 0, (void **)g_noaccess);
            CHECK(hr == E_INVALIDARG, "H15K-8 FontSet4::GetMatchingFonts(bad out) hr=0x%08lX", (unsigned long)hr);
            typedef UINT32 (STDMETHODCALLTYPE *FnWss2Ax)(void *, const DW_AXIS_VAL *, UINT32, int, int, int, float, DW_AXIS_VAL *);
            UINT32 nax = VT(fs4, 30, FnWss2Ax)(fs4, (const DW_AXIS_VAL *)g_noaccess, 1, 400, 5, 0, 12.0f, NULL);
            CHECK(nax == 0, "H15K-8 ConvertWeightStretchStyleToFontAxisValues(bad in) nax=%u", (unsigned)nax);
            com_rel(fs4);
        }
        com_rel(fs1);
    }

    /* TextAnalyzer1/2 probes */
    typedef HRESULT (STDMETHODCALLTYPE *FnCreateTA)(void *, void **);
    void *ta = NULL;
    hr = VT(f6, 21, FnCreateTA)(f6, &ta);
    if (SUCCEEDED(hr) && ta) {
        void *ta2 = NULL;
        if (SUCCEEDED(com_qi(ta, &kIID_IDWriteTextAnalyzer2, &ta2)) && ta2) {
            DW_SA sa = { 25 /* Latin */, 0 };
            typedef HRESULT (STDMETHODCALLTYPE *FnGetSP)(void *, DW_SA, void *);
            hr = VT(ta2, 14, FnGetSP)(ta2, sa, g_noaccess);
            CHECK(hr == E_INVALIDARG, "H15K-8 GetScriptProperties(bad) hr=0x%08lX", (unsigned long)hr);

            typedef HRESULT (STDMETHODCALLTYPE *FnGetGOT)(void *, int, BOOL, float, float, DW_MAT *);
            hr = VT(ta2, 19, FnGetGOT)(ta2, 0, FALSE, 0.0f, 0.0f, (DW_MAT *)g_noaccess);
            CHECK(hr == E_INVALIDARG, "H15K-8 GetGlyphOrientationTransform(bad) hr=0x%08lX", (unsigned long)hr);

            typedef HRESULT (STDMETHODCALLTYPE *FnACS)(void *, float, float, float, UINT32, UINT32, const UINT16 *, const float *, const void *, const void *, float *, void *);
            UINT16 cl[1] = {0};
            float adv[1] = {10.0f};
            DWORD offs[2] = {0, 0};
            UINT16 props[1] = {0};
            hr = VT(ta2, 10, FnACS)(ta2, 1.0f, 1.0f, 0.0f, 1, 1, (const UINT16 *)g_noaccess, adv, offs, props, adv, offs);
            CHECK(hr == E_INVALIDARG, "H15K-8 ApplyCharacterSpacing(bad clusters) hr=0x%08lX", (unsigned long)hr);
            hr = VT(ta2, 10, FnACS)(ta2, 1.0f, 1.0f, -1.0f, 1, 1, cl, adv, offs, props, (float *)g_noaccess, offs);
            CHECK(hr == E_INVALIDARG, "H15K-8 ApplyCharacterSpacing(neg min_adv bad out) hr=0x%08lX", (unsigned long)hr);

            typedef HRESULT (STDMETHODCALLTYPE *FnGJO)(void *, void *, float, DW_SA, UINT32, UINT32, const WCHAR *, const UINT16 *, const void *, void *);
            hr = VT(ta2, 16, FnGJO)(ta2, NULL, 12.0f, sa, 1, 1, NULL, NULL, g_noaccess, offs);
            CHECK(hr == E_INVALIDARG, "H15K-8 GetJustificationOpportunities(bad props) hr=0x%08lX", (unsigned long)hr);

            typedef HRESULT (STDMETHODCALLTYPE *FnJGA)(void *, float, UINT32, const void *, const float *, const void *, float *, void *);
            hr = VT(ta2, 17, FnJGA)(ta2, 20.0f, 1, g_noaccess, adv, offs, adv, offs);
            CHECK(hr == E_INVALIDARG, "H15K-8 JustifyGlyphAdvances(bad jo) hr=0x%08lX", (unsigned long)hr);
            com_rel(ta2);
        }
        com_rel(ta);
    }

    /* GlyphRunAnalysis::GetAlphaBlendParams with bad IDWriteRenderingParams */
    typedef HRESULT (STDMETHODCALLTYPE *FnGetSysFS0)(void *, BOOL, void **);
    void *fs = NULL;
    if (SUCCEEDED(VT(f6, 50, FnGetSysFS0)(f6, FALSE, &fs)) && fs) {
        typedef UINT32 (STDMETHODCALLTYPE *FnCount)(void *);
        if (VT(fs, 3, FnCount)(fs) > 0) {
            typedef HRESULT (STDMETHODCALLTYPE *FnCreateFace)(void *, UINT32, void **);
            void *face = NULL;
            if (SUCCEEDED(VT(fs, 24, FnCreateFace)(fs, 0, &face)) && face) {
                UINT16 gid = 1;
                float adv = 10.0f;
                DW_GLYPH_RUN run = { face, 16.0f, 1, &gid, &adv, NULL, FALSE, 0 };
                typedef HRESULT (STDMETHODCALLTYPE *FnCreateGRA)(void *, const DW_GLYPH_RUN *, float, const DW_MAT *, int, int, float, float, void **);
                void *gra = NULL;
                if (SUCCEEDED(VT(f6, 23, FnCreateGRA)(f6, &run, 1.0f, NULL, 4 /* NATURAL */, 0, 0.0f, 0.0f, &gra)) && gra) {
                    typedef HRESULT (STDMETHODCALLTYPE *FnGetABP)(void *, void *, float *, float *, float *);
                    float g = 0, c = 0, ct = 0;
                    hr = VT(gra, 5, FnGetABP)(gra, g_noaccess, &g, &c, &ct);
                    CHECK(hr == E_INVALIDARG, "H15K-8 GetAlphaBlendParams(bad params) hr=0x%08lX", (unsigned long)hr);
                    hr = VT(gra, 5, FnGetABP)(gra, g_noaccess, (float *)g_noaccess, &c, &ct);
                    CHECK(hr == E_INVALIDARG, "H15K-8 GetAlphaBlendParams(bad out) hr=0x%08lX", (unsigned long)hr);
                    com_rel(gra);
                }
                /* H15K-20: FaceRefTearOff::GetFileTime(bad) */
                typedef HRESULT (STDMETHODCALLTYPE *FnGetRef)(void *, void **);
                void *fref = NULL;
                if (SUCCEEDED(VT(face, 35 /* IDWriteFontFace3::GetFontFaceReference */, FnGetRef)(face, &fref)) && fref) {
                    typedef HRESULT (STDMETHODCALLTYPE *FnGetFT)(void *, FILETIME *);
                    hr = VT(fref, 11, FnGetFT)(fref, (FILETIME *)g_noaccess);
                    CHECK(hr == E_INVALIDARG, "H15K-20 FaceRefTearOff::GetFileTime(bad) hr=0x%08lX", (unsigned long)hr);
                    com_rel(fref);
                }
                com_rel(face);
            }
        }
        com_rel(fs);
    }
}

/* Mock DWriteFontFile / FontFaceRef / FontSet for H15K-20 & Must-fix #3 */
typedef struct {
    const void **vtbl;
    LONG refs;
} MockDwFile;
static HRESULT STDMETHODCALLTYPE mdf_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockDwFile *)s)->refs); *out = s; return S_OK; }
static ULONG STDMETHODCALLTYPE mdf_add(void *s) { return (ULONG)InterlockedIncrement(&((MockDwFile *)s)->refs); }
static ULONG STDMETHODCALLTYPE mdf_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockDwFile *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mdf_key(void *s, const void **k, UINT32 *ks) { (void)s; *k = NULL; *ks = 0; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mdf_ldr(void *s, void **l) { (void)s; *l = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mdf_ana(void *s, BOOL *sup, int *ft, int *fft, UINT32 *n) { (void)s; (void)sup; (void)ft; (void)fft; (void)n; return E_NOTIMPL; }
static const void *g_mdf_vtbl[] = { (void *)mdf_qi, (void *)mdf_add, (void *)mdf_rel, (void *)mdf_key, (void *)mdf_ldr, (void *)mdf_ana };

typedef struct {
    const void **vtbl;
    LONG refs;
    MockDwFile *file;
} MockDwRef;
static HRESULT STDMETHODCALLTYPE mdr_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockDwRef *)s)->refs); *out = s; return S_OK; }
static ULONG STDMETHODCALLTYPE mdr_add(void *s) { return (ULONG)InterlockedIncrement(&((MockDwRef *)s)->refs); }
static ULONG STDMETHODCALLTYPE mdr_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockDwRef *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mdr_unimp(void *s) { (void)s; return E_NOTIMPL; }
static UINT32 STDMETHODCALLTYPE mdr_zero(void *s) { (void)s; return 0; }
static HRESULT STDMETHODCALLTYPE mdr_getfile(void *s, void **out)
{
    MockDwRef *m = (MockDwRef *)s;
    InterlockedIncrement(&m->file->refs);
    *out = m->file;
    return S_OK;
}
static const void *g_mdr_vtbl[17] = {
    (void *)mdr_qi, (void *)mdr_add, (void *)mdr_rel,
    (void *)mdr_unimp, (void *)mdr_unimp, (void *)mdr_zero, (void *)mdr_zero,
    (void *)mdr_zero, (void *)mdr_getfile, (void *)mdr_zero, (void *)mdr_zero,
    (void *)mdr_unimp, (void *)mdr_zero, (void *)mdr_unimp, (void *)mdr_unimp,
    (void *)mdr_unimp, (void *)mdr_unimp
};

typedef struct {
    const void **vtbl;
    LONG refs;
    MockDwRef *fref;
    int throw_addref;
} MockDwSet;
static HRESULT STDMETHODCALLTYPE mds_qi(void *s, const GUID *iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mds_add(void *s)
{
    MockDwSet *m = (MockDwSet *)s;
    if (m->throw_addref) RaiseException(0xE0152001u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE mds_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockDwSet *)s)->refs); }
static UINT32 STDMETHODCALLTYPE mds_cnt(void *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE mds_ref(void *s, UINT32 idx, void **out)
{
    MockDwSet *m = (MockDwSet *)s;
    if (idx != 0) { *out = NULL; return E_INVALIDARG; }
    InterlockedIncrement(&m->fref->refs);
    *out = m->fref;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mds_prop3(void *s, UINT32 idx, int id, BOOL *ex, void **out)
{
    (void)s; (void)idx; (void)id;
    if (ex) *ex = FALSE;
    if (out) *out = NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mds_unimp(void *s) { (void)s; return E_NOTIMPL; }
static const void *g_mds_vtbl[13] = {
    (void *)mds_qi, (void *)mds_add, (void *)mds_rel,
    (void *)mds_cnt, (void *)mds_ref, (void *)mds_unimp, (void *)mds_unimp,
    (void *)mds_unimp, (void *)mds_unimp, (void *)mds_prop3, (void *)mds_unimp,
    (void *)mds_unimp, (void *)mds_unimp
};

typedef struct {
    void *f6;
    MockDwSet *fs;
} DwCollSehCtx;
static void call_dw_coll_seh(void *arg)
{
    DwCollSehCtx *c = (DwCollSehCtx *)arg;
    typedef HRESULT (STDMETHODCALLTYPE *FnCreateColl)(void *, void *, int, void **);
    void *coll = NULL;
    VT(c->f6, 52, FnCreateColl)(c->f6, c->fs, 0, &coll);
    if (coll) com_rel(coll);
}

static void test_dwrite(void)
{
    HMODULE hdw = LoadLibraryW(L"dwrite.dll");
    CHECK(hdw != NULL, "LoadLibraryW(dwrite.dll)");
    if (!hdw) return;
    FnDWriteCreateFactory pCreate = (FnDWriteCreateFactory)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    void *f6 = NULL;
    HRESULT hr = pCreate(0 /* SHARED */, &kIID_IDWriteFactory6, &f6);
    CHECK(SUCCEEDED(hr) && f6 != NULL, "DWriteCreateFactory(IDWriteFactory6) hr=0x%08lX", (unsigned long)hr);
    if (!f6) return;

    /* H15K-8 & H15K-20 probe checks */
    DWriteProbeCtx dctx = { f6 };
    struct seh_ctx sctx = {0};
    int faulted = seh_call(run_h15k8_dwrite_probes, &dctx, &sctx);
    CHECK(!faulted, "H15K-8/20 DWrite probes faulted code=0x%08lX", (unsigned long)sctx.code);

    /* H15K-28 (part 1): Win11 26100: TextFormat3 allows arbitrary automatic axes (S_OK); TextLayout4 validates flags (E_INVALIDARG) */
    typedef HRESULT (STDMETHODCALLTYPE *FnCreateTF3)(void *, const WCHAR *, void *, const DW_AXIS_VAL *, UINT32, float, const WCHAR *, void **);
    void *tf3 = NULL;
    hr = VT(f6, 54, FnCreateTF3)(f6, L"Arial", NULL, NULL, 0, 12.0f, L"en-us", &tf3);
    CHECK(SUCCEEDED(hr) && tf3 != NULL, "CreateTextFormat(IDWriteTextFormat3) hr=0x%08lX", (unsigned long)hr);
    if (tf3) {
        typedef HRESULT (STDMETHODCALLTYPE *FnSetAutoAx)(void *, int);
        hr = VT(tf3, 42, FnSetAutoAx)(tf3, 99);
        CHECK(hr == S_OK, "H15K-28 FormatImpl::SetAutomaticFontAxes(99) expected S_OK got 0x%08lX", (unsigned long)hr);
        hr = VT(tf3, 42, FnSetAutoAx)(tf3, 1 /* OPTICAL_SIZE */);
        CHECK(hr == S_OK, "H15K-28 FormatImpl::SetAutomaticFontAxes(OPTICAL_SIZE) hr=0x%08lX", (unsigned long)hr);
        typedef HRESULT (STDMETHODCALLTYPE *FnCreateTL)(void *, const WCHAR *, UINT32, void *, float, float, void **);
        void *tl = NULL;
        hr = VT(f6, 18, FnCreateTL)(f6, L"Hi", 2, tf3, 100.0f, 50.0f, &tl);
        CHECK(SUCCEEDED(hr) && tl != NULL, "CreateTextLayout hr=0x%08lX", (unsigned long)hr);
        if (tl) {
            static const GUID iid_tf3 = { 0x6d3b5641, 0xe550, 0x430d, { 0xa8, 0x5b, 0xb7, 0xbf, 0x48, 0xa9, 0x34, 0x27 } };
            void *tl_tf3 = NULL;
            if (SUCCEEDED(com_qi(tl, &iid_tf3, &tl_tf3)) && tl_tf3) {
                hr = VT(tl_tf3, 42, FnSetAutoAx)(tl_tf3, 99);
                CHECK(hr == E_INVALIDARG, "H15K-28 TextLayout4::SetAutomaticFontAxes(99) expected E_INVALIDARG got 0x%08lX", (unsigned long)hr);
                com_rel(tl_tf3);
            }
            com_rel(tl);
        }
        com_rel(tf3);
    }

    /* H15K-19 & H15K-28 (part 2): FontSetBuilder2::AddFont WSS preservation + NaN + TYPOGRAPHIC model */
    typedef HRESULT (STDMETHODCALLTYPE *FnGetSysFS)(void *, BOOL, void **);
    void *sysfs = NULL;
    if (SUCCEEDED(VT(f6, 50, FnGetSysFS)(f6, FALSE, &sysfs)) && sysfs) {
        typedef HRESULT (STDMETHODCALLTYPE *FnGetRef)(void *, UINT32, void **);
        void *ref0 = NULL;
        if (SUCCEEDED(VT(sysfs, 4, FnGetRef)(sysfs, 0, &ref0)) && ref0) {
            typedef HRESULT (STDMETHODCALLTYPE *FnGetFile)(void *, void **);
            void *ffile = NULL;
            if (SUCCEEDED(VT(ref0, 8, FnGetFile)(ref0, &ffile)) && ffile) {
                typedef HRESULT (STDMETHODCALLTYPE *FnCreateBuilder2)(void *, void **);
                void *b2 = NULL;
                hr = VT(f6, 53, FnCreateBuilder2)(f6, &b2);
                CHECK(SUCCEEDED(hr) && b2 != NULL, "CreateFontSetBuilder2 hr=0x%08lX", (unsigned long)hr);
                if (b2) {
                    typedef HRESULT (STDMETHODCALLTYPE *FnAddFont)(void *, void *, UINT32, int, const DW_AXIS_VAL *, UINT32, const void *, UINT32, const DW_FONT_PROP *, UINT32);
                    typedef HRESULT (STDMETHODCALLTYPE *FnCreateFS)(void *, void **);
                    /* Tag 'opsz' = 0x7A73706F, 'wght' = 0x74686777 */
                    DW_AXIS_VAL opsz_ax[1] = { { 0x7A73706Fu, 12.0f } };
                    DW_FONT_PROP props1[] = {
                        { 1 /* WSS_FAMILY */, L"WssFamH15", L"en-us" },
                        { 2 /* TYPO_FAMILY */, L"TypoFamH15", L"en-us" },
                        { 3 /* WSS_FACE */, L"Bold Italic", L"en-us" },
                        { 13 /* TYPO_FACE */, L"Display Bold Italic", L"en-us" },
                        { 10 /* WEIGHT */, L"700", L"" },
                        { 11 /* STRETCH */, L"3", L"" },
                        { 12 /* STYLE */, L"2", L"" },
                    };
                    hr = VT(b2, 8, FnAddFont)(b2, ffile, 0, 0, opsz_ax, 1, NULL, 0, props1, 7);
                    CHECK(SUCCEEDED(hr), "H15K-19 AddFont(opsz+WSS) hr=0x%08lX", (unsigned long)hr);

                    DW_AXIS_VAL nan_ax[1] = { { 0x74686777u /* wght */, NAN } };
                    DW_FONT_PROP props2[] = {
                        { 1 /* WSS_FAMILY */, L"NanFamH15", L"en-us" },
                        { 10 /* WEIGHT */, L"600", L"" },
                    };
                    hr = VT(b2, 8, FnAddFont)(b2, ffile, 0, 0, nan_ax, 1, NULL, 0, props2, 2);
                    CHECK(SUCCEEDED(hr), "H15K-19 AddFont(NaN wght) hr=0x%08lX", (unsigned long)hr);

                    void *custom_fs = NULL;
                    hr = VT(b2, 6, FnCreateFS)(b2, &custom_fs);
                    CHECK(SUCCEEDED(hr) && custom_fs != NULL, "CreateFontSet hr=0x%08lX", (unsigned long)hr);
                    if (custom_fs) {
                        /* H15K-28: CreateFontCollectionFromFontSet with TYPOGRAPHIC (0) */
                        typedef HRESULT (STDMETHODCALLTYPE *FnCreateColl)(void *, void *, int, void **);
                        typedef HRESULT (STDMETHODCALLTYPE *FnFindFam)(void *, const WCHAR *, UINT32 *, BOOL *);
                        typedef HRESULT (STDMETHODCALLTYPE *FnGetFam)(void *, UINT32, void **);
                        typedef HRESULT (STDMETHODCALLTYPE *FnGetFont)(void *, UINT32, void **);
                        typedef int (STDMETHODCALLTYPE *FnGetInt)(void *);

                        void *coll_typo = NULL;
                        hr = VT(f6, 52, FnCreateColl)(f6, custom_fs, 0 /* TYPOGRAPHIC */, &coll_typo);
                        CHECK(SUCCEEDED(hr) && coll_typo != NULL, "H15K-28 CreateFontCollectionFromFontSet(TYPOGRAPHIC) hr=0x%08lX", (unsigned long)hr);
                        if (coll_typo) {
                            UINT32 idx = 0; BOOL exists = FALSE;
                            hr = VT(coll_typo, 5 /* FindFamilyName */, FnFindFam)(coll_typo, L"TypoFamH15", &idx, &exists);
                            CHECK(SUCCEEDED(hr) && exists, "H15K-28 TYPOGRAPHIC model did not find TypoFamH15!");
                            if (exists) {
                                void *fam = NULL;
                                if (SUCCEEDED(VT(coll_typo, 4 /* GetFontFamily */, FnGetFam)(coll_typo, idx, &fam)) && fam) {
                                    void *fnt = NULL;
                                    if (SUCCEEDED(VT(fam, 5 /* IDWriteFontList::GetFont */, FnGetFont)(fam, 0, &fnt)) && fnt) {
                                        int w = VT(fnt, 4 /* GetWeight */, FnGetInt)(fnt);
                                        int st = VT(fnt, 5 /* GetStretch */, FnGetInt)(fnt);
                                        int sl = VT(fnt, 6 /* GetStyle */, FnGetInt)(fnt);
                                        CHECK(w == 700 && st == 3 && sl == 2,
                                              "H15K-19 explicit WSS clobbered by opsz axis: w=%d st=%d sl=%d", w, st, sl);
                                        com_rel(fnt);
                                    }
                                    com_rel(fam);
                                }
                            }
                            /* Check NaN weight entry preserved 600 (not INT_MIN) */
                            exists = FALSE;
                            hr = VT(coll_typo, 5, FnFindFam)(coll_typo, L"NanFamH15", &idx, &exists);
                            if (SUCCEEDED(hr) && exists) {
                                void *fam = NULL;
                                if (SUCCEEDED(VT(coll_typo, 4, FnGetFam)(coll_typo, idx, &fam)) && fam) {
                                    void *fnt = NULL;
                                    if (SUCCEEDED(VT(fam, 5, FnGetFont)(fam, 0, &fnt)) && fnt) {
                                        int w = VT(fnt, 4, FnGetInt)(fnt);
                                        CHECK(w == 600, "H15K-19 NaN weight corrupted to %d (expected 600)", w);
                                        com_rel(fnt);
                                    }
                                    com_rel(fam);
                                }
                            }
                            com_rel(coll_typo);
                        }
                        com_rel(custom_fs);
                    }
                    com_rel(b2);
                }
                com_rel(ffile);
            }
            com_rel(ref0);
        }
        com_rel(sysfs);
    }

    /* H15K-20: DrawGlyphRunWithColorSupport bad black_box probe & error propagation */
    {
        typedef HRESULT (STDMETHODCALLTYPE *FnGetGdi)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *FnCreateBrt)(void *, HDC, UINT32, UINT32, void **);
        typedef HRESULT (STDMETHODCALLTYPE *FnDrawColor)(void *, FLOAT, FLOAT, int, const void *, void *, DWORD, UINT32, RECT *);
        void *gdi = NULL;
        if (SUCCEEDED(VT(f6, 17 /* GetGdiInterop */, FnGetGdi)(f6, &gdi)) && gdi) {
            void *brt = NULL;
            if (SUCCEEDED(VT(gdi, 7 /* CreateBitmapRenderTarget */, FnCreateBrt)(gdi, NULL, 16, 16, &brt)) && brt) {
                void *brt3 = NULL;
                if (SUCCEEDED(com_qi(brt, &kIID_IDWriteBitmapRenderTarget3, &brt3)) && brt3) {
                    HRESULT hr_bb = VT(brt3, 16 /* DrawGlyphRunWithColorSupport */, FnDrawColor)(
                        brt3, 0.0f, 0.0f, 0, NULL, NULL, 0, 0xFFFFFFFFu, (RECT *)g_noaccess);
                    CHECK(hr_bb == E_INVALIDARG, "H15K-20 DrawGlyphRunWithColorSupport(bad black_box) hr=0x%08lX", (unsigned long)hr_bb);
                    RECT bb = { 1, 2, 3, 4 };
                    HRESULT hr_run = VT(brt3, 16, FnDrawColor)(brt3, 0.0f, 0.0f, 99, NULL, NULL, 0, 0xFFFFFFFFu, &bb);
                    CHECK(hr_run == E_INVALIDARG && bb.left == 0 && bb.right == 0,
                          "H15K-20 DrawGlyphRunWithColorSupport(bad measuring) hr=0x%08lX", (unsigned long)hr_run);
                    com_rel(brt3);
                }
                com_rel(brt);
            }
            com_rel(gdi);
        }
    }

    /* H15K-20 (Must-fix #3): dwrite_create_collection_from_descs SEH unwind during source_set->AddRef */
    {
        MockDwFile mfile = { g_mdf_vtbl, 1 };
        MockDwRef mref = { g_mdr_vtbl, 1, &mfile };
        MockDwSet mset = { g_mds_vtbl, 1, &mref, 1 };
        DwCollSehCtx dctx = { f6, &mset };
        struct seh_ctx sctx = {0};
        int caught = seh_call(call_dw_coll_seh, &dctx, &sctx);
        CHECK(caught && sctx.code == 0xE0152001u, "H15K-20 create_collection_from_descs SEH caught=%d", caught);
        CHECK(mfile.refs == 1, "H15K-20 create_collection_from_descs leaked file ref! refs=%ld", (long)mfile.refs);
        CHECK(mref.refs == 1, "H15K-20 create_collection_from_descs leaked fref ref! refs=%ld", (long)mref.refs);
    }

    com_rel(f6);
}

/* =========================================================================
 * Group C: UIAutomation (H15K-9, H15K-10, H15K-26)
 * ========================================================================= */

static const GUID kCLSID_CUIAutomation8      = { 0xe22ad333,0xb25f,0x460c,{0x83,0xd0,0x05,0x81,0x10,0x73,0x95,0xc9} };
static const GUID kIID_IUIAutomation         = { 0x30cbe57d,0xd9d0,0x452a,{0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee} };
static const GUID kIID_IUIAutomationElement2 = { 0x6749c683,0xf70d,0x4487,{0xa6,0x98,0x5f,0x79,0xd5,0x52,0x90,0xd6} };
static const GUID kIID_IUIAutomationCondition = { 0x352ffba8,0x0973,0x437c,{0xa6,0x1f,0xf6,0x4c,0xaf,0xd8,0x1d,0xf9} };
static const GUID kIID_IRawElementProviderSimple = { 0xd6dd68d1,0x86fd,0x4332,{0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c} };

/* Mock condition that can throw SEH in QI or AddRef (for H15K-9) */
typedef struct {
    const void **vtbl;
    LONG refs;
    int throw_qi;
    int throw_addref;
} MockUiaCond;

static HRESULT STDMETHODCALLTYPE muc_qi(void *s, const GUID *iid, void **out)
{
    MockUiaCond *m = (MockUiaCond *)s;
    if (m->throw_qi) RaiseException(0xE0150901u, 0, 0, NULL);
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IUIAutomationCondition)) {
        InterlockedIncrement(&m->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE muc_add(void *s)
{
    MockUiaCond *m = (MockUiaCond *)s;
    if (m->throw_addref) RaiseException(0xE0150902u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE muc_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUiaCond *)s)->refs); }
static const void *g_muc_vtbl[] = { (void *)muc_qi, (void *)muc_add, (void *)muc_rel };

typedef struct {
    void *uia;
    SAFEARRAY *sa;
    int is_or;
} CondArrSehCtx;

static void call_cond_arr_seh(void *arg)
{
    CondArrSehCtx *c = (CondArrSehCtx *)arg;
    typedef HRESULT (STDMETHODCALLTYPE *FnFromArr)(void *, SAFEARRAY *, void **);
    void *out = NULL;
    VT(c->uia, c->is_or ? 29 : 26, FnFromArr)(c->uia, c->sa, &out);
    if (out) com_rel(out);
}

/* Mock UIA provider returning large BoundingRectangle for H15K-26 & event sender for H15K-10 */
typedef struct {
    const void **vtbl;
    LONG refs;
    HWND hwnd;
    double bx, by, bw, bh;
} MockUiaProv;

static HRESULT STDMETHODCALLTYPE mup_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple)) {
        InterlockedIncrement(&((MockUiaProv *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mup_add(void *s) { return (ULONG)InterlockedIncrement(&((MockUiaProv *)s)->refs); }
static ULONG STDMETHODCALLTYPE mup_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUiaProv *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mup_opts(void *s, int *o) { (void)s; *o = 2 /* ServerSide */; return S_OK; }
static HRESULT STDMETHODCALLTYPE mup_pat(void *s, int pid, void **out) { (void)s; (void)pid; *out = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mup_prop(void *s, int pid, VARIANT *v)
{
    MockUiaProv *m = (MockUiaProv *)s;
    VariantInit(v);
    if (pid == 30001 /* BoundingRectangle */) {
        SAFEARRAYBOUND b = { 4, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_R8, 1, &b);
        double *d = NULL;
        if (sa && SUCCEEDED(SafeArrayAccessData(sa, (void **)&d))) {
            d[0] = m->bx; d[1] = m->by; d[2] = m->bw; d[3] = m->bh;
            SafeArrayUnaccessData(sa);
            v->vt = VT_ARRAY | VT_R8;
            v->parray = sa;
        }
        return S_OK;
    }
    if (pid == 30005 /* Name */) {
        v->vt = VT_BSTR;
        v->bstrVal = SysAllocString(L"H15KProv");
        return S_OK;
    }
    return S_OK;
}
typedef HRESULT (WINAPI *FnUiaHostProviderFromHwnd)(HWND, void **);
static FnUiaHostProviderFromHwnd g_pHostFromHwnd = NULL;
static HRESULT STDMETHODCALLTYPE mup_host(void *s, void **out)
{
    MockUiaProv *m = (MockUiaProv *)s;
    *out = NULL;
    if (m->hwnd && g_pHostFromHwnd) return g_pHostFromHwnd(m->hwnd, out);
    return S_OK;
}
static const void *g_mup_vtbl[] = {
    (void *)mup_qi, (void *)mup_add, (void *)mup_rel,
    (void *)mup_opts, (void *)mup_pat, (void *)mup_prop, (void *)mup_host
};

/* Mock UIA event handler for H15K-10 */
typedef struct {
    const void **vtbl;
    LONG refs;
    int called;
    int got_el2;
} MockUiaEvHandler;

static HRESULT STDMETHODCALLTYPE mueh_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockUiaEvHandler *)s)->refs); *out = s; return S_OK; }
static ULONG STDMETHODCALLTYPE mueh_add(void *s) { return (ULONG)InterlockedIncrement(&((MockUiaEvHandler *)s)->refs); }
static ULONG STDMETHODCALLTYPE mueh_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockUiaEvHandler *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mueh_handle(void *s, void *sender, int evId)
{
    MockUiaEvHandler *h = (MockUiaEvHandler *)s;
    (void)evId;
    h->called++;
    if (sender) {
        void *el2 = NULL;
        if (SUCCEEDED(com_qi(sender, &kIID_IUIAutomationElement2, &el2)) && el2) {
            h->got_el2 = 1;
            com_rel(el2);
        }
    }
    return S_OK;
}
static const void *g_mueh_vtbl[] = { (void *)mueh_qi, (void *)mueh_add, (void *)mueh_rel, (void *)mueh_handle };

/* Concurrent ComCacheRequest worker for H15K-9 */
typedef struct {
    void *cr;
    void *c1;
    void *c2;
    volatile LONG stop;
} CacheReqRaceCtx;

static DWORD WINAPI cr_race_thread(void *arg)
{
    CacheReqRaceCtx *r = (CacheReqRaceCtx *)arg;
    typedef HRESULT (STDMETHODCALLTYPE *FnPutF)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *FnGetF)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *FnClone)(void *, void **);
    for (int i = 0; i < 200; i++) {
        VT(r->cr, 9 /* put_TreeFilter */, FnPutF)(r->cr, (i & 1) ? r->c1 : r->c2);
        void *f = NULL;
        if (SUCCEEDED(VT(r->cr, 8 /* get_TreeFilter */, FnGetF)(r->cr, &f)) && f) com_rel(f);
        void *cl = NULL;
        if (SUCCEEDED(VT(r->cr, 5 /* Clone */, FnClone)(r->cr, &cl)) && cl) com_rel(cl);
    }
    return 0;
}

typedef struct {
    int ConditionType;
    int PropertyId;
    VARIANT Value;
    int Flags;
} UiaPropCond_;

typedef struct {
    int MaxDepth;
    BOOL FindFirst;
    BOOL ExcludeRoot;
    void *pFindCondition;
} UiaFindParams_;

typedef struct {
    void *pViewCondition;
    int Scope;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int automationElementMode;
} UiaCacheReq_;

typedef HRESULT (WINAPI *FnUiaNodeFromProvider)(void *, void **);
typedef BOOL    (WINAPI *FnUiaNodeRelease)(void *);
typedef HRESULT (WINAPI *FnUiaFind)(void *, UiaFindParams_ *, UiaCacheReq_ *, SAFEARRAY **, SAFEARRAY **, SAFEARRAY **);
typedef HRESULT (WINAPI *FnUiaRaiseAutomationEvent)(void *, int);
typedef LRESULT (WINAPI *FnUiaReturnRawElementProvider)(HWND, WPARAM, LPARAM, void *);
typedef void    (WINAPI *FnUiaRegisterProviderCallback)(SAFEARRAY *(WINAPI *)(HWND, int));

static SAFEARRAY *WINAPI bad_prov_cb(HWND hw, int pt)
{
    (void)hw; (void)pt;
    return (SAFEARRAY *)g_noaccess;
}

typedef struct {
    FnUiaFind pFind;
    void *hnode;
    UiaPropCond_ *cond;
    HRESULT hr;
} BadBstrFindCtx;

static void run_bad_bstr_find(void *arg)
{
    BadBstrFindCtx *c = (BadBstrFindCtx *)arg;
    UiaFindParams_ fp = { 0, TRUE, FALSE, c->cond };
    UiaCacheReq_ cr = { NULL, 1, NULL, 0, NULL, 0, 1 };
    SAFEARRAY *sa_req = NULL, *sa_off = NULL, *sa_ts = NULL;
    c->hr = c->pFind(c->hnode, &fp, &cr, &sa_req, &sa_off, &sa_ts);
    if (sa_req) SafeArrayDestroy(sa_req);
    if (sa_off) SafeArrayDestroy(sa_off);
    if (sa_ts) SafeArrayDestroy(sa_ts);
}

static MockUiaProv *g_wnd_prov = NULL;
static FnUiaReturnRawElementProvider g_pRetProv = NULL;

static LRESULT CALLBACK uia_wnd_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (LONG)lp == -25 /* UiaRootObjectId */ && g_wnd_prov && g_pRetProv)
        return g_pRetProv(hw, wp, lp, g_wnd_prov);
    return DefWindowProcW(hw, msg, wp, lp);
}

static void test_uia(void)
{
    HMODULE huia = LoadLibraryW(L"uiautomationcore.dll");
    CHECK(huia != NULL, "LoadLibraryW(uiautomationcore.dll)");
    if (!huia) return;

    void *uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia);
    CHECK(SUCCEEDED(hr) && uia != NULL, "CoCreateInstance(CUIAutomation8) hr=0x%08lX", (unsigned long)hr);
    if (!uia) return;

    /* H15K-9 (part 1): CreateAndConditionFromArray & CreateOrConditionFromArray SEH unwind */
    for (int is_or = 0; is_or < 2; is_or++) {
        MockUiaCond c_ok = { g_muc_vtbl, 1, 0, 0 };
        MockUiaCond c_boom = { g_muc_vtbl, 1, 1, 0 };
        SAFEARRAYBOUND b = { 2, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_UNKNOWN, 1, &b);
        CHECK(sa != NULL, "SafeArrayCreate");
        if (sa) {
            LONG i0 = 0, i1 = 1;
            SafeArrayPutElement(sa, &i0, &c_ok);
            SafeArrayPutElement(sa, &i1, &c_boom);
            LONG before_refs = c_ok.refs;
            CondArrSehCtx ctx = { uia, sa, is_or };
            struct seh_ctx sctx = {0};
            int caught = seh_call(call_cond_arr_seh, &ctx, &sctx);
            CHECK(caught && sctx.code == 0xE0150901u, "H15K-9 %s SEH caught=%d", is_or ? "Or" : "And", caught);
            CHECK(c_ok.refs == before_refs, "H15K-9 %s leaked c_ok ref: before=%ld after=%ld",
                  is_or ? "Or" : "And", (long)before_refs, (long)c_ok.refs);
            HRESULT dhr = SafeArrayDestroy(sa);
            CHECK(dhr == S_OK, "H15K-9 %s SafeArray still locked! dhr=0x%08lX",
                  is_or ? "Or" : "And", (unsigned long)dhr);
        }
        /* Must-fix #1: create_cond_from_array adopts QI refs with zero post-QI AddRef/Release calls */
        MockUiaCond c_adopt = { g_muc_vtbl, 1, 0, 1 };
        SAFEARRAYBOUND b1 = { 1, 0 };
        SAFEARRAY *sa1 = SafeArrayCreate(VT_UNKNOWN, 1, &b1);
        if (sa1) {
            void **p = NULL;
            if (SUCCEEDED(SafeArrayAccessData(sa1, (void **)&p))) {
                p[0] = &c_adopt;
                SafeArrayUnaccessData(sa1);
            }
            typedef HRESULT (STDMETHODCALLTYPE *FnFromArr)(void *, SAFEARRAY *, void **);
            void *res = NULL;
            HRESULT ahr = VT(uia, is_or ? 29 : 26, FnFromArr)(uia, sa1, &res);
            CHECK(SUCCEEDED(ahr) && res != NULL && c_adopt.refs == 2,
                  "H15K-9 %s adopt failed ahr=0x%08lX refs=%ld", is_or ? "Or" : "And", (unsigned long)ahr, (long)c_adopt.refs);
            if (res) com_rel(res);
            CHECK(c_adopt.refs == 1, "H15K-9 %s adopt ref after Release=%ld", is_or ? "Or" : "And", (long)c_adopt.refs);
            if (SUCCEEDED(SafeArrayAccessData(sa1, (void **)&p))) { p[0] = NULL; SafeArrayUnaccessData(sa1); }
            SafeArrayDestroy(sa1);
        }
    }

    /* H15K-9 (part 2): ComCacheRequest concurrent put_TreeFilter / get_TreeFilter / Clone */
    typedef HRESULT (STDMETHODCALLTYPE *FnCreateCR)(void *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *FnCreateBoolC)(void *, void **);
    void *cr = NULL, *tc = NULL, *fc = NULL;
    if (SUCCEEDED(VT(uia, 20, FnCreateCR)(uia, &cr)) && cr &&
        SUCCEEDED(VT(uia, 21, FnCreateBoolC)(uia, &tc)) && tc &&
        SUCCEEDED(VT(uia, 22, FnCreateBoolC)(uia, &fc)) && fc) {
        CacheReqRaceCtx rctx = { cr, tc, fc, 0 };
        HANDLE th = CreateThread(NULL, 0, cr_race_thread, &rctx, 0, NULL);
        cr_race_thread(&rctx);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        com_rel(cr); com_rel(tc); com_rel(fc);
    }

    /* H15K-9 (part 3): compare_bstr with PAGE_NOACCESS BSTR */
    FnUiaNodeFromProvider pNfp = (FnUiaNodeFromProvider)GetProcAddress(huia, "UiaNodeFromProvider");
    FnUiaNodeRelease pNrel = (FnUiaNodeRelease)GetProcAddress(huia, "UiaNodeRelease");
    FnUiaFind pFind = (FnUiaFind)GetProcAddress(huia, "UiaFind");
    MockUiaProv prov = { g_mup_vtbl, 1, NULL, 1500000000.0, 1500000000.0, 500000000.0, 500000000.0 };
    if (pNfp && pNrel && pFind) {
        void *hnode = NULL;
        if (SUCCEEDED(pNfp(&prov, &hnode)) && hnode) {
            UiaPropCond_ pc;
            memset(&pc, 0, sizeof pc);
            pc.ConditionType = 2 /* ConditionType_Property */;
            pc.PropertyId = 30005 /* Name */;
            pc.Value.vt = VT_BSTR;
            pc.Value.bstrVal = (BSTR)g_noaccess;
            BadBstrFindCtx bctx = { pFind, hnode, &pc, E_FAIL };
            struct seh_ctx sctx = {0};
            int faulted = seh_call(run_bad_bstr_find, &bctx, &sctx);
            CHECK(!faulted && SUCCEEDED(bctx.hr), "H15K-9 compare_bstr faulted=%d code=0x%08lX hr=0x%08lX",
                  faulted, (unsigned long)sctx.code, (unsigned long)bctx.hr);
            pNrel(hnode);
        }
    }

    /* H15K-26 (UIA): VariantToRect & SafeArrayToRectNativeArray with NaN/Inf */
    {
        SAFEARRAYBOUND b = { 4, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_R8, 1, &b);
        double *d = NULL;
        if (sa && SUCCEEDED(SafeArrayAccessData(sa, (void **)&d))) {
            d[0] = NAN; d[1] = INFINITY; d[2] = -INFINITY; d[3] = 1e20;
            SafeArrayUnaccessData(sa);
            VARIANT v;
            VariantInit(&v);
            v.vt = VT_ARRAY | VT_R8;
            v.parray = sa;
            RECT rc = { 1, 2, 3, 4 };
            typedef HRESULT (STDMETHODCALLTYPE *FnV2R)(void *, VARIANT, RECT *);
            hr = VT(uia, 45, FnV2R)(uia, v, &rc);
            CHECK(SUCCEEDED(hr) && rc.left == 0 && rc.top == INT32_MAX,
                  "H15K-26 VariantToRect(NaN/Inf) hr=0x%08lX rc=(%ld,%ld,%ld,%ld)",
                  (unsigned long)hr, (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom);

            typedef HRESULT (STDMETHODCALLTYPE *FnSA2R)(void *, SAFEARRAY *, RECT **, int *);
            RECT *rarr = NULL; int rcnt = 0;
            hr = VT(uia, 46, FnSA2R)(uia, sa, &rarr, &rcnt);
            CHECK(SUCCEEDED(hr) && rcnt == 1 && rarr != NULL && rarr[0].left == 0 && rarr[0].top == INT32_MAX,
                  "H15K-26 SafeArrayToRectNativeArray(NaN/Inf) hr=0x%08lX cnt=%d", (unsigned long)hr, rcnt);
            if (rarr) CoTaskMemFree(rarr);
            SafeArrayDestroy(sa);
        }
    }

    /* H15K-10 & H15K-26 (GetClickablePoint) & H15K-9 (invoke_provider_callback bad SA) */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = uia_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15KUiaWnd";
    RegisterClassW(&wc);
    g_pRetProv = (FnUiaReturnRawElementProvider)GetProcAddress(huia, "UiaReturnRawElementProvider");
    g_pHostFromHwnd = (FnUiaHostProviderFromHwnd)GetProcAddress(huia, "UiaHostProviderFromHwnd");
    g_wnd_prov = &prov;
    HWND hw = CreateWindowExW(0, L"H15KUiaWnd", L"H15K", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW for UIA");
    if (hw) {
        prov.hwnd = hw;
        typedef HRESULT (STDMETHODCALLTYPE *FnElemFromHwnd)(void *, void *, void **);
        void *el = NULL;
        hr = VT(uia, 6 /* ElementFromHandle */, FnElemFromHwnd)(uia, hw, &el);
        CHECK(SUCCEEDED(hr) && el != NULL, "ElementFromHandle hr=0x%08lX", (unsigned long)hr);
        if (el) {
            /* H15K-26: GetClickablePoint on [1.5e9, 2.0e9] -> midpoint 1.75e9 (no signed overflow!) */
            typedef HRESULT (STDMETHODCALLTYPE *FnGetCP)(void *, POINT *, BOOL *);
            POINT pt = {0, 0}; BOOL got = FALSE;
            hr = VT(el, 84 /* GetClickablePoint */, FnGetCP)(el, &pt, &got);
            CHECK(SUCCEEDED(hr) && got && pt.x == 1750000000 && pt.y == 1750000000,
                  "H15K-26 GetClickablePoint overflowed! hr=0x%08lX got=%d pt=(%ld,%ld)",
                  (unsigned long)hr, (int)got, (long)pt.x, (long)pt.y);

            /* H15K-10: CUIAutomation8 AddAutomationEventHandler delivers IUIAutomationElement2 */
            MockUiaEvHandler evh = { g_mueh_vtbl, 1, 0, 0 };
            typedef HRESULT (STDMETHODCALLTYPE *FnAddEv)(void *, int, void *, int, void *, void *);
            typedef HRESULT (STDMETHODCALLTYPE *FnRemEv)(void *, int, void *, void *);
            hr = VT(uia, 32, FnAddEv)(uia, 20009 /* Invoke_Invoked */, el, 1 /* Element */, NULL, &evh);
            CHECK(SUCCEEDED(hr), "H15K-10 AddAutomationEventHandler hr=0x%08lX", (unsigned long)hr);
            FnUiaRaiseAutomationEvent pRaise = (FnUiaRaiseAutomationEvent)GetProcAddress(huia, "UiaRaiseAutomationEvent");
            if (pRaise) pRaise(&prov, 20009);
            CHECK(evh.called > 0 && evh.got_el2 == 1,
                  "H15K-10 CUIAutomation8 event sender missing IUIAutomationElement2! called=%d got_el2=%d",
                  evh.called, evh.got_el2);
            VT(uia, 33, FnRemEv)(uia, 20009, el, &evh);
            com_rel(el);
        }

        /* H15K-9 (part 4): invoke_provider_callback returning bad SAFEARRAY must not crash */
        FnUiaRegisterProviderCallback pRegCb = (FnUiaRegisterProviderCallback)GetProcAddress(huia, "UiaRegisterProviderCallback");
        if (pRegCb) {
            pRegCb(bad_prov_cb);
            g_wnd_prov = NULL;
            void *el2 = NULL;
            hr = VT(uia, 6, FnElemFromHwnd)(uia, hw, &el2);
            CHECK(SUCCEEDED(hr) || FAILED(hr), "H15K-9 bad provider callback survived");
            if (el2) com_rel(el2);
            pRegCb(NULL);
        }
        DestroyWindow(hw);
    }
    com_rel(uia);
}

/* =========================================================================
 * Group D: RichEdit / MLang / MSCTF (H15K-11, H15K-12, H15K-13, H15K-24, H15K-25)
 * ========================================================================= */

static const GUID kIID_IRichEditOle = { 0x00020d00,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_ITextDocument = { 0x8cc497c0,0xa1df,0x11ce,{0x80,0x98,0x00,0xaa,0x00,0x47,0xbe,0x5d} };

typedef struct {
    UINT cbSize;
    DWORD dwMask;
    DWORD dwEffects;
    LONG yHeight;
    LONG yOffset;
    COLORREF crTextColor;
    BYTE bCharSet;
    BYTE bPitchAndFamily;
    WCHAR szFaceName[32];
    WORD wWeight;
    SHORT sSpacing;
    COLORREF crBackColor;
    LCID lcid;
    DWORD dwCookie;
    SHORT sStyle;
    WORD wKerning;
    BYTE bUnderlineType;
    BYTE bAnimation;
    BYTE bRevAuthor;
    BYTE bUnderlineColor;
} CHARFORMAT2W_;

typedef struct {
    UINT cbSize;
    DWORD dwMask;
    WORD wNumbering;
    WORD wEffects;
    LONG dxStartIndent;
    LONG dxRightIndent;
    LONG dxOffset;
    WORD wAlignment;
    SHORT cTabCount;
    LONG rgxTabs[32];
    LONG dySpaceBefore;
    LONG dySpaceAfter;
    LONG dyLineSpacing;
    SHORT sStyle;
    BYTE bLineSpacingRule;
    BYTE bOutlineLevel;
    WORD wShadingWeight;
    WORD wShadingStyle;
    WORD wNumberingStart;
    WORD wNumberingStyle;
    WORD wNumberingTab;
    WORD wBorderSpace;
    WORD wBorderWidth;
    WORD wBorders;
} PARAFORMAT2_;

typedef struct {
    DWORD cbStruct;
    LONG cp;
    CLSID clsid;
    void *poleobj;
    void *pstg;
    void *polesite;
    SIZE sizel;
    DWORD dvaspect;
    DWORD dwFlags;
    DWORD dwUser;
} REOBJECT_;

#pragma pack(push, 4)
typedef struct {
    DWORD_PTR dwCookie;
    DWORD dwError;
    DWORD (CALLBACK *pfnCallback)(DWORD_PTR, LPBYTE, LONG, LONG *);
} EDITSTREAM_;
#pragma pack(pop)

typedef struct {
    const void **vtbl;
    LONG refs;
} MockOleObj;

static HRESULT STDMETHODCALLTYPE moo_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((MockOleObj *)s)->refs); *out = s; return S_OK; }
static ULONG STDMETHODCALLTYPE moo_add(void *s) { return (ULONG)InterlockedIncrement(&((MockOleObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE moo_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockOleObj *)s)->refs); }
static HRESULT STDMETHODCALLTYPE moo_ok(void *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE moo_get_ext(void *s, DWORD asp, SIZE *sz) { (void)s; (void)asp; sz->cx = 100; sz->cy = 100; return S_OK; }
static const void *g_moo_vtbl[] = {
    (void *)moo_qi, (void *)moo_add, (void *)moo_rel,
    (void *)moo_ok, (void *)moo_ok, (void *)moo_ok, (void *)moo_ok,
    (void *)moo_ok, (void *)moo_ok, (void *)moo_ok, (void *)moo_ok,
    (void *)moo_ok, (void *)moo_ok, (void *)moo_ok, (void *)moo_ok,
    (void *)moo_ok, (void *)moo_ok, (void *)moo_ok, (void *)moo_get_ext,
    (void *)moo_ok, (void *)moo_ok, (void *)moo_ok
};

static volatile int g_re_throw_on_change = 0;

static LRESULT CALLBACK re_parent_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_COMMAND && HIWORD(wp) == 0x0300 /* EN_CHANGE */ && g_re_throw_on_change) {
        g_re_throw_on_change = 0;
        RaiseException(0xE0151101u, 0, 0, NULL);
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

typedef struct {
    HWND re_hw;
    void *range;
    void *ole;
    REOBJECT_ *reo;
    int mode;
} ReSehCtx;

static void call_re_seh(void *arg)
{
    ReSehCtx *c = (ReSehCtx *)arg;
    if (c->mode == 0) {
        SendMessageW(c->re_hw, 0x00C2 /* EM_REPLACESEL */, FALSE, (LPARAM)L"X");
    } else if (c->mode == 1) {
        typedef HRESULT (STDMETHODCALLTYPE *FnDel)(void *, LONG, LONG, LONG *);
        LONG d = 0;
        VT(c->range, 47 /* Delete */, FnDel)(c->range, 1, 1, &d);
    } else {
        typedef HRESULT (STDMETHODCALLTYPE *FnInsObj)(void *, REOBJECT_ *);
        VT(c->ole, 7 /* InsertObject */, FnInsObj)(c->ole, c->reo);
    }
}

typedef struct {
    char buf[4096];
    size_t len;
} RtfOutBuf;

static DWORD CALLBACK rtf_stream_cb(DWORD_PTR cookie, LPBYTE pb, LONG cb, LONG *pcb)
{
    RtfOutBuf *o = (RtfOutBuf *)cookie;
    LONG take = cb;
    if (o->len + (size_t)take >= sizeof(o->buf)) take = (LONG)(sizeof(o->buf) - 1 - o->len);
    if (take > 0) { memcpy(o->buf + o->len, pb, (size_t)take); o->len += (size_t)take; o->buf[o->len] = 0; }
    *pcb = cb;
    return 0;
}

/* Self-releasing mock ITextPara for H15K-12 SelfPin (Must-fix #2) */
typedef struct {
    const void **vtbl;
    LONG refs;
    void **release_target;
    LONG align_val;
} SelfRelPara;
static HRESULT STDMETHODCALLTYPE srp_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((SelfRelPara *)s)->refs); *out = s; return S_OK; }
static ULONG STDMETHODCALLTYPE srp_add(void *s) { return (ULONG)InterlockedIncrement(&((SelfRelPara *)s)->refs); }
static ULONG STDMETHODCALLTYPE srp_rel(void *s) { return (ULONG)InterlockedDecrement(&((SelfRelPara *)s)->refs); }
static HRESULT STDMETHODCALLTYPE srp_unimp2(void *s, void *a) { (void)s; (void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srp_get_tab(void *s, LONG i, float *p, LONG *a, LONG *l) { (void)s; (void)i; (void)p; (void)a; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srp_get_align(void *s, LONG *v)
{
    SelfRelPara *m = (SelfRelPara *)s;
    if (m->release_target && *m->release_target) {
        void *t = *m->release_target;
        *m->release_target = NULL;
        com_rel(t);
    }
    *v = m->align_val;
    return S_OK;
}
static const void *g_srp_vtbl[55] = {
    (void *)srp_qi, (void *)srp_add, (void *)srp_rel,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_get_align,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2,
    (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_unimp2, (void *)srp_get_tab
};

static void test_richedit(void)
{
    HMODULE hre = LoadLibraryW(L"msftedit.dll");
    CHECK(hre != NULL, "LoadLibraryW(msftedit.dll)");
    if (!hre) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = re_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15KReParent";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"H15KReParent", L"P", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
    HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | WS_VISIBLE | ES_MULTILINE, 0, 0, 300, 200, parent, (HMENU)101, wc.hInstance, NULL);
    CHECK(re != NULL, "CreateWindowExW(RICHEDIT50W)");
    if (!re) { if (parent) DestroyWindow(parent); return; }

    /* H15K-12: TomPara setters & TomRange::SetPara write back to document */
    SetWindowTextW(re, L"Hello world\r\nSecond para");
    void *ole = NULL;
    SendMessageW(re, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole);
    CHECK(ole != NULL, "EM_GETOLEINTERFACE");
    if (ole) {
        void *doc = NULL;
        HRESULT hr = com_qi(ole, &kIID_ITextDocument, &doc);
        CHECK(SUCCEEDED(hr) && doc != NULL, "QI(ITextDocument) hr=0x%08lX", (unsigned long)hr);
        if (doc) {
            typedef HRESULT (STDMETHODCALLTYPE *FnRange)(void *, LONG, LONG, void **);
            typedef HRESULT (STDMETHODCALLTYPE *FnGetPara)(void *, void **);
            typedef HRESULT (STDMETHODCALLTYPE *FnSetPara)(void *, void *);
            typedef HRESULT (STDMETHODCALLTYPE *FnSetL)(void *, LONG);
            typedef HRESULT (STDMETHODCALLTYPE *FnGetL)(void *, LONG *);
            typedef HRESULT (STDMETHODCALLTYPE *FnSetF)(void *, float);
            typedef HRESULT (STDMETHODCALLTYPE *FnGetF)(void *, float *);
            typedef HRESULT (STDMETHODCALLTYPE *FnSetInd)(void *, float, float, float);
            typedef HRESULT (STDMETHODCALLTYPE *FnSetLS)(void *, LONG, float);
            typedef HRESULT (STDMETHODCALLTYPE *FnGetDup)(void *, void **);

            void *rng = NULL;
            hr = VT(doc, 24 /* Range */, FnRange)(doc, 0, 5, &rng);
            CHECK(SUCCEEDED(hr) && rng != NULL, "ITextDocument::Range");
            if (rng) {
                void *para = NULL;
                hr = VT(rng, 20 /* GetPara */, FnGetPara)(rng, &para);
                CHECK(SUCCEEDED(hr) && para != NULL, "ITextRange::GetPara");
                if (para) {
                    CHECK(SUCCEEDED(VT(para, 15 /* SetAlignment */, FnSetL)(para, 1 /* tomAlignCenter */)), "SetAlignment");
                    CHECK(SUCCEEDED(VT(para, 47 /* SetSpaceBefore */, FnSetF)(para, 12.0f)), "SetSpaceBefore");
                    CHECK(SUCCEEDED(VT(para, 45 /* SetSpaceAfter */, FnSetF)(para, 6.0f)), "SetSpaceAfter");
                    CHECK(SUCCEEDED(VT(para, 42 /* SetIndents */, FnSetInd)(para, 10.0f, 20.0f, 30.0f)), "SetIndents");
                    CHECK(SUCCEEDED(VT(para, 43 /* SetLineSpacing */, FnSetLS)(para, 4, 18.0f)), "SetLineSpacing");

                    /* Read back via EM_GETPARAFORMAT on char 0 */
                    SendMessageW(re, 0x00B1 /* EM_SETSEL */, 0, 5);
                    PARAFORMAT2_ pf2;
                    memset(&pf2, 0, sizeof pf2);
                    pf2.cbSize = sizeof pf2;
                    SendMessageW(re, WM_USER + 61 /* EM_GETPARAFORMAT */, 0, (LPARAM)&pf2);
                    CHECK(pf2.wAlignment == 3 /* PFA_CENTER */, "H15K-12 SetAlignment did not write back! align=%u", (unsigned)pf2.wAlignment);
                    CHECK(pf2.dySpaceBefore == 240, "H15K-12 SetSpaceBefore did not write back! before=%ld", (long)pf2.dySpaceBefore);
                    CHECK(pf2.dySpaceAfter == 120, "H15K-12 SetSpaceAfter did not write back! after=%ld", (long)pf2.dySpaceAfter);
                    CHECK(pf2.dxStartIndent == 400 && pf2.dxOffset == 200 && pf2.dxRightIndent == 600,
                          "H15K-12 SetIndents did not write back! st=%ld off=%ld rt=%ld",
                          (long)pf2.dxStartIndent, (long)pf2.dxOffset, (long)pf2.dxRightIndent);
                    CHECK(pf2.bLineSpacingRule == 4 && pf2.dyLineSpacing == 360,
                          "H15K-12 SetLineSpacing did not write back! rule=%u sp=%ld",
                          (unsigned)pf2.bLineSpacingRule, (long)pf2.dyLineSpacing);

                    /* Duplicate -> modify -> SetPara */
                    void *dup = NULL;
                    hr = VT(para, 7 /* GetDuplicate */, FnGetDup)(para, &dup);
                    CHECK(SUCCEEDED(hr) && dup != NULL, "GetDuplicate");
                    if (dup) {
                        VT(dup, 15 /* SetAlignment */, FnSetL)(dup, 2 /* tomAlignRight */);
                        hr = VT(rng, 21 /* SetPara */, FnSetPara)(rng, dup);
                        CHECK(SUCCEEDED(hr), "SetPara");
                        memset(&pf2, 0, sizeof pf2);
                        pf2.cbSize = sizeof pf2;
                        SendMessageW(re, WM_USER + 61 /* EM_GETPARAFORMAT */, 0, (LPARAM)&pf2);
                        CHECK(pf2.wAlignment == 2 /* PFA_RIGHT */, "H15K-12 TomRange::SetPara did not write back! align=%u", (unsigned)pf2.wAlignment);
                        com_rel(dup);
                    }
                    /* Must-fix #2: TomPara::SetDuplicate SelfPin when guest releases last external ref on para */
                    {
                        void *p_tmp = NULL;
                        if (SUCCEEDED(VT(rng, 20 /* GetPara */, FnGetPara)(rng, &p_tmp)) && p_tmp) {
                            typedef HRESULT (STDMETHODCALLTYPE *FnSetDup)(void *, void *);
                            SelfRelPara srp = { g_srp_vtbl, 1, &p_tmp, 1 /* tomAlignCenter */ };
                            hr = VT(p_tmp, 8 /* SetDuplicate */, FnSetDup)(p_tmp, &srp);
                            CHECK(SUCCEEDED(hr) && p_tmp == NULL, "H15K-12 TomPara::SetDuplicate SelfPin hr=0x%08lX", (unsigned long)hr);
                            memset(&pf2, 0, sizeof pf2);
                            pf2.cbSize = sizeof pf2;
                            SendMessageW(re, WM_USER + 61 /* EM_GETPARAFORMAT */, 0, (LPARAM)&pf2);
                            CHECK(pf2.wAlignment == 3 /* PFA_CENTER */, "H15K-12 TomPara::SetDuplicate SelfPin align=%u", (unsigned)pf2.wAlignment);
                        }
                    }
                    /* Must-fix #2: TomRange::SetPara SelfPin when guest releases last external ref on rng2 */
                    {
                        void *rng2 = NULL;
                        if (SUCCEEDED(VT(doc, 24 /* Range */, FnRange)(doc, 0, 5, &rng2)) && rng2) {
                            SelfRelPara srp2 = { g_srp_vtbl, 1, &rng2, 2 /* tomAlignRight */ };
                            hr = VT(rng2, 21 /* SetPara */, FnSetPara)(rng2, &srp2);
                            CHECK(SUCCEEDED(hr) && rng2 == NULL, "H15K-12 TomRange::SetPara SelfPin hr=0x%08lX", (unsigned long)hr);
                            memset(&pf2, 0, sizeof pf2);
                            pf2.cbSize = sizeof pf2;
                            SendMessageW(re, WM_USER + 61 /* EM_GETPARAFORMAT */, 0, (LPARAM)&pf2);
                            CHECK(pf2.wAlignment == 2 /* PFA_RIGHT */, "H15K-12 TomRange::SetPara SelfPin align=%u", (unsigned)pf2.wAlignment);
                        }
                    }
                    com_rel(para);
                }

                /* H15K-11: DeadOleGuard across EN_CHANGE SEH unwind in EM_REPLACESEL & TomRange::Delete & ole_InsertObject */
                SendMessageW(re, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 1 /* ENM_CHANGE */);
                void *reole = NULL;
                if (SUCCEEDED(com_qi(ole, &kIID_IRichEditOle, &reole)) && reole) {
                    typedef HRESULT (STDMETHODCALLTYPE *FnInsObj)(void *, REOBJECT_ *);
                    /* Test 1: EM_REPLACESEL (canUndo=FALSE) with undo holding an OLE object */
                    MockOleObj mo1 = { g_moo_vtbl, 1 };
                    SetWindowTextW(re, L"AB");
                    SendMessageW(re, 0x00B1, 1, 1);
                    REOBJECT_ ro;
                    memset(&ro, 0, sizeof ro);
                    ro.cbStruct = sizeof ro;
                    ro.cp = -1 /* REO_CP_SELECTION */;
                    ro.poleobj = &mo1;
                    CHECK(SUCCEEDED(VT(reole, 7, FnInsObj)(reole, &ro)), "InsertObject 1");
                    /* Delete via undoable replace so mo1 moves into undo stack */
                    SendMessageW(re, 0x00B1, 1, 2);
                    SendMessageW(re, 0x00C2 /* EM_REPLACESEL */, TRUE, (LPARAM)L"");
                    CHECK(mo1.refs >= 2, "H15K-11 mo1 should be held by undo stack refs=%ld", (long)mo1.refs);
                    /* Now non-undoable EM_REPLACESEL clears undo into dead, then insert_text fires EN_CHANGE -> SEH */
                    g_re_throw_on_change = 1;
                    ReSehCtx rsc = { re, rng, reole, &ro, 0 };
                    struct seh_ctx sctx = {0};
                    int caught = seh_call(call_re_seh, &rsc, &sctx);
                    CHECK(caught && sctx.code == 0xE0151101u, "H15K-11 EM_REPLACESEL SEH caught=%d", caught);
                    CHECK(mo1.refs == 1, "H15K-11 EM_REPLACESEL leaked detached OLE object! refs=%ld", (long)mo1.refs);

                    /* Test 2: TomRange::Delete with SEH in EN_CHANGE */
                    SendMessageW(re, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 1 /* ENM_CHANGE */);
                    MockOleObj mo2 = { g_moo_vtbl, 1 };
                    SetWindowTextW(re, L"AB");
                    SendMessageW(re, 0x00B1, 1, 1);
                    ro.poleobj = &mo2;
                    ro.sizel.cx = 100; ro.sizel.cy = 100;
                    CHECK(SUCCEEDED(VT(reole, 7, FnInsObj)(reole, &ro)), "InsertObject 2");
                    SendMessageW(re, WM_USER + 82 /* EM_SETUNDOLIMIT */, 0, 0);
                    void *rng2 = NULL;
                    VT(doc, 24, FnRange)(doc, 1, 2, &rng2);
                    if (rng2) {
                        g_re_throw_on_change = 1;
                        ReSehCtx rsc2 = { re, rng2, reole, &ro, 1 };
                        sctx.code = 0;
                        caught = seh_call(call_re_seh, &rsc2, &sctx);
                        CHECK(caught && sctx.code == 0xE0151101u, "H15K-11 TomRange::Delete SEH caught=%d", caught);
                        CHECK(mo2.refs == 1, "H15K-11 TomRange::Delete leaked OLE object! refs=%ld", (long)mo2.refs);
                        com_rel(rng2);
                    }
                    /* Test 3: ole_InsertObject replacing an existing OLE object while EN_CHANGE throws SEH */
                    SendMessageW(re, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 1 /* ENM_CHANGE */);
                    MockOleObj mo3a = { g_moo_vtbl, 1 };
                    MockOleObj mo3b = { g_moo_vtbl, 1 };
                    SetWindowTextW(re, L"AB");
                    SendMessageW(re, 0x00B1, 1, 1);
                    ro.poleobj = &mo3a;
                    CHECK(SUCCEEDED(VT(reole, 7, FnInsObj)(reole, &ro)), "InsertObject 3a");
                    SendMessageW(re, WM_USER + 82 /* EM_SETUNDOLIMIT */, 0, 0);
                    SendMessageW(re, 0x00B1, 1, 2); /* select mo3a */
                    ro.poleobj = &mo3b;
                    g_re_throw_on_change = 1;
                    ReSehCtx rsc3 = { re, rng, reole, &ro, 2 };
                    sctx.code = 0;
                    caught = seh_call(call_re_seh, &rsc3, &sctx);
                    CHECK(caught && sctx.code == 0xE0151101u, "H15K-11 ole_InsertObject SEH caught=%d", caught);
                    CHECK(mo3a.refs == 1, "H15K-11 ole_InsertObject leaked replaced OLE object! refs=%ld", (long)mo3a.refs);

                    SendMessageW(re, WM_USER + 82 /* EM_SETUNDOLIMIT */, 100, 0);
                    SendMessageW(re, WM_USER + 69 /* EM_SETEVENTMASK */, 0, 0);
                    com_rel(reole);
                }
                com_rel(rng);
            }
            com_rel(doc);
        }
        com_rel(ole);
    }

    /* H15K-13: PFM_LINESPACING rule 5 small (zero clamp) & huge (overflow clamp) + INT32_MIN yOffset RTF */
    SetWindowTextW(re, L"Line1\r\nLine2");
    SendMessageW(re, 0x00B1, 0, -1);
    PARAFORMAT2_ pf;
    memset(&pf, 0, sizeof pf);
    pf.cbSize = sizeof pf;
    pf.dwMask = 0x00000100 /* PFM_LINESPACING */;
    pf.bLineSpacingRule = 5;
    pf.dyLineSpacing = 1;
    SendMessageW(re, WM_USER + 71 /* EM_SETPARAFORMAT */, 0, (LPARAM)&pf);
    POINT p0 = {0, 0}, p1 = {0, 0};
    SendMessageW(re, 0x00D6 /* EM_POSFROMCHAR */, (WPARAM)&p0, 0);
    SendMessageW(re, 0x00D6 /* EM_POSFROMCHAR */, (WPARAM)&p1, 6);
    CHECK(p1.y > p0.y, "H15K-13 rule 5 spacing=1 collapsed line height to 0! p0.y=%ld p1.y=%ld", (long)p0.y, (long)p1.y);

    pf.dyLineSpacing = 200000000; /* overflows int when multiplied by h */
    SendMessageW(re, WM_USER + 71, 0, (LPARAM)&pf);
    SendMessageW(re, 0x00D6, (WPARAM)&p0, 0);
    SendMessageW(re, 0x00D6, (WPARAM)&p1, 6);
    CHECK(p1.y > p0.y, "H15K-13 rule 5 huge spacing overflowed negative! p0.y=%ld p1.y=%ld", (long)p0.y, (long)p1.y);

    /* INT32_MIN yOffset -> RTF export must produce positive \dn214748364 (not \dn-214748364) */
    CHARFORMAT2W_ cf;
    memset(&cf, 0, sizeof cf);
    cf.cbSize = sizeof cf;
    cf.dwMask = 0x10000000 /* CFM_OFFSET */;
    cf.yOffset = INT32_MIN;
    SendMessageW(re, WM_USER + 68 /* EM_SETCHARFORMAT */, 4 /* SCF_ALL */, (LPARAM)&cf);
    RtfOutBuf rtf;
    memset(&rtf, 0, sizeof rtf);
    EDITSTREAM_ es = { (DWORD_PTR)&rtf, 0, rtf_stream_cb };
    SendMessageW(re, WM_USER + 74 /* EM_STREAMOUT */, 2 /* SF_RTF */, (LPARAM)&es);
    CHECK(strstr(rtf.buf, "\\dn214748364") != NULL && strstr(rtf.buf, "\\dn-") == NULL,
          "H15K-13 INT32_MIN yOffset RTF UB: %.160s", rtf.buf);

    DestroyWindow(re);
    DestroyWindow(parent);
}

/* H15K-24: IMLangFontLink2::GetScriptFontInfo */
static const GUID kCLSID_CMultiLanguage = { 0x275C23E2,0x3747,0x11D0,{0x9F,0xEA,0x00,0xAA,0x00,0x3F,0x86,0x46} };
static const GUID kIID_IMLangFontLink2  = { 0xDCCFC162,0x2B38,0x11D2,{0xB7,0xEC,0x00,0xC0,0x4F,0x8F,0x5D,0x9A} };

typedef struct {
    int64_t scripts;
    WCHAR wszFont[32];
} SCRIPTFONTINFO_;

static void test_mlang(void)
{
    void *fl2 = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangFontLink2, &fl2);
    CHECK(SUCCEEDED(hr) && fl2 != NULL, "CoCreateInstance(IMLangFontLink2) hr=0x%08lX", (unsigned long)hr);
    if (!fl2) return;

    typedef HRESULT (STDMETHODCALLTYPE *FnGetSFI)(void *, BYTE, DWORD, UINT *, SCRIPTFONTINFO_ *);
    UINT cnt = 0;
    hr = VT(fl2, 12 /* GetScriptFontInfo */, FnGetSFI)(fl2, 3 /* sidAsciiLatin */, 1 | 2 /* FIXED | PROPORTIONAL */, &cnt, NULL);
    CHECK(SUCCEEDED(hr) && cnt == 2, "H15K-24 GetScriptFontInfo(FIXED|PROP) count expected 2 got %u (hr=0x%08lX)", cnt, (unsigned long)hr);
    SCRIPTFONTINFO_ sfi[2];
    memset(sfi, 0, sizeof sfi);
    cnt = 2;
    hr = VT(fl2, 12, FnGetSFI)(fl2, 3, 1 | 2, &cnt, sfi);
    CHECK(SUCCEEDED(hr) && cnt == 2 && sfi[0].wszFont[0] && sfi[1].wszFont[0] && wcscmp(sfi[0].wszFont, sfi[1].wszFont) != 0,
          "H15K-24 GetScriptFontInfo(FIXED|PROP) entries: cnt=%u f0=%ls f1=%ls", cnt, sfi[0].wszFont, sfi[1].wszFont);
    com_rel(fl2);
}

/* H15K-25: msctf.cpp SetInputScopeXML & SEH unwind COM ref cleanup */
static const GUID kCLSID_TF_LangBarItemMgr = { 0xb9931692,0xa2b3,0x4fab,{0xbf,0x33,0x9e,0xc6,0xf9,0xfb,0x96,0xac} };
static const GUID kIID_ITfLangBarItemMgr   = { 0xba468c55,0x9956,0x4fb1,{0xa5,0x9d,0x52,0xa7,0xdd,0x7c,0xc6,0xaa} };
static const GUID kIID_ITfLangBarItem      = { 0x73540d69,0xedeb,0x4ee9,{0x96,0xc9,0x61,0x97,0xaf,0x4a,0x28,0x8b} };

typedef struct {
    CLSID clsidService;
    GUID guidItem;
    DWORD dwStyle;
    ULONG ulSort;
    WCHAR szDescription[32];
} TF_LBI_INFO_;

typedef struct {
    const void **vtbl;
    LONG refs;
    int throw_on_addref_at;
    GUID guid;
} MockLangBarItem;

static HRESULT STDMETHODCALLTYPE mlbi_qi(void *s, const GUID *iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ITfLangBarItem)) {
        InterlockedIncrement(&((MockLangBarItem *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mlbi_add(void *s)
{
    MockLangBarItem *m = (MockLangBarItem *)s;
    if (m->throw_on_addref_at > 0 && --m->throw_on_addref_at == 0)
        RaiseException(0xE0152501u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG STDMETHODCALLTYPE mlbi_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockLangBarItem *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mlbi_info(void *s, TF_LBI_INFO_ *info)
{
    memset(info, 0, sizeof *info);
    info->guidItem = ((MockLangBarItem *)s)->guid;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mlbi_status(void *s, DWORD *st) { (void)s; *st = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mlbi_show(void *s, BOOL sh) { (void)s; (void)sh; return S_OK; }
static HRESULT STDMETHODCALLTYPE mlbi_tt(void *s, BSTR *b) { (void)s; *b = NULL; return E_NOTIMPL; }
static const void *g_mlbi_vtbl[] = {
    (void *)mlbi_qi, (void *)mlbi_add, (void *)mlbi_rel,
    (void *)mlbi_info, (void *)mlbi_status, (void *)mlbi_show, (void *)mlbi_tt
};

typedef struct {
    void *mgr;
    void *en;
    void *items[2];
    int mode;
} CtfSehCtx;

static void call_ctf_seh(void *arg)
{
    CtfSehCtx *c = (CtfSehCtx *)arg;
    if (c->mode == 0) {
        /* ITfLangBarItemMgr::GetItems is slot 8 (0..2 IUnk, 3 EnumItems, 4 GetItem, 5 AddItem, 6 RemoveItem, 7 AdviseItemSink, 8 UnadviseItemSink, 9 GetItemFloatingRect, 10 GetItemsStatus, 11 GetItemNum, 12 GetItems) */
        typedef HRESULT (STDMETHODCALLTYPE *FnGetItems)(void *, ULONG, void **, TF_LBI_INFO_ *, DWORD *, ULONG *);
        ULONG fetched = 0;
        VT(c->mgr, 12, FnGetItems)(c->mgr, 2, c->items, NULL, NULL, &fetched);
    } else if (c->mode == 1) {
        /* IEnumTfLangBarItems::Next is slot 4 (0..2 IUnk, 3 Clone, 4 Next, 5 Reset, 6 Skip) */
        typedef HRESULT (STDMETHODCALLTYPE *FnNext)(void *, ULONG, void **, ULONG *);
        ULONG fetched = 0;
        VT(c->en, 4, FnNext)(c->en, 2, c->items, &fetched);
    } else if (c->mode == 2) {
        typedef HRESULT (STDMETHODCALLTYPE *FnEnumItems)(void *, void **);
        void *en = NULL;
        VT(c->mgr, 3 /* EnumItems */, FnEnumItems)(c->mgr, &en);
        if (en) com_rel(en);
    }
}

typedef HRESULT (WINAPI *FnSetInputScopeXML)(HWND, WCHAR *);

static void test_msctf(void)
{
    HMODULE hctf = LoadLibraryW(L"msctf.dll");
    CHECK(hctf != NULL, "LoadLibraryW(msctf.dll)");
    if (!hctf) return;

    /* H15K-25 (part 1): SetInputScopeXML rejects bogus HWND with E_INVALIDARG + ERROR_INVALID_WINDOW_HANDLE */
    FnSetInputScopeXML pSetXML = (FnSetInputScopeXML)GetProcAddress(hctf, "SetInputScopeXML");
    CHECK(pSetXML != NULL, "SetInputScopeXML");
    if (pSetXML) {
        SetLastError(0);
        HRESULT hr = pSetXML((HWND)(ULONG_PTR)0xDEAD1234u, (WCHAR *)L"<xml/>");
        CHECK(hr == E_INVALIDARG && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
              "H15K-25 SetInputScopeXML(bogus hwnd) hr=0x%08lX gle=%lu",
              (unsigned long)hr, (unsigned long)GetLastError());
    }

    /* H15K-25 (part 2): LangBarItemMgr::GetItems & TfObjEnum::Next SEH unwind release partial refs */
    void *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TF_LangBarItemMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ITfLangBarItemMgr, &mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(TF_LangBarItemMgr) hr=0x%08lX", (unsigned long)hr);
    if (mgr) {
        typedef HRESULT (STDMETHODCALLTYPE *FnAddItem)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnRemItem)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *FnEnumItems)(void *, void **);

        MockLangBarItem it1 = { g_mlbi_vtbl, 1, 0, { 0x15250001, 1, 1, {1,2,3,4,5,6,7,8} } };
        MockLangBarItem it2 = { g_mlbi_vtbl, 1, 0, { 0x15250002, 1, 1, {1,2,3,4,5,6,7,9} } };
        CHECK(SUCCEEDED(VT(mgr, 5 /* AddItem */, FnAddItem)(mgr, &it1)), "AddItem 1");
        CHECK(SUCCEEDED(VT(mgr, 5 /* AddItem */, FnAddItem)(mgr, &it2)), "AddItem 2");

        /* Test GetItems: it2 throws on AddRef -> it1's newly-added ref must be released on unwind! */
        LONG ref1_before = it1.refs;
        it2.throw_on_addref_at = 1;
        CtfSehCtx cctx = { mgr, NULL, { NULL, NULL }, 0 };
        struct seh_ctx sctx = {0};
        int caught = seh_call(call_ctf_seh, &cctx, &sctx);
        CHECK(caught && sctx.code == 0xE0152501u, "H15K-25 GetItems SEH caught=%d", caught);
        CHECK(it1.refs == ref1_before, "H15K-25 GetItems leaked it1 ref on SEH unwind! before=%ld after=%ld",
              (long)ref1_before, (long)it1.refs);

        /* Test TfObjEnum::Next: it2 throws on AddRef -> it1's newly-added ref must be released on unwind! */
        void *en = NULL;
        hr = VT(mgr, 3 /* EnumItems */, FnEnumItems)(mgr, &en);
        CHECK(SUCCEEDED(hr) && en != NULL, "EnumItems hr=0x%08lX", (unsigned long)hr);
        if (en) {
            ref1_before = it1.refs;
            it2.throw_on_addref_at = 1;
            CtfSehCtx cctx2 = { mgr, en, { NULL, NULL }, 1 };
            sctx.code = 0;
            caught = seh_call(call_ctf_seh, &cctx2, &sctx);
            CHECK(caught && sctx.code == 0xE0152501u, "H15K-25 TfObjEnum::Next SEH caught=%d", caught);
            CHECK(it1.refs == ref1_before, "H15K-25 TfObjEnum::Next leaked it1 ref on SEH unwind! before=%ld after=%ld",
                  (long)ref1_before, (long)it1.refs);
            com_rel(en);
        }

        /* Must-fix #4: LangBarItemMgr::EnumItems SEH unwind must not leak ComBox copy pins */
        {
            it2.throw_on_addref_at = 1;
            CtfSehCtx cctx3 = { mgr, NULL, { NULL, NULL }, 2 };
            sctx.code = 0;
            caught = seh_call(call_ctf_seh, &cctx3, &sctx);
            CHECK(caught && sctx.code == 0xE0152501u, "H15K-25 EnumItems SEH caught=%d", caught);
        }

        VT(mgr, 6 /* RemoveItem */, FnRemItem)(mgr, &it1);
        VT(mgr, 6 /* RemoveItem */, FnRemItem)(mgr, &it2);
        CHECK(it1.refs == 1 && it2.refs == 1,
              "H15K-25 EnumItems SEH leaked ComBox pin after RemoveItem! r1=%ld r2=%ld",
              (long)it1.refs, (long)it2.refs);
        com_rel(mgr);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    test_print_xps_prntvpt();
    test_dwrite();
    test_uia();
    test_richedit();
    test_mlang();
    test_msctf();

    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails != 0) {
        printf("TEST_H15K_UI_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H15K_UI_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
