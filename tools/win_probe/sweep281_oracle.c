/*
 * sweep281_oracle.c - suite "q1440rest": rows of the bug list that waited for a question.
 *   arrays   RTA-8, RTA-10, SA-3, ARR-2, ARR-3, ARR-6: OLE arrays and PROPVARIANTs with an object whose Release looks back
 *   files    RH-1: rename and link information with a name length that is too large
 *   kernel   RK2-1: which objects NtAssociateWaitCompletionPacket takes; HEAP-BIG-1: growing a block in place
 *   devices  DEV14-3: SetupDiGetClassDevs without a class; CLR-34: WinHttpRequest.Option(9)
 *   x86      KR1-9: CONTEXT_EXTENDED_REGISTERS alone; PB-8: the exception list on a fiber
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <ole2.h>
#include <oleauto.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")

static char o_[5000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }

/* ==== arrays ==== */
typedef struct Obj { const void *const *v; LONG refs; const char *n; void (*on_release)(struct Obj *); } Obj;
static HRESULT WINAPI o_qi(Obj *o, REFIID r, void **p) { (void)r; *p = o; o->refs++; return 0; }
static ULONG WINAPI o_add(Obj *o) { SAY(" [%s AddRef]", o->n); return (ULONG)++o->refs; }
static ULONG WINAPI o_rel(Obj *o) { void (*f)(Obj *) = o->on_release; LONG n = --o->refs; SAY(" [%s Release", o->n); if (f) { o->on_release = NULL; f(o); } SAY("]"); return (ULONG)n; }
static HRESULT WINAPI o_no(void) { return E_NOTIMPL; }
static const void *const o_vt[24] = { (void *)o_qi, (void *)o_add, (void *)o_rel, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no, (void *)o_no };
static Obj oa = { o_vt, 1, "A", NULL }, ob = { o_vt, 1, "B", NULL }, oc = { o_vt, 1, "C", NULL };
static const char *nm(const void *p) { return !p ? "0" : p == &oa ? "A" : p == &ob ? "B" : p == &oc ? "C" : "other"; }
static SAFEARRAY *g_sa; static PROPVARIANT g_pv;
static void in_set_c(Obj *o) { HRESULT h; (void)o; SAY(" slot=%s", nm(((void **)g_sa)[-1])); h = SafeArraySetRecordInfo(g_sa, (IRecordInfo *)&oc); SAY(" inner=%08lX slot=%s", h, nm(((void **)g_sa)[-1])); }
static void in_set_a(Obj *o) { HRESULT h; (void)o; h = SafeArraySetRecordInfo(g_sa, (IRecordInfo *)&oa); SAY(" inner=%08lX slot=%s", h, nm(((void **)g_sa)[-1])); }
static void in_look(Obj *o) { (void)o; SAY(" cell=%s", nm(((void **)g_sa->pvData)[0])); }
static void in_put(Obj *o) { LONG i = 0; HRESULT h; (void)o; SAY(" cell=%s", nm(((void **)g_sa->pvData)[0])); h = SafeArrayPutElement(g_sa, &i, &oc); SAY(" PutElement=%08lX cell=%s", h, nm(((void **)g_sa->pvData)[0])); }
static void in_raise(Obj *o) { (void)o; RaiseException(0xE0001440, 0, 0, NULL); }
static void in_pv(Obj *o) { (void)o; SAY(" vt=%u pointer=%s", g_pv.vt, nm(g_pv.punkVal)); }
static void in_pv2(Obj *o) { HRESULT h; (void)o; SAY(" vt=%u", g_pv.vt); h = PropVariantClear(&g_pv); SAY(" inner=%08lX vt=%u", h, g_pv.vt); }
#define REFS SAY(" | references A=%ld B=%ld C=%ld", oa.refs, ob.refs, oc.refs)
static void grp_arrays(int arg)
{
    static const char *const n[] = { "SetRecordInfo.B_and_C_in_the_Release_of_A", "SetRecordInfo.NULL_and_C_in_the_Release_of_A", "SetRecordInfo.B_and_A_again_in_its_Release", "CopyData.objects.the_Release_looks", "CopyData.objects.the_Release_puts_C", "CopyData.objects.the_Release_raises",
        "CopyData.VARIANTs_over_a_locked_array", "CopyData.VARIANTs_over_vt_5A5A", "CopyData.VARIANTs_over_strings", "CopyData.BSTR_over_AllocDescriptorEx", "CopyData.BSTR_over_fFeatures_0", "CopyData.objects_over_integers", "PropVariantClear.the_Release_looks", "PropVariantClear.the_Release_clears_too", "VariantClear.locked_array", "VariantCopy.over_a_locked_array", "PutElement.over_a_locked_array", "Destroy.VARIANTs_with_a_locked_array" }; int i, j; HRESULT h;
    (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (i = 0; i < 18; i++) if (CASE("%s", n[i])) {
        LONG k = 0; o_[0] = 0;
        if (i < 3) {
            SafeArrayAllocDescriptorEx(VT_RECORD, 1, &g_sa); h = SafeArraySetRecordInfo(g_sa, (IRecordInfo *)&oa); SAY("A=%08lX |", h); oa.on_release = i == 2 ? in_set_a : in_set_c;
            CALL(SafeArraySetRecordInfo(g_sa, i == 1 ? NULL : (IRecordInfo *)&ob)); SAY(" result=%08lX exception=%08lX slot=%s", (long)g_ret, g_exc, nm(((void **)g_sa)[-1])); REFS;
        } else if (i < 6) {
            SAFEARRAY *s = SafeArrayCreateVector(VT_UNKNOWN, 0, 1); void **cell; g_sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1); cell = g_sa->pvData; SafeArrayPutElement(g_sa, &k, &oa); SafeArrayPutElement(s, &k, &ob); SAY(" |"); oa.on_release = i == 3 ? in_look : i == 4 ? in_put : in_raise;
            CALL(SafeArrayCopyData(s, g_sa)); SAY(" result=%08lX exception=%08lX cell=%s", (long)g_ret, g_exc, nm(cell[0])); REFS; SAY(" |"); CALL(SafeArrayDestroy(g_sa)); SAY(" Destroy=%08lX", (long)g_ret); REFS;
        } else if (i < 9 || i == 17) {
            SAFEARRAY *s = SafeArrayCreateVector(VT_VARIANT, 0, 4), *d = SafeArrayCreateVector(VT_VARIANT, 0, 4), *in = SafeArrayCreateVector(VT_I4, 0, 2); VARIANT *a = s->pvData, *b = d->pvData; for (j = 0; j < 4; j++) { a[j].vt = VT_I4; a[j].lVal = 100 + j; b[j].vt = VT_I4; b[j].lVal = j; }
            if (i == 7) b[1].vt = 0x5A5A; else if (i == 8) { b[1].vt = VT_BSTR; b[1].bstrVal = SysAllocString(L"old"); } else { SafeArrayLock(in); b[1].vt = VT_ARRAY | VT_I4; b[1].parray = in; }
            if (i == 17) { CALL(SafeArrayDestroy(d)); SAY("result=%08lX exception=%08lX", (long)g_ret, g_exc); CALL(((VARIANT *)b)[1].vt); SAY(g_exc ? " cells are gone" : " cells are there: vt=%lX", (long)g_ret); }
            else { CALL(SafeArrayCopyData(s, d)); SAY("result=%08lX exception=%08lX cells:", (long)g_ret, g_exc); for (j = 0; j < 4; j++) SAY(" %X:%s", b[j].vt, b[j].vt == (VT_ARRAY | VT_I4) ? b[j].parray == in ? "the_array" : "another" : b[j].vt == VT_I4 ? b[j].lVal >= 100 ? "new" : "old" : "-"); }
            if (i != 7 && i != 8) { CALL(in->cLocks); SAY(" locks=%ld exception=%08lX", (long)g_ret, g_exc); }
        } else if (i < 11) {
            SAFEARRAY *s = SafeArrayCreateVector(VT_BSTR, 0, 2), *d = NULL; BSTR *a = s->pvData, *b; IMallocSpy *none = NULL; (void)none; a[0] = SysAllocString(L"new one"); a[1] = SysAllocString(L"new two");
            if (i == 9) { SafeArrayAllocDescriptorEx(VT_BSTR, 1, &d); d->rgsabound[0].cElements = 2; d->rgsabound[0].lLbound = 0; h = SafeArrayAllocData(d); SAY("AllocData=%08lX ", h); } else { d = SafeArrayCreateVector(VT_BSTR, 0, 2); d->fFeatures = 0; } b = d->pvData;
            { static WCHAR big[200000]; BSTR old[2]; MEMORY_BASIC_INFORMATION m; for (j = 0; j < 199999; j++) big[j] = L'x'; for (j = 0; j < 2; j++) b[j] = old[j] = SysAllocStringLen(big, 600000 / 3 - 1); SAY("fFeatures=%X ", d->fFeatures);
              CALL(SafeArrayCopyData(s, d)); SAY("result=%08lX exception=%08lX", (long)g_ret, g_exc); for (j = 0; j < 2; j++) { memset(&m, 0, sizeof m); VirtualQuery(old[j], &m, sizeof m); SAY(" cell %s, copied=%d, the old string is %s", b[j] == old[j] ? "old" : b[j] == a[j] ? "same pointer" : "new", b[j] != old[j] && b[j] != a[j] && !wcscmp(b[j], a[j]), m.State == MEM_COMMIT ? "still there or its memory is kept" : "freed"); } SAY(" fFeatures=%X", d->fFeatures); }
        } else if (i == 11) {
            SAFEARRAY *s = SafeArrayCreateVector(VT_UNKNOWN, 0, 1), *d = SafeArrayCreateVector(sizeof(void *) == 8 ? VT_I8 : VT_I4, 0, 1); void **cell = d->pvData; SafeArrayPutElement(s, &k, &ob); cell[0] = &oa; SAY(" fFeatures=%X |", d->fFeatures); CALL(SafeArrayCopyData(s, d)); SAY(" result=%08lX exception=%08lX cell=%s fFeatures=%X", (long)g_ret, g_exc, nm(cell[0]), d->fFeatures); REFS;
        } else if (i < 14) {
            memset(&g_pv, 0, sizeof g_pv); g_pv.vt = VT_UNKNOWN; g_pv.punkVal = (IUnknown *)&oa; oa.refs = 2; oa.on_release = i == 12 ? in_pv : in_pv2; CALL(PropVariantClear(&g_pv)); SAY(" result=%08lX exception=%08lX vt=%u", (long)g_ret, g_exc, g_pv.vt); REFS;
        } else {
            SAFEARRAY *in = SafeArrayCreateVector(VT_I4, 0, 2), *d = SafeArrayCreateVector(VT_VARIANT, 0, 1); VARIANT v, *p = i == 16 ? (VARIANT *)d->pvData : &v, w; memset(p, 0, sizeof *p); memset(&w, 0, sizeof w); w.vt = VT_I4; w.lVal = 7; SafeArrayLock(in); p->vt = VT_ARRAY | VT_I4; p->parray = in;
            CALL(i == 14 ? VariantClear(p) : i == 15 ? VariantCopy(p, &w) : SafeArrayPutElement(d, &k, &w)); SAY("result=%08lX exception=%08lX vt=%X", (long)g_ret, g_exc, p->vt); }
        put_row(); NEXT_PROCESS();
    }
}

/* ==== files ==== */
static void grp_files(int arg)
{
    static const ULONG len[] = { 0xFFFFFFF0, 0xFFFFFFF4, 0xFFFFFFF8, 0xFFFFFFFC, 0xFFFFFFFE, 0xFFFFFFFF, 0x80000000, 0x7FFFFFFE, 0x100, 5, 0 }; static const int cl[] = { 10, 65, 11, 72 }; int c, l;
    PF(NTS, (WINAPI *set))(HANDLE, Iosb *, void *, ULONG, int) = GET(g_nt, "NtSetInformationFile"); (void)arg;
    for (c = 0; c < 4; c++) for (l = 0; l < 11; l++) if (CASE("class_%d.name_length_%08lX", cl[c], len[l])) {
        struct { ULONG flags; HANDLE root; ULONG n; WCHAR name[24]; } b; WCHAR p[MAX_PATH]; HANDLE h; Iosb io; NTS s; path_in(p, L"rh1.txt"); h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); memset(&b, 0, sizeof b); b.n = len[l]; wcscpy(b.name, L"rh2.txt"); io.Status = 0x1440; io.Information = 77;
        g_ret = 0; CALL(set(h, &io, &b, sizeof b, cl[c])); s = (NTS)g_ret; CloseHandle(h); g_ret = s; ROWST("open=%d IoStatus=%08lX", h != INVALID_HANDLE_VALUE, io.Status); path_in(p, L"rh2.txt"); DeleteFileW(p); }
}

/* ==== kernel ==== */
static void grp_kernel(int arg)
{
    static const char *const n[] = { "event", "event_signaled", "mutex_free", "mutex_owned", "semaphore", "timer", "thread", "process", "file", "file_overlapped", "section", "job", "completion_port", "token", "key", "event_without_SYNCHRONIZE", "pseudo_handle_of_the_process", "named_pipe", "directory_object", "wait_completion_packet", "console_input", "handle_0" };
    PF(NTS, (WINAPI *mk))(HANDLE *, ACCESS_MASK, OAttr *) = GET(g_nt, "NtCreateWaitCompletionPacket"); PF(NTS, (WINAPI *as))(HANDLE, HANDLE, HANDLE, void *, void *, NTS, ULONG_PTR, BOOLEAN *) = GET(g_nt, "NtAssociateWaitCompletionPacket"); int i; (void)arg;
    for (i = 0; i < 22; i++) if (CASE("NtAssociateWaitCompletionPacket.%s", n[i])) {
        HANDLE k = NULL, p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1), h = NULL; WCHAR f[MAX_PATH]; BOOLEAN al = 9; NTS a, s; DWORD w; HMODULE ad = LoadLibraryW(L"advapi32.dll"); DWORD by = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL; BOOL q; path_in(f, L"wcp.txt");
        switch (i) { case 0: h = CreateEventW(NULL, 1, 0, NULL); break; case 1: h = CreateEventW(NULL, 1, 1, NULL); break; case 2: h = CreateMutexW(NULL, 0, NULL); break; case 3: h = CreateMutexW(NULL, 1, NULL); break; case 4: h = CreateSemaphoreW(NULL, 1, 2, NULL); break; case 5: h = CreateWaitableTimerW(NULL, 1, NULL); break;
            case 6: DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &h, 0, 0, 2); break; case 7: DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &h, 0, 0, 2); break; case 8: case 9: h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE | (i == 9 ? FILE_FLAG_OVERLAPPED : 0), NULL); break;
            case 10: { PF(NTS, (WINAPI *cs))(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE) = GET(g_nt, "NtCreateSection"); LARGE_INTEGER z; z.QuadPart = 4096; cs(&h, 0x1F001F, NULL, &z, PAGE_READWRITE, SEC_COMMIT, NULL); break; } case 11: h = CreateJobObjectW(NULL, NULL); break; case 12: h = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); break;
            case 13: { PF(BOOL, (WINAPI *ot))(HANDLE, DWORD, HANDLE *) = GET(ad, "OpenProcessToken"); ot(GetCurrentProcess(), 0x000F01FF & ~0x100u, &h); break; } case 14: { PF(LONG, (WINAPI *ok))(HKEY, const WCHAR *, DWORD, DWORD, HKEY *) = GET(ad, "RegOpenKeyExW"); HKEY y = NULL; ok(HKEY_CURRENT_USER, L"Software", 0, KEY_READ | SYNCHRONIZE, &y); h = (HANDLE)y; break; }
            case 15: { HANDLE e = CreateEventW(NULL, 1, 0, NULL); DuplicateHandle(GetCurrentProcess(), e, GetCurrentProcess(), &h, EVENT_MODIFY_STATE, 0, 0); break; } case 16: h = GetCurrentProcess(); break; case 17: h = CreateNamedPipeW(L"\\\\.\\pipe\\q1440wcp", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 64, 64, 0, NULL); break;
            case 18: { PF(NTS, (WINAPI *od))(HANDLE *, ACCESS_MASK, OAttr *) = GET(g_nt, "NtOpenDirectoryObject"); static WCHAR d[] = L"\\BaseNamedObjects"; UStr u; OAttr oa_; u.Buffer = d; u.Length = sizeof d - 2; u.MaximumLength = sizeof d; memset(&oa_, 0, sizeof oa_); oa_.Length = sizeof oa_; oa_.ObjectName = &u; if (od(&h, 0x100001, &oa_) < 0) od(&h, 1, &oa_); break; } case 19: mk(&h, 0x1F0001, NULL); break; case 20: h = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); break; }
        a = mk(&k, 1, NULL); o_[0] = 0; s = as(k, p, h, (void *)1, (void *)2, 0x1440, 3, &al); SAY("packet=%08lX handle=%d associate=%08lX already_signaled=%d", a, h != NULL && h != INVALID_HANDLE_VALUE, s, al); w = i == 16 || !h ? 9 : WaitForSingleObject(h, 0); SAY(" (WaitForSingleObject=%lX)", w);
        if (s >= 0) { SetLastError(0); q = GetQueuedCompletionStatus(p, &by, &key, &ov, 50); SAY(" port: %d/%lu key=%lu", q, q ? 0 : GetLastError(), (unsigned long)key); } put_row(); NEXT_PROCESS(); }
    for (i = 0; i < 6; i++) if (CASE("HeapReAlloc_in_place.%s", i == 0 ? "1_MB" : i == 1 ? "1_MB_grown_by_100000_before" : i == 2 ? "1_MB_minus_100" : i == 3 ? "own_heap.1_MB" : i == 4 ? "100_bytes" : "600000_bytes")) {
        static const SIZE_T add[] = { 1, 16, 100, 0xF00, 0x1000, 0x2000, 0x8000, 0xF000, 0x10000, 0x20000, 0x100000 }; HANDLE h = i == 3 ? HeapCreate(0, 0, 0) : GetProcessHeap(); SIZE_T z = i == 2 ? 0x100000 - 100 : i == 4 ? 100 : i == 5 ? 600000 : 0x100000; BYTE *p = HeapAlloc(h, 0, z), *q; int j; if (i == 1) { p = HeapReAlloc(h, 0, p, z += 100000); } o_[0] = 0; SAY("offset_in_page=%s;", ((ULONG_PTR)p & 0xFFF) < 0x100 ? "small" : "other");
        for (j = 0; j < 11; j++) { q = HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, z + add[j]); SAY(" +%lX:%s", (unsigned long)add[j], q ? q == p ? "grown" : "moved" : "no"); if (q && !HeapReAlloc(h, HEAP_REALLOC_IN_PLACE_ONLY, p, z)) SAY("(back:no)"); } put_row(); NEXT_PROCESS(); }
}

/* ==== devices ==== */
static const GUID iid_disp = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static void grp_devices(int arg)
{
    static const DWORD f[] = { 0x15, 0x17, 0x1D, 0x1F, 0x11, 0x14, 0x05, 0x01, 0x04, 0x06, 0x16, 0x10 }; int i, k; (void)arg;
    for (i = 0; i < 12; i++) if (CASE("SetupDiGetClassDevsW.flags_%02lX", f[i])) { HMODULE s = LoadLibraryW(L"setupapi.dll"); PF(HANDLE, (WINAPI *g))(const GUID *, const WCHAR *, HWND, DWORD) = GET(s, "SetupDiGetClassDevsW"); PCALL(g(NULL, NULL, NULL, f[i])); g_ret = (HANDLE)(ULONG_PTR)g_ret == INVALID_HANDLE_VALUE ? -1 : 1; ROW("%08lX", g_err); }
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (k = 0; k < 2; k++) if (CASE("WinHttpRequest.Options.%s", k ? "after_Open" : "new")) {
        CLSID c; IDispatch *d = NULL; HRESULT h = CLSIDFromProgID(L"WinHttp.WinHttpRequest.5.1", &c); o_[0] = 0; if (!h) h = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &iid_disp, (void **)&d); SAY("create=%08lX", h);
        if (d) { DISPID id = 0; OLECHAR *n = (OLECHAR *)L"Option"; if (k) { OLECHAR *on = (OLECHAR *)L"Open"; DISPID oi = 0; VARIANT a[2]; DISPPARAMS dp; h = IDispatch_GetIDsOfNames(d, &GUID_NULL, &on, 1, 0, &oi); a[1].vt = VT_BSTR; a[1].bstrVal = SysAllocString(L"GET"); a[0].vt = VT_BSTR; a[0].bstrVal = SysAllocString(L"https://127.0.0.1/"); dp.rgvarg = a; dp.cArgs = 2; dp.cNamedArgs = 0; dp.rgdispidNamedArgs = NULL; h = IDispatch_Invoke(d, oi, &GUID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL); SAY(" Open=%08lX", h); }
            h = IDispatch_GetIDsOfNames(d, &GUID_NULL, &n, 1, 0, &id); for (i = 0; i < 20; i++) { VARIANT a, r; DISPPARAMS dp; a.vt = VT_I4; a.lVal = i; dp.rgvarg = &a; dp.cArgs = 1; dp.cNamedArgs = 0; dp.rgdispidNamedArgs = NULL; memset(&r, 0, sizeof r); h = IDispatch_Invoke(d, id, &GUID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &r, NULL, NULL); if (i == 0 && r.vt == VT_BSTR) SAY(" 0=text"); else if (h) SAY(" %d=%08lX", i, h); else SAY(" %d=%u:%lX", i, r.vt, (unsigned long)(r.vt == VT_BSTR ? 0 : r.vt == VT_BOOL ? (USHORT)r.boolVal : r.lVal)); } }
        put_row(); }
}

/* ==== x86 ==== */
#ifndef _WIN64
static NT_TIB *tib(void) { return (NT_TIB *)NtCurrentTeb(); }
static void chain(const char *w)
{
    EXCEPTION_REGISTRATION_RECORD *r = tib()->ExceptionList; int n = 0; SAY(" | %s:", w);
    while (r != (void *)-1 && n++ < 10) { HMODULE m = NULL; char p[MAX_PATH] = "", *b; if (IsBadReadPtr(r, 8)) { SAY(" bad"); return; } GetModuleHandleExW(6, (const WCHAR *)r->Handler, &m); if (m) GetModuleFileNameA(m, p, MAX_PATH); b = strrchr(p, '\\'); SAY(" %s%s", !m ? "?" : m == GetModuleHandleW(NULL) ? "the_program" : b ? b + 1 : p, (BYTE *)r >= (BYTE *)tib()->StackLimit && (BYTE *)r < (BYTE *)tib()->StackBase ? (BYTE *)tib()->StackBase - (BYTE *)r < 0x100 ? "(at the stack's base)" : "" : "(not on the stack)"); r = r->Next; }
    SAY(" end");
}
static void *f_main; static void WINAPI f_cb(void *p) { (void)p; chain("FLS callback"); }
static void WINAPI f_run(void *p) { (void)p; chain("fiber"); SwitchToFiber(f_main); }
static DWORD WINAPI f_thread(void *p) { (void)p; chain("thread"); f_main = ConvertThreadToFiber(NULL); chain("converted"); { void *f = CreateFiber(0, f_run, NULL); SwitchToFiber(f); chain("back"); DeleteFiber(f); } return 0; }
static void WINAPI f_exit(void *p) { (void)p; ExitThread(0); }
static DWORD WINAPI f_thread2(void *p) { FlsSetValue((DWORD)(ULONG_PTR)p, (void *)1); f_main = ConvertThreadToFiber(NULL); SwitchToFiber(CreateFiber(0, f_exit, NULL)); return 0; }
static __declspec(noinline) WORD cw(void) { CONTEXT c; memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_FLOATING_POINT; GetThreadContext(GetCurrentThread(), &c); return (WORD)c.FloatSave.ControlWord; }
static void grp_x86(int arg)
{
    int i; (void)arg;
    if (CASE("exception_list")) { DWORD fl; o_[0] = 0; WaitForSingleObject(CreateThread(NULL, 0, f_thread, NULL, 0, NULL), 3000); SAY(" || a thread that ends on a fiber"); fl = FlsAlloc(f_cb); WaitForSingleObject(CreateThread(NULL, 0, f_thread2, (void *)(ULONG_PTR)fl, 0, NULL), 3000); put_row(); }
    for (i = 0; i < 4; i++) if (CASE("%s", i == 0 ? "SetThreadContext.CONTEXT_EXTENDED_REGISTERS_alone" : i == 1 ? "NtContinue.CONTEXT_EXTENDED_REGISTERS_alone" : i == 2 ? "SetThreadContext.CONTEXT_FLOATING_POINT_alone" : "SetThreadContext.both_with_different_values")) {
        static CONTEXT c; DWORD fl = i == 2 ? CONTEXT_FLOATING_POINT : i == 3 ? CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS : CONTEXT_EXTENDED_REGISTERS; WORD b = cw(), a; BOOL ok = 9; o_[0] = 0; c.ContextFlags = CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS; GetThreadContext(GetCurrentThread(), &c); SAY("in the extended registers: %04X", *(WORD *)c.ExtendedRegisters); *(WORD *)c.ExtendedRegisters = 0x0F7F; c.FloatSave.ControlWord = (c.FloatSave.ControlWord & 0xFFFF0000) | 0x0B7F; c.ContextFlags = fl;
        if (i == 1) { PF(NTS, (WINAPI *nc))(CONTEXT *, BOOLEAN) = GET(g_nt, "NtContinue"); nc(&c, FALSE); } else ok = SetThreadContext(GetCurrentThread(), &c); a = cw(); SAY(" result=%d control word before=%04X, afterwards=%04X (0F7F: extended, 0B7F: FloatSave)", ok, b, a); put_row(); NEXT_PROCESS(); }
}
#else
static void grp_x86(int arg) { (void)arg; if (CASE("all")) SKIPROW("x86_only"); }
#endif
static const Group groups[] = { { "arrays", grp_arrays, 0, 0, 15000 }, { "files", grp_files, 0, 0, 8000 }, { "kernel", grp_kernel, 0, 0, 20000 }, { "devices", grp_devices, 0, 0, 15000 }, { "x86", grp_x86, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440rest"); }
