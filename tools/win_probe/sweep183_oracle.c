/*
 * sweep183_oracle.c - suite "q1440set": questions 178, 189, 190, 191, 192, 193, 194.
 *   open     NtCreateFile with names that end in a backslash, and what the status block holds after a refusal
 *   front    CoAllowSetForegroundWindow for objects of several classes; ApplicationActivationManager as a local server
 *   array    what a cell's Release sees of its SAFEARRAY; a full lock count; arrays that are static or part of something else
 *   result   IDispatch::Invoke and variant functions whose result is one of the arguments
 *   names    thread descriptions: stopped process, ended thread, limited rights, size of the returned block
 *   boost    SetThreadPriorityBoost on a thread of another process
 *   segments SetThreadContext with segment values on a thread that has not started, that waits, or that is at a debug event
 *   dates    (sweep188) NextRunTime and GetRunTimes of disabled tasks, far years, two series at the same moment
 * Task helpers from sweep168_oracle.c. Frame and output: see q1440.h.
 */
#define Q_NO_GROUPS
#include "sweep168_oracle.c"
#include <initguid.h>
#include <objidl.h>

static WCHAR y_self[MAX_PATH];
static BOOL y_child(DWORD fl, PROCESS_INFORMATION *pi) { STARTUPINFOW si; WCHAR c[MAX_PATH + 20]; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, MAX_PATH + 20, L"\"%ls\" sleep", y_self); return CreateProcessW(y_self, c, NULL, NULL, FALSE, CREATE_NO_WINDOW | fl, NULL, NULL, &si, pi); }
static void y_end(PROCESS_INFORMATION *pi) { TerminateProcess(pi->hProcess, 0); WaitForSingleObject(pi->hProcess, 2000); CloseHandle(pi->hThread); CloseHandle(pi->hProcess); }
#define NTF(ret, name, ...) ((ret(NTAPI *)(__VA_ARGS__))(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name))

/* ==== 178 ==== */
static void grp_open(int arg)
{
    static const WCHAR *const nm[] = { L"nodir\\x\\", L"nodir\\x", L"nothing\\", L"file\\", L"dir\\", L"dirlink\\", L"filelink\\", L"loop\\", L"loop", L"dangling\\", L"dangling", L"file\\x\\", L"dir\\new\\", L"dir\\\\", L"bad*name" }; static const char *const dn[] = { "SUPERSEDE", "OPEN", "CREATE", "OPEN_IF", "OVERWRITE", "OVERWRITE_IF" }, *const on[] = { "no_option", "DIRECTORY_FILE", "NON_DIRECTORY_FILE" }; static const ULONG op[] = { 0x20, 0x21, 0x60 }; int n, d, o; WCHAR b[MAX_PATH], t[MAX_PATH]; (void)arg;
    for (n = 0; n < 15; n++) for (o = 0; o < 3; o++) for (d = 0; d < 6; d++) {
        UStr u; OAttr oa; Iosb io; HANDLE h = NULL; WCHAR f[MAX_PATH + 40]; char after[60]; if (!CASE("%ls.%s.%s", nm[n], on[o], dn[d])) continue;
        path_in(b, L"o"); CreateDirectoryW(b, NULL); path_in(t, L"o\\dir"); CreateDirectoryW(t, NULL); path_in(t, L"o\\file"); CloseHandle(CreateFileW(t, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL)); path_in(t, L"o\\dirlink"); CreateSymbolicLinkW(t, L"dir", 1); path_in(t, L"o\\filelink"); CreateSymbolicLinkW(t, L"file", 0); path_in(t, L"o\\loop"); CreateSymbolicLinkW(t, L"loop", 1); path_in(t, L"o\\dangling"); CreateSymbolicLinkW(t, L"nowhere", 1);
        _snwprintf(f, MAX_PATH + 40, L"\\??\\%ls\\%ls", b, nm[n]); u.Buffer = f; u.Length = (USHORT)(wcslen(f) * 2); u.MaximumLength = (USHORT)(u.Length + 2); memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = &u; oa.Attributes = 0x40; io.Status = 0x5A5A5A5A; io.Information = 0x5A5A;
        CALL(NTF(LONG, "NtCreateFile", HANDLE *, DWORD, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG)(&h, GENERIC_READ | (d == 1 ? 0 : FILE_WRITE_DATA) | SYNCHRONIZE | DELETE, &oa, &io, NULL, 0x80, 7, d, op[o], NULL, 0)); { DWORD st = (DWORD)io.Status; ULONGLONG in = io.Information; path_in(t, L"o\\nowhere"); sprintf(after, "target made=%d", GetFileAttributesW(t) != INVALID_FILE_ATTRIBUTES); if (h) CloseHandle(h); RemoveDirectoryW(t); DeleteFileW(t);
            ROWST("status block %s%08lX/%s%llX; %s", st == 0x5A5A5A5A ? "untouched " : "", st == 0x5A5A5A5A ? 0 : st, in == 0x5A5A ? "untouched " : "", in == 0x5A5A ? 0 : in, after); }
        path_in(t, L"o\\loop"); RemoveDirectoryW(t); DeleteFileW(t); path_in(t, L"o\\dangling"); RemoveDirectoryW(t); DeleteFileW(t); path_in(t, L"o\\dirlink"); RemoveDirectoryW(t); DeleteFileW(t); path_in(t, L"o\\filelink"); DeleteFileW(t); path_in(t, L"o\\dir\\new"); RemoveDirectoryW(t); DeleteFileW(t); path_in(t, L"o\\dir"); RemoveDirectoryW(t); path_in(t, L"o\\file"); DeleteFileW(t); path_in(t, L"o\\nothing"); RemoveDirectoryW(t); DeleteFileW(t); RemoveDirectoryW(b);
    }
}

/* ==== 189 ==== */
static const IID y_client = { 0x13D, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static void grp_front(int arg)
{
    static const struct { const char *n; GUID c; } k[] = { { "InternetExplorer", { 0x0002DF01, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } }, { "ShellBrowserWindow", { 0xC08AFD90, 0xF2A1, 0x11D1, { 0x84, 0x55, 0, 0xA0, 0xC9, 0x1F, 0x38, 0x80 } } }, { "ShellWindows", { 0x9BA05972, 0xF6A8, 0x11CF, { 0xA4, 0x42, 0, 0xA0, 0xC9, 0x0A, 0x8F, 0x39 } } }, { "BackgroundCopyManager", { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } } }, { "WiaDevMgr2", { 0xB6C292BC, 0x7C88, 0x41EE, { 0x8B, 0x54, 0x8E, 0xC9, 0x26, 0x17, 0xE5, 0x99 } } },
        { "ApplicationActivationManager", { 0x45BA127D, 0x10A8, 0x46EA, { 0x8A, 0xB7, 0x56, 0xEA, 0x90, 0x78, 0x94, 0x3C } } }, { "TaskScheduler", { 0x0F87369F, 0xA4E5, 0x4CFC, { 0xBD, 0x3E, 0x73, 0xE6, 0x15, 0x45, 0x72, 0xDD } } }, { "ShellLink", { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } } }, { "FileOperation", { 0x3AD05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xB8, 0x5B, 0xDB, 0x8E, 0x09 } } }, { "WebBrowser", { 0x8856F961, 0x340A, 0x11D0, { 0xA9, 0x6B, 0, 0xC0, 0x4F, 0xD7, 0x05, 0xA2 } } }, { "VirtualDesktopManager", { 0xAA509086, 0x5CA9, 0x4C25, { 0x8F, 0x95, 0x58, 0x9D, 0x3C, 0x07, 0xB4, 0x8A } } } };
    static const struct { const char *n; DWORD c; } cx[] = { { "INPROC_SERVER", 1 }, { "LOCAL_SERVER", 4 }, { "ALL", 0x17 }, { "LOCAL_SERVER.ENABLE_CLOAKING", 0x100004 } }; int i, j, a; (void)arg;
    for (a = 0; a < 2; a++) for (i = 0; i < 11; i++) for (j = 0; j < 4; j++) {
        IUnknown *u = NULL, *cs = NULL, *ser = NULL; HRESULT h; if (a && j != 1) continue; if (!CASE("%s.%s.%s", k[i].n, cx[j].n, a ? "MTA" : "STA")) continue; CoInitializeEx(NULL, a ? COINIT_MULTITHREADED : COINIT_APARTMENTTHREADED); h = CoCreateInstance(&k[i].c, NULL, cx[j].c, &IID_IUnknown, (void **)&u); if (!u) { CALL(h); ROWST("(CoCreateInstance)"); NEXT_PROCESS(); continue; }
        u->lpVtbl->QueryInterface(u, &y_client, (void **)&cs); { DWORD ps = 0; CALL(CoAllowSetForegroundWindow(u, NULL)); { LONGLONG r = g_ret; HRESULT h2 = CoAllowSetForegroundWindow(u, &ps); g_ret = r; ROWST("CoCreateInstance=%08lX IClientSecurity=%d; with a reserved pointer=%08lX", h, cs != NULL, h2); } } if (cs) cs->lpVtbl->Release(cs); (void)ser;
        if (i < 2) { DISPID id; IDispatch *d = NULL; OLECHAR *q = (OLECHAR *)L"Quit"; DISPPARAMS dp = { NULL, NULL, 0, 0 }; if (!u->lpVtbl->QueryInterface(u, &IID_IDispatch, (void **)&d) && d) { if (!d->lpVtbl->GetIDsOfNames(d, &IID_NULL, &q, 1, 0, &id)) d->lpVtbl->Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL); d->lpVtbl->Release(d); } } NEXT_PROCESS();
    }
    for (i = 0; i < 11; i++) for (j = 0; j < 2; j++) {
        WCHAR m[160], g[40]; BIND_OPTS3 bo; IUnknown *u = NULL, *cs = NULL; HRESULT h; if (!CASE("moniker_%s.%s", j ? "Elevation_Administrator" : "new", k[i].n)) continue; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); StringFromGUID2(&k[i].c, g, 40); _snwprintf(m, 160, L"%lsnew:%ls", j ? L"Elevation:Administrator!" : L"", g); memset(&bo, 0, sizeof bo); bo.cbStruct = sizeof bo; bo.dwClassContext = 0x17; h = CoGetObject(m, (BIND_OPTS *)&bo, &IID_IUnknown, (void **)&u); if (!u) { CALL(h); ROWST("(CoGetObject)"); NEXT_PROCESS(); continue; }
        u->lpVtbl->QueryInterface(u, &y_client, (void **)&cs); CALL(CoAllowSetForegroundWindow(u, NULL)); ROWST("CoGetObject=%08lX IClientSecurity=%d", h, cs != NULL); if (i < 2) { IDispatch *d = NULL; DISPID id; OLECHAR *q = (OLECHAR *)L"Quit"; DISPPARAMS dp = { NULL, NULL, 0, 0 }; if (!u->lpVtbl->QueryInterface(u, &IID_IDispatch, (void **)&d) && d) { if (!d->lpVtbl->GetIDsOfNames(d, &IID_NULL, &q, 1, 0, &id)) d->lpVtbl->Invoke(d, id, &IID_NULL, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL); d->lpVtbl->Release(d); } } NEXT_PROCESS();
    }
}

/* ==== 190 ==== */
typedef struct { void **v; LONG refs; int no; } Cell;
static SAFEARRAY *y_sa; static int y_act, y_calls; static char y_note[400]; static void *y_pv; static Cell y_c[4];
static HRESULT WINAPI y_qi(Cell *c, const GUID *g, void **p) { if (IsEqualGUID(g, &IID_IUnknown)) { c->refs++; *p = c; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI y_add(Cell *c) { return (ULONG)++c->refs; }
static ULONG WINAPI y_rel(Cell *c)
{
    ULONG r = (ULONG)--c->refs;
    if (y_sa && c->no == 0 && !y_calls++) {
        SAFEARRAY *s = y_sa; void *p = (void *)1, *cell = (void *)1; HRESULT h; LONG ix = 1; char *o = y_note; SAFEARRAYBOUND b = { 2, 0 };
        switch (y_act) {
        case 0: { VARIANT *q = s->pvData; sprintf(o, "pvData=%s cLocks=%lu bounds=%lu", !s->pvData ? "NULL" : s->pvData == y_pv ? "same" : "other", s->cLocks, s->rgsabound[0].cElements); if (s->pvData == y_pv && y_pv) { void *me = s->cbElements == sizeof(VARIANT) ? (q[0].vt == VT_UNKNOWN ? (void *)q[0].punkVal : NULL) : ((void **)q)[0], *next = s->cbElements == sizeof(VARIANT) ? (q[1].vt == VT_UNKNOWN ? (void *)q[1].punkVal : NULL) : ((void **)q)[1]; sprintf(o + strlen(o), " own cell=%s next cell=%s", me == c ? "still me" : !me ? "empty" : "other", next == &y_c[1] ? "object 1" : !next ? "empty" : "other"); } break; }
        case 1: h = SafeArrayAccessData(s, &p); sprintf(o, "AccessData=%08lX pointer=%s cLocks=%lu", h, p == y_pv ? "same" : !p ? "NULL" : p == (void *)1 ? "untouched" : "other", s->cLocks); if (!h) SafeArrayUnaccessData(s); break;
        case 2: if (s->cbElements == sizeof(VARIANT)) { VARIANT v; VariantInit(&v); h = SafeArrayGetElement(s, &ix, &v); sprintf(o, "GetElement(1)=%08lX got=%s", h, v.vt == VT_UNKNOWN && (void *)v.punkVal == &y_c[1] ? "object 1" : v.vt ? "other" : "empty"); } else { h = SafeArrayGetElement(s, &ix, &cell); sprintf(o, "GetElement(1)=%08lX got=%s", h, cell == &y_c[1] ? "object 1" : !cell ? "NULL" : cell == (void *)1 ? "untouched" : "other"); } break;
        case 3: h = SafeArrayLock(s); sprintf(o, "Lock=%08lX cLocks=%lu", h, s->cLocks); if (!h) sprintf(o + strlen(o), " Unlock=%08lX", SafeArrayUnlock(s)); break;
        case 4: h = SafeArrayDestroy(s); sprintf(o, "Destroy=%08lX", h); break; case 5: h = SafeArrayDestroyData(s); sprintf(o, "DestroyData=%08lX pvData=%s", h, !s->pvData ? "NULL" : s->pvData == y_pv ? "same" : "other"); break; case 6: h = SafeArrayRedim(s, &b); sprintf(o, "Redim=%08lX pvData=%s", h, !s->pvData ? "NULL" : s->pvData == y_pv ? "same" : "other"); break;
        case 7: strcpy(o, "raised"); RaiseException(0xE0001234, 0, 0, NULL); break; case 8: ix = 0; { VARIANT v; VariantInit(&v); h = SafeArrayPutElement(s, &ix, s->cbElements == sizeof(VARIANT) ? (void *)&v : NULL); } sprintf(o, "PutElement(0,empty)=%08lX", h); break;
        }
    }
    return r;
}
static void *y_vt[] = { y_qi, y_add, y_rel };
static SAFEARRAY *y_make(int variant)
{
    SAFEARRAYBOUND b = { 4, 0 }; SAFEARRAY *s = SafeArrayCreate(variant ? VT_VARIANT : VT_UNKNOWN, 1, &b); int i; for (i = 0; i < 4; i++) { y_c[i].v = y_vt; y_c[i].refs = 1; y_c[i].no = i; if (variant) { VARIANT *v = s->pvData; v[i].vt = VT_UNKNOWN; v[i].punkVal = (IUnknown *)&y_c[i]; } else ((void **)s->pvData)[i] = &y_c[i]; } y_pv = s->pvData; return s;
}
static void grp_array(int arg)
{
    static const char *const on[] = { "SafeArrayDestroyData", "SafeArrayDestroy", "SafeArrayRedim_to_0", "VariantClear", "SafeArrayPutElement" }, *const an[] = { "looks", "AccessData", "GetElement", "Lock", "Destroy", "DestroyData", "Redim", "raises", "PutElement" }; int o, a, v; (void)arg;
    for (v = 0; v < 2; v++) for (o = 0; o < 5; o++) for (a = 0; a < 9; a++) {
        SAFEARRAY *s; SAFEARRAYBOUND b = { 0, 0 }; LONG ix = 0; VARIANT e, w; HRESULT h2 = 0x7FFFFFFF; char r2[120]; if (!CASE("%s.%s.Release_%s", v ? "VT_VARIANT" : "VT_UNKNOWN", on[o], an[a])) continue; s = y_make(v); VariantInit(&e); VariantInit(&w); strcpy(y_note, "not called"); y_act = a; y_calls = 0; y_sa = s; w.vt = (VARTYPE)(VT_ARRAY | (v ? VT_VARIANT : VT_UNKNOWN)); w.parray = s;
        switch (o) { case 0: CALL(SafeArrayDestroyData(s)); break; case 1: CALL(SafeArrayDestroy(s)); break; case 2: CALL(SafeArrayRedim(s, &b)); break; case 3: CALL(VariantClear(&w)); break; default: CALL(SafeArrayPutElement(s, &ix, v ? (void *)&e : NULL)); } y_sa = NULL;
        sprintf(r2, "refs=%ld,%ld,%ld,%ld", y_c[0].refs, y_c[1].refs, y_c[2].refs, y_c[3].refs); if (a == 7 && o < 4) { LONGLONG r = g_ret; DWORD x = g_exc; QUIET(h2 = SafeArrayDestroy(s)); if (g_exc) h2 = (HRESULT)g_exc; g_ret = r; g_exc = x; sprintf(r2 + strlen(r2), " second Destroy=%08lX refs=%ld,%ld,%ld,%ld", h2, y_c[0].refs, y_c[1].refs, y_c[2].refs, y_c[3].refs); }
        g_exc = 0; ROWST("in Release: %s; %s", y_note, r2); NEXT_PROCESS();
    }
    {   /* a full lock count, and arrays with other owners */
        static const char *const pn[] = { "SafeArrayLock", "SafeArrayUnlock", "SafeArrayAccessData", "SafeArrayRedim", "SafeArrayDestroyData", "SafeArrayDestroy", "SafeArrayCopy", "SafeArrayPutElement", "SafeArrayGetElement", "SafeArrayPtrOfIndex" }; static const VARTYPE ty[] = { VT_I4, VT_BSTR, VT_VARIANT }; static const char *const tn[] = { "VT_I4", "VT_BSTR", "VT_VARIANT" }; static const struct { const char *n; USHORT f; ULONG l; } st[] = { { "cLocks_FFFF", 0, 0xFFFF }, { "cLocks_FFFE", 0, 0xFFFE }, { "cLocks_10000", 0, 0x10000 }, { "cLocks_FFFFFFFF", 0, 0xFFFFFFFF }, { "cLocks_0", 0, 0 }, { "FADF_AUTO", 1, 0 }, { "FADF_STATIC", 2, 0 }, { "FADF_EMBEDDED", 4, 0 }, { "FADF_FIXEDSIZE", 0x10, 0 }, { "FADF_STATIC_FIXEDSIZE", 0x12, 0 } }; int t, p, i;
        for (i = 0; i < 10; i++) for (t = 0; t < 3; t++) for (p = 0; p < 10; p++) {
            SAFEARRAY *s, *c = NULL; SAFEARRAYBOUND b = { 4, 0 }, nb = { 6, 0 }; LONG ix = 1, val = 5; BSTR bs = NULL; VARIANT v; void *q = NULL; void *old; if (!CASE("%s.%s.%s", st[i].n, tn[t], pn[p])) continue; s = SafeArrayCreate(ty[t], 1, &b); if (t == 1) { bs = SysAllocString(L"x"); SafeArrayPutElement(s, &ix, bs); } VariantInit(&v); s->fFeatures |= st[i].f; s->cLocks = st[i].l; old = s->pvData;
            switch (p) { case 0: CALL(SafeArrayLock(s)); break; case 1: CALL(SafeArrayUnlock(s)); break; case 2: CALL(SafeArrayAccessData(s, &q)); break; case 3: CALL(SafeArrayRedim(s, &nb)); break; case 4: CALL(SafeArrayDestroyData(s)); break; case 5: CALL(SafeArrayDestroy(s)); break; case 6: CALL(SafeArrayCopy(s, &c)); break; case 7: CALL(SafeArrayPutElement(s, &ix, t == 0 ? (void *)&val : t == 1 ? (void *)bs : (void *)&v)); break; case 8: { static ULONGLONG out[4]; memset(out, 0, sizeof out); CALL(SafeArrayGetElement(s, &ix, out)); break; } default: CALL(SafeArrayPtrOfIndex(s, &ix, &q)); }
            if (p == 5 && !g_exc && !g_ret) ROWST("-"); else ROWST("cLocks=%lX features=%lX elements=%lu pvData=%s", s->cLocks, (ULONG)s->fFeatures & 0x1F, s->rgsabound[0].cElements, !s->pvData ? "NULL" : s->pvData == old ? "same" : "other"); (void)c; NEXT_PROCESS();
        }
    }
}
static void grp_result(int arg)
{
    static const struct { const WCHAR *prog, *m; WORD fl; int kind; const char *n; } k[] = { { L"Scripting.Dictionary", L"Exists", DISPATCH_METHOD, 0, "Dictionary.Exists" }, { L"Scripting.Dictionary", L"Item", DISPATCH_PROPERTYGET, 0, "Dictionary.Item" }, { L"Scripting.Dictionary", L"HashVal", DISPATCH_PROPERTYGET, 0, "Dictionary.HashVal" }, { L"Scripting.FileSystemObject", L"GetBaseName", DISPATCH_METHOD, 0, "FileSystemObject.GetBaseName" }, { L"Scripting.FileSystemObject", L"FileExists", DISPATCH_METHOD, 0, "FileSystemObject.FileExists" }, { L"WScript.Shell", L"ExpandEnvironmentStrings", DISPATCH_METHOD, 0, "Shell.ExpandEnvironmentStrings" }, { L"Shell.Application", L"NameSpace", DISPATCH_METHOD, 0, "Shell.Application.NameSpace" }, { L"MSXML2.DOMDocument.6.0", L"createElement", DISPATCH_METHOD, 0, "DOMDocument.createElement" }, { L"Scripting.FileSystemObject", L"BuildPath", DISPATCH_METHOD, 1, "FileSystemObject.BuildPath" } }; int i, s; (void)arg; CoInitialize(NULL);
    for (i = 0; i < 9; i++) for (s = 0; s < 3; s++) {
        CLSID c; IDispatch *d = NULL; DISPID id = 0; OLECHAR *m = (OLECHAR *)k[i].m; VARIANT a[2], r, *res = s == 0 ? &r : s == 1 ? &a[0] : &a[1]; DISPPARAMS p = { a, NULL, k[i].kind ? 2 : 1, 0 }; HRESULT h; WCHAR t[60] = L""; if (s == 2 && !k[i].kind) continue; if (!CASE("Invoke.%s.result_%s", k[i].n, s == 0 ? "apart" : s == 1 ? "is_argument_0" : "is_argument_1")) continue;
        h = CLSIDFromProgID(k[i].prog, &c); if (!h) h = CoCreateInstance(&c, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&d); if (!h) h = d->lpVtbl->GetIDsOfNames(d, &IID_NULL, &m, 1, 0, &id); if (h) { char x[40]; sprintf(x, "no_object_%08lX", h); SKIPROW(x); continue; } VariantInit(&r); VariantInit(&a[0]); VariantInit(&a[1]); a[0].vt = VT_BSTR; a[0].bstrVal = SysAllocString(L"C:\\abc.txt"); a[1].vt = VT_BSTR; a[1].bstrVal = SysAllocString(L"C:\\x");
        CALL(d->lpVtbl->Invoke(d, id, &IID_NULL, 0, k[i].fl, &p, res, NULL, NULL)); if (res->vt == VT_BSTR) _snwprintf(t, 60, L"%ls", res->bstrVal); if (res->vt == VT_BOOL) _snwprintf(t, 60, L"%d", res->boolVal); ROWST("result type=%d %ls; argument 0 type=%d", res->vt, t, a[0].vt); d->lpVtbl->Release(d);
    }
    for (i = 0; i < 6; i++) for (s = 0; s < 2; s++) {
        static const char *const fn[] = { "VarAdd", "VarCat", "VarAnd", "VariantChangeType.BSTR_to_I4", "VariantCopy", "VariantCopyInd" }; VARIANT a, b, r, *res; WCHAR t[60] = L""; if (!CASE("%s.result_%s", fn[i], s ? "is_the_argument" : "apart")) continue; VariantInit(&a); VariantInit(&b); VariantInit(&r); res = s ? &a : &r; a.vt = b.vt = VT_BSTR; a.bstrVal = SysAllocString(L"12"); b.bstrVal = SysAllocString(L"3");
        switch (i) { case 0: CALL(VarAdd(&a, &b, res)); break; case 1: CALL(VarCat(&a, &b, res)); break; case 2: CALL(VarAnd(&a, &b, res)); break; case 3: CALL(VariantChangeType(res, &a, 0, VT_I4)); break; case 4: CALL(VariantCopy(res, &a)); break; default: CALL(VariantCopyInd(res, &a)); } if (res->vt == VT_BSTR) _snwprintf(t, 60, L"%ls", res->bstrVal); if (res->vt == VT_I4) _snwprintf(t, 60, L"%ld", res->lVal); if (res->vt == VT_R8) _snwprintf(t, 60, L"%d", (int)res->dblVal); ROWST("result type=%d %ls", res->vt, t);
    }
}

/* ==== 191, 194 ==== */
static DWORD WINAPI y_wait(void *p) { WaitForSingleObject((HANDLE)p, 5000); return 0; }
static void grp_names2(int arg)
{
    PF(HRESULT, (WINAPI *sd))(HANDLE, PCWSTR) = GET(GetModuleHandleW(L"kernelbase.dll"), "SetThreadDescription"); PF(HRESULT, (WINAPI *gd))(HANDLE, PWSTR *) = GET(GetModuleHandleW(L"kernelbase.dll"), "GetThreadDescription"); static const char *const wn[] = { "child_running", "child_suspended_at_creation", "child_stopped_by_NtSuspendProcess", "child_ended", "own_thread_ended", "own_thread_ended.closed_and_opened_by_id" }; static const struct { const char *n; DWORD r; } rt[] = { { "QUERY_LIMITED", 0x800 }, { "SET_LIMITED", 0x400 }, { "QUERY", 0x40 }, { "SET", 0x20 }, { "SYNCHRONIZE", 0x100000 }, { "ALL", 0x1FFFFF } }; static const int ln[] = { 0, 1, 2, 7, 8, 15, 100, 1000, 32766, 32767, 32768, 40000 }; int i, j; (void)arg;
    for (i = 0; i < 6; i++) for (j = 0; j < 2; j++) {
        PROCESS_INFORMATION pi; HANDLE t = NULL, e = NULL; PWSTR s = NULL; HRESULT h1; DWORD t0; if (!CASE("%s.%s", wn[i], j ? "Set" : "Get")) continue; memset(&pi, 0, sizeof pi); if (i < 4) { if (!y_child(i == 1 ? CREATE_SUSPENDED : 0, &pi)) { SKIPROW("no child"); continue; } t = pi.hThread; if (i != 1) Sleep(80); } else { DWORD id; e = CreateEventW(NULL, 1, 0, NULL); t = CreateThread(NULL, 0, y_wait, e, 0, &id); if (i == 5) { HANDLE t2 = OpenThread(THREAD_ALL_ACCESS, FALSE, id); CloseHandle(t); t = t2; } }
        h1 = sd(t, L"first"); if (i == 2) NTF(LONG, "NtSuspendProcess", HANDLE)(pi.hProcess); if (i == 3) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); } if (i >= 4) { SetEvent(e); WaitForSingleObject(t, 2000); } t0 = GetTickCount(); if (j) { CALL(sd(t, L"second")); } else CALL(gd(t, &s)); t0 = GetTickCount() - t0; { LONGLONG r = g_ret; HRESULT h2; if (!s) { h2 = gd(t, &s); } else h2 = (HRESULT)r; g_ret = r; ROWST("name set before=%08lX; %s; read=%08lX name=%ls", h1, t0 > 500 ? "slow" : "at once", h2, s ? s : L"-"); }
        LocalFree(s); if (i < 4) y_end(&pi); else { CloseHandle(t); CloseHandle(e); }
    }
    for (i = 0; i < 6; i++) for (j = 0; j < 4; j++) { HANDLE e = CreateEventW(NULL, 1, 0, NULL), t, h; DWORD id; PROCESS_INFORMATION pi; PWSTR s = NULL; if (!CASE("rights.%s.%s.%s", j & 2 ? "child" : "own", rt[i].n, j & 1 ? "Set" : "Get")) { CloseHandle(e); continue; } if (j & 2) { if (!y_child(CREATE_SUSPENDED, &pi)) { SKIPROW("no child"); continue; } t = pi.hThread; id = pi.dwThreadId; } else t = CreateThread(NULL, 0, y_wait, e, 0, &id); sd(t, L"first"); h = OpenThread(rt[i].r, FALSE, id); if (j & 1) CALL(sd(h, L"second")); else CALL(gd(h, &s)); ROWST("opened=%d name=%ls", h != NULL, s ? s : L"-"); LocalFree(s); if (h) CloseHandle(h); SetEvent(e); if (j & 2) y_end(&pi); else { WaitForSingleObject(t, 1000); CloseHandle(t); } CloseHandle(e); }
    for (i = 0; i < 12; i++) { static WCHAR b[40001]; PWSTR s = NULL; HRESULT h1; if (!CASE("size.%d", ln[i])) continue; wmemset(b, L'x', 40001); b[ln[i]] = 0; h1 = sd(GetCurrentThread(), b); CALL(gd(GetCurrentThread(), &s)); ROWST("SetThreadDescription=%08lX length=%d LocalSize=%lld flags=%X", h1, s ? (int)wcslen(s) : -1, s ? (LONGLONG)LocalSize(s) : -1, s ? LocalFlags(s) : 0); LocalFree(s); sd(GetCurrentThread(), L""); }
}
static void grp_boost(int arg)
{
    static const BOOL v[] = { TRUE, FALSE, 2, -1, 0x100 }; static const char *const wn[] = { "own_thread", "child_suspended", "child_running" }; int i, w; (void)arg;
    for (w = 0; w < 3; w++) for (i = 0; i < 5; i++) { PROCESS_INFORMATION pi; HANDLE t = GetCurrentThread(), l; BOOL b0 = 77, b1 = 77, b2 = 77, s0, p1 = 77; if (!CASE("SetThreadPriorityBoost.%s.%d", wn[w], v[i])) continue; if (w) { if (!y_child(w == 1 ? CREATE_SUSPENDED : 0, &pi)) { SKIPROW("no child"); continue; } t = pi.hThread; if (w == 2) Sleep(60); } GetThreadPriorityBoost(t, &b0); if (!v[i]) SetThreadPriorityBoost(t, TRUE); CALL(SetThreadPriorityBoost(t, v[i])); { LONGLONG r = g_ret; DWORD e = g_err; s0 = GetThreadPriorityBoost(t, &b1); l = w ? OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, pi.dwThreadId) : NULL; if (l) { GetThreadPriorityBoost(l, &b2); CloseHandle(l); } GetProcessPriorityBoost(w ? pi.hProcess : GetCurrentProcess(), &p1); g_ret = r; g_err = e; } ROW("before=%d; get=%d value=%d; with limited rights=%d; process=%d", b0, s0, b1, b2, p1); if (w) y_end(&pi); else SetThreadPriorityBoost(t, FALSE); }
    for (w = 0; w < 3; w++) for (i = 0; i < 2; i++) { PROCESS_INFORMATION pi; HANDLE p = GetCurrentProcess(), t = GetCurrentThread(), e = NULL, n = NULL; BOOL b1 = 77, b2 = 77, b3 = 77; if (!CASE("SetProcessPriorityBoost.%s.%d", wn[w], v[i])) continue; if (w) { if (!y_child(w == 1 ? CREATE_SUSPENDED : 0, &pi)) { SKIPROW("no child"); continue; } p = pi.hProcess; t = pi.hThread; if (w == 2) Sleep(60); } CALL(SetProcessPriorityBoost(p, v[i])); GetProcessPriorityBoost(p, &b1); GetThreadPriorityBoost(t, &b2); if (!w) { e = CreateEventW(NULL, 1, 0, NULL); n = CreateThread(NULL, 0, y_wait, e, 0, NULL); GetThreadPriorityBoost(n, &b3); SetEvent(e); WaitForSingleObject(n, 1000); CloseHandle(n); CloseHandle(e); } ROW("process=%d its first thread=%d a new thread=%d", b1, b2, b3); if (w) y_end(&pi); else SetProcessPriorityBoost(p, FALSE); }
}

/* ==== 192 ==== */
static CONTEXT y_seen; static volatile LONG y_ran; static HANDLE y_ev;
static DWORD WINAPI y_capture(void *p) { PF(VOID, (WINAPI *rc))(CONTEXT *) = GET(GetModuleHandleW(L"kernel32.dll"), "RtlCaptureContext"); if (p) WaitForSingleObject(y_ev, 5000); memset(&y_seen, 0, sizeof y_seen); rc(&y_seen); InterlockedExchange(&y_ran, 1); return 0; }
static void segs(const CONTEXT *c, char *o) { sprintf(o, "cs=%X ds=%X es=%X fs=%X gs=%X ss=%X", (UINT)(USHORT)c->SegCs, (UINT)(USHORT)c->SegDs, (UINT)(USHORT)c->SegEs, (UINT)(USHORT)c->SegFs, (UINT)(USHORT)c->SegGs, (UINT)(USHORT)c->SegSs); }
static void grp_segments(int arg)
{
    static const char *const wn[] = { "not_started", "waiting", "at_the_first_debug_event" }, *const rn[] = { "none", "ds", "es", "fs", "gs", "ds_es_fs_gs", "cs", "ss" }; static const USHORT v[] = { 0, 0x1234, 0x23, 0x2B, 0x33, 0x53, 3 }; int w, r, i; (void)arg;
    for (w = 0; w < 3; w++) for (r = 0; r < 8; r++) for (i = 0; i < 7; i++) {
        HANDLE t; CONTEXT c, d; char a[80], b[80], s[80] = "-"; PROCESS_INFORMATION pi; DEBUG_EVENT ev; DWORD fl = CONTEXT_FULL | CONTEXT_SEGMENTS; BOOL g; DWORD x = 0; if (!r && i) continue; if (!CASE("%s.%s_%X", wn[w], rn[r], v[i])) continue;
        y_ran = 0; if (w < 2) { y_ev = CreateEventW(NULL, 1, 0, NULL); t = CreateThread(NULL, 0, y_capture, w ? (void *)1 : NULL, w ? 0 : CREATE_SUSPENDED, NULL); if (w) { Sleep(30); SuspendThread(t); } } else { if (!y_child(DEBUG_ONLY_THIS_PROCESS, &pi)) { SKIPROW("no child"); continue; } WaitForDebugEvent(&ev, 3000); t = pi.hThread; }
        memset(&c, 0, sizeof c); c.ContextFlags = fl; g = GetThreadContext(t, &c); segs(&c, a); if (r == 1 || r == 5) c.SegDs = v[i]; if (r == 2 || r == 5) c.SegEs = v[i]; if (r == 3 || r == 5) c.SegFs = v[i]; if (r == 4 || r == 5) c.SegGs = v[i]; if (r == 6) c.SegCs = v[i]; if (r == 7) c.SegSs = v[i]; c.ContextFlags = fl; CALL(SetThreadContext(t, &c)); { LONGLONG q = g_ret; DWORD e = g_err; memset(&d, 0, sizeof d); d.ContextFlags = fl; GetThreadContext(t, &d); segs(&d, b); g_ret = q; g_err = e; }
        if (w < 2 && r < 6) { ResumeThread(t); SetEvent(y_ev); WaitForSingleObject(t, 2000); if (y_ran) segs(&y_seen, s); GetExitCodeThread(t, &x); } else if (w < 2) TerminateThread(t, 0); ROW("get=%d before: %s; read back: %s; the thread sees: %s exit=%lX", g, a, b, s, x); if (w < 2) { CloseHandle(t); CloseHandle(y_ev); } else { DebugActiveProcessStop(pi.dwProcessId); y_end(&pi); }
    }
}

/* ==== 193 ==== */
static void grp_dates(int arg)
{
    static const struct { const char *n; int off; const WCHAR *x; } tr[] = { { "task_enabled.daily", 0, TD(L"2020-01-01T12:00:00", L"") }, { "task_disabled.daily", 1, TD(L"2020-01-01T12:00:00", L"") }, { "task_disabled.no_trigger", 1, L"" }, { "task_disabled.logon", 1, L"<LogonTrigger/>" }, { "trigger_disabled.daily", 0, TD(L"2020-01-01T12:00:00", L"<Enabled>false</Enabled>") }, { "yearly_from_30825", 0, L"<CalendarTrigger><StartBoundary>30825-12-31T12:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>31</Day></DaysOfMonth><Months><December/></Months></ScheduleByMonth></CalendarTrigger>" }, { "daily_from_30827-12-30", 0, TD(L"30827-12-30T12:00:00", L"") }, { "daily_from_30828", 0, TD(L"30828-01-01T12:00:00", L"") }, { "daily_from_9999-12-30", 0, TD(L"9999-12-30T12:00:00", L"") }, { "daily_from_1601", 0, TD(L"1601-01-02T12:00:00", L"") }, { "daily_from_1600", 0, TD(L"1600-12-30T12:00:00", L"") }, { "daily_from_1500", 0, TD(L"1500-01-01T12:00:00", L"") }, { "daily_from_0001", 0, TD(L"0001-01-01T12:00:00", L"") }, { "once_in_1600", 0, L"<TimeTrigger><StartBoundary>1600-01-01T12:00:00</StartBoundary></TimeTrigger>" },
        { "two_triggers_at_the_same_moment", 0, TD(L"2030-06-01T12:00:00", L"") TD(L"2030-06-01T12:00:00", L"") }, { "two_series_meet", 0, L"<TimeTrigger><Repetition><Interval>PT1H</Interval></Repetition><StartBoundary>2030-06-01T12:00:00</StartBoundary></TimeTrigger><TimeTrigger><Repetition><Interval>PT2H</Interval></Repetition><StartBoundary>2030-06-01T12:00:00</StartBoundary></TimeTrigger>" }, { "one_trigger_whose_days_overlap", 0, L"<CalendarTrigger><Repetition><Interval>PT12H</Interval><Duration>P2D</Duration></Repetition><StartBoundary>2030-06-01T12:00:00</StartBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>" }, { "29_February", 0, L"<CalendarTrigger><StartBoundary>2097-02-28T12:00:00</StartBoundary><ScheduleByMonth><DaysOfMonth><Day>29</Day></DaysOfMonth><Months><February/></Months></ScheduleByMonth></CalendarTrigger>" } };
    static const struct { const char *n; SYSTEMTIME s, e; int ns, ne; DWORD c; } q[] = { { "start_NULL.end_NULL.count_5", { 0 }, { 0 }, 1, 1, 5 }, { "start_2030.end_NULL.count_5", { 2030, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 5 }, { "start_2030.end_2031.count_0", { 2030, 1, 0, 1, 0, 0, 0, 0 }, { 2031, 1, 0, 1, 0, 0, 0, 0 }, 0, 0, 0 }, { "start_2096.end_NULL.count_5", { 2096, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 5 }, { "start_30827.end_NULL.count_5", { 30827, 12, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 5 }, { "start_30828.end_NULL.count_5", { 30828, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 5 }, { "start_1601.end_NULL.count_5", { 1601, 1, 0, 1, 0, 0, 0, 0 }, { 0 }, 0, 1, 5 } };
    static const int order[] = { 0, 1, 2, 3, 4, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 6, 7, 5 };     /* the last one hangs in GetRunTimes */
    ITaskService *sv = NULL; ITaskFolder *fo = NULL; HRESULT h; VARIANT v; BSTR s; int i, j, oi; TIME_ZONE_INFORMATION tz; (void)arg; CoInitialize(NULL); VariantInit(&v); h = CoCreateInstance(&x_sched, NULL, CLSCTX_INPROC_SERVER, &x_isvc, (void **)&sv); if (!h) h = ITaskService_Connect(sv, v, v, v, v); s = SysAllocString(L"\\"); if (!h) h = ITaskService_GetFolder(sv, s, &fo); SysFreeString(s); GetTimeZoneInformation(&tz); INFO("folder", "%08lX summer time in this zone=%d", h, tz.DaylightDate.wMonth != 0); if (h) return;
    for (oi = 0; oi < 18; oi++) {
        IRegisteredTask *rt = NULL; int made = 0; WCHAR tn[60]; static WCHAR xml[3000]; HRESULT hr = 1; i = order[oi]; _snwprintf(tn, 60, L"q1440da_%lx_%d", GetTickCount(), i);
        for (j = 0; j < 9; j++) {
            SYSTEMTIME *t = NULL, a, b; DWORD n, k; char o[300] = ""; DATE dt = -1; if (j < 7 ? !CASE("GetRunTimes.%s.%s", tr[i].n, q[j].n) : j == 7 ? !CASE("NextRunTime.%s", tr[i].n) : !CASE("schtasks_query.%s", tr[i].n)) continue;
            if (!made++) { BSTR x, nm = SysAllocString(tn); _snwprintf(xml, 3000, L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Triggers>%ls</Triggers><Settings><Enabled>%ls</Enabled></Settings><Actions><Exec><Command>cmd.exe</Command><Arguments>/c exit</Arguments></Exec></Actions></Task>", tr[i].x, tr[i].off ? L"false" : L"true"); x = SysAllocString(xml); hr = ITaskFolder_RegisterTask(fo, nm, x, TASK_CREATE, v, v, TASK_LOGON_INTERACTIVE_TOKEN, v, &rt); SysFreeString(x); SysFreeString(nm); }
            if (!rt) { sprintf(o, "not_registered_%08lX", hr); SKIPROW(o); continue; }
            if (j == 7) { SYSTEMTIME st; CALL(IRegisteredTask_get_NextRunTime(rt, &dt)); if (dt > 1 && VariantTimeToSystemTime(dt, &st)) x_when(o, &st); else sprintf(o, " value %.1f", dt); ROWST("%s", o); continue; }
            if (j == 8) { WCHAR c[200], f[MAX_PATH]; char b8[3000]; DWORD m = 0; HANDLE hf; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; STARTUPINFOW si; PROCESS_INFORMATION pi; char *l; path_in(f, L"q.txt"); hf = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = hf; _snwprintf(c, 200, L"schtasks.exe /query /fo LIST /tn %ls", tn); CALL(0); if (CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { DWORD x = 0; WaitForSingleObject(pi.hProcess, 5000); GetExitCodeProcess(pi.hProcess, &x); g_ret = x; CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } SetFilePointer(hf, 0, NULL, FILE_BEGIN); ReadFile(hf, b8, 2999, &m, NULL); b8[m] = 0; CloseHandle(hf); DeleteFileW(f); l = strstr(b8, "Next Run Time:"); if (l) { char *w = l + 14; while (*w == ' ') w++; w[strcspn(w, "\r\n")] = 0; sprintf(o, "%s", strcmp(w, "N/A") ? "a date" : "N/A"); l = strstr(w + strlen(w) + 1, "Status:"); if (l) { w = l + 7; while (*w == ' ') w++; w[strcspn(w, "\r\n")] = 0; sprintf(o + strlen(o), "; status %.30s", w); } } g_err = SEED; ROW("(exit code) next run time: %s", o); continue; }
            a = q[j].s; b = q[j].e; n = q[j].c; CALL(IRegisteredTask_GetRunTimes(rt, q[j].ns ? NULL : &a, q[j].ne ? NULL : &b, &n, &t)); if (!g_exc && SUCCEEDED((HRESULT)g_ret) && t) for (k = 0; k < n && k < 5; k++) x_when(o, &t[k]); ROWST("count=%lu%s", n, o); if (t) CoTaskMemFree(t);
        }
        if (rt) { BSTR nm = SysAllocString(tn); IRegisteredTask_Release(rt); ITaskFolder_DeleteTask(fo, nm, 0); SysFreeString(nm); }
    }
}
#ifdef Q_DATES       /* a program of its own (sweep188): the others need the whole time */
static const Group groups[] = { { "dates", grp_dates, 0, 0, 45000 } };
#else
static const Group groups[] = { { "open", grp_open, 0, 0, 15000 }, { "front", grp_front, 0, 0, 40000 }, { "array", grp_array, 0, 0, 40000 }, { "result", grp_result, 0, 0, 12000 }, { "names", grp_names2, 0, 0, 20000 }, { "boost", grp_boost, 0, 0, 12000 }, { "segments", grp_segments, 0, 0, 30000 } };
#endif
int main(int argc, char **argv) { (void)grp_dates; GetModuleFileNameW(NULL, y_self, MAX_PATH); if (argc == 2 && !strcmp(argv[1], "sleep")) { Sleep(10000); return 0; } return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440set"); }
