/* Named objects and what a program's start and its first sorted list cost; tests/named_objects_1440.sh starts it.
 * It answers commands from its input, one line each: "= <command> <last error or result>".
 *   open N, create N, close, miss N   an event by name (create and mutex N keep the handle, close closes the last one kept);
 *                                     miss: the name does not exist, asked 100 times between two events that mark it
 *   pairs N                           100 events created and closed, between the same marks
 *   section N                         a named section of 64 KB
 *   pns N, ntpns N                    a private namespace by CreatePrivateNamespace, NtCreatePrivateNamespace (its status)
 *   service N                         a service installed and deleted
 *   launch                            CoCreateInstance of a LocalServer32
 * start | script | sort | locales N   nothing; the script of the user's locale; sort keys of a table; N EnumSystemLocales
 * race                                two processes with eight threads each make, take and close one named mutex: it is always one
 * export                              a thread ended in the AddRef of an object that is exported */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const GUID CLSID_None = { 0x5d1b7a10, 0x1440, 0x4c8e, { 0x9f, 0x61, 0x0d, 0x2b, 0x3a, 0x4c, 0x5e, 0x13 } };
static HANDLE kept[64];
static int nkept;

static void marks(const char *n) { CloseHandle(CreateEventA(NULL, FALSE, FALSE, n)); }
static DWORD command(char *c, char *arg)
{
    SetLastError(0);
    if (!strcmp(c, "open")) { HANDLE h = OpenEventA(SYNCHRONIZE, FALSE, arg); DWORD e = h ? 0 : GetLastError(); if (h) CloseHandle(h); return e; }
    if (!strcmp(c, "create")) { HANDLE h = CreateEventA(NULL, FALSE, FALSE, arg); DWORD e = GetLastError(); if (h && nkept < 64) kept[nkept++] = h; return e; }
    if (!strcmp(c, "mutex")) { HANDLE h = CreateMutexA(NULL, FALSE, arg); DWORD e = GetLastError(); if (h && nkept < 64) kept[nkept++] = h; return h || e ? e : 0xFFFFFFFF; }
    if (!strcmp(c, "section")) { HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 65536, arg); DWORD e = GetLastError(); if (h && nkept < 64) kept[nkept++] = h; return e; }
    if (!strcmp(c, "close")) return nkept && CloseHandle(kept[--nkept]) ? 0 : 1;
    if (!strcmp(c, "miss") || !strcmp(c, "pairs")) {
        DWORD bad = 0;
        marks("tt-mark-begin");
        for (int i = 0; i < 100; i++) {
            if (*c == 'm') bad += OpenEventA(SYNCHRONIZE, FALSE, arg) || GetLastError() != ERROR_FILE_NOT_FOUND;
            else { HANDLE h = CreateEventA(NULL, FALSE, FALSE, arg); bad += !h || GetLastError(); CloseHandle(h); }
        }
        marks("tt-mark-end");
        return bad;
    }
    if (!strcmp(c, "pns") || !strcmp(c, "ntpns")) {
        struct { ULONG len; HANDLE root; void *name; ULONG attr; void *sd, *qos; } oa = { sizeof oa };
        typedef LONG (WINAPI *create_t)(HANDLE *, ACCESS_MASK, void *, void *);
        HANDLE bd = CreateBoundaryDescriptorA(arg, 0), h = NULL; DWORD e = 0;
        if (*c == 'n') e = (DWORD)((create_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtCreatePrivateNamespace"))(&h, 0xF000F, &oa, bd);
        else if (!(h = CreatePrivateNamespaceA(NULL, bd, arg))) e = GetLastError();
        if (h) ClosePrivateNamespace(h, PRIVATE_NAMESPACE_FLAG_DESTROY);
        DeleteBoundaryDescriptor(bd);
        return e;
    }
    if (!strcmp(c, "service")) {   /* installed and deleted */
        SC_HANDLE m = OpenSCManagerA(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        SC_HANDLE s = CreateServiceA(m, arg, arg, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, "C:\\none.exe", NULL, NULL, NULL, NULL, NULL);
        DWORD e = s ? 0 : GetLastError();
        if (s && !DeleteService(s)) e = GetLastError();
        CloseServiceHandle(s); CloseServiceHandle(m);
        return e;
    }
    if (!strcmp(c, "launch")) {
        void *p = NULL;
        DWORD hr = (DWORD)CoCreateInstance(&CLSID_None, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, &p);
        if (p) IUnknown_Release((IUnknown *)p);
        return hr;
    }
    return 0xFFFFFFFF;
}

/* ---- sort: what CompareString and LCMAP_SORTKEY say of every pair of a table, in several locales, in one number */
static unsigned long long h64 = 0xcbf29ce484222325ull;
static void add(const void *p, size_t n) { for (size_t i = 0; i < n; i++) h64 = (h64 ^ ((const BYTE *)p)[i]) * 0x100000001b3ull; }
static int sort_all(void)
{
    static const WCHAR *const loc[] = { NULL, L"", L"en-US", L"de-DE", L"de-DE_phoneb", L"sv-SE", L"tr-TR", L"rm-CH", L"fr-FR", L"es-ES_tradnl", L"cs-CZ" };
    static const DWORD flag[] = { 0, NORM_IGNORECASE, NORM_IGNORENONSPACE, NORM_IGNORESYMBOLS, 0x1000 /* SORT_STRINGSORT */, 8 /* SORT_DIGITSASNUMBERS */, 0x08000000 /* NORM_LINGUISTIC_CASING */ };
    static const WCHAR *const w[] = {
        L"coop", L"co-op", L"co'op", L"Coop", L"\u00c4rger", L"Arger", L"Aerger", L"\u00e4", L"ae", L"\u00e6", L"stra\u00dfe", L"strasse", L"ch", L"cz", L"d", L"\u010d",
        L"\u0131", L"i", L"I", L"\u0130", L"\u00e8", L"e", L"f", L"$", L"@", L"|", L"+", L"<", L"2", L"10", L"\uff04", L"\u30ab", L"\u304b", L"\uff76", L"\u4e2d", L"\u03b1",
        L"\u0436", L"\u05d0", L"cot\u00e9", L"c\u00f4te", L"", L"a b", L"a_b", L"z", L"\u00e5", L"\u00f6", L"\u00fc", L"y" };
    enum { N = sizeof w / sizeof *w };
    int bad = 0;
    for (unsigned l = 0; l < sizeof loc / sizeof *loc; l++) for (unsigned f = 0; f < sizeof flag / sizeof *flag; f++) {
        for (int i = 0; i < N; i++) {
            BYTE key[400];
            int k = LCMapStringEx(loc[l], LCMAP_SORTKEY | flag[f], w[i], -1, (WCHAR *)key, sizeof key, NULL, NULL, 0);
            bad += k <= 0;
            add(key, k > 0 ? (size_t)k : 0);
            for (int j = 0; j < N; j++) { char r = (char)CompareStringEx(loc[l], flag[f], w[i], -1, w[j], -1, NULL, NULL, 0); bad += !r; add(&r, 1); }
        }
    }
    printf("= sort %016llx %d\n", h64, bad);
    return bad;
}

/* ---- locales: the order and the number of what the three functions list */
static int count, stop_at;
static BOOL CALLBACK on_w(LPWSTR s) { count++; add(s, wcslen(s) * 2); return count != stop_at; }
static BOOL CALLBACK on_a(LPSTR s) { count++; add(s, strlen(s)); return TRUE; }
static BOOL CALLBACK on_ex(LPWSTR s, DWORD fl, LPARAM lp) { count++; add(s, wcslen(s) * 2); add(&fl, 4); return count != stop_at; }

/* ---- race: the name comes and goes all the time. Whoever has a handle holds the one object of the name: two objects at once
 * would let two threads into the locked part. No wait may miss a release of the other process either. */
static volatile LONG *inside, race_bad;
static DWORD WINAPI racer(void *a)
{
    int found = 0;
    for (int i = 0; i < 400; i++) {
        SetLastError(0);
        HANDLE h = CreateMutexA(NULL, FALSE, "tt-race"), o;
        const DWORD e = GetLastError();
        found += e == ERROR_ALREADY_EXISTS;
        if (!h || (e && e != ERROR_ALREADY_EXISTS)) { printf("FAIL: CreateMutex: %p, error %lu\n", h, e); InterlockedIncrement(&race_bad); continue; }
        if (WaitForSingleObject(h, 3000)) { printf("FAIL: nobody releases the mutex\n"); InterlockedIncrement(&race_bad); }
        else {
            if (InterlockedIncrement(inside) != 1) { printf("FAIL: two threads in the locked part\n"); InterlockedIncrement(&race_bad); }
            if (!(o = OpenMutexA(SYNCHRONIZE, FALSE, "tt-race"))) { printf("FAIL: OpenMutex of a name in use: error %lu\n", GetLastError()); InterlockedIncrement(&race_bad); }
            else CloseHandle(o);
            InterlockedDecrement(inside);
            ReleaseMutex(h);
        }
        CloseHandle(h);
    }
    InterlockedExchangeAdd(inside + 1, found);
    for (int i = 0; i < 8000; i++) {   /* and nothing between: the name goes and comes under everybody's hands */
        SetLastError(0);
        HANDLE h = CreateMutexA(NULL, FALSE, "tt-race-2");
        if (h) CloseHandle(h);
        else { printf("FAIL: CreateMutex of a name that comes and goes: error %lu\n", GetLastError()); InterlockedIncrement(&race_bad); }
    }
    return 0;
}
static int race(int child)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "tt-race-page"), t[8], go = CreateEventA(NULL, TRUE, FALSE, "tt-race-go");
    PROCESS_INFORMATION pi = { 0 }; STARTUPINFOA si = { sizeof si }; char cmd[MAX_PATH + 30] = "\""; DWORD code = 0;
    inside = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (child) SetEvent(go);
    else {
        GetModuleFileNameA(NULL, cmd + 1, MAX_PATH); strcat(cmd, "\" race child");
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi) || WaitForSingleObject(go, 10000)) { printf("FAIL: the second process\n"); return 1; }
    }
    for (int i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, racer, NULL, 0, NULL);
    WaitForMultipleObjects(8, t, TRUE, INFINITE);
    if (child) return race_bad != 0;
    WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code);
    if (OpenMutexA(SYNCHRONIZE, FALSE, "tt-race") || GetLastError() != ERROR_FILE_NOT_FOUND) { printf("FAIL: the name is still there\n"); race_bad++; }
    printf("the name was there %ld times of 6400\n", inside[1]);
    if (!inside[1] || inside[1] >= 6400) { printf("FAIL: the name did not come and go\n"); race_bad++; }
    if (!race_bad && !code) printf("= race 0\n");
    return race_bad || code;
}

/* ---- export: an object whose AddRef stops one thread */
static DWORD stops; static HANDLE in_addref;
static LONG refs = 1;
static HRESULT WINAPI ob_qi(IUnknown *i, REFIID iid, void **out) {
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IDispatch)) { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&refs); *out = i; return S_OK;
}
static ULONG WINAPI ob_addref(IUnknown *i)
{
    static LONG nth;   /* the first one is the marshaller's own (src/marshal.cpp), the second the export's (src/orpc.cpp) */
    if (GetCurrentThreadId() == stops && InterlockedIncrement(&nth) == 2) { SetEvent(in_addref); Sleep(INFINITE); }
    return InterlockedIncrement(&refs);
}
static ULONG WINAPI ob_release(IUnknown *i) { return InterlockedDecrement(&refs); }
static IUnknownVtbl ob_vt = { ob_qi, ob_addref, ob_release };
static IUnknown ob = { &ob_vt };
static HRESULT marshal(REFIID iid)
{
    IStream *s = NULL;
    HRESULT hr = CreateStreamOnHGlobal(NULL, TRUE, &s);
    if (SUCCEEDED(hr)) { hr = CoMarshalInterface(s, iid, &ob, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL); IStream_Release(s); }
    return hr;
}
static DWORD WINAPI exporter(void *a) { CoInitializeEx(NULL, COINIT_MULTITHREADED); stops = GetCurrentThreadId(); marshal(&IID_IDispatch); return 0; }
static DWORD WINAPI watchdog(void *a) { Sleep(3000); printf("FAIL: CoUninitialize waits for a thread that was terminated\n"); fflush(stdout); ExitProcess(1); }

/* ---- server slow: a LocalServer32 that registers its class after 400 ms and ends 2 s later */
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &IID_IClassFactory)) { *out = NULL; return E_NOINTERFACE; }
    *out = i; return S_OK;
}
static ULONG WINAPI cf_addref(IClassFactory *i) { return 2; }
static ULONG WINAPI cf_release(IClassFactory *i) { return 1; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out) { return cf_qi(i, iid, out); }
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL on) { return S_OK; }
static IClassFactoryVtbl cf_vt = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory cf = { &cf_vt };
static int slow_server(void)
{
    DWORD cookie;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    Sleep(400);
    if (FAILED(CoRegisterClassObject(&CLSID_None, (IUnknown *)&cf, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE, &cookie))) return 1;
    Sleep(2000);
    CoRevokeClassObject(cookie); CoUninitialize();
    return 0;
}

int main(int argc, char **argv)
{
    const char *m = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(m, "start")) { printf("= start\n"); return 0; }
    if (!strcmp(m, "race")) return race(argc > 2);
    if (!strcmp(m, "script")) {
        WCHAR s[64] = L"", p[86] = L"";
        int a = GetLocaleInfoEx(NULL, LOCALE_SSCRIPTS, s, 64), b = GetLocaleInfoEx(NULL, LOCALE_SPARENT, p, 86);
        printf("= script %d %ls %d %ls\n", a, s, b, p); return 0;
    }
    if (!strcmp(m, "sort")) return sort_all() != 0;
    if (!strcmp(m, "compare")) { printf("= compare %d\n", CompareStringW(LOCALE_USER_DEFAULT, NORM_IGNORECASE, L"co-op", -1, L"Coop", -1)); return 0; }
    if (!strcmp(m, "locales")) {
        int n = argc > 2 ? atoi(argv[2]) : 1, all[7] = { 0 };
        unsigned long long first = 0;
        for (int i = 0; i < n; i++) {
            h64 = 0xcbf29ce484222325ull;
            stop_at = 5; count = 0; EnumSystemLocalesEx(on_ex, 0, 0, NULL); all[0] = count;
            stop_at = 0;
            count = 0; EnumSystemLocalesW(on_w, LCID_SUPPORTED); all[1] = count;
            count = 0; EnumSystemLocalesA(on_a, LCID_INSTALLED | LCID_ALTERNATE_SORTS); all[2] = count;
            count = 0; EnumSystemLocalesEx(on_ex, LOCALE_ALL, 0, NULL); all[3] = count;
            count = 0; EnumSystemLocalesEx(on_ex, LOCALE_NEUTRALDATA, 0, NULL); all[4] = count;
            count = 0; EnumSystemLocalesEx(on_ex, LOCALE_SPECIFICDATA, 0, NULL); all[5] = count;
            if (!i) first = h64; else if (h64 != first) { printf("FAIL: the list of round %d is another one\n", i); return 1; }
        }
        printf("= locales %016llx %d %d %d %d %d %d\n", first, all[0], all[1], all[2], all[3], all[4], all[5]);
        return 0;
    }
    if (!strcmp(m, "export")) {
        HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        in_addref = CreateEventA(NULL, TRUE, FALSE, NULL);
        if (SUCCEEDED(hr)) hr = marshal(&IID_IUnknown);
        HANDLE t = CreateThread(NULL, 0, exporter, NULL, 0, NULL);
        if (FAILED(hr) || WaitForSingleObject(in_addref, 3000)) { printf("FAIL: the object is not exported (%08lx)\n", hr); return 1; }
        TerminateThread(t, 0); WaitForSingleObject(t, 3000);
        CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
        CoUninitialize();
        printf("= export 0\n");
        return 0;
    }
    if (!strcmp(m, "server")) return argc > 2 && !strcmp(argv[2], "slow") ? slow_server() : 0;   /* the LocalServer32: ends without registering a class, or slow */
    char line[300], self[MAX_PATH + 30] = "\"", key[200]; WCHAR g[40]; HKEY k;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (!strcmp(m, "class") || !strcmp(m, "slow")) {
        GetModuleFileNameA(NULL, self + 1, MAX_PATH); strcat(self, *m == 's' ? "\" server slow" : "\" server");
        StringFromGUID2(&CLSID_None, g, 40); snprintf(key, sizeof key, "Software\\Classes\\CLSID\\%ls\\LocalServer32", g);
        for (int v = 0; v < 2; v++) if (!RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_ALL_ACCESS | (v ? KEY_WOW64_32KEY : KEY_WOW64_64KEY), NULL, &k, NULL)) {
            RegSetValueExA(k, NULL, 0, REG_SZ, (BYTE *)self, (DWORD)strlen(self) + 1); RegCloseKey(k);
        }
    }
    printf("= ready %lu\n", GetCurrentProcessId());
    while (fgets(line, sizeof line, stdin)) {
        char *c = strtok(line, " \r\n"), *arg = strtok(NULL, " \r\n");
        if (c) { DWORD r = command(c, arg ? arg : ""); printf("= %s %s %lu\n", c, arg ? arg : "", r); }
    }
    return 0;
}
