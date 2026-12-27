/*
 * wave_1038_crt_winrt_diag: exports that were missing or stubbed (CRT, WinRT audio state, diagnostics).
 *   1. wer: the public report store (WerStoreOpen/Close, WerStoreGetFirst/NextReportKey,
 *      WerStoreQueryReportMetadataV1/V2/V3, WerFreeString, WerStoreGetReportCount, WerStoreGetSizeOnDisk,
 *      WerStorePurge, WerStoreUploadReport) over a report folder with a UTF-16 Report.wer.
 *   2. windows.media.mediacontrol: Create{Render,Capture}AudioStateMonitor[ForCategory[AndDeviceRole|AndDeviceId]]
 *      and IAudioStateMonitor (QueryInterface, RegisterCallback/UnregisterCallback, GetSoundLevel).
 *   3. msvcrt (i386) and the legacy CRTs: _inp/_inpw/_inpd/_outp/_outpw/_outpd raise
 *      STATUS_PRIVILEGED_INSTRUCTION as on Windows NT; __get_app_type returns what __set_app_type stored.
 *   4. tdh: TdhEnumerateProvidersForDecodingSource, TdhLoadManifestFromMemory/TdhUnloadManifestFromMemory.
 *   5. dbghelp: SymSrvStoreFile/SymSrvStoreFileW into a local symbol store.
 * Every export: success, failure codes, misuse; on i386 the stack each call pops (stdcall vs cdecl).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <werapi.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

#ifdef __i386__
/* esp after a call minus before: 0 when f popped what its convention says (stdcall: callee pops, cdecl: caller) */
static int drift(const void *f, const unsigned *args, int n, int cdecl_call, unsigned *eax)
{ return abi32_esp_drift(f, args, n, cdecl_call ? 4 * n : 0, eax); }
#endif

/* ------------------------------------------------------------------ 1. WER report store */

typedef HRESULT (WINAPI *store_open_t)(REPORT_STORE_TYPES, HREPORTSTORE *);
typedef VOID (WINAPI *store_close_t)(HREPORTSTORE);
typedef HRESULT (WINAPI *store_key_t)(HREPORTSTORE, PCWSTR *);
typedef HRESULT (WINAPI *store_meta_t)(HREPORTSTORE, PCWSTR, void *);
typedef VOID (WINAPI *free_string_t)(PCWSTR);
typedef HRESULT (WINAPI *store_count_t)(HREPORTSTORE, DWORD *);
typedef HRESULT (WINAPI *store_size_t)(HREPORTSTORE, ULONGLONG *);
typedef HRESULT (WINAPI *store_purge_t)(void);
typedef HRESULT (WINAPI *store_upload_t)(HREPORTSTORE, PCWSTR, DWORD, WER_SUBMIT_RESULT *);

static BOOL write_file(const WCHAR *path, const void *data, DWORD n)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD done = 0;
    BOOL ok = WriteFile(h, data, n, &done, NULL) && done == n;
    CloseHandle(h);
    return ok;
}

static void test_wer_store(void)
{
    HMODULE wer = LoadLibraryA("wer.dll");
    CHECK(wer != NULL);
    if (!wer) return;
    store_open_t open_ = (store_open_t)GetProcAddress(wer, "WerStoreOpen");
    store_close_t close_ = (store_close_t)GetProcAddress(wer, "WerStoreClose");
    store_key_t first = (store_key_t)GetProcAddress(wer, "WerStoreGetFirstReportKey");
    store_key_t next = (store_key_t)GetProcAddress(wer, "WerStoreGetNextReportKey");
    store_meta_t meta1 = (store_meta_t)GetProcAddress(wer, "WerStoreQueryReportMetadataV1");
    store_meta_t meta2 = (store_meta_t)GetProcAddress(wer, "WerStoreQueryReportMetadataV2");
    store_meta_t meta3 = (store_meta_t)GetProcAddress(wer, "WerStoreQueryReportMetadataV3");
    free_string_t free_str = (free_string_t)GetProcAddress(wer, "WerFreeString");
    store_count_t count = (store_count_t)GetProcAddress(wer, "WerStoreGetReportCount");
    store_size_t size = (store_size_t)GetProcAddress(wer, "WerStoreGetSizeOnDisk");
    store_purge_t purge = (store_purge_t)GetProcAddress(wer, "WerStorePurge");
    store_upload_t upload = (store_upload_t)GetProcAddress(wer, "WerStoreUploadReport");
    CHECK(open_ && close_ && first && next && meta1 && meta2 && meta3 && free_str && count && size && purge && upload);
    if (!(open_ && close_ && first && next && meta1 && meta2 && meta3 && free_str && count && size && purge && upload)) return;

    HREPORTSTORE st = (HREPORTSTORE)1;
    CHECK(open_(E_STORE_INVALID, &st) == E_INVALIDARG && st == NULL);
    CHECK(open_(E_STORE_MACHINE_ARCHIVE, NULL) == E_INVALIDARG);
    CHECK(open_(E_STORE_USER_ARCHIVE, &st) == E_INVALIDARG && st == NULL);   /* Win11: only the machine stores open */
    CHECK(purge() == S_OK);
    CHECK(open_(E_STORE_MACHINE_ARCHIVE, &st) == S_OK && st != NULL);
    DWORD n = 99;
    CHECK(count(st, &n) == S_OK && n == 0);
    PCWSTR key = (PCWSTR)1;
    CHECK(first(st, &key) == S_OK && key == NULL);   /* an empty store (Win11) */

    /* a report folder as Windows leaves it: Report.wer (UTF-16LE, BOM) and a dump */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD len = GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH);
    CHECK(len > 0 && len < MAX_PATH - 120);
    if (!len || len >= MAX_PATH - 120) { close_(st); return; }
    static const WCHAR *const sub[] = { L"\\Microsoft", L"\\Windows", L"\\WER", L"\\ReportArchive", L"\\AppCrash_game.exe_1038" };
    for (int i = 0; i < 5; i++) { lstrcatW(dir, sub[i]); CreateDirectoryW(dir, NULL); }
    static const WCHAR text[] =
        L"\xFEFFVersion=1\r\nEventType=APPCRASH\r\nEventTime=133500000000000001\r\nReportStatus=4\r\n"
        L"ReportIdentifier=0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9\r\nIntegratorReportIdentifier={11223344-5566-7788-99AA-BBCCDDEEFF00}\r\n"
        L"Sig[0].Name=Application Name\r\nSig[0].Value=game.exe\r\nSig[1].Name=Application Version\r\nSig[1].Value=1.0.3.8\r\n"
        L"FriendlyEventName=Stopped working\r\nAppName=Game\r\nAppPath=C:\\Games\\game.exe\r\nReportDescription=Crash\r\n"
        L"Response.BucketId=00112233445566778899aabbccddeeff\r\nResponse.LegacyBucketId=1234567890123\r\n";
    lstrcpyW(path, dir); lstrcatW(path, L"\\Report.wer");
    CHECK(write_file(path, text, sizeof text - sizeof(WCHAR)));
    static char dump[100];
    lstrcpyW(path, dir); lstrcatW(path, L"\\memory.hdmp");
    CHECK(write_file(path, dump, sizeof dump));

    CHECK(count(st, &n) == S_OK && n == 1);
    ULONGLONG bytes = 0;
    CHECK(size(st, &bytes) == S_OK && bytes == sizeof text - sizeof(WCHAR) + sizeof dump);
    CHECK(count(st, NULL) == E_INVALIDARG && size(st, NULL) == E_INVALIDARG);
    CHECK(count((HREPORTSTORE)0x1234560, &n) == E_INVALIDARG);

    CHECK(first(st, &key) == S_OK && key && !lstrcmpW(key, L"AppCrash_game.exe_1038"));
    PCWSTR key2 = (PCWSTR)1;
    CHECK(next(st, &key2) == HRESULT_FROM_WIN32(ERROR_NO_MORE_FILES) && key2 == NULL);
    CHECK(first(st, NULL) == E_INVALIDARG && next(NULL, &key2) == E_INVALIDARG);
    if (!key) { close_(st); return; }

    static WER_REPORT_METADATA_V1 m1;
    memset(&m1, 0xCC, sizeof m1);
    CHECK(meta1(st, key, &m1) == S_OK);
    CHECK(!lstrcmpW(m1.Signature.EventName, L"APPCRASH"));
    CHECK(!lstrcmpW(m1.Signature.Parameters[0].Name, L"Application Name") && !lstrcmpW(m1.Signature.Parameters[0].Value, L"game.exe"));
    CHECK(!lstrcmpW(m1.Signature.Parameters[1].Value, L"1.0.3.8") && m1.Signature.Parameters[2].Name[0] == 0);
    CHECK(m1.ReportId.Data1 == 0x0a1b2c3d && m1.ReportId.Data2 == 0x4e5f && m1.ReportId.Data4[7] == 0xf9);
    CHECK(m1.BucketId.Data1 == 0x00112233 && m1.BucketId.Data4[7] == 0xff);
    CHECK(((ULONGLONG)m1.CreationTime.dwHighDateTime << 32 | m1.CreationTime.dwLowDateTime) == 133500000000000001ull);
    CHECK(m1.SizeInBytes == bytes);

    static WER_REPORT_METADATA_V2 m2;
    memset(&m2, 0, sizeof m2);
    CHECK(meta2(st, key, &m2) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(m2.ReportStatus == 4 && m2.ReportIntegratorId.Data1 == 0x11223344 && m2.ReportIntegratorId.Data4[7] == 0x00);
    DWORD want_chars = (DWORD)(lstrlenW(L"memory.hdmp") + lstrlenW(L"Report.wer") + 3);
    CHECK(m2.NumberOfFiles == 2 && m2.SizeOfFileNames == want_chars && m2.FileNames == NULL);
    /* unwritable FileNames buffer fails cleanly with E_INVALIDARG */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL);
    if (noacc) {
        m2.FileNames = (WCHAR *)noacc;
        CHECK(meta2(st, key, &m2) == E_INVALIDARG);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
    /* caller-allocated buffer succeeds on the second call */
    WCHAR *fbuf = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, m2.SizeOfFileNames * sizeof(WCHAR));
    CHECK(fbuf != NULL);
    if (fbuf) {
        m2.FileNames = fbuf;
        CHECK(meta2(st, key, &m2) == S_OK);
        CHECK(m2.FileNames == fbuf && m2.SizeOfFileNames == want_chars);
        int saw_dump = 0, saw_wer = 0;
        for (WCHAR *p = m2.FileNames; *p; p += lstrlenW(p) + 1) {
            saw_dump |= !lstrcmpiW(p, L"memory.hdmp");
            saw_wer |= !lstrcmpiW(p, L"Report.wer");
        }
        CHECK(saw_dump && saw_wer);
        HeapFree(GetProcessHeap(), 0, fbuf);
    }

    static WER_REPORT_METADATA_V3 m3;
    memset(&m3, 0, sizeof m3);
    CHECK(meta3(st, key, &m3) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(!lstrcmpW(m3.FriendlyEventName, L"Stopped working") && !lstrcmpW(m3.ApplicationName, L"Game"));
    CHECK(!lstrcmpW(m3.ApplicationPath, L"C:\\Games\\game.exe") && !lstrcmpW(m3.Description, L"Crash"));
    CHECK(!lstrcmpW(m3.BucketIdString, L"00112233445566778899aabbccddeeff") && m3.LegacyBucketId == 1234567890123ull);
    WCHAR *fbuf3 = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, m3.SizeOfFileNames * sizeof(WCHAR));
    if (fbuf3) {
        m3.FileNames = fbuf3;
        CHECK(meta3(st, key, &m3) == S_OK);
        CHECK(m3.FileNames == fbuf3);
        HeapFree(GetProcessHeap(), 0, fbuf3);
    }

    /* misuse */
    CHECK(meta1(st, L"..", &m1) == E_INVALIDARG && meta1(st, L"a\\b", &m1) == E_INVALIDARG);
    CHECK(meta1(st, L"", &m1) == E_INVALIDARG && meta1(st, NULL, &m1) == E_INVALIDARG);
    CHECK(meta1(st, key, NULL) == E_INVALIDARG && meta1(NULL, key, &m1) == E_INVALIDARG);
    CHECK(meta3(st, L"NoSuchReport_1038", &m3) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));

    WER_SUBMIT_RESULT res = 0;
    CHECK(upload(st, key, 0, &res) == S_OK && res == WerDisabled);
    CHECK(upload(st, key, 0, NULL) == S_OK);
    CHECK(upload(st, L"NoSuchReport_1038", 0, &res) == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND));
    CHECK(upload(st, NULL, 0, &res) == E_INVALIDARG);

    free_str(key);
    free_str(NULL);
    WCHAR not_ours[4] = L"x";
    free_str(not_ours);   /* ignored, as nothing of WER's */
    CHECK(not_ours[0] == L'x');

    /* other stores open; Next before First starts at the beginning */
    HREPORTSTORE q = NULL;
    CHECK(open_(E_STORE_USER_QUEUE, &q) == E_INVALIDARG && q == NULL);
    CHECK(open_(E_STORE_MACHINE_QUEUE, &q) == S_OK && q && count(q, &n) == S_OK && n == 0);
    close_(q);
    CHECK(open_(E_STORE_MACHINE_ARCHIVE, &q) == S_OK && q);
    close_(q);
    HREPORTSTORE st2 = NULL;
    CHECK(open_(E_STORE_MACHINE_ARCHIVE, &st2) == S_OK);
    PCWSTR k3 = NULL;
    CHECK(next(st2, &k3) == S_OK && k3 && !lstrcmpW(k3, L"AppCrash_game.exe_1038"));
    free_str(k3);
    close_(st2);
    close_(NULL);

    CHECK(purge() == S_OK);   /* the user stores only: the machine store's report is removed here */
    lstrcpyW(path, dir); lstrcatW(path, L"\\Report.wer"); DeleteFileW(path);
    lstrcpyW(path, dir); lstrcatW(path, L"\\memory.hdmp"); DeleteFileW(path);
    RemoveDirectoryW(dir);
    CHECK(count(st, &n) == S_OK && n == 0);
    CHECK(GetFileAttributesW(dir) == INVALID_FILE_ATTRIBUTES);
    close_(st);
    CHECK(count(st, &n) == E_INVALIDARG);   /* closed */

#ifdef __i386__
    unsigned eax = 0, a[2] = { E_STORE_MACHINE_ARCHIVE, (unsigned)(uintptr_t)&st };
    CHECK(drift((const void *)open_, a, 2, 0, &eax) == 0 && eax == S_OK);
    unsigned c[2] = { (unsigned)(uintptr_t)st, (unsigned)(uintptr_t)&n };
    CHECK(drift((const void *)count, c, 2, 0, &eax) == 0 && eax == S_OK);
    CHECK(drift((const void *)purge, NULL, 0, 0, &eax) == 0 && eax == S_OK);
    unsigned f[1] = { 0 };
    CHECK(drift((const void *)free_str, f, 1, 0, NULL) == 0);
    unsigned cl[1] = { (unsigned)(uintptr_t)st };
    CHECK(drift((const void *)close_, cl, 1, 0, NULL) == 0);
#endif
}

/* ------------------------------------------------------------------ 2. audio state monitor */

typedef struct IAudioStateMonitor IAudioStateMonitor;
typedef void (CALLBACK *asm_callback_t)(IAudioStateMonitor *, void *);
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAudioStateMonitor *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IAudioStateMonitor *);
    ULONG (WINAPI *Release)(IAudioStateMonitor *);
    HRESULT (WINAPI *RegisterCallback)(IAudioStateMonitor *, asm_callback_t, void *, INT64 *);
    void (WINAPI *UnregisterCallback)(IAudioStateMonitor *, INT64);
    int (WINAPI *GetSoundLevel)(IAudioStateMonitor *);
} IAudioStateMonitorVtbl;
struct IAudioStateMonitor { const IAudioStateMonitorVtbl *lpVtbl; };
static const GUID IID_IAudioStateMonitor_ = { 0x63BD8738, 0xE30D, 0x4C77, { 0xBF, 0x5C, 0x83, 0x4E, 0x87, 0xC6, 0x57, 0xE2 } };
static const GUID IID_IUnknown_ = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IDispatch_ = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static void CALLBACK level_changed(IAudioStateMonitor *m, void *ctx) { (void)m; ++*(int *)ctx; }

static void check_monitor(IAudioStateMonitor *m)
{
    CHECK(m != NULL);
    if (!m) return;
    void *p = NULL;
    CHECK(m->lpVtbl->QueryInterface(m, &IID_IAudioStateMonitor_, &p) == S_OK && p == m);
    if (p) m->lpVtbl->Release(m);
    CHECK(m->lpVtbl->QueryInterface(m, &IID_IUnknown_, &p) == S_OK && p == m);
    if (p) m->lpVtbl->Release(m);
    p = (void *)1;
    CHECK(m->lpVtbl->QueryInterface(m, &IID_IDispatch_, &p) == E_NOINTERFACE && p == NULL);
    CHECK(m->lpVtbl->QueryInterface(m, &IID_IUnknown_, NULL) == E_POINTER);
    CHECK(m->lpVtbl->GetSoundLevel(m) == 2 /* AudioStateMonitorSoundLevel Full */);
    int calls = 0;
    INT64 h1 = -1, h2 = -1;
    CHECK(m->lpVtbl->RegisterCallback(m, NULL, &calls, &h1) == E_INVALIDARG && h1 == 0);
    CHECK(m->lpVtbl->RegisterCallback(m, level_changed, &calls, NULL) == E_POINTER);
    CHECK(m->lpVtbl->RegisterCallback(m, level_changed, &calls, &h1) == S_OK && h1 != 0);
    CHECK(m->lpVtbl->RegisterCallback(m, level_changed, &calls, &h2) == S_OK && h2 != 0 && h2 != h1);
    m->lpVtbl->UnregisterCallback(m, h1);
    m->lpVtbl->UnregisterCallback(m, h1);        /* twice: ignored */
    m->lpVtbl->UnregisterCallback(m, 0x7777);    /* never handed out: ignored */
    CHECK(calls == 0 && m->lpVtbl->GetSoundLevel(m) == 2);
#ifdef __i386__
    unsigned eax = 0, u[3] = { (unsigned)(uintptr_t)m, (unsigned)h2, (unsigned)(h2 >> 32) };
    CHECK(drift((const void *)m->lpVtbl->UnregisterCallback, u, 3, 0, NULL) == 0);
    unsigned g[1] = { (unsigned)(uintptr_t)m };
    CHECK(drift((const void *)m->lpVtbl->GetSoundLevel, g, 1, 0, &eax) == 0 && eax == 2);
#endif
    CHECK(m->lpVtbl->AddRef(m) == 2 && m->lpVtbl->Release(m) == 1);
    CHECK(m->lpVtbl->Release(m) == 0);
}

typedef HRESULT (WINAPI *create0_t)(IAudioStateMonitor **);
typedef HRESULT (WINAPI *create1_t)(int, IAudioStateMonitor **);
typedef HRESULT (WINAPI *create_role_t)(int, int, IAudioStateMonitor **);
typedef HRESULT (WINAPI *create_id_t)(int, const WCHAR *, IAudioStateMonitor **);

static volatile LONG asm_veh_armed;
static volatile DWORD asm_veh_code;
static jmp_buf asm_veh_jb;

static LONG CALLBACK asm_veh(EXCEPTION_POINTERS *ep)
{
    if (!asm_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    asm_veh_armed = 0;
    asm_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(asm_veh_jb, 1);
}

#define CHECK_AV(stmt) do { \
    asm_veh_code = 0; \
    if (setjmp(asm_veh_jb) == 0) { \
        asm_veh_armed = 1; \
        (void)(stmt); \
        asm_veh_armed = 0; \
        CHECK(0); \
    } else { \
        CHECK(asm_veh_code == EXCEPTION_ACCESS_VIOLATION); \
    } \
} while (0)

static void test_audio_state_monitor(void)
{
    HMODULE mc = LoadLibraryA("windows.media.mediacontrol.dll");
    CHECK(mc != NULL);
    if (!mc) return;
    PVOID veh = AddVectoredExceptionHandler(1, asm_veh);
    static const char *const kind[2] = { "Render", "Capture" };
    for (int k = 0; k < 2; k++) {
        char name[96];
        snprintf(name, sizeof name, "Create%sAudioStateMonitor", kind[k]);
        create0_t c0 = (create0_t)GetProcAddress(mc, name);
        snprintf(name, sizeof name, "Create%sAudioStateMonitorForCategory", kind[k]);
        create1_t c1 = (create1_t)GetProcAddress(mc, name);
        snprintf(name, sizeof name, "Create%sAudioStateMonitorForCategoryAndDeviceRole", kind[k]);
        create_role_t cr = (create_role_t)GetProcAddress(mc, name);
        snprintf(name, sizeof name, "Create%sAudioStateMonitorForCategoryAndDeviceId", kind[k]);
        create_id_t ci = (create_id_t)GetProcAddress(mc, name);
        CHECK(c0 && c1 && cr && ci);
        if (!(c0 && c1 && cr && ci)) continue;
        IAudioStateMonitor *m = NULL;
        /* Win11 26100 (35f4c9fac): NULL out raises AV; any category/role and NULL device_id succeed; L"" -> E_OUTOFMEMORY. */
        CHECK_AV(c0(NULL));
        CHECK(c0(&m) == S_OK); check_monitor(m);
        m = NULL;
        CHECK(c1(6 /* AudioCategory_GameEffects */, &m) == S_OK); check_monitor(m);
        m = NULL;
        CHECK(c1(15, &m) == S_OK); check_monitor(m);
        m = NULL;
        CHECK(c1(-1, &m) == S_OK); check_monitor(m);
        CHECK_AV(c1(0, NULL));
        m = NULL;
        CHECK(cr(7 /* GameMedia */, 2 /* eCommunications */, &m) == S_OK); check_monitor(m);
        m = NULL;
        CHECK(cr(7, 3, &m) == S_OK); check_monitor(m);
        m = NULL;
        CHECK(ci(0, L"{0.0.0.00000000}.{1038}", &m) == S_OK); check_monitor(m);
        m = NULL;
        CHECK(ci(0, NULL, &m) == S_OK); check_monitor(m);
        m = (IAudioStateMonitor *)1;
        CHECK(ci(0, L"", &m) == E_OUTOFMEMORY && m == NULL);
        m = NULL;
        CHECK(ci(99, L"x", &m) == S_OK); check_monitor(m);
#ifdef __i386__
        unsigned eax = 0, a[3] = { 7, 1, (unsigned)(uintptr_t)&m };
        CHECK(drift((const void *)cr, a, 3, 0, &eax) == 0 && eax == S_OK);
        if (eax == S_OK && m) m->lpVtbl->Release(m);
        unsigned b[1] = { (unsigned)(uintptr_t)&m };
        CHECK(drift((const void *)c0, b, 1, 0, &eax) == 0 && eax == S_OK);
        if (eax == S_OK && m) m->lpVtbl->Release(m);
#endif
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
}

/* ------------------------------------------------------------------ 3. CRT port I/O, __get_app_type */

#ifdef __i386__
static volatile LONG priv_faults;
static LONG CALLBACK priv_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_PRIVILEGED_INSTRUCTION) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&priv_faults);
    return EXCEPTION_CONTINUE_EXECUTION;
}
#endif

static void test_crt(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL);
    if (!crt) return;
    void (__cdecl *set_type)(int) = (void (__cdecl *)(int))GetProcAddress(crt, "__set_app_type");
    int (__cdecl *get_type)(void) = (int (__cdecl *)(void))GetProcAddress(crt, "__get_app_type");
    CHECK(set_type && get_type);
    if (set_type && get_type) {
        int was = get_type();
        set_type(2 /* _GUI_APP */);
        CHECK(get_type() == 2);
        set_type(1 /* _CONSOLE_APP */);
        CHECK(get_type() == 1);
        set_type(was);
    }
    static const char *const ports[6] = { "_inp", "_inpw", "_inpd", "_outp", "_outpw", "_outpd" };
#ifdef __i386__
    void *h = AddVectoredExceptionHandler(1, priv_handler);
    CHECK(h != NULL);
    int (__cdecl *inp)(unsigned short) = (int (__cdecl *)(unsigned short))GetProcAddress(crt, "_inp");
    unsigned short (__cdecl *inpw)(unsigned short) = (unsigned short (__cdecl *)(unsigned short))GetProcAddress(crt, "_inpw");
    unsigned long (__cdecl *inpd)(unsigned short) = (unsigned long (__cdecl *)(unsigned short))GetProcAddress(crt, "_inpd");
    int (__cdecl *outp)(unsigned short, int) = (int (__cdecl *)(unsigned short, int))GetProcAddress(crt, "_outp");
    unsigned short (__cdecl *outpw)(unsigned short, unsigned short) = (unsigned short (__cdecl *)(unsigned short, unsigned short))GetProcAddress(crt, "_outpw");
    unsigned long (__cdecl *outpd)(unsigned short, unsigned long) = (unsigned long (__cdecl *)(unsigned short, unsigned long))GetProcAddress(crt, "_outpd");
    CHECK(inp && inpw && inpd && outp && outpw && outpd);
    if (inp && inpw && inpd && outp && outpw && outpd) {
        priv_faults = 0;
        CHECK(inp(0x201) == 0 && inpw(0x201) == 0 && inpd(0x201) == 0);
        CHECK(outp(0x378, 0x5A) == 0x5A && outpw(0x378, 0x1234) == 0x1234 && outpd(0x378, 0x12345678) == 0x12345678);
        CHECK(priv_faults == 6);
        unsigned eax = 0, a[2] = { 0x378, 0xA5 };
        CHECK(drift((const void *)outp, a, 2, 1, &eax) == 0 && eax == 0xA5);
        CHECK(drift((const void *)inp, a, 1, 1, &eax) == 0 && eax == 0);
        CHECK(priv_faults == 8);
    }
    /* the legacy CRTs carry them too */
    static const char *const legacy[4] = { "msvcrt40.dll", "msvcr70.dll", "msvcr71.dll", "msvcrtd.dll" };
    for (int d = 0; d < 4; d++) {
        HMODULE l = LoadLibraryA(legacy[d]);
        if (!l) { printf("note: %s not loadable\n", legacy[d]); continue; }
        for (int i = 0; i < 6; i++) CHECK(GetProcAddress(l, ports[i]) != NULL);
    }
    if (h) RemoveVectoredExceptionHandler(h);
#else
    for (int i = 0; i < 6; i++) CHECK(GetProcAddress(crt, ports[i]) == NULL);   /* x64 msvcrt has no port I/O */
#endif
}

/* ------------------------------------------------------------------ 4. tdh */

typedef struct { GUID ProviderGuid; ULONG SchemaSource; ULONG ProviderNameOffset; } trace_provider_info;
typedef struct { ULONG NumberOfProviders; ULONG Padding; trace_provider_info info[1]; } provider_enum_info;
typedef ULONG (WINAPI *enum_src_t)(ULONG, provider_enum_info *, ULONG, ULONG *);
typedef ULONG (WINAPI *enum_all_t)(provider_enum_info *, ULONG *);
typedef ULONG (WINAPI *manifest_mem_t)(const void *, ULONG);

static ULONG count_providers(enum_src_t f, ULONG src, int want_source)
{
    ULONG need = 0;
    if (f(src, NULL, 0, &need) != ERROR_INSUFFICIENT_BUFFER || need < 8) { CHECK(!"size query"); return ~0u; }
    provider_enum_info *b = (provider_enum_info *)HeapAlloc(GetProcessHeap(), 0, need);
    if (!b) return ~0u;
    ULONG need2 = 0;
    CHECK(f(src, b, need - 1, &need2) == ERROR_INSUFFICIENT_BUFFER && need2 == need);
    CHECK(f(src, b, need, &need2) == ERROR_SUCCESS && need2 == need);
    ULONG n = b->NumberOfProviders;
    CHECK(need >= 8 + n * sizeof(trace_provider_info));
    for (ULONG i = 0; i < n; i++) CHECK((int)b->info[i].SchemaSource == want_source && b->info[i].ProviderNameOffset < need);
    HeapFree(GetProcessHeap(), 0, b);
    return n;
}

static void test_tdh(void)
{
    HMODULE tdh = LoadLibraryA("tdh.dll");
    CHECK(tdh != NULL);
    if (!tdh) return;
    enum_src_t by_src = (enum_src_t)GetProcAddress(tdh, "TdhEnumerateProvidersForDecodingSource");
    enum_all_t all = (enum_all_t)GetProcAddress(tdh, "TdhEnumerateProviders");
    manifest_mem_t load = (manifest_mem_t)GetProcAddress(tdh, "TdhLoadManifestFromMemory");
    manifest_mem_t unload = (manifest_mem_t)GetProcAddress(tdh, "TdhUnloadManifestFromMemory");
    CHECK(by_src && all && load && unload);
    if (!(by_src && all && load && unload)) return;

    ULONG need = 0;
    CHECK(by_src(4 /* DecodingSourceMax */, NULL, 0, &need) == ERROR_INVALID_PARAMETER);
    CHECK(by_src(0, NULL, 0, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(by_src(0, NULL, 64, &need) == ERROR_INVALID_PARAMETER);
    ULONG xml = count_providers(by_src, 0, 0), mof = count_providers(by_src, 1, 1);
    CHECK(xml != ~0u && xml >= 6);   /* the kernel and security providers are always known */
    CHECK(mof != ~0u && mof >= 1);   /* Windows Kernel Trace */
    CHECK(by_src(2, NULL, 0, &need) == ERROR_INVALID_PARAMETER && by_src(3, NULL, 0, &need) == ERROR_INVALID_PARAMETER);   /* Win11 */
    ULONG total = 0;
    CHECK(all(NULL, &total) == ERROR_INSUFFICIENT_BUFFER && total >= 8);
    provider_enum_info *b = (provider_enum_info *)HeapAlloc(GetProcessHeap(), 0, total);
    if (b) {
        CHECK(all(b, &total) == ERROR_SUCCESS && b->NumberOfProviders == xml + mof);
        HeapFree(GetProcessHeap(), 0, b);
    }
    CHECK(all(NULL, NULL) == ERROR_INVALID_PARAMETER);

    /* a binary manifest: CRIM header, one provider entry, its (empty) WEVT block */
    static const unsigned char manifest[56] = { 'C', 'R', 'I', 'M', 56, 0, 0, 0, 3, 0, 1, 0, 1, 0, 0, 0,
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 36, 0, 0, 0,
        'W', 'E', 'V', 'T', 20, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0 };
    static const char xml_text[] = "<instrumentationManifest xmlns=\"http://schemas.microsoft.com/win/2004/08/events\"/>";
    unsigned char copy[sizeof manifest];
    memcpy(copy, manifest, sizeof manifest);
    CHECK(unload(manifest, sizeof manifest) == ERROR_SUCCESS);   /* nothing loaded from it: nothing to do */
    CHECK(load(manifest, sizeof manifest) == ERROR_SUCCESS);
    CHECK(unload(copy, sizeof copy) == ERROR_SUCCESS);   /* the same bytes elsewhere */
    CHECK(load(xml_text, sizeof xml_text) == 1465 /* ERROR_XML_PARSE_ERROR */ && unload(xml_text, sizeof xml_text) == ERROR_SUCCESS);
    CHECK(load(manifest, 32) == 1465 && unload(manifest, 32) == 1465);   /* cut short */
    CHECK(load(NULL, 10) == ERROR_INVALID_PARAMETER && load(manifest, 0) == ERROR_INVALID_PARAMETER);
    CHECK(unload(NULL, 10) == ERROR_INVALID_PARAMETER && unload(manifest, 0) == ERROR_INVALID_PARAMETER);
#ifdef __i386__
    unsigned eax = 0, a[4] = { 2, 0, 0, (unsigned)(uintptr_t)&need };
    CHECK(drift((const void *)by_src, a, 4, 0, &eax) == 0 && eax == ERROR_INVALID_PARAMETER);   /* DecodingSourceWPP */
    unsigned u[2] = { (unsigned)(uintptr_t)manifest, sizeof manifest };
    CHECK(drift((const void *)unload, u, 2, 0, &eax) == 0 && eax == ERROR_SUCCESS);
#endif
}

/* ------------------------------------------------------------------ 5. dbghelp SymSrvStoreFile */

typedef PCSTR (WINAPI *store_a_t)(HANDLE, PCSTR, PCSTR, DWORD);
typedef PCWSTR (WINAPI *store_w_t)(HANDLE, PCWSTR, PCWSTR, DWORD);
typedef BOOL (WINAPI *index_string_t)(HANDLE, PCSTR, PCSTR, PSTR, size_t, DWORD);

static void test_symsrv_store(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL);
    if (!dh) return;
    store_a_t store = (store_a_t)GetProcAddress(dh, "SymSrvStoreFile");
    store_w_t storew = (store_w_t)GetProcAddress(dh, "SymSrvStoreFileW");
    index_string_t index_string = (index_string_t)GetProcAddress(dh, "SymSrvGetFileIndexString");
    CHECK(store && storew && index_string);
    if (!(store && storew && index_string)) return;

    char exe[MAX_PATH], tmp[MAX_PATH], srv[2 * MAX_PATH], index[96], want[4 * MAX_PATH];
    CHECK(GetModuleFileNameA(NULL, exe, MAX_PATH) > 0);
    CHECK(GetTempPathA(MAX_PATH, tmp) > 0);
    lstrcatA(tmp, "symstore1038");
    snprintf(srv, sizeof srv, "srv*%s*https://msdl.microsoft.com/download/symbols", tmp);
    CHECK(index_string(GetCurrentProcess(), NULL, exe, index, sizeof index, 0));
    const char *name = strrchr(exe, '\\') ? strrchr(exe, '\\') + 1 : exe;
    snprintf(want, sizeof want, "%s\\%s\\%s\\%s", tmp, name, index, name);
    DeleteFileA(want);

    PCSTR r = store(GetCurrentProcess(), srv, exe, 0);
    CHECK(r && !lstrcmpiA(r, want));
    CHECK(GetFileAttributesA(want) != INVALID_FILE_ATTRIBUTES);
    r = store(GetCurrentProcess(), srv, exe, 0x04 /* SYMSTOREOPT_RETURNINDEX */);
    CHECK(r && !strcmp(r, index));
    SetLastError(0xdead);
    CHECK(store(GetCurrentProcess(), srv, exe, 0) == NULL && GetLastError() == ERROR_FILE_EXISTS);
    r = store(GetCurrentProcess(), srv, exe, 0x40 /* SYMSTOREOPT_PASS_IF_EXISTS */);
    CHECK(r && !lstrcmpiA(r, want));
    r = store(GetCurrentProcess(), tmp, exe, 0x02 /* SYMSTOREOPT_OVERWRITE */);   /* a plain directory store */
    CHECK(r && !lstrcmpiA(r, want));
    char deep[MAX_PATH + 32], deep_want[4 * MAX_PATH];   /* a store whose parents do not exist yet */
    snprintf(deep, sizeof deep, "%s\\deep%lu\\store", tmp, GetTickCount());
    snprintf(deep_want, sizeof deep_want, "%s\\%s\\%s\\%s", deep, name, index, name);
    r = store(GetCurrentProcess(), deep, exe, 0);
    CHECK(r && !lstrcmpiA(r, deep_want) && GetFileAttributesA(deep_want) != INVALID_FILE_ATTRIBUTES);
    DeleteFileA(deep_want);
    SetLastError(0xdead);
    r = store(GetCurrentProcess(), srv, exe, 0x01 /* SYMSTOREOPT_COMPRESS */);
    CHECK(r != NULL && GetLastError() == 0 && GetFileAttributesA(r) != INVALID_FILE_ATTRIBUTES);
    if (r) DeleteFileA(r);
    SetLastError(0xdead);
    CHECK(store(GetCurrentProcess(), "srv*https://example.invalid/symbols", exe, 0) == NULL && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0xdead);
    CHECK(store(GetCurrentProcess(), srv, NULL, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdead);
    CHECK(store(GetCurrentProcess(), NULL, exe, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    char missing[MAX_PATH + 32];
    snprintf(missing, sizeof missing, "%s\\no_such_1038.dll", tmp);
    CHECK(store(GetCurrentProcess(), srv, missing, 0) == NULL && GetLastError() != 0);

    WCHAR wsrv[2 * MAX_PATH], wexe[MAX_PATH], wwant[4 * MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, srv, -1, wsrv, 2 * MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, exe, -1, wexe, MAX_PATH);
    MultiByteToWideChar(CP_ACP, 0, want, -1, wwant, 4 * MAX_PATH);
    PCWSTR rw = storew(GetCurrentProcess(), wsrv, wexe, 0x02);
    CHECK(rw && !lstrcmpiW(rw, wwant));
    SetLastError(0xdead);
    CHECK(storew(GetCurrentProcess(), wsrv, NULL, 0) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
#ifdef __i386__
    unsigned eax = 0, a[4] = { (unsigned)(uintptr_t)GetCurrentProcess(), (unsigned)(uintptr_t)srv, (unsigned)(uintptr_t)exe, 0x04 };
    CHECK(drift((const void *)store, a, 4, 0, &eax) == 0 && eax != 0);
    unsigned w[4] = { (unsigned)(uintptr_t)GetCurrentProcess(), (unsigned)(uintptr_t)wsrv, (unsigned)(uintptr_t)wexe, 0x04 };
    CHECK(drift((const void *)storew, w, 4, 0, &eax) == 0 && eax != 0);
#endif
    DeleteFileA(want);
}

int main(void)
{
    test_wer_store();
    test_audio_state_monitor();
    test_crt();
    test_tdh();
    test_symsrv_store();
    if (fails) { printf("WAVE_1038 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1038 OK\n");
    return 0;
}
