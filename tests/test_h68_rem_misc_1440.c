/*
 * Regression test for Hunt 68 remaining misc fixes:
 *  1. H68-AV-01 (src/dshow_classes.cpp): OOM-guarded locked container insertions
 *     (g_cm_reg_keys, props_, purge_auto_cm_keys_for_cat, g_reg_filters snap/matched).
 *  2. perfhunt1-abi-hotpath.md P3 #4 (src/process_thread.cpp): O(T) hash-set dedup
 *     in tt_suspend_process_threads when done > 16 (with dynamic thread spawns).
 *  3. SIB-PH1-LCK-09 (src/kernel32_vm.cpp): single-flight off-lock /proc/self/maps
 *     sealing + UnwindUndo cleanup in tt_vm_seal_above_user_limit (SuspendThread +
 *     TerminateThread safety on 32-bit non-LAA).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <strmif.h>
#include <amstream.h>
#include <qedit.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

DEFINE_GUID(T_CLSID_SystemDeviceEnum,       0x62be5d10, 0x60eb, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_AudioRendererCategory,  0xe0f158e1, 0xcb04, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_LegacyAmFilterCategory, 0x083863f1, 0x70de, 0x11d0, 0xbd, 0x40, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_VideoCompressorCat,     0x33d9a760, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_FilterMapper2,          0xcda42200, 0xbd88, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_AMMultiMediaStream,     0x49c47ce5, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_CLSID_AMTimeline,             0x78530b75, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);

/* ---- 1. DirectShow locked container paths (H68-AV-01) ---- */
static void test_dshow_containers(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr));

    ICreateDevEnum *de = NULL;
    hr = CoCreateInstance(&T_CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&de);
    CHECK(hr == S_OK && de != NULL);
    if (de) {
        /* Exercise @device:cm: moniker PropertyBag::Write -> g_cm_reg_keys + props_ */
        IBindCtx *bc = NULL;
        hr = CreateBindCtx(0, &bc);
        CHECK(hr == S_OK && bc != NULL);
        if (bc) {
            for (int k = 0; k < 20; k++) {
                WCHAR dn[160];
                wsprintfW(dn, L"@device:cm:{E0F158E1-CB04-11D0-BD4E-00A0C911CE86}\\h68_cm_key_%d", k);
                IMoniker *mk = NULL;
                ULONG eaten = 0;
                hr = MkParseDisplayName(bc, dn, &eaten, &mk);
                if (hr == S_OK && mk) {
                    IPropertyBag *bag = NULL;
                    if (IMoniker_BindToStorage(mk, bc, NULL, &IID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                        for (int p = 0; p < 12; p++) {
                            WCHAR pname[32];
                            wsprintfW(pname, L"Prop_%d", p);
                            VARIANT v;
                            VariantInit(&v);
                            v.vt = VT_I4;
                            v.lVal = k * 100 + p;
                            CHECK(IPropertyBag_Write(bag, pname, &v) == S_OK);
                        }
                        VARIANT r;
                        VariantInit(&r);
                        CHECK(IPropertyBag_Read(bag, L"Prop_11", &r, NULL) == S_OK);
                        CHECK(r.vt == VT_I4 && r.lVal == k * 100 + 11);
                        VariantClear(&r);
                        IPropertyBag_Release(bag);
                    }
                    IMoniker_Release(mk);
                }
            }
            IBindCtx_Release(bc);
        }

        /* Re-enumerate AudioRendererCategory (exercises purge_auto_cm_keys_for_cat + g_reg_filters snap) */
        const GUID *cats[3] = { &T_CLSID_AudioRendererCategory, &T_CLSID_LegacyAmFilterCategory, &T_CLSID_VideoCompressorCat };
        for (int c = 0; c < 3; c++) {
            IEnumMoniker *em = NULL;
            hr = ICreateDevEnum_CreateClassEnumerator(de, cats[c], &em, 0);
            CHECK(hr == S_OK || hr == S_FALSE);
            if (em) {
                IMoniker *mk = NULL;
                ULONG got = 0;
                if (IEnumMoniker_Next(em, 1, &mk, &got) == S_OK && got == 1 && mk) {
                    IPropertyBag *bag = NULL;
                    if (IMoniker_BindToStorage(mk, NULL, NULL, &IID_IPropertyBag, (void **)&bag) == S_OK && bag) {
                        VARIANT v;
                        VariantInit(&v);
                        v.vt = VT_I4;
                        v.lVal = 42 + c;
                        CHECK(IPropertyBag_Write(bag, L"H68CustomProp", &v) == S_OK);
                        VariantInit(&v);
                        CHECK(IPropertyBag_Read(bag, L"H68CustomProp", &v, NULL) == S_OK && v.vt == VT_I4 && v.lVal == 42 + c);
                        VariantClear(&v);
                        IPropertyBag_Release(bag);
                    }
                    IMoniker_Release(mk);
                }
                IEnumMoniker_Release(em);
            }
        }
        ICreateDevEnum_Release(de);
    }

    /* FilterMapper2::EnumMatchingFilters (exercises matched under g_reg_lock) */
    IFilterMapper2 *fm2 = NULL;
    hr = CoCreateInstance(&T_CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm2);
    CHECK(hr == S_OK && fm2 != NULL);
    if (fm2) {
        IEnumMoniker *em = NULL;
        hr = IFilterMapper2_EnumMatchingFilters(fm2, &em, 0, FALSE, 0, FALSE, 0, NULL, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL);
        CHECK(hr == S_OK && em != NULL);
        if (em) IEnumMoniker_Release(em);
        IFilterMapper2_Release(fm2);
    }

    /* AMTimeline::AddGroup / RemGroupFromList / timeline destruction detachment */
    IAMTimeline *tl = NULL;
    hr = CoCreateInstance(&T_CLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &IID_IAMTimeline, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL);
    if (tl) {
        IAMTimelineObj *grp = NULL;
        CHECK(IAMTimeline_CreateEmptyNode(tl, &grp, TIMELINE_MAJOR_TYPE_GROUP) == S_OK && grp != NULL);
        if (grp) {
            CHECK(IAMTimeline_AddGroup(tl, grp) == S_OK);
            LONG cnt = 0;
            CHECK(IAMTimeline_GetGroupCount(tl, &cnt) == S_OK && cnt == 1);
            CHECK(IAMTimeline_RemGroupFromList(tl, grp) == S_OK);
            CHECK(IAMTimeline_AddGroup(tl, grp) == S_OK);
            /* Release timeline while grp still alive: ~AMTimeline must detach grp cleanly */
            IAMTimeline_Release(tl);
            tl = NULL;
            IAMTimelineGroup *g2 = NULL;
            if (IAMTimelineObj_QueryInterface(grp, &IID_IAMTimelineGroup, (void **)&g2) == S_OK && g2) {
                IAMTimeline *got_tl = (IAMTimeline *)(uintptr_t)0xdead;
                HRESULT ghr = IAMTimelineGroup_GetTimeline(g2, &got_tl);
                CHECK(FAILED(ghr) || got_tl == NULL);
                if (SUCCEEDED(ghr) && got_tl) IAMTimeline_Release(got_tl);
                IAMTimelineGroup_Release(g2);
            }
            IAMTimelineObj_Release(grp);
        }
        if (tl) IAMTimeline_Release(tl);
    }

    /* AMMultiMediaStream / MediaStreamFilterImpl guarded streams_ snapshots (GetMediaStream, SupportSeeking, state transitions) */
    IAMMultiMediaStream *amm = NULL;
    hr = CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&amm);
    CHECK(hr == S_OK && amm != NULL);
    if (amm) {
        CHECK(IAMMultiMediaStream_Initialize(amm, STREAMTYPE_READ, 0, NULL) == S_OK);
        IMediaStream *vs = NULL, *as = NULL;
        CHECK(IAMMultiMediaStream_AddMediaStream(amm, NULL, &MSPID_PrimaryVideo, 0, &vs) == S_OK && vs != NULL);
        CHECK(IAMMultiMediaStream_AddMediaStream(amm, NULL, &MSPID_PrimaryAudio, 0, &as) == S_OK && as != NULL);
        IMediaStreamFilter *msf = NULL;
        CHECK(IAMMultiMediaStream_GetFilter(amm, &msf) == S_OK && msf != NULL);
        if (msf) {
            IMediaStream *found = NULL;
            CHECK(IMediaStreamFilter_GetMediaStream(msf, &MSPID_PrimaryVideo, &found) == S_OK && found != NULL);
            if (found) IMediaStream_Release(found);
            (void)IMediaStreamFilter_SupportSeeking(msf, FALSE);
            IBaseFilter *bf = NULL;
            if (IMediaStreamFilter_QueryInterface(msf, &IID_IBaseFilter, (void **)&bf) == S_OK && bf) {
                IEnumPins *ep = NULL;
                CHECK(IBaseFilter_EnumPins(bf, &ep) == S_OK && ep != NULL);
                if (ep) IEnumPins_Release(ep);
                CHECK(IBaseFilter_Pause(bf) == S_OK);
                CHECK(IBaseFilter_Run(bf, 0) == S_OK);
                CHECK(IBaseFilter_Stop(bf) == S_OK);
                IBaseFilter_Release(bf);
            }
            IMediaStreamFilter_Release(msf);
        }
        if (vs) IMediaStream_Release(vs);
        if (as) IMediaStream_Release(as);
        IAMMultiMediaStream_Release(amm);
    }

    CoUninitialize();
}

/* ---- 2. NtSuspendProcess / NtResumeProcess with >16 threads + dynamic spawn (P3 #4) ---- */
static volatile LONG g_child_stop;
static volatile LONG g_child_ready;
static volatile LONG g_child_ticks;

static DWORD WINAPI child_worker(void *arg)
{
    (void)arg;
    InterlockedIncrement(&g_child_ready);
    while (!InterlockedCompareExchange(&g_child_stop, 0, 0)) {
        InterlockedIncrement(&g_child_ticks);
        Sleep(2);
    }
    return 0;
}

static DWORD WINAPI child_ephemeral(void *arg)
{
    (void)arg;
    InterlockedIncrement(&g_child_ticks);
    Sleep(5);
    return 0;
}

static DWORD WINAPI child_spawner(void *arg)
{
    (void)arg;
    InterlockedIncrement(&g_child_ready);
    while (!InterlockedCompareExchange(&g_child_stop, 0, 0)) {
        HANDLE h = CreateThread(NULL, 0, child_ephemeral, NULL, 0, NULL);
        if (h) {
            WaitForSingleObject(h, 5000);
            CloseHandle(h);
        }
        Sleep(3);
    }
    return 0;
}

static int run_child_suspend(const wchar_t *ev_name)
{
    HANDLE ev_ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name);
    wchar_t stop_name[128];
    wsprintfW(stop_name, L"%s_stop", ev_name);
    HANDLE ev_stop = OpenEventW(SYNCHRONIZE, FALSE, stop_name);
    if (!ev_ready || !ev_stop) return 2;

    enum { N_WORKERS = 28 };
    HANDLE ths[N_WORKERS + 1];
    int n = 0;
    for (int i = 0; i < N_WORKERS; i++) {
        ths[n] = CreateThread(NULL, 0, child_worker, NULL, 0, NULL);
        if (ths[n]) n++;
    }
    ths[n] = CreateThread(NULL, 0, child_spawner, NULL, 0, NULL);
    if (ths[n]) n++;

    DWORD t0 = GetTickCount();
    while (InterlockedCompareExchange(&g_child_ready, 0, 0) < n && GetTickCount() - t0 < 5000)
        Sleep(5);
    SetEvent(ev_ready);

    WaitForSingleObject(ev_stop, 15000);
    InterlockedExchange(&g_child_stop, 1);
    for (int i = 0; i < n; i++) {
        WaitForSingleObject(ths[i], 10000);
        CloseHandle(ths[i]);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_stop);
    return 0;
}

static void test_suspend_process_many_threads(void)
{
    typedef LONG (WINAPI *nt_proc_t)(HANDLE);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    nt_proc_t pSuspend = (nt_proc_t)GetProcAddress(ntdll, "NtSuspendProcess");
    nt_proc_t pResume = (nt_proc_t)GetProcAddress(ntdll, "NtResumeProcess");
    CHECK(pSuspend != NULL && pResume != NULL);
    if (!pSuspend || !pResume) return;

    wchar_t exe[MAX_PATH], ev_name[128], stop_name[128], cmd[MAX_PATH + 192];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(ev_name, L"Local\\h68_susp_ready_%lu", (unsigned long)GetCurrentProcessId());
    wsprintfW(stop_name, L"%s_stop", ev_name);
    HANDLE ev_ready = CreateEventW(NULL, TRUE, FALSE, ev_name);
    HANDLE ev_stop = CreateEventW(NULL, TRUE, FALSE, stop_name);
    CHECK(ev_ready != NULL && ev_stop != NULL);
    if (!ev_ready || !ev_stop) return;

    wsprintfW(cmd, L"\"%s\" --child-suspend %s", exe, ev_name);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok);
    if (ok) {
        CHECK(WaitForSingleObject(ev_ready, 10000) == WAIT_OBJECT_0);
        for (int r = 0; r < 5; r++) {
            LONG st = pSuspend(pi.hProcess);
            CHECK(st == 0);
            Sleep(15);
            st = pResume(pi.hProcess);
            CHECK(st == 0);
            Sleep(10);
        }
        SetEvent(ev_stop);
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0);
        DWORD ec = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(ev_ready);
    CloseHandle(ev_stop);
}

/* ---- 3. High-VMA single-flight sealing + SuspendThread / TerminateThread safety (SIB-PH1-LCK-09) ---- */
static LONGLONG (WINAPI *g_punch)(int, DWORD);
static ULONG_PTR g_max_addr;
static volatile LONG g_seal_stop;
static volatile LONG g_seal_iters;
static volatile LONG g_seal_oob;

static DWORD WINAPI seal_worker_proc(void *arg)
{
    int loops = (int)(intptr_t)arg;
    for (int i = 0; (loops < 0 || i < loops) && !InterlockedCompareExchange(&g_seal_stop, 0, 0); i++) {
        if (g_punch && sizeof(void *) == 4) (void)g_punch(47, 0);
        void *p = VirtualAlloc(NULL, 0x100000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            if ((ULONG_PTR)p > g_max_addr) InterlockedIncrement(&g_seal_oob);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        InterlockedIncrement(&g_seal_iters);
    }
    return 0;
}

static void test_high_seal_suspend_and_terminate(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    g_max_addr = (ULONG_PTR)si.lpMaximumApplicationAddress;

    if (sizeof(void *) == 4) {
        g_punch = (LONGLONG (WINAPI *)(int, DWORD))GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "TitaniaTestHook");
    }

    g_seal_stop = 0;
    g_seal_iters = 0;
    g_seal_oob = 0;

    enum { N_SEAL = 4 };
    HANDLE workers[N_SEAL];
    for (int i = 0; i < N_SEAL; i++) {
        workers[i] = CreateThread(NULL, 0, seal_worker_proc, (void *)(intptr_t)-1, 0, NULL);
        CHECK(workers[i] != NULL);
    }

    /* Repeatedly SuspendThread / ResumeThread workers while they punch high holes + reseal */
    for (int round = 0; round < 30; round++) {
        HANDLE w = workers[round % N_SEAL];
        if (!w) continue;
        DWORD t0 = GetTickCount();
        DWORD prev = SuspendThread(w);
        DWORD elapsed = GetTickCount() - t0;
        CHECK(prev != (DWORD)-1);
        CHECK(elapsed < 2000);
        if (prev != (DWORD)-1) {
            CHECK(ResumeThread(w) != (DWORD)-1);
        }
        Sleep(2);
    }

    /* Repeatedly terminate workers mid-seal loop to verify UnwindUndo releases single-flight gate + closes fd with no leak */
    for (int term_round = 0; term_round < 6; term_round++) {
        HANDLE victim = (term_round == 0) ? workers[0] : CreateThread(NULL, 0, seal_worker_proc, (void *)(intptr_t)-1, 0, NULL);
        if (term_round == 0) workers[0] = NULL;
        CHECK(victim != NULL);
        if (victim) {
            Sleep(2);
            CHECK(TerminateThread(victim, 1));
            CHECK(WaitForSingleObject(victim, 5000) == WAIT_OBJECT_0);
            CloseHandle(victim);
        }
    }

    InterlockedExchange(&g_seal_stop, 1);
    for (int i = 1; i < N_SEAL; i++) {
        if (workers[i]) {
            CHECK(WaitForSingleObject(workers[i], 10000) == WAIT_OBJECT_0);
            CloseHandle(workers[i]);
        }
    }

    /* Verify sealing gate is NOT stuck after TerminateThread: punch + VirtualAlloc succeeds in-bounds */
    if (g_punch && sizeof(void *) == 4) {
        LONGLONG h = g_punch(47, 0);
        CHECK(h > (LONGLONG)g_max_addr);
    }
    void *p = VirtualAlloc(NULL, 0x200000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(p != NULL && (ULONG_PTR)p <= g_max_addr);
    if (p) CHECK(VirtualFree(p, 0, MEM_RELEASE));
    CHECK(g_seal_iters > 0);
    CHECK(g_seal_oob == 0);
}

int main(void)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc >= 3 && wcscmp(argv[1], L"--child-suspend") == 0) {
        int rc = run_child_suspend(argv[2]);
        LocalFree(argv);
        return rc;
    }
    if (argv) LocalFree(argv);

    test_dshow_containers();
    test_suspend_process_many_threads();
    test_high_seal_suspend_and_terminate();

    if (fails) {
        printf("TEST_H68_REM_MISC_1440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H68_REM_MISC_1440 OK\n");
    return 0;
}
