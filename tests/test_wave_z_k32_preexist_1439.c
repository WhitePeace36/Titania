/* Wave Z (1439): kernel32:process CREATE_SUSPENDED PEB/TEB pre-resume state & remote-thread restore
 * + actctx Section 1 (ACTIVATION_CONTEXT_SECTION_ASSEMBLY_INFORMATION) Win11 10.0.26100 parity. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct {
    NTSTATUS ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PBI_;
typedef struct {
    NTSTATUS ExitStatus;
    void *TebBaseAddress;
    struct { HANDLE UniqueProcess, UniqueThread; } ClientId;
    ULONG_PTR AffinityMask;
    LONG Priority, BasePriority;
} TBI_;

#ifdef _WIN64
#define OFF_PEB_IMAGEBASE   0x010
#define OFF_PEB_LDR         0x018
#define OFF_PEB_PROCHEAP    0x030
#define OFF_PEB_FASTPEBLOCK 0x038
#define OFF_PEB_TLSBM       0x078
#define OFF_PEB_TLSEXPBM    0x238
#define OFF_PEB_LOADERLOCK  0x110
#define OFF_PEB_OSMAJOR     0x118
#define OFF_TEB_PEB         0x060
#define OFF_TEB_LCID        0x108
#define OFF_TEB_TLSEXP      0x1780
#define OFF_TEB_FLS         0x17C8
#else
#define OFF_PEB_IMAGEBASE   0x008
#define OFF_PEB_LDR         0x00C
#define OFF_PEB_PROCHEAP    0x018
#define OFF_PEB_FASTPEBLOCK 0x01C
#define OFF_PEB_TLSBM       0x040
#define OFF_PEB_TLSEXPBM    0x150
#define OFF_PEB_LOADERLOCK  0x0A0
#define OFF_PEB_OSMAJOR     0x0A4
#define OFF_TEB_PEB         0x030
#define OFF_TEB_LCID        0x0C4
#define OFF_TEB_TLSEXP      0x0F94
#define OFF_TEB_FLS         0x0FB4
#endif

static void *read_ptr(const BYTE *buf, size_t off)
{
    void *p = NULL;
    memcpy(&p, buf + off, sizeof p);
    return p;
}

static ULONG read_u32(const BYTE *buf, size_t off)
{
    ULONG v = 0;
    memcpy(&v, buf + off, sizeof v);
    return v;
}

static DWORD WINAPI remote_probe_fn(void *arg)
{
    (void)arg;
    HANDLE hp = GetProcessHeap();
    if (!hp) return 11;
    void *p = HeapAlloc(hp, HEAP_ZERO_MEMORY, 32);
    if (!p) return 12;
    HeapFree(hp, 0, p);
    return 42;
}

static int run_child_verify(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nqit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    nqip_t pNqip = (nqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    nqit_t pNqit = (nqit_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    if (!pNqip || !pNqit) return 2;

    PBI_ pbi = {};
    TBI_ tbi = {};
    if (pNqip(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) != 0 || !pbi.PebBaseAddress) return 3;
    if (pNqit(GetCurrentThread(), 0, &tbi, sizeof tbi, NULL) != 0 || !tbi.TebBaseAddress) return 4;

    const BYTE *peb = (const BYTE *)pbi.PebBaseAddress;
    const BYTE *teb = (const BYTE *)tbi.TebBaseAddress;
    if (!read_ptr(peb, OFF_PEB_LDR)) return 5;
    if (!read_ptr(peb, OFF_PEB_FASTPEBLOCK)) return 6;
    if (!read_ptr(peb, OFF_PEB_TLSBM)) return 7;
    if (!read_ptr(peb, OFF_PEB_TLSEXPBM)) return 8;
    if (!read_ptr(peb, OFF_PEB_LOADERLOCK)) return 9;
    HANDLE hp = GetProcessHeap();
    if (!hp || read_ptr(peb, OFF_PEB_PROCHEAP) != hp) return 10;
    if (read_u32(teb, OFF_TEB_LCID) == 0) return 11;
    if (!read_ptr(teb, OFF_TEB_TLSEXP)) return 12;

    DWORD ti = TlsAlloc();
    if (ti == TLS_OUT_OF_INDEXES) return 13;
    TlsSetValue(ti, (void *)(ULONG_PTR)0x55AAu);
    if (TlsGetValue(ti) != (void *)(ULONG_PTR)0x55AAu) return 14;
    TlsFree(ti);

    DWORD fi = FlsAlloc(NULL);
    if (fi == FLS_OUT_OF_INDEXES) return 15;
    FlsSetValue(fi, (void *)(ULONG_PTR)0x77BBu);
    if (FlsGetValue(fi) != (void *)(ULONG_PTR)0x77BBu) return 16;
    if (!read_ptr(teb, OFF_TEB_FLS)) return 17;
    FlsFree(fi);
    return 0;
}

static void test_suspended_peb_teb(const char *exe)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *nqip_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *nqit_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    nqip_t pNqip = (nqip_t)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    nqit_t pNqit = (nqit_t)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    CHECK(pNqip && pNqit, "NtQueryInformationProcess/Thread missing");
    if (!pNqip || !pNqit) return;

    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child", exe);

    /* 1. CREATE_SUSPENDED: PEB loader/heap/TLS and TEB locale/TLS-exp/FLS must be NULL/0 until ResumeThread */
    {
        STARTUPINFOA si = {};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA(CREATE_SUSPENDED) failed err=%lu", GetLastError());
        if (ok) {
            CONTEXT ctx = {};
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(suspended) err=%lu", GetLastError());

            PBI_ pbi = {};
            TBI_ tbi = {};
            CHECK(pNqip(pi.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress != NULL,
                  "NtQueryInformationProcess(suspended) failed");
            CHECK(pNqit(pi.hThread, 0, &tbi, sizeof tbi, NULL) == 0 && tbi.TebBaseAddress != NULL,
                  "NtQueryInformationThread(suspended) failed");

            BYTE peb_buf[0x300] = {};
            BYTE teb_buf[0x1800] = {};
            SIZE_T got = 0;
            CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got) && got == sizeof peb_buf,
                  "ReadProcessMemory(PEB) failed err=%lu", GetLastError());
            CHECK(ReadProcessMemory(pi.hProcess, tbi.TebBaseAddress, teb_buf, sizeof teb_buf, &got) && got == sizeof teb_buf,
                  "ReadProcessMemory(TEB) failed err=%lu", GetLastError());

            CHECK(read_ptr(peb_buf, OFF_PEB_IMAGEBASE) != NULL, "suspended PEB.ImageBaseAddress is NULL");
            CHECK(read_u32(peb_buf, OFF_PEB_OSMAJOR) != 0, "suspended PEB.OSMajorVersion is 0");
            CHECK(read_ptr(peb_buf, OFF_PEB_LDR) == NULL, "suspended PEB.Ldr=%p want NULL", read_ptr(peb_buf, OFF_PEB_LDR));
            CHECK(read_ptr(peb_buf, OFF_PEB_FASTPEBLOCK) == NULL, "suspended PEB.FastPebLock=%p want NULL", read_ptr(peb_buf, OFF_PEB_FASTPEBLOCK));
            CHECK(read_ptr(peb_buf, OFF_PEB_TLSBM) == NULL, "suspended PEB.TlsBitmap=%p want NULL", read_ptr(peb_buf, OFF_PEB_TLSBM));
            CHECK(read_ptr(peb_buf, OFF_PEB_TLSEXPBM) == NULL, "suspended PEB.TlsExpansionBitmap=%p want NULL", read_ptr(peb_buf, OFF_PEB_TLSEXPBM));
            CHECK(read_ptr(peb_buf, OFF_PEB_LOADERLOCK) == NULL, "suspended PEB.LoaderLock=%p want NULL", read_ptr(peb_buf, OFF_PEB_LOADERLOCK));
            CHECK(read_ptr(peb_buf, OFF_PEB_PROCHEAP) == NULL, "suspended PEB.ProcessHeap=%p want NULL", read_ptr(peb_buf, OFF_PEB_PROCHEAP));

            CHECK(read_ptr(teb_buf, OFF_TEB_PEB) == pbi.PebBaseAddress, "suspended TEB.Peb mismatch");
            CHECK(read_u32(teb_buf, OFF_TEB_LCID) == 0, "suspended TEB.CurrentLocale=%#lx want 0", (unsigned long)read_u32(teb_buf, OFF_TEB_LCID));
            CHECK(read_ptr(teb_buf, OFF_TEB_TLSEXP) == NULL, "suspended TEB.TlsExpansionSlots=%p want NULL", read_ptr(teb_buf, OFF_TEB_TLSEXP));
            CHECK(read_ptr(teb_buf, OFF_TEB_FLS) == NULL, "suspended TEB.FlsSlots=%p want NULL", read_ptr(teb_buf, OFF_TEB_FLS));

            CHECK(ResumeThread(pi.hThread) == 1, "ResumeThread failed err=%lu", GetLastError());
            CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0, "child wait timeout");
            DWORD ec = 999;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "resumed child verify failed ec=%lu", (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* 2. CreateRemoteThread into a still-suspended child restores PEB/TEB so the remote thread runs cleanly */
    {
        STARTUPINFOA si = {};
        si.cb = sizeof si;
        PROCESS_INFORMATION pi = {};
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessA(remote-thread) failed err=%lu", GetLastError());
        if (ok) {
            CONTEXT ctx = {};
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(rt) err=%lu", GetLastError());

            PBI_ pbi = {};
            CHECK(pNqip(pi.hProcess, 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress != NULL, "nqip(rt) failed");
            BYTE peb_buf[0x300] = {};
            SIZE_T got = 0;
            CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got), "rpm(rt-pre) failed");
            CHECK(read_ptr(peb_buf, OFF_PEB_LDR) == NULL && read_ptr(peb_buf, OFF_PEB_PROCHEAP) == NULL,
                  "rt-pre PEB not hidden ldr=%p heap=%p", read_ptr(peb_buf, OFF_PEB_LDR), read_ptr(peb_buf, OFF_PEB_PROCHEAP));

            void *child_base = read_ptr(peb_buf, OFF_PEB_IMAGEBASE);
            void *my_base = (void *)GetModuleHandleA(NULL);
            LPTHREAD_START_ROUTINE rfn = (LPTHREAD_START_ROUTINE)((BYTE *)child_base + ((BYTE *)(void *)remote_probe_fn - (BYTE *)my_base));
            HANDLE rt = CreateRemoteThread(pi.hProcess, NULL, 0, rfn, NULL, 0, NULL);
            CHECK(rt != NULL, "CreateRemoteThread(suspended child) failed err=%lu", GetLastError());
            if (rt) {
                CHECK(WaitForSingleObject(rt, 10000) == WAIT_OBJECT_0, "remote thread timeout");
                DWORD rec = 0;
                CHECK(GetExitCodeThread(rt, &rec) && rec == 42, "remote thread exit=%lu want 42", (unsigned long)rec);
                CloseHandle(rt);
                memset(peb_buf, 0, sizeof peb_buf);
                CHECK(ReadProcessMemory(pi.hProcess, pbi.PebBaseAddress, peb_buf, sizeof peb_buf, &got), "rpm(rt-post) failed");
                CHECK(read_ptr(peb_buf, OFF_PEB_LDR) != NULL && read_ptr(peb_buf, OFF_PEB_PROCHEAP) != NULL,
                      "rt-post PEB not restored ldr=%p heap=%p", read_ptr(peb_buf, OFF_PEB_LDR), read_ptr(peb_buf, OFF_PEB_PROCHEAP));
            }
            TerminateProcess(pi.hProcess, 0);
            WaitForSingleObject(pi.hProcess, 10000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

static void test_actctx_section1(void)
{
    char tmp[MAX_PATH] = {}, dir[MAX_PATH] = {};
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0, "GetTempPathA failed");
    snprintf(dir, sizeof dir, "%sw1439_actctx_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    char app_m[MAX_PATH], asm_m[MAX_PATH], dll_p[MAX_PATH];
    snprintf(app_m, sizeof app_m, "%s\\app.manifest", dir);
    snprintf(asm_m, sizeof asm_m, "%s\\w1439_priv_asm.manifest", dir);
    snprintf(dll_p, sizeof dll_p, "%s\\w1439_priv.dll", dir);

    const char *app_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"w1439_root_app\" version=\"2.0.0.0\" processorArchitecture=\"*\"/>\n"
        "  <dependency><dependentAssembly>\n"
        "    <assemblyIdentity type=\"win32\" name=\"w1439_priv_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "  </dependentAssembly></dependency>\n"
        "</assembly>\n";
    const char *asm_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"w1439_priv_asm\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "  <file name=\"w1439_priv.dll\"/>\n"
        "</assembly>\n";

    DWORD wn = 0;
    HANDLE hf = CreateFileA(app_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, app_xml, (DWORD)strlen(app_xml), &wn, NULL); CloseHandle(hf); }
    hf = CreateFileA(asm_m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, asm_xml, (DWORD)strlen(asm_xml), &wn, NULL); CloseHandle(hf); }
    hf = CreateFileA(dll_p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "MZ", 2, &wn, NULL); CloseHandle(hf); }

    ACTCTXA ac = {};
    ac.cbSize = sizeof ac;
    ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID;
    ac.lpSource = app_m;
    ac.lpAssemblyDirectory = dir;
    HANDLE hctx = CreateActCtxA(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA failed err=%lu", GetLastError());
    if (hctx != INVALID_HANDLE_VALUE) {
        ULONG_PTR ck = 0;
        CHECK(ActivateActCtx(hctx, &ck), "ActivateActCtx failed");

        typedef NTSTATUS (WINAPI *rtl_find_t)(ULONG, const void *, ULONG, const USTR_ *, void *);
        rtl_find_t pRtlFind = (rtl_find_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlFindActivationContextSectionString");

        /* Bare short name must fail with ERROR_SXS_KEY_NOT_FOUND / STATUS_SXS_KEY_NOT_FOUND (Win11 26100) */
        ACTCTX_SECTION_KEYED_DATA kd = {};
        kd.cbSize = sizeof kd;
        SetLastError(0);
        BOOL ok_bare = FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, 1, L"w1439_priv_asm", &kd);
        CHECK(!ok_bare && GetLastError() == 14007, "sec1 bare ok=%d err=%lu want 14007", ok_bare, GetLastError());
        if (pRtlFind) {
            WCHAR bare_w[] = L"w1439_priv_asm";
            USTR_ us = { (USHORT)(wcslen(bare_w) * 2), (USHORT)sizeof bare_w, bare_w };
            memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
            NTSTATUS st = pRtlFind(0, NULL, 1, &us, &kd);
            CHECK(st == (NTSTATUS)0xC0150008, "RtlFind sec1 bare st=%#lx want STATUS_SXS_KEY_NOT_FOUND", (unsigned long)st);
        }

        /* Full canonical encoded assembly identity succeeds (case-insensitive) for dependent (roster 2) and root (roster 1) */
        const WCHAR *dep_id = L"w1439_priv_asm,processorArchitecture=\"*\",type=\"win32\",version=\"1.0.0.0\"";
        const WCHAR *dep_id_up = L"W1439_PRIV_ASM,PROCESSORARCHITECTURE=\"*\",TYPE=\"WIN32\",VERSION=\"1.0.0.0\"";
        const WCHAR *root_id = L"w1439_root_app,processorArchitecture=\"*\",type=\"win32\",version=\"2.0.0.0\"";

        memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
        BOOL ok_dep = FindActCtxSectionStringW(FIND_ACTCTX_SECTION_KEY_RETURN_FLAGS, NULL, 1, dep_id, &kd);
        CHECK(ok_dep && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 2 && kd.ulFlags == 0,
              "sec1 dep ok=%d data=%p roster=%lu flags=%lu", ok_dep, kd.lpData, (unsigned long)kd.ulAssemblyRosterIndex, (unsigned long)kd.ulFlags);

        memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
        BOOL ok_up = FindActCtxSectionStringW(0, NULL, 1, dep_id_up, &kd);
        CHECK(ok_up && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 2,
              "sec1 dep upper ok=%d roster=%lu", ok_up, (unsigned long)kd.ulAssemblyRosterIndex);

        memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
        BOOL ok_root = FindActCtxSectionStringW(0, NULL, 1, root_id, &kd);
        CHECK(ok_root && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 1,
              "sec1 root ok=%d roster=%lu", ok_root, (unsigned long)kd.ulAssemblyRosterIndex);

        if (pRtlFind) {
            WCHAR dep_buf[128];
            lstrcpynW(dep_buf, dep_id, 128);
            USTR_ us = { (USHORT)(wcslen(dep_buf) * 2), (USHORT)sizeof dep_buf, dep_buf };
            memset(&kd, 0, sizeof kd); kd.cbSize = sizeof kd;
            NTSTATUS st = pRtlFind(0, NULL, 1, &us, &kd);
            CHECK(st == 0 && kd.lpData != NULL && kd.ulAssemblyRosterIndex == 2,
                  "RtlFind sec1 dep st=%#lx roster=%lu", (unsigned long)st, (unsigned long)kd.ulAssemblyRosterIndex);
        }

        DeactivateActCtx(0, ck);
        ReleaseActCtx(hctx);
    }

    DeleteFileA(dll_p);
    DeleteFileA(asm_m);
    DeleteFileA(app_m);
    RemoveDirectoryA(dir);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child") == 0)
        return run_child_verify();

    char exe[MAX_PATH] = {};
    CHECK(GetModuleFileNameA(NULL, exe, MAX_PATH) > 0, "GetModuleFileNameA failed");
    test_suspended_peb_teb(exe);
    test_actctx_section1();

    if (g_fail) {
        fprintf(stderr, "WAVE_Z_K32_PREEXIST_1439 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_Z_K32_PREEXIST_1439 OK\n");
    return 0;
}
