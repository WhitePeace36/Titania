/*
 * sweep27_oracle.c - Sweep Pack 27: All Remaining NT/Win32 Info-Class &
 *                    Two-Call cbSize Sweeps on Live Valid Handles
 *
 * Strictly OFFLINE, headless, and CI-safe. Sweeps valid handles across
 * buffer-size ladders {0, 4, 8, 64, 512} and emits compact, deterministic,
 * host-independent invariants (NTSTATUS / BOOL+GLE / ReturnLength>0 /
 * IoStatus.Information>0 / exact struct sizes).
 *
 * Covers 8 core subsystems (~215 compact multi-size probes = ~1,000 calls):
 *   1. NtQueryInformationFile (cls = 1..75) on real open file handle
 *   2. NtQueryVolumeInformationFile (cls = 1..12) on real open file handle
 *   3. NtQueryObject (cls = 0..6) on real Event & File handles
 *   4. NtQueryVirtualMemory (cls = 0..10) on private VM & EXE image
 *   5. NtQuerySection (cls = 0..5) on real anonymous section handle
 *   6. GetTokenInformation (cls = 1..50) on current process token
 *   7. GetFileInformationByHandleEx (cls = 0..22) on real open file handle
 *   8. Two-Call cbSize / *pcbNeeded Win32 APIs:
 *      GetLogicalProcessorInformationEx, GetProcessMemoryInfo,
 *      GetAdaptersAddresses, EnumDisplaySettingsW, GetMonitorInfoW,
 *      GetOutlineTextMetricsW
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#define GLE_SENTINEL 0x55AA1234u

typedef LONG SW_NTSTATUS;

typedef struct {
    union { SW_NTSTATUS Status; PVOID Pointer; } u;
    ULONG_PTR Information;
} SW_IO_STATUS_BLOCK;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SW_UNICODE_STRING;

/* =========================================================================
 * Harness
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_int(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static WCHAR g_tmpdir_w[MAX_PATH], g_tmpfile_w[MAX_PATH];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH], raw[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(raw, MAX_PATH, L"%stitania_sw27_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(raw, NULL);
    DWORD ln = GetLongPathNameW(raw, g_tmpdir_w, MAX_PATH);
    if (!ln || ln >= MAX_PATH) wcscpy(g_tmpdir_w, raw);
    swprintf(g_tmpfile_w, MAX_PATH, L"%s\\probe27.bin", g_tmpdir_w);
    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "TitaniaSweep27Payload!", 22, &wr, NULL);
        CloseHandle(hf);
    }
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else { SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL); DeleteFileW(child); }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

/* =========================================================================
 * SECTION 1 & 2: NtQueryInformationFile (1..75) & NtQueryVolumeInformationFile (1..12)
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQueryInformationFile)(HANDLE, SW_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtQueryVolumeInformationFile)(HANDLE, SW_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);

static void probe_sec1_2_file_vol(HANDLE hf)
{
    fn_NtQueryInformationFile pQIF = (fn_NtQueryInformationFile)gpa(L"ntdll.dll", "NtQueryInformationFile");
    fn_NtQueryVolumeInformationFile pQVIF = (fn_NtQueryVolumeInformationFile)gpa(L"ntdll.dll", "NtQueryVolumeInformationFile");
    BYTE buf[2048];
    static const ULONG sizes[5] = { 0, 4, 8, 64, 512 };

    if (pQIF) {
        for (ULONG cls = 1; cls <= 75; cls++) {
            SW_NTSTATUS sts[5]; int inf_nz[5]; int crashed = 0; DWORD ec = 0;
            for (int i = 0; i < 5; i++) {
                SW_IO_STATUS_BLOCK iosb;
                iosb.u.Status = (SW_NTSTATUS)0xCCCCCCCCu; iosb.Information = 0xDEADBEEFu;
                if (sizes[i]) memset(buf, 0, sizes[i]);
                volatile SW_NTSTATUS st = 0;
                probe_try_begin();
                st = pQIF(hf, &iosb, sizes[i] ? buf : NULL, sizes[i], cls);
                probe_try_end();
                if (_exc) { crashed = 1; ec = _exc_code; }
                probe_try_done();
                if (crashed) break;
                sts[i] = st;
                inf_nz[i] = (iosb.Information != 0 && iosb.Information != 0xDEADBEEFu) ? 1 : 0;
            }
            char k[48], rb[80], ex[32];
            snprintf(k, sizeof(k), "qif.cls_%02lu", (unsigned long)cls);
            if (crashed) emit_exc(k, ec);
            else {
                snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx,%08lx",
                         (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                         (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3],
                         (unsigned long)(DWORD)sts[4]);
                snprintf(ex, sizeof(ex), "inf=%d%d%d%d%d", inf_nz[0], inf_nz[1], inf_nz[2], inf_nz[3], inf_nz[4]);
                emit(k, rb, "-", ex);
            }
        }
    }

    if (pQVIF) {
        for (ULONG cls = 1; cls <= 12; cls++) {
            SW_NTSTATUS sts[5]; int inf_nz[5]; int crashed = 0; DWORD ec = 0;
            for (int i = 0; i < 5; i++) {
                SW_IO_STATUS_BLOCK iosb;
                iosb.u.Status = (SW_NTSTATUS)0xCCCCCCCCu; iosb.Information = 0xDEADBEEFu;
                if (sizes[i]) memset(buf, 0, sizes[i]);
                volatile SW_NTSTATUS st = 0;
                probe_try_begin();
                st = pQVIF(hf, &iosb, sizes[i] ? buf : NULL, sizes[i], cls);
                probe_try_end();
                if (_exc) { crashed = 1; ec = _exc_code; }
                probe_try_done();
                if (crashed) break;
                sts[i] = st;
                inf_nz[i] = (iosb.Information != 0 && iosb.Information != 0xDEADBEEFu) ? 1 : 0;
            }
            char k[48], rb[80], ex[32];
            snprintf(k, sizeof(k), "qvif.cls_%02lu", (unsigned long)cls);
            if (crashed) emit_exc(k, ec);
            else {
                snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx,%08lx",
                         (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                         (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3],
                         (unsigned long)(DWORD)sts[4]);
                snprintf(ex, sizeof(ex), "inf=%d%d%d%d%d", inf_nz[0], inf_nz[1], inf_nz[2], inf_nz[3], inf_nz[4]);
                emit(k, rb, "-", ex);
            }
        }
    }
}

/* =========================================================================
 * SECTION 3, 4, 5: NtQueryObject, NtQueryVirtualMemory, NtQuerySection
 * ========================================================================= */
typedef SW_NTSTATUS (NTAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef SW_NTSTATUS (NTAPI *fn_NtQueryVirtualMemory)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef SW_NTSTATUS (NTAPI *fn_NtQuerySection)(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);

static void probe_sec3_4_5_ntobj_vm_sec(HANDLE hf)
{
    fn_NtQueryObject pQO = (fn_NtQueryObject)gpa(L"ntdll.dll", "NtQueryObject");
    fn_NtQueryVirtualMemory pQVM = (fn_NtQueryVirtualMemory)gpa(L"ntdll.dll", "NtQueryVirtualMemory");
    fn_NtQuerySection pQS = (fn_NtQuerySection)gpa(L"ntdll.dll", "NtQuerySection");
    BYTE buf[1024];

    if (pQO) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct { const char *tag; HANDLE h; } objs[2] = { { "ev", ev }, { "file", hf } };
        static const ULONG szs[4] = { 0, 4, 64, 512 };
        for (int o = 0; o < 2; o++) {
            if (!objs[o].h) continue;
            for (ULONG cls = 0; cls <= 6; cls++) {
                SW_NTSTATUS sts[4]; int rl_nz[4]; int crashed = 0; DWORD ec = 0;
                for (int i = 0; i < 4; i++) {
                    ULONG rl = 0xDEADBEEFu;
                    if (szs[i]) memset(buf, 0, szs[i]);
                    volatile SW_NTSTATUS st = 0;
                    probe_try_begin();
                    st = pQO(objs[o].h, cls, szs[i] ? buf : NULL, szs[i], &rl);
                    probe_try_end();
                    if (_exc) { crashed = 1; ec = _exc_code; }
                    probe_try_done();
                    if (crashed) break;
                    sts[i] = st;
                    rl_nz[i] = (rl != 0 && rl != 0xDEADBEEFu) ? 1 : 0;
                }
                char k[48], rb[64], ex[32];
                snprintf(k, sizeof(k), "qo.%s.cls_%lu", objs[o].tag, (unsigned long)cls);
                if (crashed) emit_exc(k, ec);
                else {
                    snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx",
                             (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                             (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3]);
                    snprintf(ex, sizeof(ex), "rl=%d%d%d%d", rl_nz[0], rl_nz[1], rl_nz[2], rl_nz[3]);
                    emit(k, rb, "-", ex);
                }
            }
        }
        if (ev) CloseHandle(ev);
    }

    if (pQVM) {
        void *vp = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        void *img = (void *)GetModuleHandleW(NULL);
        struct { const char *tag; void *addr; } addrs[2] = { { "priv", vp }, { "img", img } };
        static const SIZE_T szs[4] = { 0, 4, 64, 512 };
        for (int a = 0; a < 2; a++) {
            if (!addrs[a].addr) continue;
            for (ULONG cls = 0; cls <= 10; cls++) {
                SW_NTSTATUS sts[4]; int rl_nz[4]; int crashed = 0; DWORD ec = 0;
                for (int i = 0; i < 4; i++) {
                    SIZE_T rl = (SIZE_T)0xDEADBEEFu;
                    if (szs[i]) memset(buf, 0, szs[i]);
                    volatile SW_NTSTATUS st = 0;
                    probe_try_begin();
                    st = pQVM((HANDLE)(LONG_PTR)-1, addrs[a].addr, cls, szs[i] ? buf : NULL, szs[i], &rl);
                    probe_try_end();
                    if (_exc) { crashed = 1; ec = _exc_code; }
                    probe_try_done();
                    if (crashed) break;
                    sts[i] = st;
                    rl_nz[i] = (rl != 0 && rl != (SIZE_T)0xDEADBEEFu) ? 1 : 0;
                }
                char k[48], rb[64], ex[32];
                snprintf(k, sizeof(k), "qvm.%s.cls_%02lu", addrs[a].tag, (unsigned long)cls);
                if (crashed) emit_exc(k, ec);
                else {
                    snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx",
                             (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                             (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3]);
                    snprintf(ex, sizeof(ex), "rl=%d%d%d%d", rl_nz[0], rl_nz[1], rl_nz[2], rl_nz[3]);
                    emit(k, rb, "-", ex);
                }
            }
        }
        if (vp) VirtualFree(vp, 0, MEM_RELEASE);
    }

    if (pQS) {
        HANDLE sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
        if (sec) {
            static const SIZE_T szs[4] = { 0, 4, 64, 512 };
            for (ULONG cls = 0; cls <= 5; cls++) {
                SW_NTSTATUS sts[4]; int rl_nz[4]; int crashed = 0; DWORD ec = 0;
                for (int i = 0; i < 4; i++) {
                    SIZE_T rl = (SIZE_T)0xDEADBEEFu;
                    if (szs[i]) memset(buf, 0, szs[i]);
                    volatile SW_NTSTATUS st = 0;
                    probe_try_begin();
                    st = pQS(sec, cls, szs[i] ? buf : NULL, szs[i], &rl);
                    probe_try_end();
                    if (_exc) { crashed = 1; ec = _exc_code; }
                    probe_try_done();
                    if (crashed) break;
                    sts[i] = st;
                    rl_nz[i] = (rl != 0 && rl != (SIZE_T)0xDEADBEEFu) ? 1 : 0;
                }
                char k[48], rb[64], ex[32];
                snprintf(k, sizeof(k), "qsec.cls_%lu", (unsigned long)cls);
                if (crashed) emit_exc(k, ec);
                else {
                    snprintf(rb, sizeof(rb), "%08lx,%08lx,%08lx,%08lx",
                             (unsigned long)(DWORD)sts[0], (unsigned long)(DWORD)sts[1],
                             (unsigned long)(DWORD)sts[2], (unsigned long)(DWORD)sts[3]);
                    snprintf(ex, sizeof(ex), "rl=%d%d%d%d", rl_nz[0], rl_nz[1], rl_nz[2], rl_nz[3]);
                    emit(k, rb, "-", ex);
                }
            }
            CloseHandle(sec);
        }
    }
}

/* =========================================================================
 * SECTION 6 & 7: GetTokenInformation (1..50) & GetFileInformationByHandleEx (0..22)
 * ========================================================================= */
typedef BOOL (WINAPI *fn_OpenProcessToken)(HANDLE, DWORD, PHANDLE);
typedef BOOL (WINAPI *fn_GetTokenInformation)(HANDLE, DWORD, LPVOID, DWORD, PDWORD);

static void probe_sec6_7_tok_gfibhe(HANDLE hf)
{
    fn_OpenProcessToken pOPT = (fn_OpenProcessToken)gpa(L"advapi32.dll", "OpenProcessToken");
    fn_GetTokenInformation pGTI = (fn_GetTokenInformation)gpa(L"advapi32.dll", "GetTokenInformation");
    BYTE buf[4096];

    if (pOPT && pGTI) {
        HANDLE tok = NULL;
        if (pOPT(GetCurrentProcess(), TOKEN_QUERY, &tok) && tok) {
            static const DWORD szs[4] = { 0, 4, 64, 4096 };
            for (DWORD cls = 1; cls <= 50; cls++) {
                int oks[4]; DWORD gles[4]; int rl_nz[4]; int crashed = 0; DWORD ec = 0;
                for (int i = 0; i < 4; i++) {
                    DWORD rl = 0xDEADBEEFu;
                    if (szs[i]) memset(buf, 0, szs[i]);
                    volatile BOOL ok = FALSE; volatile DWORD gle = 0;
                    probe_try_begin();
                    SetLastError(GLE_SENTINEL);
                    ok = pGTI(tok, cls, szs[i] ? buf : NULL, szs[i], &rl);
                    gle = GetLastError();
                    probe_try_end();
                    if (_exc) { crashed = 1; ec = _exc_code; }
                    probe_try_done();
                    if (crashed) break;
                    oks[i] = ok ? 1 : 0;
                    gles[i] = ok ? 0 : gle;
                    rl_nz[i] = (rl != 0 && rl != 0xDEADBEEFu) ? 1 : 0;
                }
                char k[48], rb[96], ex[32];
                snprintf(k, sizeof(k), "tok.cls_%02lu", (unsigned long)cls);
                if (crashed) emit_exc(k, ec);
                else {
                    snprintf(rb, sizeof(rb), "%d:%lx,%d:%lx,%d:%lx,%d:%lx",
                             oks[0], (unsigned long)gles[0], oks[1], (unsigned long)gles[1],
                             oks[2], (unsigned long)gles[2], oks[3], (unsigned long)gles[3]);
                    snprintf(ex, sizeof(ex), "rl=%d%d%d%d", rl_nz[0], rl_nz[1], rl_nz[2], rl_nz[3]);
                    emit(k, rb, "-", ex);
                }
            }
            CloseHandle(tok);
        }
    }

    {
        static const DWORD szs[4] = { 0, 4, 64, 512 };
        for (int cls = 0; cls <= 22; cls++) {
            int oks[4]; DWORD gles[4]; int crashed = 0; DWORD ec = 0;
            for (int i = 0; i < 4; i++) {
                if (szs[i]) memset(buf, 0, szs[i]);
                volatile BOOL ok = FALSE; volatile DWORD gle = 0;
                probe_try_begin();
                SetLastError(GLE_SENTINEL);
                ok = GetFileInformationByHandleEx(hf, (FILE_INFO_BY_HANDLE_CLASS)cls, szs[i] ? buf : NULL, szs[i]);
                gle = GetLastError();
                probe_try_end();
                if (_exc) { crashed = 1; ec = _exc_code; }
                probe_try_done();
                if (crashed) break;
                oks[i] = ok ? 1 : 0;
                gles[i] = ok ? 0 : gle;
            }
            char k[48], rb[96];
            snprintf(k, sizeof(k), "gfibhe.cls_%02d", cls);
            if (crashed) emit_exc(k, ec);
            else {
                snprintf(rb, sizeof(rb), "%d:%lx,%d:%lx,%d:%lx,%d:%lx",
                         oks[0], (unsigned long)gles[0], oks[1], (unsigned long)gles[1],
                         oks[2], (unsigned long)gles[2], oks[3], (unsigned long)gles[3]);
                emit(k, rb, "-", "-");
            }
        }
    }
}

/* =========================================================================
 * SECTION 8: Core Win32 Two-Call cbSize / *pcbNeeded APIs
 * ========================================================================= */
static void probe_sec8_cbsize(void)
{
    /* 1) GetLogicalProcessorInformationEx */
    typedef BOOL (WINAPI *fn_GLPIEx)(DWORD, PVOID, PDWORD);
    fn_GLPIEx pGLPI = (fn_GLPIEx)gpa(L"kernel32.dll", "GetLogicalProcessorInformationEx");
    if (pGLPI) {
        DWORD sz = 0;
        SetLastError(GLE_SENTINEL);
        BOOL ok0 = pGLPI(0 /*RelationProcessorCore*/, NULL, &sz);
        DWORD g0 = GetLastError();
        emit_int("cb.glpiex.null0", ok0 ? 1 : 0, g0, sz > 0 ? "SZ>0" : "SZ=0");
        if (sz > 0 && sz < 1048576) {
            void *b = malloc(sz);
            if (b) {
                DWORD sz2 = sz;
                SetLastError(GLE_SENTINEL);
                BOOL ok1 = pGLPI(0, b, &sz2);
                emit_int("cb.glpiex.exact", ok1 ? 1 : 0, GetLastError(), sz2 == sz ? "EQ" : "NEQ");
                free(b);
            }
        }
    }

    /* 2) GetProcessMemoryInfo (cb = 0, 4, V1=sizeof(PROCESS_MEMORY_COUNTERS), V2=EX) */
    typedef BOOL (WINAPI *fn_GPMI)(HANDLE, PVOID, DWORD);
    fn_GPMI pGPMI = (fn_GPMI)gpa(L"psapi.dll", "GetProcessMemoryInfo");
    if (pGPMI) {
        DWORD v1 = (DWORD)(sizeof(void *) == 8 ? 72u : 40u);
        DWORD v2 = (DWORD)(sizeof(void *) == 8 ? 80u : 44u);
        DWORD cbs[4] = { 0, 4, v1, v2 };
        const char *cn[4] = { "cb0", "cb4", "v1", "v2" };
        for (int i = 0; i < 4; i++) {
            BYTE pmc[128]; memset(pmc, 0, sizeof(pmc));
            SetLastError(GLE_SENTINEL);
            BOOL ok = pGPMI(GetCurrentProcess(), pmc, cbs[i]);
            DWORD gle = GetLastError();
            DWORD out_cb = *(DWORD *)pmc;
            char k[48], ex[32];
            snprintf(k, sizeof(k), "cb.gpmi.%s", cn[i]);
            snprintf(ex, sizeof(ex), "outcb=%d", out_cb == cbs[i] ? 1 : 0);
            emit_int(k, ok ? 1 : 0, gle, ex);
        }
    }

    /* 3) GetAdaptersAddresses (two-call size query + valid call) */
    typedef ULONG (WINAPI *fn_GAA)(ULONG, ULONG, PVOID, PVOID, PULONG);
    fn_GAA pGAA = (fn_GAA)gpa(L"iphlpapi.dll", "GetAdaptersAddresses");
    if (pGAA) {
        ULONG sz = 0;
        ULONG r0 = pGAA(0 /*AF_UNSPEC*/, 0, NULL, NULL, &sz);
        emit_int("cb.gaa.null0", r0, GLE_SENTINEL, sz > 0 ? "SZ>0" : "SZ=0");
        if (sz > 0 && sz < 4194304) {
            void *b = malloc(sz + 4096);
            if (b) {
                ULONG sz2 = sz + 4096;
                ULONG r1 = pGAA(0, 0, NULL, b, &sz2);
                emit_int("cb.gaa.ok", r1, GLE_SENTINEL, sz2 > 0 ? "SZ>0" : "SZ=0");
                free(b);
            }
        }
    }

    /* 4) EnumDisplaySettingsW (dmSize = 0 vs sizeof(DEVMODEW)) */
    typedef BOOL (WINAPI *fn_EDSW)(LPCWSTR, DWORD, DEVMODEW *);
    fn_EDSW pEDS = (fn_EDSW)gpa(L"user32.dll", "EnumDisplaySettingsW");
    if (pEDS) {
        DEVMODEW dm; memset(&dm, 0, sizeof(dm));
        SetLastError(GLE_SENTINEL);
        BOOL ok0 = pEDS(NULL, (DWORD)-1 /*ENUM_CURRENT_SETTINGS*/, &dm);
        emit_int("cb.eds.sz0", ok0 ? 1 : 0, GetLastError(), "-");
        memset(&dm, 0, sizeof(dm)); dm.dmSize = sizeof(dm);
        SetLastError(GLE_SENTINEL);
        BOOL ok1 = pEDS(NULL, (DWORD)-1, &dm);
        emit_int("cb.eds.szok", ok1 ? 1 : 0, GetLastError(), (dm.dmPelsWidth > 0 && dm.dmPelsHeight > 0) ? "WH>0" : "WH=0");
    }

    /* 5) GetMonitorInfoW (cbSize = 0, 4, 40, 104) */
    typedef HMONITOR (WINAPI *fn_MFP)(POINT, DWORD);
    typedef BOOL (WINAPI *fn_GMIW)(HMONITOR, PVOID);
    fn_MFP pMFP = (fn_MFP)gpa(L"user32.dll", "MonitorFromPoint");
    fn_GMIW pGMI = (fn_GMIW)gpa(L"user32.dll", "GetMonitorInfoW");
    if (pMFP && pGMI) {
        POINT pt = { 0, 0 };
        HMONITOR hm = pMFP(pt, 1 /*MONITOR_DEFAULTTOPRIMARY*/);
        if (hm) {
            DWORD cbs[4] = { 0, 4, 40, 104 };
            const char *cn[4] = { "cb0", "cb4", "cb40", "cb104" };
            for (int i = 0; i < 4; i++) {
                BYTE mi[128]; memset(mi, 0, sizeof(mi));
                *(DWORD *)mi = cbs[i];
                SetLastError(GLE_SENTINEL);
                BOOL ok = pGMI(hm, mi);
                char k[48]; snprintf(k, sizeof(k), "cb.gmiw.%s", cn[i]);
                emit_int(k, ok ? 1 : 0, GetLastError(), "-");
            }
        }
    }

    /* 6) GetOutlineTextMetricsW (two-call size query + small + exact) */
    typedef HDC   (WINAPI *fn_CDC)(HDC);
    typedef BOOL  (WINAPI *fn_DDC)(HDC);
    typedef UINT  (WINAPI *fn_GOTMW)(HDC, UINT, PVOID);
    typedef HFONT (WINAPI *fn_CFW)(int,int,int,int,int,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,DWORD,LPCWSTR);
    typedef HGDIOBJ (WINAPI *fn_SO)(HDC, HGDIOBJ);
    typedef BOOL  (WINAPI *fn_DO)(HGDIOBJ);
    fn_CDC pCDC = (fn_CDC)gpa(L"gdi32.dll", "CreateCompatibleDC");
    fn_DDC pDDC = (fn_DDC)gpa(L"gdi32.dll", "DeleteDC");
    fn_GOTMW pGOTM = (fn_GOTMW)gpa(L"gdi32.dll", "GetOutlineTextMetricsW");
    fn_CFW pCFW = (fn_CFW)gpa(L"gdi32.dll", "CreateFontW");
    fn_SO pSO = (fn_SO)gpa(L"gdi32.dll", "SelectObject");
    fn_DO pDO = (fn_DO)gpa(L"gdi32.dll", "DeleteObject");
    if (pCDC && pDDC && pGOTM && pCFW && pSO && pDO) {
        HDC dc = pCDC(NULL);
        HFONT hf = pCFW(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        if (dc && hf) {
            HGDIOBJ old = pSO(dc, hf);
            UINT need = pGOTM(dc, 0, NULL);
            emit_int("cb.gotmw.null0", need > 0 ? 1 : 0, GLE_SENTINEL, "-");
            if (need > 16 && need < 65536) {
                BYTE *b = (BYTE *)calloc(1, need);
                if (b) {
                    UINT r1 = pGOTM(dc, 4, b);
                    emit_int("cb.gotmw.sz4", r1 == 4 ? 4 : (r1 > 0 ? 1 : 0), GLE_SENTINEL, "-");
                    UINT r2 = pGOTM(dc, need, b);
                    emit_int("cb.gotmw.exact", r2 == need ? 1 : 0, GLE_SENTINEL, (*(UINT *)b == need) ? "OTMSZ_EQ" : "OTMSZ_NEQ");
                    free(b);
                }
            }
            pSO(dc, old);
        }
        if (hf) pDO(hf);
        if (dc) pDDC(dc);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    HANDLE hf = CreateFileW(g_tmpfile_w, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        probe_sec1_2_file_vol(hf);
        probe_sec3_4_5_ntobj_vm_sec(hf);
        probe_sec6_7_tok_gfibhe(hf);
        CloseHandle(hf);
    }
    probe_sec8_cbsize();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}
