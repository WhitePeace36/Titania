/*
 * sweep4_oracle.c — Anti-Cheat Userspace Sweep Oracle Pack 4
 *
 * Covers 6 high-signal anti-cheat userspace surfaces:
 *   1. Virtual memory, section protection & thread-context matrices
 *   2. SCM / service & driver query surface
 *   3. ETW / trace & PDH performance counter surface
 *   4. CPU / KUSER_SHARED_DATA / loader / version surface
 *   5. Anti-debug, handle protection & resource counters
 *   6. File / pipe / volume / storage DeviceIoControl surface
 *
 * Compiles identically with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and
 * MinGW GCC (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra),
 * requiring no extra link libraries beyond default kernel32.
 *
 * 100% non-destructive, SEH/VEH-guarded, CI-safe even under elevated
 * Administrator tokens (disables 23 dangerous privileges at startup),
 * and 100% deterministic (no raw PIDs, addresses, timestamps, hostnames,
 * CPU-specific optional flags, or host-specific object/service counts).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

typedef LONG NTSTATUS;

#define RL_SENTINEL 0xDEADBEEFu
#define FILL_BYTE   0xA5u

/* Explicit IOCTL/FSCTL values to avoid MinGW/MSVC header drift. */
#define SW_FSCTL_IS_VOLUME_MOUNTED       0x00090028u
#define SW_FSCTL_GET_NTFS_VOLUME_DATA    0x00090064u
#define SW_FSCTL_GET_REPARSE_POINT       0x000900A8u
#define SW_FSCTL_QUERY_USN_JOURNAL       0x000900F4u
#define SW_IOCTL_STORAGE_QUERY_PROPERTY  0x002D1400u
#define SW_IOCTL_DISK_GET_DRIVE_GEOMETRY 0x00070000u
#define SW_IOCTL_MOUNTMGR_QUERY_POINTS   0x006D0008u

/* SCM constants (loaded dynamically from advapi32.dll). */
#define SW_SC_MANAGER_CONNECT           0x0001u
#define SW_SC_MANAGER_ENUMERATE_SERVICE 0x0004u
#define SW_SC_MANAGER_QUERY_LOCK_STATUS 0x0010u
#define SW_SC_MANAGER_ALL_ACCESS        0xF003Fu
#define SW_SERVICE_QUERY_CONFIG         0x0001u
#define SW_SERVICE_QUERY_STATUS         0x0004u

/* Minimal NT/ETW structs with exact x86/x64 Windows ABI layout. */
typedef struct _SW_OBJECT_ATTRIBUTES {
    ULONG  Length;
    HANDLE RootDirectory;
    PVOID  ObjectName;
    ULONG  Attributes;
    PVOID  SecurityDescriptor;
    PVOID  SecurityQualityOfService;
} SW_OBJECT_ATTRIBUTES;

typedef struct _SW_WNODE_HEADER {
    ULONG         BufferSize;
    ULONG         ProviderId;
    ULONG64       HistoricalContext;
    LARGE_INTEGER TimeStamp;
    GUID          Guid;
    ULONG         ClientContext;
    ULONG         Flags;
} SW_WNODE_HEADER;

typedef struct _SW_EVENT_TRACE_PROPERTIES {
    SW_WNODE_HEADER Wnode;
    ULONG  BufferSize;
    ULONG  MinimumBuffers;
    ULONG  MaximumBuffers;
    ULONG  MaximumFileSize;
    ULONG  LogFileMode;
    ULONG  FlushTimer;
    ULONG  EnableFlags;
    LONG   AgeLimit;
    ULONG  NumberOfBuffers;
    ULONG  FreeBuffers;
    ULONG  EventsLost;
    ULONG  BuffersWritten;
    ULONG  LogBuffersLost;
    ULONG  RealTimeBuffersLost;
    HANDLE LoggerThreadId;
    ULONG  LogFileNameOffset;
    ULONG  LoggerNameOffset;
} SW_EVENT_TRACE_PROPERTIES;

typedef struct _SW_EVENT_DESCRIPTOR {
    USHORT    Id;
    UCHAR     Version;
    UCHAR     Channel;
    UCHAR     Level;
    UCHAR     Opcode;
    USHORT    Task;
    ULONGLONG Keyword;
} SW_EVENT_DESCRIPTOR;

static void *gpa(const char *dll, const char *fn)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m) m = LoadLibraryA(dll);
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, fn);
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK sweep_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c != 0x40010006u && c != 0x4001000Au && c != 0x406D1388u &&
            c != EXCEPTION_STACK_OVERFLOW) {
            g_veh_armed = 0;
            g_veh_code = c;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define SW_TRY_BEGIN() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define SW_TRY_END()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define SW_TRY_DONE()  } while (0)
#else
#define SW_TRY_BEGIN() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define SW_TRY_END()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define SW_TRY_DONE()  } while (0)
#endif

static void fmt_len_class(char *dst, size_t cap, ULONG v, int exact)
{
    if (v == RL_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else if (v == 0) snprintf(dst, cap, "0");
    else if (exact) snprintf(dst, cap, "%lu", (unsigned long)v);
    else snprintf(dst, cap, ">0");
}

static void emit_w32(const char *key, int exc, DWORD exc_code, int ok, DWORD gle, const char *extra)
{
    if (exc) {
        printf("%s\tok=EXC:0x%08lx\tgle=-\n", key, (unsigned long)exc_code);
    } else if (extra && extra[0]) {
        printf("%s\tok=%d\tgle=%lu\t%s\n", key, ok ? 1 : 0, (unsigned long)gle, extra);
    } else {
        printf("%s\tok=%d\tgle=%lu\n", key, ok ? 1 : 0, (unsigned long)gle);
    }
}

static void emit_nt(const char *key, int exc, DWORD exc_code, NTSTATUS st, const char *extra)
{
    if (exc) {
        printf("%s\tstatus=EXC:0x%08lx\n", key, (unsigned long)exc_code);
    } else if (extra && extra[0]) {
        printf("%s\tstatus=0x%08lx\t%s\n", key, (unsigned long)(uint32_t)st, extra);
    } else {
        printf("%s\tstatus=0x%08lx\n", key, (unsigned long)(uint32_t)st);
    }
}

static void emit_rc(const char *key, int exc, DWORD exc_code, DWORD rc, const char *extra)
{
    if (exc) {
        printf("%s\trc=EXC:0x%08lx\n", key, (unsigned long)exc_code);
    } else if (extra && extra[0]) {
        printf("%s\trc=0x%08lx\t%s\n", key, (unsigned long)rc, extra);
    } else {
        printf("%s\trc=0x%08lx\n", key, (unsigned long)rc);
    }
}

/* Disable dangerous privileges on elevated CI runners so probes stay non-destructive. */
static void disable_dangerous_privileges(void)
{
    typedef BOOL (WINAPI *fn_OPT)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *fn_LPV)(LPCWSTR, LPCWSTR, PLUID);
    typedef BOOL (WINAPI *fn_ATP)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);
    static const WCHAR *const privs[] = {
        L"SeDebugPrivilege",
        L"SeSystemEnvironmentPrivilege",
        L"SeSystemtimePrivilege",
        L"SeLoadDriverPrivilege",
        L"SeShutdownPrivilege",
        L"SeTcbPrivilege",
        L"SeIncreaseBasePriorityPrivilege",
        L"SeProfileSingleProcessPrivilege",
        L"SeIncreaseQuotaPrivilege",
        L"SeSystemProfilePrivilege",
        L"SeSecurityPrivilege",
        L"SeTakeOwnershipPrivilege",
        L"SeManageVolumePrivilege",
        L"SeBackupPrivilege",
        L"SeRestorePrivilege",
        L"SeTimeZonePrivilege",
        L"SeRemoteShutdownPrivilege",
        L"SeAuditPrivilege",
        L"SeImpersonatePrivilege",
        L"SeAssignPrimaryTokenPrivilege",
        L"SeCreateTokenPrivilege",
        L"SeIncreaseWorkingSetPrivilege",
        L"SeLockMemoryPrivilege"
    };
    fn_OPT pOPT = (fn_OPT)gpa("advapi32.dll", "OpenProcessToken");
    fn_LPV pLPV = (fn_LPV)gpa("advapi32.dll", "LookupPrivilegeValueW");
    fn_ATP pATP = (fn_ATP)gpa("advapi32.dll", "AdjustTokenPrivileges");
    HANDLE tok = NULL;
    if (!pOPT || !pLPV || !pATP) return;
    if (!pOPT(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    for (size_t i = 0; i < sizeof(privs) / sizeof(privs[0]); i++) {
        TOKEN_PRIVILEGES tp;
        memset(&tp, 0, sizeof(tp));
        if (pLPV(NULL, privs[i], &tp.Privileges[0].Luid)) {
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Attributes = 0;
            pATP(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
        }
    }
    CloseHandle(tok);
}

static DWORD WINAPI suspended_worker_proc(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    if (ev) WaitForSingleObject(ev, 5000);
    return 0;
}

/* Address inside our PE image that is also a deterministic nonexistent wide string. */
static const WCHAR g_img_addr_probe[] = L"tt_nonexistent_img_addr";

/* =========================================================================
 * Section 1: Virtual Memory, Section Protection & Thread-Context Matrices
 * ========================================================================= */
static void probe_vm_sec_ctx(void *unmapped, HANDLE h_wthr, HANDLE h_bad, const WCHAR *tmp_dir)
{
    char key[128];
    char extra[96];

    /* 1a. VirtualProtect & VirtualAlloc protection-flag matrix (10 bases x 7 modifiers). */
    static const DWORD bases[10] = {
        0x00u, 0x01u, 0x02u, 0x04u, 0x08u, 0x10u, 0x20u, 0x40u, 0x80u, 0xFFu
    };
    static const DWORD mods[7] = {
        0x000u, 0x100u, 0x200u, 0x400u, 0x300u, 0x500u, 0x800u
    };

    for (size_t b = 0; b < 10; b++) {
        for (size_t m = 0; m < 7; m++) {
            DWORD prot = bases[b] | mods[m];
            void *pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            DWORD oldp = 0;
            BOOL ok = FALSE;
            DWORD gle = 0;
            snprintf(key, sizeof(key), "vm.VirtualProtect.0x%03lx", (unsigned long)prot);
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = pg ? VirtualProtect(pg, 4096, prot, &oldp) : FALSE;
                gle = GetLastError();
            SW_TRY_END();
            if (pg) VirtualFree(pg, 0, MEM_RELEASE);
            emit_w32(key, _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();
        }
    }

    for (size_t b = 0; b < 10; b++) {
        for (size_t m = 0; m < 7; m++) {
            DWORD prot = bases[b] | mods[m];
            void *p = NULL;
            DWORD gle = 0;
            snprintf(key, sizeof(key), "vm.VirtualAlloc.0x%03lx", (unsigned long)prot);
            SW_TRY_BEGIN();
                SetLastError(0);
                p = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, prot);
                gle = GetLastError();
            SW_TRY_END();
            if (p) VirtualFree(p, 0, MEM_RELEASE);
            emit_w32(key, _exc, _exc_code, p != NULL, gle, NULL);
            SW_TRY_DONE();
        }
    }

    /* 1b. NtProtectVirtualMemory & NtAllocateVirtualMemory edge cases. */
    {
        typedef NTSTATUS (NTAPI *fn_NtPVM)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
        typedef NTSTATUS (NTAPI *fn_NtAVM)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
        fn_NtPVM pPVM = (fn_NtPVM)gpa("ntdll.dll", "NtProtectVirtualMemory");
        fn_NtAVM pAVM = (fn_NtAVM)gpa("ntdll.dll", "NtAllocateVirtualMemory");

        struct pvm_case {
            const char *name;
            int use_bad_h;
            int base_mode; /* 0=fresh_priv, 1=unmapped, 2=null */
            SIZE_T sz;
            ULONG prot;
            int null_old;
        };
        static const struct pvm_case pvm_cases[] = {
            { "zero_size",           0, 0, 0,    PAGE_READONLY,                     0 },
            { "unmapped_base",       0, 1, 4096, PAGE_READONLY,                     0 },
            { "null_base",           0, 2, 4096, PAGE_READONLY,                     0 },
            { "bad_handle",          1, 0, 4096, PAGE_READONLY,                     0 },
            { "invalid_prot_0",      0, 0, 4096, 0x00u,                             0 },
            { "writecopy_priv",      0, 0, 4096, PAGE_WRITECOPY,                    0 },
            { "exec_writecopy_priv", 0, 0, 4096, PAGE_EXECUTE_WRITECOPY,            0 },
            { "guard_noaccess",      0, 0, 4096, PAGE_GUARD | PAGE_NOACCESS,        0 },
            { "nocache_noaccess",    0, 0, 4096, PAGE_NOCACHE | PAGE_NOACCESS,      0 },
            { "wc_noaccess",         0, 0, 4096, PAGE_WRITECOMBINE | PAGE_NOACCESS, 0 },
            { "null_oldprot",        0, 0, 4096, PAGE_READONLY,                     1 }
        };
        for (size_t i = 0; i < sizeof(pvm_cases) / sizeof(pvm_cases[0]); i++) {
            snprintf(key, sizeof(key), "vm.NtProtectVirtualMemory.%s", pvm_cases[i].name);
            if (!pPVM) {
                printf("%s\tstatus=MISSING\n", key);
                continue;
            }
            void *pg = (pvm_cases[i].base_mode == 0)
                       ? VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)
                       : NULL;
            PVOID base = (pvm_cases[i].base_mode == 0) ? pg
                       : (pvm_cases[i].base_mode == 1) ? unmapped : NULL;
            SIZE_T sz = pvm_cases[i].sz;
            ULONG oldp = 0;
            NTSTATUS st = 0;
            HANDLE h = pvm_cases[i].use_bad_h ? h_bad : GetCurrentProcess();
            SW_TRY_BEGIN();
                st = pPVM(h, &base, &sz, pvm_cases[i].prot, pvm_cases[i].null_old ? NULL : &oldp);
            SW_TRY_END();
            if (pg) VirtualFree(pg, 0, MEM_RELEASE);
            emit_nt(key, _exc, _exc_code, st, NULL);
            SW_TRY_DONE();
        }

        /* Grab a known-free 64KB address for unmapped_base_commit probe. */
        void *free_base = VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
        if (free_base) VirtualFree(free_base, 0, MEM_RELEASE);

        struct avm_case {
            const char *name;
            int use_bad_h;
            int use_free_base;
            SIZE_T sz;
            ULONG alloc_type;
            ULONG prot;
        };
        static const struct avm_case avm_cases[] = {
            { "zero_size",           0, 0, 0,    MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE },
            { "bad_handle",          1, 0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE },
            { "invalid_prot_0",      0, 0, 4096, MEM_RESERVE | MEM_COMMIT, 0x00u },
            { "writecopy_priv",      0, 0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_WRITECOPY },
            { "guard_noaccess",      0, 0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_GUARD | PAGE_NOACCESS },
            { "nocache_noaccess",    0, 0, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOCACHE | PAGE_NOACCESS },
            { "commit_only_null",    0, 0, 4096, MEM_COMMIT,               PAGE_READWRITE },
            { "unmapped_commit",     0, 1, 4096, MEM_COMMIT,               PAGE_READWRITE },
            { "reserve_reset",       0, 0, 4096, MEM_RESERVE | MEM_RESET,  PAGE_READWRITE },
            { "type_zero",           0, 0, 4096, 0,                        PAGE_READWRITE }
        };
        for (size_t i = 0; i < sizeof(avm_cases) / sizeof(avm_cases[0]); i++) {
            snprintf(key, sizeof(key), "vm.NtAllocateVirtualMemory.%s", avm_cases[i].name);
            if (!pAVM) {
                printf("%s\tstatus=MISSING\n", key);
                continue;
            }
            PVOID base = avm_cases[i].use_free_base ? free_base : NULL;
            SIZE_T sz = avm_cases[i].sz;
            NTSTATUS st = 0;
            HANDLE h = avm_cases[i].use_bad_h ? h_bad : GetCurrentProcess();
            SW_TRY_BEGIN();
                st = pAVM(h, &base, 0, &sz, avm_cases[i].alloc_type, avm_cases[i].prot);
            SW_TRY_END();
            if (!_exc && st >= 0 && base != NULL) VirtualFree(base, 0, MEM_RELEASE);
            emit_nt(key, _exc, _exc_code, st, NULL);
            SW_TRY_DONE();
        }
    }

    /* 1c. CreateFileMappingW x MapViewOfFile protection mismatch matrix (file + pagefile). */
    {
        WCHAR map_file[MAX_PATH];
        swprintf(map_file, MAX_PATH, L"%ls\\tt_sweep4_map_%lu.bin",
                 tmp_dir, (unsigned long)GetCurrentProcessId());
        HANDLE h_mapf = CreateFileW(map_file,
                                    GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h_mapf != INVALID_HANDLE_VALUE) {
            static const unsigned char zeros[4096] = { 0 };
            DWORD nw = 0;
            WriteFile(h_mapf, zeros, sizeof(zeros), &nw, NULL);
        }

        struct named_dw { const char *name; DWORD val; };
        static const struct named_dw map_prots[] = {
            { "RO",   PAGE_READONLY },
            { "RW",   PAGE_READWRITE },
            { "RX",   PAGE_EXECUTE_READ },
            { "RWX",  PAGE_EXECUTE_READWRITE },
            { "WC",   PAGE_WRITECOPY },
            { "NA",   PAGE_NOACCESS },
            { "ZERO", 0u }
        };
        static const struct named_dw view_acc[] = {
            { "READ",    FILE_MAP_READ },
            { "WRITE",   FILE_MAP_WRITE },
            { "COPY",    FILE_MAP_COPY },
            { "EXECUTE", FILE_MAP_EXECUTE },
            { "ALL",     FILE_MAP_ALL_ACCESS },
            { "ZERO",    0u }
        };

        const char *back_names[2] = { "file", "pagefile" };
        HANDLE back_handles[2] = { h_mapf, INVALID_HANDLE_VALUE };

        for (int bk = 0; bk < 2; bk++) {
            for (size_t p = 0; p < sizeof(map_prots) / sizeof(map_prots[0]); p++) {
                HANDLE h_map = NULL;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "sec.CreateFileMapping.%s.%s",
                         back_names[bk], map_prots[p].name);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    if (bk == 0 && back_handles[0] == INVALID_HANDLE_VALUE) {
                        h_map = NULL;
                        gle = ERROR_INVALID_HANDLE;
                    } else {
                        h_map = CreateFileMappingW(back_handles[bk], NULL,
                                                   map_prots[p].val, 0, 4096, NULL);
                        gle = GetLastError();
                    }
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, h_map != NULL, gle, NULL);
                SW_TRY_DONE();

                for (size_t a = 0; a < sizeof(view_acc) / sizeof(view_acc[0]); a++) {
                    snprintf(key, sizeof(key), "sec.MapViewOfFile.%s.%s.%s",
                             back_names[bk], map_prots[p].name, view_acc[a].name);
                    if (!h_map) {
                        printf("%s\tok=0\tgle=NO_MAP\n", key);
                        continue;
                    }
                    void *view = NULL;
                    DWORD vgle = 0;
                    SW_TRY_BEGIN();
                        SetLastError(0);
                        view = MapViewOfFile(h_map, view_acc[a].val, 0, 0, 4096);
                        vgle = GetLastError();
                    SW_TRY_END();
                    if (view) UnmapViewOfFile(view);
                    emit_w32(key, _exc, _exc_code, view != NULL, vgle, NULL);
                    SW_TRY_DONE();
                }

                if (h_map) CloseHandle(h_map);
            }
        }

        if (h_mapf != INVALID_HANDLE_VALUE) {
            CloseHandle(h_mapf);
            DeleteFileW(map_file);
        }
    }

    /* 1d. GetThreadContext / SetThreadContext ContextFlags matrix. */
    {
        static unsigned char base_raw[sizeof(CONTEXT) + 64];
        static unsigned char work_raw[sizeof(CONTEXT) + 64];
        CONTEXT *base_ctx = (CONTEXT *)(((uintptr_t)base_raw + 63u) & ~(uintptr_t)63u);
        CONTEXT *work_ctx = (CONTEXT *)(((uintptr_t)work_raw + 63u) & ~(uintptr_t)63u);
        memset(base_ctx, 0, sizeof(CONTEXT));
        base_ctx->ContextFlags = CONTEXT_ALL;
        BOOL have_base = h_wthr ? GetThreadContext(h_wthr, base_ctx) : FALSE;

        struct flag_entry { const char *name; DWORD flags; int mask_std; };
        static const struct flag_entry ctx_flags[] = {
            { "zero",     0u,                       0 },
            { "control",  CONTEXT_CONTROL,          0 },
            { "integer",  CONTEXT_INTEGER,          0 },
            { "segments", CONTEXT_SEGMENTS,         0 },
            { "fp",       CONTEXT_FLOATING_POINT,   0 },
            { "debug",    CONTEXT_DEBUG_REGISTERS,  0 },
            { "full",     CONTEXT_FULL,             0 },
            { "all",      CONTEXT_ALL,              0 },
            { "allbits",  0xFFFFFFFFu,              1 }
        };

        const char *hnames[2] = { "wthr", "bad" };
        HANDLE hs[2] = { h_wthr, h_bad };

        for (int h = 0; h < 2; h++) {
            for (size_t f = 0; f < sizeof(ctx_flags) / sizeof(ctx_flags[0]); f++) {
                BOOL ok = FALSE;
                DWORD gle = 0;
                DWORD out_fl = 0;
                memset(work_ctx, 0, sizeof(CONTEXT));
                work_ctx->ContextFlags = ctx_flags[f].flags;
                snprintf(key, sizeof(key), "ctx.GetThreadContext.%s.%s", hnames[h], ctx_flags[f].name);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    ok = hs[h] ? GetThreadContext(hs[h], work_ctx) : FALSE;
                    gle = GetLastError();
                    out_fl = work_ctx->ContextFlags;
                SW_TRY_END();
                /* Mask 0xFFFFFFFF to architectural CONTEXT_ALL so CPU XSTATE/CET bits stay invariant. */
                if (ctx_flags[f].mask_std) out_fl &= (DWORD)CONTEXT_ALL;
                snprintf(extra, sizeof(extra), "out_flags=0x%08lx", (unsigned long)out_fl);
                emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
                SW_TRY_DONE();
            }
        }

        for (int h = 0; h < 2; h++) {
            for (size_t f = 0; f < sizeof(ctx_flags) / sizeof(ctx_flags[0]); f++) {
                BOOL ok = FALSE;
                DWORD gle = 0;
                if (have_base) memcpy(work_ctx, base_ctx, sizeof(CONTEXT));
                else memset(work_ctx, 0, sizeof(CONTEXT));
                work_ctx->ContextFlags = ctx_flags[f].flags;
                snprintf(key, sizeof(key), "ctx.SetThreadContext.%s.%s", hnames[h], ctx_flags[f].name);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    ok = hs[h] ? SetThreadContext(hs[h], work_ctx) : FALSE;
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, ok != FALSE, gle, NULL);
                SW_TRY_DONE();
            }
        }
    }
}

/* =========================================================================
 * Section 2: SCM / Service & Driver Query Surface (advapi32 / sechost)
 * ========================================================================= */
static void probe_scm(HANDLE h_bad)
{
    typedef HANDLE (WINAPI *fn_OpenSCM)(LPCWSTR, LPCWSTR, DWORD);
    typedef HANDLE (WINAPI *fn_OpenSvc)(HANDLE, LPCWSTR, DWORD);
    typedef BOOL   (WINAPI *fn_CloseSvc)(HANDLE);
    typedef BOOL   (WINAPI *fn_EnumSvcEx)(HANDLE, DWORD, DWORD, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD, LPDWORD, LPCWSTR);
    typedef BOOL   (WINAPI *fn_QryCfg2)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD);
    typedef BOOL   (WINAPI *fn_QryStatEx)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD);

    fn_OpenSCM   pOpenSCM   = (fn_OpenSCM)gpa("advapi32.dll", "OpenSCManagerW");
    fn_OpenSvc   pOpenSvc   = (fn_OpenSvc)gpa("advapi32.dll", "OpenServiceW");
    fn_CloseSvc  pCloseSvc  = (fn_CloseSvc)gpa("advapi32.dll", "CloseServiceHandle");
    fn_EnumSvcEx pEnumSvcEx = (fn_EnumSvcEx)gpa("advapi32.dll", "EnumServicesStatusExW");
    fn_QryCfg2   pQryCfg2   = (fn_QryCfg2)gpa("advapi32.dll", "QueryServiceConfig2W");
    fn_QryStatEx pQryStatEx = (fn_QryStatEx)gpa("advapi32.dll", "QueryServiceStatusEx");

    static unsigned char buf[512];
    char key[128];
    char extra[64];
    char nbuf[32];

    /* 2a. OpenSCManagerW access-mask & invalid name matrix. */
    struct scm_case { const char *name; LPCWSTR mach; LPCWSTR db; DWORD acc; };
    static const struct scm_case scm_cases[] = {
        { "connect",       NULL,          NULL,                   SW_SC_MANAGER_CONNECT },
        { "enum",          NULL,          NULL,                   SW_SC_MANAGER_ENUMERATE_SERVICE },
        { "lockstat",      NULL,          NULL,                   SW_SC_MANAGER_QUERY_LOCK_STATUS },
        { "all",           NULL,          NULL,                   SW_SC_MANAGER_ALL_ACCESS },
        { "generic_read",  NULL,          NULL,                   GENERIC_READ },
        { "zero",          NULL,          NULL,                   0u },
        { "allbits",       NULL,          NULL,                   0xFFFFFFFFu },
        { "bad_db",        NULL,          L"TitaniaNoSuchScmDb",  SW_SC_MANAGER_CONNECT },
        { "empty_db",      NULL,          L"",                    SW_SC_MANAGER_CONNECT },
        { "empty_machine", L"",           NULL,                   SW_SC_MANAGER_CONNECT },
        { "bad_machine",   L"bad:host",   NULL,                   SW_SC_MANAGER_CONNECT }
    };
    for (size_t i = 0; i < sizeof(scm_cases) / sizeof(scm_cases[0]); i++) {
        snprintf(key, sizeof(key), "scm.OpenSCManagerW.%s", scm_cases[i].name);
        if (!pOpenSCM) {
            printf("%s\tok=MISSING\tgle=-\n", key);
            continue;
        }
        HANDLE h = NULL;
        DWORD gle = 0;
        SW_TRY_BEGIN();
            SetLastError(0);
            h = pOpenSCM(scm_cases[i].mach, scm_cases[i].db, scm_cases[i].acc);
            gle = GetLastError();
        SW_TRY_END();
        if (h && pCloseSvc) pCloseSvc(h);
        emit_w32(key, _exc, _exc_code, h != NULL, gle, NULL);
        SW_TRY_DONE();
    }

    HANDLE h_scm = pOpenSCM ? pOpenSCM(NULL, NULL, SW_SC_MANAGER_CONNECT | SW_SC_MANAGER_ENUMERATE_SERVICE) : NULL;

    /* 2b. EnumServicesStatusExW: InfoLevel x ServiceType x ServiceState x {null0, buf4}. */
    {
        static const DWORD levels[4] = { 0u, 1u, 2u, 99u };
        static const DWORD types[9]  = { 0x00u, 0x01u, 0x02u, 0x03u, 0x10u, 0x20u, 0x30u, 0x33u, 0xFFu };
        static const DWORD states[5] = { 0u, 1u, 2u, 3u, 4u };
        const char *bnames[2] = { "null0", "buf4" };
        LPBYTE bptrs[2] = { NULL, buf };
        DWORD blens[2] = { 0u, 4u };

        for (size_t l = 0; l < 4; l++) {
            for (size_t t = 0; t < 9; t++) {
                for (size_t s = 0; s < 5; s++) {
                    for (int b = 0; b < 2; b++) {
                        snprintf(key, sizeof(key), "scm.EnumServicesStatusExW.l%lu.t0x%02lx.s%lu.%s",
                                 (unsigned long)levels[l], (unsigned long)types[t],
                                 (unsigned long)states[s], bnames[b]);
                        if (!pEnumSvcEx || !h_scm) {
                            printf("%s\tok=0\tgle=NO_SCM\n", key);
                            continue;
                        }
                        DWORD need = RL_SENTINEL, cnt = 0, resume = 0, gle = 0;
                        BOOL ok = FALSE;
                        if (b == 1) memset(buf, FILL_BYTE, 4);
                        SW_TRY_BEGIN();
                            SetLastError(0);
                            ok = pEnumSvcEx(h_scm, levels[l], types[t], states[s],
                                            bptrs[b], blens[b], &need, &cnt, &resume, NULL);
                            gle = GetLastError();
                        SW_TRY_END();
                        fmt_len_class(nbuf, sizeof(nbuf), need, 0);
                        snprintf(extra, sizeof(extra), "need=%s", nbuf);
                        emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
                        SW_TRY_DONE();
                    }
                }
            }
        }

        snprintf(key, sizeof(key), "scm.EnumServicesStatusExW.bad_handle");
        if (!pEnumSvcEx) {
            printf("%s\tok=MISSING\tgle=-\n", key);
        } else {
            DWORD need = RL_SENTINEL, cnt = 0, resume = 0, gle = 0;
            BOOL ok = FALSE;
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = pEnumSvcEx(h_bad, 0u, 0x30u, 3u, NULL, 0u, &need, &cnt, &resume, NULL);
                gle = GetLastError();
            SW_TRY_END();
            fmt_len_class(nbuf, sizeof(nbuf), need, 0);
            snprintf(extra, sizeof(extra), "need=%s", nbuf);
            emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
            SW_TRY_DONE();
        }
    }

    /* Open a guaranteed standard Windows service for config/status queries. */
    HANDLE h_svc = NULL;
    if (h_scm && pOpenSvc) {
        h_svc = pOpenSvc(h_scm, L"EventLog", SW_SERVICE_QUERY_CONFIG | SW_SERVICE_QUERY_STATUS);
        if (!h_svc) h_svc = pOpenSvc(h_scm, L"Schedule", SW_SERVICE_QUERY_CONFIG | SW_SERVICE_QUERY_STATUS);
        if (!h_svc) h_svc = pOpenSvc(h_scm, L"RpcSs", SW_SERVICE_QUERY_CONFIG | SW_SERVICE_QUERY_STATUS);
    }

    /* 2c. QueryServiceConfig2W: dwInfoLevel = 0..16 x {svc, bad} x {null0, buf4, buf512}. */
    {
        const char *hnames[2] = { "svc", "bad" };
        HANDLE hs[2] = { h_svc, h_bad };
        const char *bnames[3] = { "null0", "buf4", "buf512" };
        LPBYTE bptrs[3] = { NULL, buf, buf };
        DWORD blens[3] = { 0u, 4u, 512u };

        for (DWORD lvl = 0; lvl <= 16; lvl++) {
            for (int h = 0; h < 2; h++) {
                for (int b = 0; b < 3; b++) {
                    snprintf(key, sizeof(key), "scm.QueryServiceConfig2W.%lu.%s.%s",
                             (unsigned long)lvl, hnames[h], bnames[b]);
                    if (!pQryCfg2 || !hs[h]) {
                        printf("%s\tok=0\tgle=NO_SVC\n", key);
                        continue;
                    }
                    DWORD need = RL_SENTINEL, gle = 0;
                    BOOL ok = FALSE;
                    if (b > 0) memset(buf, FILL_BYTE, blens[b]);
                    SW_TRY_BEGIN();
                        SetLastError(0);
                        ok = pQryCfg2(hs[h], lvl, bptrs[b], blens[b], &need);
                        gle = GetLastError();
                    SW_TRY_END();
                    fmt_len_class(nbuf, sizeof(nbuf), need, 0);
                    snprintf(extra, sizeof(extra), "need=%s", nbuf);
                    emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 2d. QueryServiceStatusEx: InfoLevel = {0, 1, 2, 99} x {svc, bad} x {null0, buf4, buf64}. */
    {
        static const DWORD levels[4] = { 0u, 1u, 2u, 99u };
        const char *hnames[2] = { "svc", "bad" };
        HANDLE hs[2] = { h_svc, h_bad };
        const char *bnames[3] = { "null0", "buf4", "buf64" };
        LPBYTE bptrs[3] = { NULL, buf, buf };
        DWORD blens[3] = { 0u, 4u, 64u };

        for (size_t l = 0; l < 4; l++) {
            for (int h = 0; h < 2; h++) {
                for (int b = 0; b < 3; b++) {
                    snprintf(key, sizeof(key), "scm.QueryServiceStatusEx.%lu.%s.%s",
                             (unsigned long)levels[l], hnames[h], bnames[b]);
                    if (!pQryStatEx || !hs[h]) {
                        printf("%s\tok=0\tgle=NO_SVC\n", key);
                        continue;
                    }
                    DWORD need = RL_SENTINEL, gle = 0;
                    BOOL ok = FALSE;
                    if (b > 0) memset(buf, FILL_BYTE, blens[b]);
                    SW_TRY_BEGIN();
                        SetLastError(0);
                        ok = pQryStatEx(hs[h], levels[l], bptrs[b], blens[b], &need);
                        gle = GetLastError();
                    SW_TRY_END();
                    /* SERVICE_STATUS_PROCESS is fixed 36 bytes across x86/x64. */
                    fmt_len_class(nbuf, sizeof(nbuf), need, 1);
                    snprintf(extra, sizeof(extra), "need=%s", nbuf);
                    emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
                    SW_TRY_DONE();
                }
            }
        }
    }

    if (h_svc && pCloseSvc) pCloseSvc(h_svc);
    if (h_scm && pCloseSvc) pCloseSvc(h_scm);
}

/* =========================================================================
 * Section 3: ETW / Trace & Performance Counter Surface (advapi32/ntdll/pdh)
 * ========================================================================= */
static void probe_etw_pdh(HANDLE h_bad)
{
    typedef ULONG   (WINAPI *fn_TraceQryInfo)(ULONG64, ULONG, PVOID, ULONG, PULONG);
    typedef ULONG   (WINAPI *fn_ControlTraceW)(ULONG64, LPCWSTR, PVOID, ULONG);
    typedef ULONG   (WINAPI *fn_QueryAllTracesW)(PVOID *, ULONG, PULONG);
    typedef ULONG   (NTAPI  *fn_EtwReg)(const GUID *, PVOID, PVOID, ULONGLONG *);
    typedef ULONG   (NTAPI  *fn_EtwUnreg)(ULONGLONG);
    typedef BOOLEAN (NTAPI  *fn_EtwEnabled)(ULONGLONG, const SW_EVENT_DESCRIPTOR *);
    typedef LONG    (WINAPI *fn_PdhOpenQueryW)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG    (WINAPI *fn_PdhCloseQuery)(HANDLE);
    typedef LONG    (WINAPI *fn_PdhValidatePathW)(LPCWSTR);
    typedef LONG    (WINAPI *fn_PdhAddEnglishCounterW)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);

    fn_TraceQryInfo         pTQI    = (fn_TraceQryInfo)gpa("advapi32.dll", "TraceQueryInformation");
    fn_ControlTraceW        pCtrl   = (fn_ControlTraceW)gpa("advapi32.dll", "ControlTraceW");
    fn_QueryAllTracesW      pQAll   = (fn_QueryAllTracesW)gpa("advapi32.dll", "QueryAllTracesW");
    fn_EtwReg               pEtwReg = (fn_EtwReg)gpa("ntdll.dll", "EtwEventRegister");
    fn_EtwUnreg             pEtwUnr = (fn_EtwUnreg)gpa("ntdll.dll", "EtwEventUnregister");
    fn_EtwEnabled           pEtwEn  = (fn_EtwEnabled)gpa("ntdll.dll", "EtwEventEnabled");
    fn_PdhOpenQueryW        pPdhOp  = (fn_PdhOpenQueryW)gpa("pdh.dll", "PdhOpenQueryW");
    fn_PdhCloseQuery        pPdhCl  = (fn_PdhCloseQuery)gpa("pdh.dll", "PdhCloseQuery");
    fn_PdhValidatePathW     pPdhVal = (fn_PdhValidatePathW)gpa("pdh.dll", "PdhValidatePathW");
    fn_PdhAddEnglishCounterW pPdhAdd = (fn_PdhAddEnglishCounterW)gpa("pdh.dll", "PdhAddEnglishCounterW");

    static unsigned char buf[512];
    char key[128];
    char extra[64];
    char rbuf[32];

    /* 3a. TraceQueryInformation: cls = 0..30 x {zero, bad} x {null0, buf4, buf64}. */
    {
        const char *hnames[2] = { "zero", "bad" };
        ULONG64 hs[2] = { 0ULL, 0xdeadbeefULL };
        const char *bnames[3] = { "null0", "buf4", "buf64" };
        PVOID bptrs[3] = { NULL, buf, buf };
        ULONG blens[3] = { 0u, 4u, 64u };

        for (ULONG cls = 0; cls <= 30; cls++) {
            for (int h = 0; h < 2; h++) {
                for (int b = 0; b < 3; b++) {
                    snprintf(key, sizeof(key), "etw.TraceQueryInformation.%lu.%s.%s",
                             (unsigned long)cls, hnames[h], bnames[b]);
                    if (!pTQI) {
                        printf("%s\trc=MISSING\n", key);
                        continue;
                    }
                    ULONG rl = RL_SENTINEL;
                    ULONG rc = 0;
                    if (b > 0) memset(buf, FILL_BYTE, blens[b]);
                    SW_TRY_BEGIN();
                        rc = pTQI(hs[h], cls, bptrs[b], blens[b], &rl);
                    SW_TRY_END();
                    fmt_len_class(rbuf, sizeof(rbuf), rl, 0);
                    snprintf(extra, sizeof(extra), "retlen=%s", rbuf);
                    emit_rc(key, _exc, _exc_code, rc, extra);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 3b. ControlTraceW: ControlCode = 0..6 x 4 safe nonexistent/invalid variants. */
    {
        static unsigned char prop_buf[sizeof(SW_EVENT_TRACE_PROPERTIES) + 256];
        const char *vnames[4] = { "nonexist_valid", "nonexist_nullprop", "nonexist_tiny", "null_both" };
        for (ULONG code = 0; code <= 6; code++) {
            for (int v = 0; v < 4; v++) {
                snprintf(key, sizeof(key), "etw.ControlTraceW.%lu.%s", (unsigned long)code, vnames[v]);
                if (!pCtrl) {
                    printf("%s\trc=MISSING\n", key);
                    continue;
                }
                memset(prop_buf, 0, sizeof(prop_buf));
                SW_EVENT_TRACE_PROPERTIES *pr = (SW_EVENT_TRACE_PROPERTIES *)prop_buf;
                if (v == 0) {
                    pr->Wnode.BufferSize = (ULONG)sizeof(prop_buf);
                    pr->LoggerNameOffset = (ULONG)sizeof(SW_EVENT_TRACE_PROPERTIES);
                } else if (v == 2) {
                    pr->Wnode.BufferSize = 16u;
                }
                LPCWSTR name = (v == 3) ? NULL : L"TitaniaNonExistentEtwSession";
                PVOID pptr = (v == 1 || v == 3) ? NULL : (PVOID)pr;
                ULONG rc = 0;
                SW_TRY_BEGIN();
                    rc = pCtrl(0ULL, name, pptr, code);
                SW_TRY_END();
                emit_rc(key, _exc, _exc_code, rc, NULL);
                SW_TRY_DONE();
            }
        }
    }

    /* 3c. QueryAllTracesW: safe error/boundary shapes. */
    {
        static unsigned char tiny_prop[sizeof(SW_EVENT_TRACE_PROPERTIES)];
        const char *vnames[5] = { "null0", "null_sc", "count0", "count1_tiny", "count1_null_entry" };
        for (int v = 0; v < 5; v++) {
            snprintf(key, sizeof(key), "etw.QueryAllTracesW.%s", vnames[v]);
            if (!pQAll) {
                printf("%s\trc=MISSING\n", key);
                continue;
            }
            memset(tiny_prop, 0, sizeof(tiny_prop));
            ((SW_EVENT_TRACE_PROPERTIES *)tiny_prop)->Wnode.BufferSize = 16u;
            PVOID arr[1] = { (v == 4) ? NULL : (PVOID)tiny_prop };
            ULONG sc = RL_SENTINEL;
            ULONG rc = 0;
            SW_TRY_BEGIN();
                if (v == 0) rc = pQAll(NULL, 0u, &sc);
                else if (v == 1) rc = pQAll(NULL, 0u, NULL);
                else if (v == 2) rc = pQAll(arr, 0u, &sc);
                else rc = pQAll(arr, 1u, &sc);
            SW_TRY_END();
            fmt_len_class(rbuf, sizeof(rbuf), sc, 0);
            snprintf(extra, sizeof(extra), "sc=%s", rbuf);
            emit_rc(key, _exc, _exc_code, rc, extra);
            SW_TRY_DONE();
        }
    }

    /* 3d. EtwEventRegister / EtwEventEnabled / EtwEventUnregister. */
    {
        static const GUID prov_guid = {
            0x7A4B9C11u, 0x2233u, 0x4455u, { 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x44 }
        };
        SW_EVENT_DESCRIPTOR desc;
        memset(&desc, 0, sizeof(desc));
        desc.Id = 1;
        desc.Level = 4;

        ULONGLONG reg = 0;
        if (!pEtwReg) {
            printf("etw.EtwEventRegister.valid\trc=MISSING\n");
        } else {
            ULONG rc = 0;
            SW_TRY_BEGIN();
                rc = pEtwReg(&prov_guid, NULL, NULL, &reg);
            SW_TRY_END();
            snprintf(extra, sizeof(extra), "reg_nz=%d", reg != 0);
            emit_rc("etw.EtwEventRegister.valid", _exc, _exc_code, rc, extra);
            SW_TRY_DONE();
        }

        if (!pEtwEn) {
            printf("etw.EtwEventEnabled.valid\trc=MISSING\n");
            printf("etw.EtwEventEnabled.valid_null_desc\trc=MISSING\n");
            printf("etw.EtwEventEnabled.zero\trc=MISSING\n");
            printf("etw.EtwEventEnabled.bad\trc=MISSING\n");
        } else {
            BOOLEAN en = 0;
            SW_TRY_BEGIN(); en = pEtwEn(reg, &desc); SW_TRY_END();
            emit_rc("etw.EtwEventEnabled.valid", _exc, _exc_code, (DWORD)en, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); en = pEtwEn(reg, NULL); SW_TRY_END();
            emit_rc("etw.EtwEventEnabled.valid_null_desc", _exc, _exc_code, (DWORD)en, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); en = pEtwEn(0ULL, &desc); SW_TRY_END();
            emit_rc("etw.EtwEventEnabled.zero", _exc, _exc_code, (DWORD)en, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); en = pEtwEn(0xdeadbeefULL, &desc); SW_TRY_END();
            emit_rc("etw.EtwEventEnabled.bad", _exc, _exc_code, (DWORD)en, NULL);
            SW_TRY_DONE();
        }

        if (!pEtwUnr) {
            printf("etw.EtwEventUnregister.valid\trc=MISSING\n");
            printf("etw.EtwEventUnregister.double\trc=MISSING\n");
            printf("etw.EtwEventUnregister.zero\trc=MISSING\n");
            printf("etw.EtwEventUnregister.bad\trc=MISSING\n");
        } else {
            ULONG rc = 0;
            SW_TRY_BEGIN(); rc = pEtwUnr(reg); SW_TRY_END();
            emit_rc("etw.EtwEventUnregister.valid", _exc, _exc_code, rc, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); rc = pEtwUnr(reg); SW_TRY_END();
            emit_rc("etw.EtwEventUnregister.double", _exc, _exc_code, rc, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); rc = pEtwUnr(0ULL); SW_TRY_END();
            emit_rc("etw.EtwEventUnregister.zero", _exc, _exc_code, rc, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); rc = pEtwUnr(0xdeadbeefULL); SW_TRY_END();
            emit_rc("etw.EtwEventUnregister.bad", _exc, _exc_code, rc, NULL);
            SW_TRY_DONE();
        }

        if (!pEtwReg) {
            printf("etw.EtwEventRegister.null_out\trc=MISSING\n");
            printf("etw.EtwEventRegister.null_guid\trc=MISSING\n");
        } else {
            ULONG rc = 0;
            ULONGLONG reg2 = 0;
            SW_TRY_BEGIN(); rc = pEtwReg(&prov_guid, NULL, NULL, NULL); SW_TRY_END();
            emit_rc("etw.EtwEventRegister.null_out", _exc, _exc_code, rc, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); rc = pEtwReg(NULL, NULL, NULL, &reg2); SW_TRY_END();
            if (!_exc && rc == 0 && reg2 && pEtwUnr) pEtwUnr(reg2);
            emit_rc("etw.EtwEventRegister.null_guid", _exc, _exc_code, rc, NULL);
            SW_TRY_DONE();
        }
    }

    /* 3e. PDH: PdhOpenQueryW / PdhValidatePathW / PdhAddEnglishCounterW / PdhCloseQuery. */
    {
        HANDLE hq = NULL;
        if (!pPdhOp) {
            printf("pdh.PdhOpenQueryW.null_out\trc=MISSING\n");
            printf("pdh.PdhOpenQueryW.valid\trc=MISSING\n");
        } else {
            LONG rc = 0;
            SW_TRY_BEGIN(); rc = pPdhOp(NULL, 0, NULL); SW_TRY_END();
            emit_rc("pdh.PdhOpenQueryW.null_out", _exc, _exc_code, (DWORD)(uint32_t)rc, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); rc = pPdhOp(NULL, 0, &hq); SW_TRY_END();
            snprintf(extra, sizeof(extra), "h_nz=%d", hq != NULL);
            emit_rc("pdh.PdhOpenQueryW.valid", _exc, _exc_code, (DWORD)(uint32_t)rc, extra);
            SW_TRY_DONE();
        }

        struct pdh_path { const char *name; LPCWSTR path; };
        static const struct pdh_path vpaths[] = {
            { "valid_cpu",   L"\\Processor(_Total)\\% Processor Time" },
            { "valid_mem",   L"\\Memory\\Available Bytes" },
            { "invalid_obj", L"\\TitaniaNoSuchObj\\Counter" },
            { "empty",       L"" },
            { "malformed",   L"not_a_counter_path" },
            { "null",        NULL }
        };
        for (size_t i = 0; i < sizeof(vpaths) / sizeof(vpaths[0]); i++) {
            snprintf(key, sizeof(key), "pdh.PdhValidatePathW.%s", vpaths[i].name);
            if (!pPdhVal) {
                printf("%s\trc=MISSING\n", key);
                continue;
            }
            LONG rc = 0;
            SW_TRY_BEGIN(); rc = pPdhVal(vpaths[i].path); SW_TRY_END();
            emit_rc(key, _exc, _exc_code, (DWORD)(uint32_t)rc, NULL);
            SW_TRY_DONE();
        }

        struct pdh_add { const char *name; int qmode; LPCWSTR path; int null_out; };
        static const struct pdh_add adds[] = {
            { "valid_cpu",   0, L"\\Processor(_Total)\\% Processor Time", 0 },
            { "invalid_obj", 0, L"\\TitaniaNoSuchObj\\Counter",           0 },
            { "null_path",   0, NULL,                                     0 },
            { "null_out",    0, L"\\Processor(_Total)\\% Processor Time", 1 },
            { "bad_query",   1, L"\\Processor(_Total)\\% Processor Time", 0 },
            { "null_query",  2, L"\\Processor(_Total)\\% Processor Time", 0 }
        };
        for (size_t i = 0; i < sizeof(adds) / sizeof(adds[0]); i++) {
            snprintf(key, sizeof(key), "pdh.PdhAddEnglishCounterW.%s", adds[i].name);
            if (!pPdhAdd) {
                printf("%s\trc=MISSING\n", key);
                continue;
            }
            HANDLE q = (adds[i].qmode == 0) ? hq : (adds[i].qmode == 1) ? h_bad : NULL;
            HANDLE hc = NULL;
            LONG rc = 0;
            SW_TRY_BEGIN();
                rc = pPdhAdd(q, adds[i].path, 0, adds[i].null_out ? NULL : &hc);
            SW_TRY_END();
            emit_rc(key, _exc, _exc_code, (DWORD)(uint32_t)rc, NULL);
            SW_TRY_DONE();
        }

        if (!pPdhCl) {
            printf("pdh.PdhCloseQuery.valid\trc=MISSING\n");
            printf("pdh.PdhCloseQuery.bad\trc=MISSING\n");
            printf("pdh.PdhCloseQuery.null\trc=MISSING\n");
        } else {
            LONG rc = 0;
            SW_TRY_BEGIN(); rc = hq ? pPdhCl(hq) : (LONG)0xC0000BBCu; SW_TRY_END();
            emit_rc("pdh.PdhCloseQuery.valid", _exc, _exc_code, (DWORD)(uint32_t)rc, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); rc = pPdhCl(h_bad); SW_TRY_END();
            emit_rc("pdh.PdhCloseQuery.bad", _exc, _exc_code, (DWORD)(uint32_t)rc, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); rc = pPdhCl(NULL); SW_TRY_END();
            emit_rc("pdh.PdhCloseQuery.null", _exc, _exc_code, (DWORD)(uint32_t)rc, NULL);
            SW_TRY_DONE();
        }
    }
}

/* =========================================================================
 * Section 4: CPU / KUSER_SHARED_DATA / Loader / Version Surface
 * ========================================================================= */
static int pf_is_os_invariant(DWORD f)
{
    switch (f) {
    case 0:  /* PF_FLOATING_POINT_PRECISION_ERRATA (0) */
    case 1:  /* PF_FLOATING_POINT_EMULATED (0) */
    case 2:  /* PF_COMPARE_EXCHANGE_DOUBLE (1) */
    case 3:  /* PF_MMX_INSTRUCTIONS_AVAILABLE (1) */
    case 6:  /* PF_XMMI_INSTRUCTIONS_AVAILABLE (1) */
    case 8:  /* PF_RDTSC_INSTRUCTION_AVAILABLE (1) */
    case 9:  /* PF_PAE_ENABLED (1 on x64 Win11) */
    case 10: /* PF_XMMI64_INSTRUCTIONS_AVAILABLE (1) */
    case 12: /* PF_NX_ENABLED (1) */
    case 13: /* PF_SSE3_INSTRUCTIONS_AVAILABLE (1) */
    case 14: /* PF_COMPARE_EXCHANGE128 (1) */
    case 16: /* PF_CHANNELS_ENABLED (0) */
    case 18: /* PF_ARM_VFP_32_REGISTERS_AVAILABLE (0 on x86/x64) */
    case 19: /* PF_ARM_NEON_INSTRUCTIONS_AVAILABLE (0 on x86/x64) */
    case 23: /* PF_FASTFAIL_AVAILABLE (1) */
    case 24: case 25: case 26: case 27: case 28: case 29: case 30: case 31: /* ARM-only (0) */
        return 1;
    default:
        return (f >= 64u);
    }
}

static int wcs_starts_with_ci(const WCHAR *s, const WCHAR *prefix)
{
    for (size_t i = 0; prefix[i]; i++) {
        WCHAR a = s[i], b = prefix[i];
        if (a >= L'A' && a <= L'Z') a = (WCHAR)(a + (L'a' - L'A'));
        if (b >= L'A' && b <= L'Z') b = (WCHAR)(b + (L'a' - L'A'));
        if (a != b) return 0;
    }
    return 1;
}

static void probe_cpu_kuser_ldr_ver(void *unmapped)
{
    char key[128];
    char extra[96];

    /* 4a. IsProcessorFeaturePresent(0..80): exact val for OS/baseline & >=64; bool check for CPU-varying. */
    for (DWORD f = 0; f <= 80; f++) {
        BOOL r = FALSE;
        DWORD gle = 0;
        snprintf(key, sizeof(key), "cpu.IsProcessorFeaturePresent.%lu", (unsigned long)f);
        SW_TRY_BEGIN();
            SetLastError(0);
            r = IsProcessorFeaturePresent(f);
            gle = GetLastError();
        SW_TRY_END();
        if (pf_is_os_invariant(f)) {
            emit_w32(key, _exc, _exc_code, r != FALSE, gle, NULL);
        } else {
            snprintf(extra, sizeof(extra), "is_bool=%d", (r == 0 || r == 1));
            emit_w32(key, _exc, _exc_code, 1, gle, extra);
        }
        SW_TRY_DONE();
    }

    /* 4b. KUSER_SHARED_DATA (0x7FFE0000) OS-invariant fields. */
    {
        const volatile unsigned char *ksd = (const volatile unsigned char *)(uintptr_t)0x7FFE0000ULL;
        struct ksd_u32 { const char *name; size_t off; int mode; };
        /* mode: 0=exact hex, 1=exact dec, 2=zero_check */
        static const struct ksd_u32 fields[] = {
            { "TickCountMultiplier", 0x004u, 0 },
            { "CryptoExponent",      0x23Cu, 0 },
            { "NtBuildNumber",       0x260u, 1 },
            { "NtProductType",       0x264u, 1 },
            { "NtMajorVersion",      0x26Cu, 1 },
            { "NtMinorVersion",      0x270u, 1 },
            { "TimeSlip",            0x2BCu, 2 }
        };
        for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            volatile ULONG val = 0;
            snprintf(key, sizeof(key), "ksd.%s", fields[i].name);
            SW_TRY_BEGIN();
                val = *(const volatile ULONG *)(ksd + fields[i].off);
            SW_TRY_END();
            if (_exc) {
                printf("%s\tval=EXC:0x%08lx\n", key, (unsigned long)_exc_code);
            } else if (fields[i].mode == 0) {
                printf("%s\tval=0x%08lx\n", key, (unsigned long)val);
            } else if (fields[i].mode == 1) {
                printf("%s\tval=%lu\n", key, (unsigned long)val);
            } else {
                printf("%s\tzero=%d\n", key, val == 0);
            }
            SW_TRY_DONE();
        }

        /* ProductTypeIsValid (+0x268, UCHAR) */
        {
            volatile UCHAR valid = 0;
            SW_TRY_BEGIN();
                valid = ksd[0x268u];
            SW_TRY_END();
            if (_exc) printf("ksd.ProductTypeIsValid\tval=EXC:0x%08lx\n", (unsigned long)_exc_code);
            else printf("ksd.ProductTypeIsValid\tval=%u\n", (unsigned)valid);
            SW_TRY_DONE();
        }

        /* NtSystemRoot (+0x030, WCHAR[260]) prefix check (case-insensitive "C:\Windows"). */
        {
            WCHAR sysroot[16];
            volatile int match = 0;
            memset(sysroot, 0, sizeof(sysroot));
            SW_TRY_BEGIN();
                const volatile WCHAR *src = (const volatile WCHAR *)(ksd + 0x030u);
                for (size_t j = 0; j < 11; j++) sysroot[j] = src[j];
                sysroot[11] = 0;
                match = wcs_starts_with_ci(sysroot, L"C:\\Windows");
            SW_TRY_END();
            if (_exc) printf("ksd.NtSystemRoot.prefix_win\tval=EXC:0x%08lx\n", (unsigned long)_exc_code);
            else printf("ksd.NtSystemRoot.prefix_win\tval=%d\n", (int)match);
            SW_TRY_DONE();
        }
    }

    /* 4c. VerifyVersionInfoW across targets, operators & invalid masks. */
    {
        struct ver_target { const char *name; DWORD maj; DWORD min; DWORD bld; WORD sp; };
        static const struct ver_target targets[] = {
            { "10_0_26100", 10u, 0u, 26100u, 0u },
            { "10_0_99999", 10u, 0u, 99999u, 0u },
            { "6_1_7601",    6u, 1u,  7601u, 0u }
        };
        struct ver_op { const char *name; BYTE op; };
        static const struct ver_op ops[] = {
            { "eq", VER_EQUAL },
            { "gt", VER_GREATER },
            { "ge", VER_GREATER_EQUAL },
            { "lt", VER_LESS },
            { "le", VER_LESS_EQUAL }
        };
        DWORD full_mask = VER_MAJORVERSION | VER_MINORVERSION | VER_BUILDNUMBER | VER_SERVICEPACKMAJOR;

        for (size_t t = 0; t < sizeof(targets) / sizeof(targets[0]); t++) {
            for (size_t o = 0; o < sizeof(ops) / sizeof(ops[0]); o++) {
                OSVERSIONINFOEXW ovi;
                memset(&ovi, 0, sizeof(ovi));
                ovi.dwOSVersionInfoSize = sizeof(ovi);
                ovi.dwMajorVersion = targets[t].maj;
                ovi.dwMinorVersion = targets[t].min;
                ovi.dwBuildNumber  = targets[t].bld;
                ovi.wServicePackMajor = targets[t].sp;
                ULONGLONG cond = 0;
                cond = VerSetConditionMask(cond, VER_MAJORVERSION, ops[o].op);
                cond = VerSetConditionMask(cond, VER_MINORVERSION, ops[o].op);
                cond = VerSetConditionMask(cond, VER_BUILDNUMBER, ops[o].op);
                cond = VerSetConditionMask(cond, VER_SERVICEPACKMAJOR, ops[o].op);
                BOOL ok = FALSE;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "ver.VerifyVersionInfoW.%s.%s", targets[t].name, ops[o].name);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    ok = VerifyVersionInfoW(&ovi, full_mask, cond);
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, ok != FALSE, gle, NULL);
                SW_TRY_DONE();
            }
        }

        /* Individual field masks against 10.0.26100 sp0. */
        struct field_m { const char *name; DWORD mask; };
        static const struct field_m fmasks[] = {
            { "major", VER_MAJORVERSION },
            { "minor", VER_MINORVERSION },
            { "build", VER_BUILDNUMBER },
            { "sp",    VER_SERVICEPACKMAJOR }
        };
        static const struct ver_op fops[2] = { { "eq", VER_EQUAL }, { "ge", VER_GREATER_EQUAL } };
        for (size_t fm = 0; fm < 4; fm++) {
            for (size_t fo = 0; fo < 2; fo++) {
                OSVERSIONINFOEXW ovi;
                memset(&ovi, 0, sizeof(ovi));
                ovi.dwOSVersionInfoSize = sizeof(ovi);
                ovi.dwMajorVersion = 10u;
                ovi.dwMinorVersion = 0u;
                ovi.dwBuildNumber  = 26100u;
                ovi.wServicePackMajor = 0u;
                ULONGLONG cond = VerSetConditionMask(0, fmasks[fm].mask, fops[fo].op);
                BOOL ok = FALSE;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "ver.VerifyVersionInfoW.field_%s.%s",
                         fmasks[fm].name, fops[fo].name);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    ok = VerifyVersionInfoW(&ovi, fmasks[fm].mask, cond);
                    gle = GetLastError();
                SW_TRY_END();
                emit_w32(key, _exc, _exc_code, ok != FALSE, gle, NULL);
                SW_TRY_DONE();
            }
        }

        /* Invalid VerifyVersionInfoW parameter cases. */
        {
            OSVERSIONINFOEXW ovi;
            BOOL ok = FALSE;
            DWORD gle = 0;

            memset(&ovi, 0, sizeof(ovi));
            ovi.dwOSVersionInfoSize = sizeof(ovi);
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = VerifyVersionInfoW(&ovi, 0u, 0ULL);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("ver.VerifyVersionInfoW.mask_zero", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN();
                SetLastError(0);
                ok = VerifyVersionInfoW(&ovi, VER_MAJORVERSION, 0ULL);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("ver.VerifyVersionInfoW.cond_zero", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();

            ovi.dwOSVersionInfoSize = 0u;
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = VerifyVersionInfoW(&ovi, VER_MAJORVERSION, VerSetConditionMask(0, VER_MAJORVERSION, VER_EQUAL));
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("ver.VerifyVersionInfoW.bad_cb", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN();
                SetLastError(0);
                ok = VerifyVersionInfoW(NULL, VER_MAJORVERSION, VerSetConditionMask(0, VER_MAJORVERSION, VER_EQUAL));
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("ver.VerifyVersionInfoW.null_ovi", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();
        }
    }

    /* 4d. GetModuleHandleExW: flags 0..15 x 4 targets x {valid_out, null_out}. */
    {
        const char *tnames[4] = { "ntdll", "nonexist", "img_addr", "null" };
        LPCWSTR tvals[4] = { L"ntdll.dll", L"nonexistent_tt_xyz.dll", g_img_addr_probe, NULL };
        const char *onames[2] = { "out", "null_out" };

        for (DWORD fl = 0; fl < 16; fl++) {
            for (int t = 0; t < 4; t++) {
                for (int o = 0; o < 2; o++) {
                    HMODULE hm = NULL;
                    BOOL ok = FALSE;
                    DWORD gle = 0;
                    snprintf(key, sizeof(key), "ldr.GetModuleHandleExW.f0x%lx.%s.%s",
                             (unsigned long)fl, tnames[t], onames[o]);
                    SW_TRY_BEGIN();
                        SetLastError(0);
                        ok = GetModuleHandleExW(fl, tvals[t], (o == 0) ? &hm : NULL);
                        gle = GetLastError();
                    SW_TRY_END();
                    /* Release refcount if incremented and not pinned. */
                    if (!_exc && ok && hm != NULL &&
                        !(fl & GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT) &&
                        !(fl & GET_MODULE_HANDLE_EX_FLAG_PIN)) {
                        FreeLibrary(hm);
                    }
                    snprintf(extra, sizeof(extra), "h_nz=%d", hm != NULL);
                    emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
                    SW_TRY_DONE();
                }
            }
        }
    }

    /* 4e. RtlPcToFileHeader & LdrFindEntryForAddress. */
    {
        typedef PVOID    (NTAPI *fn_RtlPcToFH)(PVOID, PVOID *);
        typedef NTSTATUS (NTAPI *fn_LdrFind)(PVOID, PVOID *);
        fn_RtlPcToFH pPcToFH  = (fn_RtlPcToFH)gpa("ntdll.dll", "RtlPcToFileHeader");
        fn_LdrFind   pLdrFind = (fn_LdrFind)gpa("ntdll.dll", "LdrFindEntryForAddress");

        volatile int stack_var = 42;
        PVOID k32_fn = gpa("kernel32.dll", "GetModuleHandleExW");
        const char *anames[4] = { "k32_fn", "null", "stack", "unmapped" };
        PVOID addrs[4] = { k32_fn, NULL, (PVOID)(uintptr_t)&stack_var, unmapped };

        for (int a = 0; a < 4; a++) {
            snprintf(key, sizeof(key), "ldr.RtlPcToFileHeader.%s", anames[a]);
            if (!pPcToFH) {
                printf("%s\tret_nz=MISSING\n", key);
            } else {
                PVOID base = (PVOID)(uintptr_t)RL_SENTINEL;
                PVOID ret = NULL;
                SW_TRY_BEGIN();
                    ret = pPcToFH(addrs[a], &base);
                SW_TRY_END();
                if (_exc) {
                    printf("%s\tret_nz=EXC:0x%08lx\n", key, (unsigned long)_exc_code);
                } else {
                    printf("%s\tret_nz=%d\tout_nz=%d\tmatch=%d\n",
                           key, ret != NULL, base != NULL && base != (PVOID)(uintptr_t)RL_SENTINEL,
                           ret == base);
                }
                SW_TRY_DONE();
            }

            snprintf(key, sizeof(key), "ldr.LdrFindEntryForAddress.%s", anames[a]);
            if (!pLdrFind) {
                printf("%s\tstatus=MISSING\n", key);
            } else {
                PVOID entry = (PVOID)(uintptr_t)RL_SENTINEL;
                NTSTATUS st = 0;
                SW_TRY_BEGIN();
                    st = pLdrFind(addrs[a], &entry);
                SW_TRY_END();
                snprintf(extra, sizeof(extra), "out_nz=%d",
                         entry != NULL && entry != (PVOID)(uintptr_t)RL_SENTINEL);
                emit_nt(key, _exc, _exc_code, st, extra);
                SW_TRY_DONE();
            }
        }
    }
}

/* =========================================================================
 * Section 5: Anti-Debug, Handle Protection & Resource Counters
 * ========================================================================= */
static void probe_antidebug_handles_res(HANDLE h_ev, HANDLE h_file, HANDLE h_child, HANDLE h_bad)
{
    char key[128];
    char extra[64];

    /* 5a. GetHandleInformation & SetHandleInformation across 7 handle classes. */
    {
        const char *hnames[7] = { "ev", "file", "self_proc", "self_thr", "inv", "bad", "null" };
        HANDLE hs[7] = {
            h_ev, h_file, GetCurrentProcess(), GetCurrentThread(),
            INVALID_HANDLE_VALUE, h_bad, NULL
        };

        for (int h = 0; h < 7; h++) {
            DWORD fl = RL_SENTINEL, gle = 0;
            BOOL ok = FALSE;
            snprintf(key, sizeof(key), "dbg.GetHandleInformation.%s", hnames[h]);
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetHandleInformation(hs[h], &fl);
                gle = GetLastError();
            SW_TRY_END();
            if (fl == RL_SENTINEL) snprintf(extra, sizeof(extra), "flags=UNCHANGED");
            else snprintf(extra, sizeof(extra), "flags=0x%lx", (unsigned long)fl);
            emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
            SW_TRY_DONE();
        }

        {
            BOOL ok = FALSE;
            DWORD gle = 0;
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetHandleInformation(h_ev, NULL);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("dbg.GetHandleInformation.ev.null_out", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();
        }

        static const DWORD masks[5] = { 0u, 1u, 2u, 3u, 0xFFu };
        for (int h = 0; h < 7; h++) {
            for (size_t m = 0; m < 5; m++) {
                BOOL ok = FALSE;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "dbg.SetHandleInformation.%s.m0x%lx",
                         hnames[h], (unsigned long)masks[m]);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    ok = SetHandleInformation(hs[h], masks[m], masks[m]);
                    gle = GetLastError();
                SW_TRY_END();
                /* Always reset flags on our own real handles so they remain clean & closable. */
                if (h == 0 || h == 1) {
                    SetHandleInformation(hs[h], HANDLE_FLAG_INHERIT | HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                }
                emit_w32(key, _exc, _exc_code, ok != FALSE, gle, NULL);
                SW_TRY_DONE();
            }
        }

        /* Dedicated HANDLE_FLAG_PROTECT_FROM_CLOSE + CloseHandle lifecycle test. */
        HANDLE h_prot = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (h_prot) {
            BOOL ok = FALSE;
            DWORD gle = 0, fl = RL_SENTINEL;

            SW_TRY_BEGIN();
                SetLastError(0);
                ok = SetHandleInformation(h_prot, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("dbg.ProtectFromClose.set", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetHandleInformation(h_prot, &fl);
                gle = GetLastError();
            SW_TRY_END();
            snprintf(extra, sizeof(extra), "flags=0x%lx", (unsigned long)fl);
            emit_w32("dbg.ProtectFromClose.get", _exc, _exc_code, ok != FALSE, gle, extra);
            SW_TRY_DONE();

            SW_TRY_BEGIN();
                SetLastError(0);
                ok = CloseHandle(h_prot);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("dbg.ProtectFromClose.close_protected", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN();
                SetLastError(0);
                ok = SetHandleInformation(h_prot, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("dbg.ProtectFromClose.clear", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN();
                SetLastError(0);
                ok = CloseHandle(h_prot);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("dbg.ProtectFromClose.close_cleared", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();
        }
    }

    /* 5b. CheckRemoteDebuggerPresent: {self, child, bad, null} x {valid_out, null_out}. */
    {
        const char *hnames[4] = { "self", "child", "bad", "null" };
        HANDLE hs[4] = { GetCurrentProcess(), h_child, h_bad, NULL };
        const char *onames[2] = { "out", "null_out" };

        for (int h = 0; h < 4; h++) {
            for (int o = 0; o < 2; o++) {
                BOOL dbg = (BOOL)RL_SENTINEL;
                BOOL ok = FALSE;
                DWORD gle = 0;
                snprintf(key, sizeof(key), "dbg.CheckRemoteDebuggerPresent.%s.%s", hnames[h], onames[o]);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    ok = CheckRemoteDebuggerPresent(hs[h], (o == 0) ? &dbg : NULL);
                    gle = GetLastError();
                SW_TRY_END();
                if (o == 1) snprintf(extra, sizeof(extra), "out=-");
                else if (dbg == (BOOL)RL_SENTINEL) snprintf(extra, sizeof(extra), "out=UNCHANGED");
                else snprintf(extra, sizeof(extra), "out=%d", dbg != FALSE);
                emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
                SW_TRY_DONE();
            }
        }
    }

    /* 5c. NtCreateDebugObject & DbgUiGetThreadDebugObject. */
    {
        typedef NTSTATUS (NTAPI *fn_NtCDO)(PHANDLE, ACCESS_MASK, SW_OBJECT_ATTRIBUTES *, ULONG);
        typedef HANDLE   (NTAPI *fn_DbgUiGet)(void);
        fn_NtCDO    pCDO = (fn_NtCDO)gpa("ntdll.dll", "NtCreateDebugObject");
        fn_DbgUiGet pGet = (fn_DbgUiGet)gpa("ntdll.dll", "DbgUiGetThreadDebugObject");

        static const ULONG flags[4] = { 0u, 1u, 2u, 0xFFu };
        struct acc_entry { const char *name; ACCESS_MASK acc; };
        static const struct acc_entry accs[2] = {
            { "all",  0x001F000Fu /* DEBUG_ALL_ACCESS */ },
            { "zero", 0u }
        };

        for (size_t f = 0; f < 4; f++) {
            for (size_t a = 0; a < 2; a++) {
                snprintf(key, sizeof(key), "dbg.NtCreateDebugObject.f0x%lx.%s",
                         (unsigned long)flags[f], accs[a].name);
                if (!pCDO) {
                    printf("%s\tstatus=MISSING\n", key);
                    continue;
                }
                SW_OBJECT_ATTRIBUTES oa;
                memset(&oa, 0, sizeof(oa));
                oa.Length = sizeof(oa);
                HANDLE hdbg = NULL;
                NTSTATUS st = 0;
                int close_ok = -1;
                SW_TRY_BEGIN();
                    st = pCDO(&hdbg, accs[a].acc, &oa, flags[f]);
                SW_TRY_END();
                if (!_exc && st >= 0 && hdbg != NULL) {
                    close_ok = CloseHandle(hdbg) != FALSE;
                }
                if (close_ok < 0) snprintf(extra, sizeof(extra), "close=-");
                else snprintf(extra, sizeof(extra), "close=%d", close_ok);
                emit_nt(key, _exc, _exc_code, st, extra);
                SW_TRY_DONE();
            }
        }

        if (!pCDO) {
            printf("dbg.NtCreateDebugObject.null_out\tstatus=MISSING\n");
            printf("dbg.NtCreateDebugObject.null_oa\tstatus=MISSING\n");
        } else {
            SW_OBJECT_ATTRIBUTES oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            HANDLE hdbg = NULL;
            NTSTATUS st = 0;

            SW_TRY_BEGIN(); st = pCDO(NULL, 0x001F000Fu, &oa, 0u); SW_TRY_END();
            emit_nt("dbg.NtCreateDebugObject.null_out", _exc, _exc_code, st, NULL);
            SW_TRY_DONE();

            SW_TRY_BEGIN(); st = pCDO(&hdbg, 0x001F000Fu, NULL, 0u); SW_TRY_END();
            if (!_exc && st >= 0 && hdbg != NULL) CloseHandle(hdbg);
            emit_nt("dbg.NtCreateDebugObject.null_oa", _exc, _exc_code, st, NULL);
            SW_TRY_DONE();
        }

        if (!pGet) {
            printf("dbg.DbgUiGetThreadDebugObject\tnz=MISSING\n");
        } else {
            HANDLE hd = NULL;
            SW_TRY_BEGIN(); hd = pGet(); SW_TRY_END();
            if (_exc) printf("dbg.DbgUiGetThreadDebugObject\tnz=EXC:0x%08lx\n", (unsigned long)_exc_code);
            else printf("dbg.DbgUiGetThreadDebugObject\tnz=%d\n", hd != NULL);
            SW_TRY_DONE();
        }
    }

    /* 5d. GetProcessHandleCount & GetGuiResources. */
    {
        typedef BOOL  (WINAPI *fn_GPHC)(HANDLE, PDWORD);
        typedef DWORD (WINAPI *fn_GGR)(HANDLE, DWORD);
        fn_GPHC pGPHC = (fn_GPHC)gpa("kernel32.dll", "GetProcessHandleCount");
        fn_GGR  pGGR  = (fn_GGR)gpa("user32.dll", "GetGuiResources");

        struct phc_case { const char *name; HANDLE h; int null_out; };
        struct phc_case phc_cases[5] = {
            { "self",     GetCurrentProcess(), 0 },
            { "child",    h_child,             0 },
            { "bad",      h_bad,               0 },
            { "null_h",   NULL,                0 },
            { "null_out", GetCurrentProcess(), 1 }
        };
        for (size_t i = 0; i < 5; i++) {
            snprintf(key, sizeof(key), "res.GetProcessHandleCount.%s", phc_cases[i].name);
            if (!pGPHC) {
                printf("%s\tok=MISSING\tgle=-\n", key);
                continue;
            }
            DWORD cnt = RL_SENTINEL, gle = 0;
            BOOL ok = FALSE;
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = pGPHC(phc_cases[i].h, phc_cases[i].null_out ? NULL : &cnt);
                gle = GetLastError();
            SW_TRY_END();
            if (phc_cases[i].null_out) snprintf(extra, sizeof(extra), "cnt=-");
            else if (cnt == RL_SENTINEL) snprintf(extra, sizeof(extra), "cnt=UNCHANGED");
            else snprintf(extra, sizeof(extra), "cnt=%s", cnt > 0 ? ">0" : "0");
            emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
            SW_TRY_DONE();
        }

        const char *gnames[2] = { "self", "bad" };
        HANDLE ghs[2] = { GetCurrentProcess(), h_bad };
        for (DWORD fl = 0; fl <= 6; fl++) {
            for (int h = 0; h < 2; h++) {
                snprintf(key, sizeof(key), "res.GetGuiResources.f%lu.%s",
                         (unsigned long)fl, gnames[h]);
                if (!pGGR) {
                    printf("%s\tok=MISSING\tgle=-\n", key);
                    continue;
                }
                DWORD r = 0, gle = 0;
                SW_TRY_BEGIN();
                    SetLastError(0);
                    r = pGGR(ghs[h], fl);
                    gle = GetLastError();
                SW_TRY_END();
                /* Raw GDI/USER count on self can vary with desktop/IME; check gle==0 and zero-on-error. */
                if (h == 0 && (fl == 0u || fl == 1u || fl == 2u || fl == 4u)) {
                    emit_w32(key, _exc, _exc_code, gle == 0, gle, NULL);
                } else {
                    snprintf(extra, sizeof(extra), "zero=%d", r == 0);
                    emit_w32(key, _exc, _exc_code, r != 0 || gle == 0, gle, extra);
                }
                SW_TRY_DONE();
            }
        }
    }
}

/* =========================================================================
 * Section 6: File / Pipe / Volume / Storage DeviceIoControl Surface
 * ========================================================================= */
static void probe_fs_pipe_ioctl(HANDLE h_file, HANDLE h_pipe, HANDLE h_dir, HANDLE h_ev, HANDLE h_bad)
{
    char key[128];
    char extra[96];

    /* 6a. QueryDosDeviceW: 6 devices x {null0, buf2, buf256}. */
    {
        struct dev_entry { const char *name; LPCWSTR dev; };
        static const struct dev_entry devs[] = {
            { "C",        L"C:" },
            { "NUL",      L"NUL" },
            { "CON",      L"CON" },
            { "PIPE",     L"PIPE" },
            { "MAILSLOT", L"MAILSLOT" },
            { "nonexist", L"TitaniaNoSuchDev123" }
        };
        static WCHAR wbuf[256];
        const char *bnames[3] = { "null0", "buf2", "buf256" };
        LPWSTR bptrs[3] = { NULL, wbuf, wbuf };
        DWORD blens[3] = { 0u, 2u, 256u };

        for (size_t d = 0; d < sizeof(devs) / sizeof(devs[0]); d++) {
            for (int b = 0; b < 3; b++) {
                DWORD r = 0, gle = 0;
                snprintf(key, sizeof(key), "fs.QueryDosDeviceW.%s.%s", devs[d].name, bnames[b]);
                SW_TRY_BEGIN();
                    SetLastError(0);
                    r = QueryDosDeviceW(devs[d].dev, bptrs[b], blens[b]);
                    gle = GetLastError();
                SW_TRY_END();
                snprintf(extra, sizeof(extra), "ret=%s", r > 0 ? ">0" : "0");
                emit_w32(key, _exc, _exc_code, r > 0, gle, extra);
                SW_TRY_DONE();
            }
        }
    }

    /* 6b. GetFileType across 7 handles. */
    {
        const char *hnames[7] = { "file", "pipe", "dir", "ev", "inv", "bad", "null" };
        HANDLE hs[7] = { h_file, h_pipe, h_dir, h_ev, INVALID_HANDLE_VALUE, h_bad, NULL };

        for (int h = 0; h < 7; h++) {
            DWORD ft = 0, gle = 0;
            snprintf(key, sizeof(key), "fs.GetFileType.%s", hnames[h]);
            SW_TRY_BEGIN();
                SetLastError(0);
                ft = GetFileType(hs[h]);
                gle = GetLastError();
            SW_TRY_END();
            if (_exc) printf("%s\ttype=EXC:0x%08lx\tgle=-\n", key, (unsigned long)_exc_code);
            else printf("%s\ttype=%lu\tgle=%lu\n", key, (unsigned long)ft, (unsigned long)gle);
            SW_TRY_DONE();
        }
    }

    /* 6c. GetDriveTypeW (skip optional drive letters like Q:). */
    {
        struct drv_entry { const char *name; LPCWSTR path; };
        static const struct drv_entry drvs[] = {
            { "c_slash",  L"C:\\" },
            { "c_colon",  L"C:" },
            { "pipe",     L"\\\\.\\pipe\\" },
            { "bad_path", L"bad::path" },
            { "null",     NULL },
            { "empty",    L"" }
        };
        for (size_t i = 0; i < sizeof(drvs) / sizeof(drvs[0]); i++) {
            UINT dt = 0;
            DWORD gle = 0;
            snprintf(key, sizeof(key), "fs.GetDriveTypeW.%s", drvs[i].name);
            SW_TRY_BEGIN();
                SetLastError(0);
                dt = GetDriveTypeW(drvs[i].path);
                gle = GetLastError();
            SW_TRY_END();
            if (_exc) printf("%s\ttype=EXC:0x%08lx\tgle=-\n", key, (unsigned long)_exc_code);
            else printf("%s\ttype=%u\tgle=%lu\n", key, (unsigned)dt, (unsigned long)gle);
            SW_TRY_DONE();
        }
    }

    /* 6d. GetNamedPipeInfo & GetNamedPipeHandleStateW. */
    {
        const char *hnames[3] = { "pipe", "file", "bad" };
        HANDLE hs[3] = { h_pipe, h_file, h_bad };

        for (int h = 0; h < 3; h++) {
            DWORD fl = RL_SENTINEL, outsz = RL_SENTINEL, insz = RL_SENTINEL, maxinst = RL_SENTINEL;
            DWORD gle = 0;
            BOOL ok = FALSE;
            snprintf(key, sizeof(key), "pipe.GetNamedPipeInfo.%s", hnames[h]);
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetNamedPipeInfo(hs[h], &fl, &outsz, &insz, &maxinst);
                gle = GetLastError();
            SW_TRY_END();
            if (ok) {
                snprintf(extra, sizeof(extra), "fl=0x%lx;out=%lu;in=%lu;max=%lu",
                         (unsigned long)fl, (unsigned long)outsz,
                         (unsigned long)insz, (unsigned long)maxinst);
            } else {
                extra[0] = '\0';
            }
            emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
            SW_TRY_DONE();
        }

        {
            BOOL ok = FALSE;
            DWORD gle = 0;
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetNamedPipeInfo(h_pipe, NULL, NULL, NULL, NULL);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("pipe.GetNamedPipeInfo.pipe.all_null", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();
        }

        for (int h = 0; h < 3; h++) {
            DWORD state = RL_SENTINEL, inst = RL_SENTINEL, gle = 0;
            BOOL ok = FALSE;
            snprintf(key, sizeof(key), "pipe.GetNamedPipeHandleStateW.%s.state", hnames[h]);
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetNamedPipeHandleStateW(hs[h], &state, &inst, NULL, NULL, NULL, 0);
                gle = GetLastError();
            SW_TRY_END();
            if (ok) {
                snprintf(extra, sizeof(extra), "state=0x%lx;inst=%lu",
                         (unsigned long)state, (unsigned long)inst);
            } else {
                extra[0] = '\0';
            }
            emit_w32(key, _exc, _exc_code, ok != FALSE, gle, extra);
            SW_TRY_DONE();

            ok = FALSE;
            gle = 0;
            snprintf(key, sizeof(key), "pipe.GetNamedPipeHandleStateW.%s.all_null", hnames[h]);
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetNamedPipeHandleStateW(hs[h], NULL, NULL, NULL, NULL, NULL, 0);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32(key, _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();
        }

        {
            DWORD state = 0, inst = 0, mc = 0, ct = 0, gle = 0;
            BOOL ok = FALSE;
            SW_TRY_BEGIN();
                SetLastError(0);
                ok = GetNamedPipeHandleStateW(h_pipe, &state, &inst, &mc, &ct, NULL, 0);
                gle = GetLastError();
            SW_TRY_END();
            emit_w32("pipe.GetNamedPipeHandleStateW.pipe.with_coll", _exc, _exc_code, ok != FALSE, gle, NULL);
            SW_TRY_DONE();
        }
    }

    /* 6e. Non-destructive DeviceIoControl error/size matrix (never opens PhysicalDrive0). */
    {
        struct ioctl_entry { const char *name; DWORD code; };
        static const struct ioctl_entry ioctls[] = {
            { "FSCTL_GET_NTFS_VOLUME_DATA",    SW_FSCTL_GET_NTFS_VOLUME_DATA },
            { "FSCTL_IS_VOLUME_MOUNTED",       SW_FSCTL_IS_VOLUME_MOUNTED },
            { "FSCTL_GET_REPARSE_POINT",       SW_FSCTL_GET_REPARSE_POINT },
            { "FSCTL_QUERY_USN_JOURNAL",       SW_FSCTL_QUERY_USN_JOURNAL },
            { "IOCTL_STORAGE_QUERY_PROPERTY",  SW_IOCTL_STORAGE_QUERY_PROPERTY },
            { "IOCTL_DISK_GET_DRIVE_GEOMETRY", SW_IOCTL_DISK_GET_DRIVE_GEOMETRY },
            { "IOCTL_MOUNTMGR_QUERY_POINTS",   SW_IOCTL_MOUNTMGR_QUERY_POINTS },
            { "INVALID_0xDEADBEEF",            0xDEADBEEFu }
        };
        const char *hnames[3] = { "file", "pipe", "bad" };
        HANDLE hs[3] = { h_file, h_pipe, h_bad };
        const char *bnames[2] = { "null0", "buf4" };
        unsigned char in4[4] = { 0, 0, 0, 0 };
        unsigned char out4[4];

        for (size_t c = 0; c < sizeof(ioctls) / sizeof(ioctls[0]); c++) {
            for (int h = 0; h < 3; h++) {
                for (int b = 0; b < 2; b++) {
                    DWORD br = 0, gle = 0;
                    BOOL ok = FALSE;
                    if (b == 1) memset(out4, FILL_BYTE, sizeof(out4));
                    snprintf(key, sizeof(key), "ioctl.DeviceIoControl.%s.%s.%s",
                             ioctls[c].name, hnames[h], bnames[b]);
                    SW_TRY_BEGIN();
                        SetLastError(0);
                        ok = DeviceIoControl(hs[h], ioctls[c].code,
                                             b ? in4 : NULL, b ? 4u : 0u,
                                             b ? out4 : NULL, b ? 4u : 0u,
                                             &br, NULL);
                        gle = GetLastError();
                    SW_TRY_END();
                    emit_w32(key, _exc, _exc_code, ok != FALSE, gle, NULL);
                    SW_TRY_DONE();
                }
            }
        }
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--sweep4-child") == 0) {
        return 0;
    }
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, sweep_veh);
#endif
    disable_dangerous_privileges();

    /* Reserved-only unmapped page for guaranteed-faulting / unmapped probes. */
    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    if (!unmapped) unmapped = (void *)(uintptr_t)0x10000ULL;

    /* Disposable suspended child process (terminated cleanly at exit). */
    WCHAR exe_path[MAX_PATH];
    WCHAR cmd_line[MAX_PATH + 32];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    HANDLE h_child = NULL;
    if (GetModuleFileNameW(NULL, exe_path, MAX_PATH) > 0) {
        swprintf(cmd_line, sizeof(cmd_line) / sizeof(cmd_line[0]), L"\"%ls\" --sweep4-child", exe_path);
        if (CreateProcessW(exe_path, cmd_line, NULL, NULL, FALSE,
                           CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
            h_child = pi.hProcess;
        }
    }

    /* Disposable suspended worker thread (exited cleanly at end). */
    HANDLE h_wthr_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE h_wthr = CreateThread(NULL, 0, suspended_worker_proc, h_wthr_ev, CREATE_SUSPENDED, NULL);

    /* Disposable event, temp file, temp dir, named pipe, and invalid handle. */
    HANDLE h_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    WCHAR tmp_dir[MAX_PATH];
    WCHAR tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    size_t tl = wcslen(tmp_dir);
    if (tl > 0 && tmp_dir[tl - 1] == L'\\') tmp_dir[tl - 1] = 0;
    swprintf(tmp_file, MAX_PATH, L"%ls\\tt_sweep4_tmp_%lu.txt",
             tmp_dir, (unsigned long)GetCurrentProcessId());
    int created_tmp_file = 0;
    {
        HANDLE hw = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hw == INVALID_HANDLE_VALUE) {
            /* Read-only sandbox fallback (e.g., bwrap --ro-bind / / --tmpfs /tmp). */
            wcscpy(tmp_dir, L"Z:\\tmp");
            swprintf(tmp_file, MAX_PATH, L"%ls\\tt_sweep4_tmp_%lu.txt",
                     tmp_dir, (unsigned long)GetCurrentProcessId());
            hw = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        }
        if (hw != INVALID_HANDLE_VALUE) {
            DWORD nw = 0;
            WriteFile(hw, "sweep4", 6, &nw, NULL);
            CloseHandle(hw);
            created_tmp_file = 1;
        }
    }
    HANDLE h_file = created_tmp_file
                    ? CreateFileW(tmp_file, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
                    : CreateFileW(exe_path, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h_dir  = CreateFileW(tmp_dir, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                                OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    WCHAR pipe_name[128];
    swprintf(pipe_name, sizeof(pipe_name) / sizeof(pipe_name[0]),
             L"\\\\.\\pipe\\TitaniaSweep4Pipe_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE h_pipe = CreateNamedPipeW(pipe_name, PIPE_ACCESS_DUPLEX,
                                     PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT,
                                     1, 4096, 4096, 0, NULL);
    HANDLE h_bad  = (HANDLE)(uintptr_t)0xdeadbeefULL;

    printf("# sweep4_oracle arch=%s ptr=%zu\n", sizeof(void *) == 8 ? "x64" : "x86", sizeof(void *));

    probe_vm_sec_ctx(unmapped, h_wthr, h_bad, tmp_dir);
    probe_scm(h_bad);
    probe_etw_pdh(h_bad);
    probe_cpu_kuser_ldr_ver(unmapped);
    probe_antidebug_handles_res(h_ev, h_file, h_child, h_bad);
    probe_fs_pipe_ioctl(h_file, h_pipe, h_dir, h_ev, h_bad);

    fflush(stdout);

    /* Clean up all handles, threads, child process, temp files, and allocations. */
    if (h_pipe && h_pipe != INVALID_HANDLE_VALUE) CloseHandle(h_pipe);
    if (h_dir && h_dir != INVALID_HANDLE_VALUE) CloseHandle(h_dir);
    if (h_file && h_file != INVALID_HANDLE_VALUE) CloseHandle(h_file);
    if (created_tmp_file) DeleteFileW(tmp_file);
    if (h_ev) CloseHandle(h_ev);
    if (h_wthr) {
        if (h_wthr_ev) SetEvent(h_wthr_ev);
        ResumeThread(h_wthr);
        WaitForSingleObject(h_wthr, 2000);
        CloseHandle(h_wthr);
    }
    if (h_wthr_ev) CloseHandle(h_wthr_ev);
    if (h_child) {
        TerminateProcess(h_child, 0);
        WaitForSingleObject(h_child, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (unmapped && unmapped != (void *)(uintptr_t)0x10000ULL) VirtualFree(unmapped, 0, MEM_RELEASE);
    return 0;
}
