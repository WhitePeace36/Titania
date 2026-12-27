#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *fn_RtlPublishWnfStateData)(UINT64, const void *, const void *, ULONG, const void *);
typedef NTSTATUS (WINAPI *fn_RtlTestAndPublishWnfStateData)(UINT64, const void *, const void *, ULONG, const void *, ULONG);
typedef NTSTATUS (WINAPI *fn_RtlQueryWnfStateData)(ULONG *, UINT64, void *, void *, const void *);
typedef void *(WINAPI *fn_RtlCreateQueryDebugBuffer)(ULONG, BOOLEAN);
typedef NTSTATUS (WINAPI *fn_RtlDestroyQueryDebugBuffer)(void *);
typedef NTSTATUS (WINAPI *fn_NtRaiseException)(PEXCEPTION_RECORD, PCONTEXT, BOOLEAN);
typedef NTSTATUS (WINAPI *fn_NtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);

#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT    0x000900A4
#define FSCTL_GET_REPARSE_POINT    0x000900A8
#define FSCTL_DELETE_REPARSE_POINT 0x000900AC
#endif

static int fail(const char *msg, unsigned long code)
{
    printf("FAIL: %s (0x%lx)\n", msg, code);
    fflush(stdout);
    return 1;
}

static DWORD g_seen_lcids[2048];
static int g_seen_n = 0;
static int g_dup_lcid = 0;

static BOOL CALLBACK enum_w_cb(LPWSTR s)
{
    DWORD id = (DWORD)wcstoul(s, NULL, 16);
    for (int i = 0; i < g_seen_n; i++) {
        if (g_seen_lcids[i] == id) { g_dup_lcid = 1; return FALSE; }
    }
    if (g_seen_n < (int)(sizeof g_seen_lcids / sizeof g_seen_lcids[0]))
        g_seen_lcids[g_seen_n++] = id;
    return TRUE;
}

static BOOL CALLBACK enum_a_cb(LPSTR s)
{
    DWORD id = (DWORD)strtoul(s, NULL, 16);
    for (int i = 0; i < g_seen_n; i++) {
        if (g_seen_lcids[i] == id) { g_dup_lcid = 1; return FALSE; }
    }
    if (g_seen_n < (int)(sizeof g_seen_lcids / sizeof g_seen_lcids[0]))
        g_seen_lcids[g_seen_n++] = id;
    return TRUE;
}

static jmp_buf g_unwind_jb;
static volatile DWORD g_expect_code = 0;
static volatile int g_veh_hits = 0;
static int g_enum_unwind_cnt = 0;

/* 9. H21-S1-10: __ExceptionPtrRethrow >512 B exception object must survive Phase-2 RtlUnwind(Ex) intact. */
struct big_exc_obj {
    uint64_t head0;
    uint64_t head1;
    uint8_t mid[1024 - 24];
    uint64_t tail;
};
struct ep_slot_t { void *a, *b; };
#ifdef __x86_64__
struct ep_ct_t { DWORD prop, ptype; int mdisp, pdisp, vdisp, size; DWORD copy; };
struct ep_cta_t { int count; DWORD info[1]; };
struct ep_ti_t { DWORD attr, dtor, fwd, cta; };
static struct ep_ct_t g_big_ct;
static struct ep_cta_t g_big_cta;
static struct ep_ti_t g_big_ti;
static volatile int g_big_unwind_ok = 0;
static volatile void *g_big_thrown_ptr = NULL;
static void (__cdecl *g_ep_rethrow_fn)(const void *);
static void *g_ep_rethrow_arg = NULL;
void big_rethrow_resume(void);
void big_rethrow_wrap(void);
void big_rethrow_call(void) { g_ep_rethrow_fn(g_ep_rethrow_arg); }
EXCEPTION_DISPOSITION big_rethrow_eh(EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, DISPATCHER_CONTEXT *dc)
{
    (void)ctx; (void)dc;
    if (rec->ExceptionCode != 0xE06D7363u) return ExceptionContinueSearch;
    if (rec->ExceptionFlags & EXCEPTION_UNWINDING) {
        const struct big_exc_obj *o = (const struct big_exc_obj *)(uintptr_t)rec->ExceptionInformation[1];
        g_big_thrown_ptr = (void *)o;
        if (o && (((uintptr_t)o & 15u) == 0) &&
            o->head0 == 0x1122334455667788ULL &&
            o->head1 == 0x99AABBCCDDEEFF00ULL &&
            o->tail == 0xDEADBEEFCAFEBABEULL &&
            o->mid[0] == 0x5Au && o->mid[sizeof(o->mid) - 1] == 0xA5u)
            g_big_unwind_ok = 1;
        return ExceptionContinueSearch;
    }
    CONTEXT uctx;
    RtlUnwindEx(frame, (PVOID)&big_rethrow_resume, rec, (PVOID)1, &uctx, NULL);
    return ExceptionContinueSearch;
}
__asm__(".text\n"
    ".globl big_rethrow_wrap\n.def big_rethrow_wrap; .scl 2; .type 32; .endef\n.seh_proc big_rethrow_wrap\nbig_rethrow_wrap:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler big_rethrow_eh, @except, @unwind\n"
    "\tcall big_rethrow_call\n"
    ".globl big_rethrow_resume\nbig_rethrow_resume:\n"
    "\tnop\n\taddq $40, %rsp\n\tret\n\t.seh_endproc\n");
#else
struct ep_ct_t { DWORD prop; const void *ptype; int mdisp, pdisp, vdisp, size; const void *copy; };
struct ep_cta_t { int count; const struct ep_ct_t *info[1]; };
struct ep_ti_t { DWORD attr; const void *dtor, *fwd; const struct ep_cta_t *cta; };
static struct ep_ct_t g_big_ct;
static struct ep_cta_t g_big_cta;
static struct ep_ti_t g_big_ti;
static volatile int g_big_unwind_ok = 0;
static volatile void *g_big_thrown_ptr = NULL;
static void *g_big_fs0_rec = NULL;
typedef void (WINAPI *fn_RtlUnwind)(void *, void *, PEXCEPTION_RECORD, void *);
static fn_RtlUnwind g_pRtlUnwind = NULL;
struct fs0_rec { void *next; void *handler; };
static int __cdecl big_fs0_handler(PEXCEPTION_RECORD r, void *f, PCONTEXT c, void *d)
{
    (void)r; (void)f; (void)c; (void)d;
    return ExceptionContinueSearch;
}
#endif

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
#ifndef __x86_64__
    if (g_expect_code == 0xE06D7363u && ep->ExceptionRecord->ExceptionCode == 0xE06D7363u) {
        const struct big_exc_obj *o = (const struct big_exc_obj *)(uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        g_big_thrown_ptr = (void *)o;
        if (g_pRtlUnwind && g_big_fs0_rec)
            g_pRtlUnwind(g_big_fs0_rec, NULL, ep->ExceptionRecord, NULL);
        if (o && (((uintptr_t)o & 15u) == 0) &&
            o->head0 == 0x1122334455667788ULL &&
            o->head1 == 0x99AABBCCDDEEFF00ULL &&
            o->tail == 0xDEADBEEFCAFEBABEULL &&
            o->mid[0] == 0x5Au && o->mid[sizeof(o->mid) - 1] == 0xA5u)
            g_big_unwind_ok = 1;
        g_veh_hits++;
        g_expect_code = 0;
        longjmp(g_unwind_jb, 1);
    }
#endif
    if (g_expect_code && ep->ExceptionRecord->ExceptionCode == g_expect_code) {
        g_veh_hits++;
        g_expect_code = 0;
        longjmp(g_unwind_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL CALLBACK enum_unwind_cb(LPWSTR s)
{
    (void)s;
    if (++g_enum_unwind_cnt == 3)
        RaiseException(0xE0001440u, 0, 0, NULL);
    return TRUE;
}

static int run_checks(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (!ntdll) return fail("GetModuleHandleA(ntdll)", GetLastError());

    /* 1. H21-S1-03: RtlCreateQueryDebugBuffer must not enforce an artificial 256 MiB cap. */
    fn_RtlCreateQueryDebugBuffer pCreateDbg = (fn_RtlCreateQueryDebugBuffer)GetProcAddress(ntdll, "RtlCreateQueryDebugBuffer");
    fn_RtlDestroyQueryDebugBuffer pDestroyDbg = (fn_RtlDestroyQueryDebugBuffer)GetProcAddress(ntdll, "RtlDestroyQueryDebugBuffer");
    if (!pCreateDbg || !pDestroyDbg) return fail("RtlCreate/DestroyQueryDebugBuffer lookup", 0);
    {
        ULONG big_sz = 256u * 1024u * 1024u + 4096u;
        void *db = pCreateDbg(big_sz, FALSE);
        if (!db) return fail("RtlCreateQueryDebugBuffer(256MiB+4KiB) returned NULL (artificial cap)", big_sz);
        NTSTATUS dst = pDestroyDbg(db);
        if (dst != 0) return fail("RtlDestroyQueryDebugBuffer(256MiB+4KiB)", (unsigned long)dst);
        if (sizeof(void *) == 4) {
            void *ov = pCreateDbg(0xFFFFF001u, FALSE);
            if (ov) {
                pDestroyDbg(ov);
                return fail("RtlCreateQueryDebugBuffer(0xFFFFF001) should fail alignment overflow", 0);
            }
        }
    }

    /* 2. H21-S1-11: RtlPublishWnfStateData & RtlTestAndPublishWnfStateData (<=512 B & 4096 B + stamp + bad ptr). */
    fn_RtlPublishWnfStateData pPub = (fn_RtlPublishWnfStateData)GetProcAddress(ntdll, "RtlPublishWnfStateData");
    fn_RtlTestAndPublishWnfStateData pTestPub = (fn_RtlTestAndPublishWnfStateData)GetProcAddress(ntdll, "RtlTestAndPublishWnfStateData");
    fn_RtlQueryWnfStateData pQuery = (fn_RtlQueryWnfStateData)GetProcAddress(ntdll, "RtlQueryWnfStateData");
    if (!pPub || !pTestPub || !pQuery) return fail("WNF exports lookup", 0);
    {
        UINT64 st_name = 0x41C60429A3BCE875ULL;
        BYTE small_buf[64];
        BYTE *big_buf = (BYTE *)malloc(4097);
        if (!big_buf) return fail("malloc(4097)", 0);
        memset(small_buf, 0x5A, sizeof small_buf);
        memset(big_buf, 0xA5, 4097);
        ULONG stamp = 0;
        NTSTATUS st = pPub(st_name, NULL, small_buf, sizeof small_buf, NULL);
        if (st != 0) { free(big_buf); return fail("RtlPublishWnfStateData(64)", (unsigned long)st); }
        st = pQuery(&stamp, st_name, NULL, NULL, NULL);
        if (st != 0 || stamp != 1) { free(big_buf); return fail("RtlQueryWnfStateData after 64B", stamp); }
        st = pPub(st_name, NULL, big_buf, 4096, NULL);
        if (st != 0) { free(big_buf); return fail("RtlPublishWnfStateData(4096)", (unsigned long)st); }
        st = pQuery(&stamp, st_name, NULL, NULL, NULL);
        if (st != 0 || stamp != 2) { free(big_buf); return fail("RtlQueryWnfStateData after 4096B", stamp); }
        st = pTestPub(st_name, NULL, big_buf, 4096, NULL, 999);
        if (st != (NTSTATUS)0xC0000001L) { free(big_buf); return fail("RtlTestAndPublishWnfStateData mismatch", (unsigned long)st); }
        st = pTestPub(st_name, NULL, big_buf, 4096, NULL, 2);
        if (st != 0) { free(big_buf); return fail("RtlTestAndPublishWnfStateData match", (unsigned long)st); }
        st = pQuery(&stamp, st_name, NULL, NULL, NULL);
        if (st != 0 || stamp != 3) { free(big_buf); return fail("RtlQueryWnfStateData after test+pub", stamp); }
        st = pPub(st_name, NULL, big_buf, 4097, NULL);
        if (st != (NTSTATUS)0xC0000023L) { free(big_buf); return fail("RtlPublishWnfStateData(4097)", (unsigned long)st); }
        st = pPub(st_name, NULL, (const void *)0x1000, 64, NULL);
        if (st != (NTSTATUS)0xC0000005L) { free(big_buf); return fail("RtlPublishWnfStateData(bad ptr)", (unsigned long)st); }
        free(big_buf);
    }

    /* 3. H21-S1-12: EnumSystemLocalesW/A dynamic dedup + SEH unwind out of guest callback. */
    {
        g_seen_n = 0; g_dup_lcid = 0;
        if (!EnumSystemLocalesW(enum_w_cb, LCID_INSTALLED)) return fail("EnumSystemLocalesW", GetLastError());
        if (g_dup_lcid || g_seen_n < 10) return fail("EnumSystemLocalesW dedup/count", (unsigned long)g_seen_n);

        g_seen_n = 0; g_dup_lcid = 0;
        if (!EnumSystemLocalesA(enum_a_cb, LCID_INSTALLED)) return fail("EnumSystemLocalesA", GetLastError());
        if (g_dup_lcid || g_seen_n < 10) return fail("EnumSystemLocalesA dedup/count", (unsigned long)g_seen_n);

        PVOID vh = AddVectoredExceptionHandler(1, test_veh);
        if (!vh) return fail("AddVectoredExceptionHandler", GetLastError());
        g_veh_hits = 0;
        g_enum_unwind_cnt = 0;
        if (setjmp(g_unwind_jb) == 0) {
            g_expect_code = 0xE0001440u;
            EnumSystemLocalesW(enum_unwind_cb, LCID_INSTALLED);
            RemoveVectoredExceptionHandler(vh);
            return fail("EnumSystemLocalesW unwind did not fire", 0);
        }
        if (g_veh_hits != 1) {
            RemoveVectoredExceptionHandler(vh);
            return fail("EnumSystemLocalesW unwind hit count", (unsigned long)g_veh_hits);
        }

        /* 4. H21-S1-01: NtRaiseException first-chance caught via VEH (exercises seh32.cpp on i386). */
        fn_NtRaiseException pRaise = (fn_NtRaiseException)GetProcAddress(ntdll, "NtRaiseException");
        if (!pRaise) { RemoveVectoredExceptionHandler(vh); return fail("NtRaiseException lookup", 0); }
        g_veh_hits = 0;
        if (setjmp(g_unwind_jb) == 0) {
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            ctx.ContextFlags = CONTEXT_FULL;
            RtlCaptureContext(&ctx);
            EXCEPTION_RECORD rec;
            memset(&rec, 0, sizeof rec);
            rec.ExceptionCode = 0xE0001441u;
            g_expect_code = 0xE0001441u;
            pRaise(&rec, &ctx, TRUE);
            RemoveVectoredExceptionHandler(vh);
            return fail("NtRaiseException returned instead of raising", 0);
        }
        RemoveVectoredExceptionHandler(vh);
        if (g_veh_hits != 1) return fail("NtRaiseException VEH hit count", (unsigned long)g_veh_hits);
    }

    /* 5. H21-S1-04: SetTimeZoneInformation (tt_zone_set) round-trip restoring current zone. */
    {
        TIME_ZONE_INFORMATION tz;
        memset(&tz, 0, sizeof tz);
        DWORD tid = GetTimeZoneInformation(&tz);
        if (tid == TIME_ZONE_ID_INVALID) return fail("GetTimeZoneInformation", GetLastError());
        if (!SetTimeZoneInformation(&tz)) return fail("SetTimeZoneInformation", GetLastError());
    }

    /* 6. H21-S1-06: load_datafile & module_base_by_path. */
    {
        HMODULE df = LoadLibraryExA("kernel32.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
        if (!df) return fail("LoadLibraryExA(LOAD_LIBRARY_AS_DATAFILE)", GetLastError());
        FreeLibrary(df);
        HMODULE k32a = GetModuleHandleA("kernel32.dll");
        HMODULE k32b = GetModuleHandleA("C:\\windows\\system32\\kernel32.dll");
        if (!k32a || k32a != k32b) return fail("GetModuleHandleA path match", GetLastError());
    }

    /* 7. H21-S1-09: file_reparse get_reparse & delete_reparse on a temp junction. */
    {
        WCHAR tmp[MAX_PATH], target[MAX_PATH], link[MAX_PATH];
        if (!GetTempPathW(MAX_PATH, tmp)) return fail("GetTempPathW", GetLastError());
        DWORD pid = GetCurrentProcessId();
        wsprintfW(target, L"%sh21_s1_tgt_%lu", tmp, (unsigned long)pid);
        wsprintfW(link, L"%sh21_s1_lnk_%lu", tmp, (unsigned long)pid);
        RemoveDirectoryW(link);
        RemoveDirectoryW(target);
        if (!CreateDirectoryW(target, NULL)) return fail("CreateDirectoryW(target)", GetLastError());
        if (!CreateDirectoryW(link, NULL)) { RemoveDirectoryW(target); return fail("CreateDirectoryW(link)", GetLastError()); }
        HANDLE h = CreateFileW(link, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (h == INVALID_HANDLE_VALUE) { RemoveDirectoryW(link); RemoveDirectoryW(target); return fail("CreateFileW(link)", GetLastError()); }

        WCHAR sub[MAX_PATH + 8];
        wsprintfW(sub, L"\\??\\%s", target);
        USHORT sub_bytes = (USHORT)(lstrlenW(sub) * sizeof(WCHAR));
        USHORT prt_bytes = (USHORT)(lstrlenW(target) * sizeof(WCHAR));
        BYTE set_buf[1024];
        memset(set_buf, 0, sizeof set_buf);
        USHORT data_len = (USHORT)(8 + sub_bytes + 2 + prt_bytes + 2);
        *(DWORD *)(set_buf + 0) = IO_REPARSE_TAG_MOUNT_POINT;
        *(USHORT *)(set_buf + 4) = data_len;
        *(USHORT *)(set_buf + 8) = 0;
        *(USHORT *)(set_buf + 10) = sub_bytes;
        *(USHORT *)(set_buf + 12) = (USHORT)(sub_bytes + 2);
        *(USHORT *)(set_buf + 14) = prt_bytes;
        memcpy(set_buf + 16, sub, sub_bytes);
        memcpy(set_buf + 16 + sub_bytes + 2, target, prt_bytes);

        DWORD br = 0;
        if (!DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, set_buf, 8 + data_len, NULL, 0, &br, NULL)) {
            DWORD e = GetLastError();
            CloseHandle(h); RemoveDirectoryW(link); RemoveDirectoryW(target);
            return fail("FSCTL_SET_REPARSE_POINT", e);
        }
        BYTE get_buf[1024];
        memset(get_buf, 0, sizeof get_buf);
        if (!DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, get_buf, sizeof get_buf, &br, NULL) ||
            *(DWORD *)get_buf != IO_REPARSE_TAG_MOUNT_POINT) {
            DWORD e = GetLastError();
            CloseHandle(h); RemoveDirectoryW(link); RemoveDirectoryW(target);
            return fail("FSCTL_GET_REPARSE_POINT", e);
        }
        BYTE del_buf[8];
        memset(del_buf, 0, sizeof del_buf);
        *(DWORD *)del_buf = IO_REPARSE_TAG_MOUNT_POINT;
        if (!DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, del_buf, sizeof del_buf, NULL, 0, &br, NULL)) {
            DWORD e = GetLastError();
            CloseHandle(h); RemoveDirectoryW(link); RemoveDirectoryW(target);
            return fail("FSCTL_DELETE_REPARSE_POINT", e);
        }
        CloseHandle(h);
        RemoveDirectoryW(link);
        RemoveDirectoryW(target);
    }

    /* 8. H21-S1-02: SystemHandleInformation query. */
    {
        fn_NtQuerySystemInformation pQsi = (fn_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
        if (!pQsi) return fail("NtQuerySystemInformation lookup", 0);
        ULONG cap = 65536, ret = 0;
        BYTE *buf = NULL;
        NTSTATUS st = (NTSTATUS)0xC0000004L;
        for (int tries = 0; tries < 8; tries++) {
            free(buf);
            buf = (BYTE *)malloc(cap);
            if (!buf) return fail("malloc(qsi)", cap);
            st = pQsi(16 /* SystemHandleInformation */, buf, cap, &ret);
            if (st != (NTSTATUS)0xC0000004L) break;
            cap = ret > cap ? ret + 4096 : cap * 2;
        }
        ULONG cnt = (st == 0 && buf) ? *(ULONG *)buf : 0;
        free(buf);
        if (st != 0 || cnt == 0) return fail("NtQuerySystemInformation(16)", (unsigned long)st);
    }

    /* 9. H21-S1-10: __ExceptionPtrRethrow with 1024 B (>512 B) object survives Phase-2 unwind intact. */
    {
        HMODULE ms = LoadLibraryA("msvcrt.dll");
        if (!ms) return fail("LoadLibraryA(msvcrt)", GetLastError());
        void (__cdecl *ep_create)(void *) = (void (__cdecl *)(void *))(void *)GetProcAddress(ms, "__ExceptionPtrCreate");
        void (__cdecl *ep_destroy)(void *) = (void (__cdecl *)(void *))(void *)GetProcAddress(ms, "__ExceptionPtrDestroy");
        void (__cdecl *ep_copy_exc)(void *, const void *, const void *) =
            (void (__cdecl *)(void *, const void *, const void *))(void *)GetProcAddress(ms, "__ExceptionPtrCopyException");
        void (__cdecl *ep_rethrow)(const void *) = (void (__cdecl *)(const void *))(void *)GetProcAddress(ms, "__ExceptionPtrRethrow");
        if (!ep_create || !ep_destroy || !ep_copy_exc || !ep_rethrow)
            return fail("__ExceptionPtr* lookup", 0);

        struct big_exc_obj src;
        memset(&src, 0, sizeof src);
        src.head0 = 0x1122334455667788ULL;
        src.head1 = 0x99AABBCCDDEEFF00ULL;
        src.mid[0] = 0x5Au;
        src.mid[sizeof(src.mid) - 1] = 0xA5u;
        src.tail = 0xDEADBEEFCAFEBABEULL;

        memset(&g_big_ct, 0, sizeof g_big_ct);
        memset(&g_big_cta, 0, sizeof g_big_cta);
        memset(&g_big_ti, 0, sizeof g_big_ti);
        g_big_ct.pdisp = -1;
        g_big_ct.size = (int)sizeof(src);
        g_big_cta.count = 1;
#ifdef __x86_64__
        uintptr_t base = (uintptr_t)GetModuleHandleA(NULL);
        g_big_cta.info[0] = (DWORD)((uintptr_t)&g_big_ct - base);
        g_big_ti.cta = (DWORD)((uintptr_t)&g_big_cta - base);
#else
        g_big_cta.info[0] = &g_big_ct;
        g_big_ti.cta = &g_big_cta;
#endif
        struct ep_slot_t ep;
        ep_create(&ep);
        ep_copy_exc(&ep, &src, &g_big_ti);
        memset(&src, 0, sizeof src);
        g_big_unwind_ok = 0;
        g_big_thrown_ptr = NULL;
#ifdef __x86_64__
        g_ep_rethrow_fn = ep_rethrow;
        g_ep_rethrow_arg = &ep;
        big_rethrow_wrap();
#else
        g_pRtlUnwind = (fn_RtlUnwind)GetProcAddress(ntdll, "RtlUnwind");
        if (!g_pRtlUnwind) { ep_destroy(&ep); return fail("RtlUnwind lookup", 0); }
        PVOID vh = AddVectoredExceptionHandler(1, test_veh);
        if (!vh) { ep_destroy(&ep); return fail("AddVectoredExceptionHandler(big)", GetLastError()); }
        struct fs0_rec rec;
        __asm__ volatile("movl %%fs:0, %0" : "=r"(rec.next));
        rec.handler = (void *)big_fs0_handler;
        __asm__ volatile("movl %0, %%fs:0" : : "r"(&rec) : "memory");
        g_big_fs0_rec = &rec;
        g_veh_hits = 0;
        if (setjmp(g_unwind_jb) == 0) {
            g_expect_code = 0xE06D7363u;
            ep_rethrow(&ep);
        }
        __asm__ volatile("movl %0, %%fs:0" : : "r"(rec.next) : "memory");
        g_big_fs0_rec = NULL;
        RemoveVectoredExceptionHandler(vh);
#endif
        ep_destroy(&ep);
        if (!g_big_unwind_ok || g_big_thrown_ptr == &src)
            return fail("__ExceptionPtrRethrow 1024B post-unwind integrity/alignment", (unsigned long)g_big_unwind_ok);
    }

    return 0;
}

static DWORD WINAPI tight_stack_worker(LPVOID arg)
{
    (void)arg;
    return (DWORD)run_checks();
}

int main(void)
{
    /* Run on a fresh thread with a 64 KiB reserved stack (small initial commit + 4 KiB guard page)
     * so >4 KiB single-frame stack allocations risk jumping past the guard page. */
    HANDLE th = CreateThread(NULL, 65536, tight_stack_worker, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (!th) return fail("CreateThread", GetLastError());
    WaitForSingleObject(th, INFINITE);
    DWORD ec = 1;
    GetExitCodeThread(th, &ec);
    CloseHandle(th);
    if (ec != 0) return (int)ec;
    printf("TEST_H21_S1_STACK_1440 OK\n");
    return 0;
}
