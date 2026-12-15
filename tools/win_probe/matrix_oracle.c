/*
 * matrix_oracle.c — Oracle Layer 1: Systematic Export Matrix Contract Prober
 *
 * Compiles with MSVC (cl /nologo /O2 /std:c11, x64 & x86) and MinGW GCC
 * (x86_64/i686-w64-mingw32-gcc -O2 -std=c11 -Wall -Wextra).
 *
 * Parent runs up to 4 isolated child processes (CREATE_NO_WINDOW + Job Object)
 * with a 16-byte shared-memory atomic cursor/heartbeat watchdog (3000ms startup/
 * LoadLibrary timeout, 500ms per-call hang kill, 16-respawn & 10s wall cap per
 * DLL), merges per-DLL temp files to stdout in deterministic dll_idx order,
 * and removes all temp files before exiting 0.
 *
 * TSV output:
 *   <dll>!<export>.<vec>\t<OK|EXC|SKIP|CRASH|TIMEOUT>\t<ret_or_code>\t<gle>\tlsv=<lsv>[;abi_delta=<d>]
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

#ifdef _MSC_VER
#define MAT_NOINLINE __declspec(noinline)
#else
#include <setjmp.h>
#define MAT_NOINLINE __attribute__((noinline))
#endif

#include "oracle_matrix_table.h"

#define GLE_SENTINEL        0x55AA1234u
#define LSV_SENTINEL        0xE0155AA5u
#define MAX_WORKERS         4
#define NUM_VECS            6
#define POLL_MS             50u
#define HANG_TIMEOUT_MS     500u
#define STARTUP_TIMEOUT_MS  3000u
#define DLL_MAX_RESPAWNS    16
#define DLL_MAX_WALL_MS     10000u

#ifdef _WIN64
#define THIS_ARCH_FLAG      MAT_X64
#else
#define THIS_ARCH_FLAG      MAT_X86
#endif

#define MAT_CURSOR_DONE_BIT       0x40000000u
#define MAT_CURSOR_PACK(off, vec) ((LONG)(((uint32_t)(off) << 4) | ((uint32_t)(vec) & 0xFu)))
#define MAT_CURSOR_OFF(c)         (((uint32_t)(c) & ~MAT_CURSOR_DONE_BIT) >> 4)
#define MAT_CURSOR_VEC(c)         ((int)((uint32_t)(c) & 0xFu))

typedef struct {
    volatile LONG cursor;    /* -1 during LoadLibraryA; else (off << 4) | vec */
    volatile LONG heartbeat;
    volatile LONG done;
    volatile LONG pad;
} MatShm;

static const char *const g_vec_names[NUM_VECS] = {
    "zero_all",
    "bad_handle",
    "tiny_buf",
    "bad_flags",
    "unmapped_ptr",
    "bad_cbsize"
};

/* Writable per-call scratch buffers (Wine specs conflate const/non-const str/wstr). */
static unsigned char g_scratch[4096];
static unsigned char g_bad_cb[4096];
static char          g_str_buf[256];
static WCHAR         g_wstr_buf[256];

typedef LONG  (NTAPI *fn_RtlGetLastNtStatus)(void);
typedef ULONG (NTAPI *fn_RtlSetLastErrorFromStatus)(LONG);

#ifndef _MSC_VER
static volatile int g_veh_armed = 0;
static jmp_buf      g_veh_jmp;
static DWORD        g_veh_code = 0;

static LONG CALLBACK mat_veh(EXCEPTION_POINTERS *ep)
{
    if (g_veh_armed) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        /* Ignore benign debug/thread-name notifications; let stack overflow terminate cleanly. */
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

#ifdef _WIN64
typedef uint64_t (*fn0_t)(void);
typedef uint64_t (*fn1_t)(uint64_t);
typedef uint64_t (*fn2_t)(uint64_t, uint64_t);
typedef uint64_t (*fn3_t)(uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn4_t)(uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn5_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn6_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn7_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn8_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn9_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn10_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn11_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn12_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn13_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn14_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn15_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn16_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn17_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fn18_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

static MAT_NOINLINE uint64_t x64_invoke(uintptr_t fn, int nargs, const uint64_t *a)
{
    switch (nargs) {
    case 0:  return ((fn0_t)fn)();
    case 1:  return ((fn1_t)fn)(a[0]);
    case 2:  return ((fn2_t)fn)(a[0], a[1]);
    case 3:  return ((fn3_t)fn)(a[0], a[1], a[2]);
    case 4:  return ((fn4_t)fn)(a[0], a[1], a[2], a[3]);
    case 5:  return ((fn5_t)fn)(a[0], a[1], a[2], a[3], a[4]);
    case 6:  return ((fn6_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5]);
    case 7:  return ((fn7_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    case 8:  return ((fn8_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    case 9:  return ((fn9_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);
    case 10: return ((fn10_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]);
    case 11: return ((fn11_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]);
    case 12: return ((fn12_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11]);
    case 13: return ((fn13_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12]);
    case 14: return ((fn14_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13]);
    case 15: return ((fn15_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14]);
    case 16: return ((fn16_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]);
    case 17: return ((fn17_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15], a[16]);
    case 18: return ((fn18_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15], a[16], a[17]);
    default: return 0;
    }
}
#else /* !_WIN64 (x86) */
#ifdef _MSC_VER
#pragma optimize("y", off)
static MAT_NOINLINE uint64_t x86_invoke(uintptr_t fn, int is_cdecl, int nslots,
                                        const uint32_t *slots, int *out_esp_delta)
{
    uint32_t lo = 0, hi = 0;
    int delta = 0;
    __asm {
        push ebx
        push esi
        push edi
        /* 32-byte zero scratch guard below saved registers */
        sub  esp, 32
        xor  eax, eax
        mov  dword ptr [esp + 0],  eax
        mov  dword ptr [esp + 4],  eax
        mov  dword ptr [esp + 8],  eax
        mov  dword ptr [esp + 12], eax
        mov  dword ptr [esp + 16], eax
        mov  dword ptr [esp + 20], eax
        mov  dword ptr [esp + 24], eax
        mov  dword ptr [esp + 28], eax
        mov  esi, esp
        mov  ecx, nslots
        mov  edx, slots
        test ecx, ecx
        jz   short do_call
    push_loop:
        dec  ecx
        push dword ptr [edx + ecx*4]
        test ecx, ecx
        jnz  short push_loop
    do_call:
        mov  edi, esp
        mov  eax, fn
        call eax
        mov  ebx, esp
        mov  esp, esi
        add  esp, 32
        mov  lo, eax
        mov  hi, edx
        mov  ecx, is_cdecl
        test ecx, ecx
        jz   short calc_stdcall
        sub  ebx, edi
        jmp  short store_delta
    calc_stdcall:
        sub  ebx, esi
    store_delta:
        mov  delta, ebx
        pop  edi
        pop  esi
        pop  ebx
    }
    if (out_esp_delta) *out_esp_delta = delta;
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}
#pragma optimize("", on)
#else /* MinGW x86 */
typedef struct {
    uintptr_t       fn;       /* 0  */
    const uint32_t *slots;    /* 4  */
    uint32_t        nslots;   /* 8  */
    uint32_t        is_cdecl; /* 12 */
    uint32_t        lo;       /* 16 */
    uint32_t        hi;       /* 20 */
    int32_t         delta;    /* 24 */
} X86CallFrame;

_Static_assert(offsetof(X86CallFrame, fn) == 0, "fn offset");
_Static_assert(offsetof(X86CallFrame, slots) == 4, "slots offset");
_Static_assert(offsetof(X86CallFrame, nslots) == 8, "nslots offset");
_Static_assert(offsetof(X86CallFrame, is_cdecl) == 12, "is_cdecl offset");
_Static_assert(offsetof(X86CallFrame, lo) == 16, "lo offset");
_Static_assert(offsetof(X86CallFrame, hi) == 20, "hi offset");
_Static_assert(offsetof(X86CallFrame, delta) == 24, "delta offset");

static MAT_NOINLINE uint64_t x86_invoke(uintptr_t fn, int is_cdecl, int nslots,
                                        const uint32_t *slots, int *out_esp_delta)
{
    X86CallFrame cf;
    X86CallFrame *p = &cf;
    cf.fn = fn;
    cf.slots = slots;
    cf.nslots = (uint32_t)nslots;
    cf.is_cdecl = (uint32_t)is_cdecl;
    cf.lo = 0;
    cf.hi = 0;
    cf.delta = 0;
    __asm__ __volatile__(
        "pushl %%ebx\n\t"
        "pushl %%esi\n\t"
        "pushl %%edi\n\t"
        "movl  %%eax, %%ebx\n\t"
        /* 32-byte zero scratch guard below saved registers */
        "subl  $32, %%esp\n\t"
        "xorl  %%eax, %%eax\n\t"
        "movl  %%eax,  0(%%esp)\n\t"
        "movl  %%eax,  4(%%esp)\n\t"
        "movl  %%eax,  8(%%esp)\n\t"
        "movl  %%eax, 12(%%esp)\n\t"
        "movl  %%eax, 16(%%esp)\n\t"
        "movl  %%eax, 20(%%esp)\n\t"
        "movl  %%eax, 24(%%esp)\n\t"
        "movl  %%eax, 28(%%esp)\n\t"
        "movl  %%esp, %%esi\n\t"
        "movl  8(%%ebx), %%ecx\n\t"
        "movl  4(%%ebx), %%edx\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz    2f\n\t"
        "1:\n\t"
        "decl  %%ecx\n\t"
        "pushl (%%edx,%%ecx,4)\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jnz   1b\n\t"
        "2:\n\t"
        "movl  %%esp, %%edi\n\t"
        "call  *0(%%ebx)\n\t"
        "movl  %%esp, %%ecx\n\t"
        "movl  %%esi, %%esp\n\t"
        "addl  $32, %%esp\n\t"
        "movl  %%eax, 16(%%ebx)\n\t"
        "movl  %%edx, 20(%%ebx)\n\t"
        "cmpl  $0, 12(%%ebx)\n\t"
        "je    3f\n\t"
        "subl  %%edi, %%ecx\n\t"
        "jmp   4f\n\t"
        "3:\n\t"
        "subl  %%esi, %%ecx\n\t"
        "4:\n\t"
        "movl  %%ecx, 24(%%ebx)\n\t"
        "popl  %%edi\n\t"
        "popl  %%esi\n\t"
        "popl  %%ebx\n\t"
        : "+a"(p)
        :
        : "ecx", "edx", "cc", "memory"
    );
    if (out_esp_delta) *out_esp_delta = (int)cf.delta;
    return ((uint64_t)cf.hi << 32) | (uint64_t)cf.lo;
}
#endif
#endif

static void prepare_vector_args(const MatEntry *e, int vec, uint64_t *vals)
{
    static const char  nosuch_a[] = "Z:\\__tt_no_such_path__";
    static const WCHAR nosuch_w[] = L"Z:\\__tt_no_such_path__";

    memset(g_scratch, 0, sizeof(g_scratch));
    memset(g_bad_cb, 0, sizeof(g_bad_cb));
    *(DWORD *)g_bad_cb = 0xDEAD0001u;
    memset(g_str_buf, 0, sizeof(g_str_buf));
    memset(g_wstr_buf, 0, sizeof(g_wstr_buf));

    if (vec == 2) {
        memcpy(g_str_buf, nosuch_a, sizeof(nosuch_a));
        memcpy(g_wstr_buf, nosuch_w, sizeof(nosuch_w));
    }

    for (unsigned i = 0; i < e->nargs; i++) {
        unsigned t = (unsigned)((e->arg_types >> (3u * i)) & 0x7u);
        uint64_t v = 0;
        switch (vec) {
        case 0: /* zero_all */
            v = 0;
            break;
        case 1: /* bad_handle */
            if (i == 0 && (t == MAT_ARG_LONG || t == MAT_ARG_PTR))
                v = 0x0000FFF4u;
            else if (t == MAT_ARG_PTR)
                v = (uint64_t)(uintptr_t)g_scratch;
            else if (t == MAT_ARG_STR)
                v = (uint64_t)(uintptr_t)g_str_buf;
            else if (t == MAT_ARG_WSTR)
                v = (uint64_t)(uintptr_t)g_wstr_buf;
            else
                v = 0;
            break;
        case 2: /* tiny_buf */
            if (t == MAT_ARG_PTR)
                v = (uint64_t)(uintptr_t)g_scratch;
            else if (t == MAT_ARG_STR)
                v = (uint64_t)(uintptr_t)g_str_buf;
            else if (t == MAT_ARG_WSTR)
                v = (uint64_t)(uintptr_t)g_wstr_buf;
            else
                v = 1u;
            break;
        case 3: /* bad_flags */
            if (t == MAT_ARG_PTR)
                v = (uint64_t)(uintptr_t)g_scratch;
            else if (t == MAT_ARG_STR)
                v = (uint64_t)(uintptr_t)g_str_buf;
            else if (t == MAT_ARG_WSTR)
                v = (uint64_t)(uintptr_t)g_wstr_buf;
            else if (t == MAT_ARG_INT64)
                v = 0x7F55AA557F55AA55ULL;
            else
                v = 0x7F55AA55u;
            break;
        case 4: /* unmapped_ptr */
            if (t == MAT_ARG_PTR || t == MAT_ARG_STR || t == MAT_ARG_WSTR)
                v = (uint64_t)(ULONG_PTR)0x00000040u;
            else
                v = 16u;
            break;
        case 5: /* bad_cbsize */
            if (t == MAT_ARG_PTR)
                v = (uint64_t)(uintptr_t)g_bad_cb;
            else if (t == MAT_ARG_STR)
                v = (uint64_t)(uintptr_t)g_str_buf;
            else if (t == MAT_ARG_WSTR)
                v = (uint64_t)(uintptr_t)g_wstr_buf;
            else
                v = 3u;
            break;
        default:
            v = 0;
            break;
        }
        vals[i] = v;
    }
}

static void fmt_ret(char *dst, size_t cap, unsigned ret_kind, uint64_t ret)
{
    uint32_t r32 = (uint32_t)ret;
    switch (ret_kind) {
    case R_VOID:
        snprintf(dst, cap, "VOID");
        break;
    case R_BOOL:
        snprintf(dst, cap, "%u", r32 ? 1u : 0u);
        break;
    case R_HANDLE_PTR:
#ifdef _WIN64
        if (ret == 0u) snprintf(dst, cap, "0x0");
        else if (ret == ~(uint64_t)0) snprintf(dst, cap, "0xffffffff");
        else snprintf(dst, cap, "NONNULL");
#else
        if (r32 == 0u) snprintf(dst, cap, "0x0");
        else if (r32 == 0xFFFFFFFFu) snprintf(dst, cap, "0xffffffff");
        else snprintf(dst, cap, "NONNULL");
#endif
        break;
    case R_EXACT:
        snprintf(dst, cap, "0x%08x", (unsigned)r32);
        break;
    case R_RET64:
        snprintf(dst, cap, "0x%llx", (unsigned long long)ret);
        break;
    case R_SCALAR:
    default:
#ifdef _WIN64
        if (ret > 0xFFFFFFFFULL && ret < 0xFFFF800000000000ULL)
            snprintf(dst, cap, "PTR_NONNULL");
        else
            snprintf(dst, cap, "0x%08x", (unsigned)r32);
#else
        snprintf(dst, cap, "0x%08x", (unsigned)r32);
#endif
        break;
    }
}

static int invoke_entry_safe(uintptr_t fn, const MatEntry *e, const uint64_t *vals,
                             uint64_t *out_ret, DWORD *out_exc, int *out_delta)
{
    volatile int caught = 0;
    volatile DWORD exc = 0;
    volatile uint64_t ret = 0;
    volatile int delta = 0;

#ifndef _WIN64
    uint32_t slots[24];
    volatile int nslots = 0;
    int is_cdecl = (e->flags & MAT_CDECL) ? 1 : 0;
    for (unsigned i = 0; i < e->nargs; i++) {
        unsigned t = (unsigned)((e->arg_types >> (3u * i)) & 0x7u);
        int k = nslots;
        if (t == MAT_ARG_INT64) {
            slots[k++] = (uint32_t)(vals[i] & 0xFFFFFFFFu);
            slots[k++] = (uint32_t)(vals[i] >> 32);
        } else {
            slots[k++] = (uint32_t)vals[i];
        }
        nslots = k;
    }
#endif

#ifdef _MSC_VER
    __try {
#ifdef _WIN64
        ret = x64_invoke(fn, (int)e->nargs, vals);
#else
        int d = 0;
        ret = x86_invoke(fn, is_cdecl, nslots, slots, &d);
        delta = d;
#endif
    } __except (GetExceptionCode() == EXCEPTION_STACK_OVERFLOW
                    ? EXCEPTION_CONTINUE_SEARCH : EXCEPTION_EXECUTE_HANDLER) {
        caught = 1;
        exc = GetExceptionCode();
    }
#else
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_code = 0;
        g_veh_armed = 1;
#ifdef _WIN64
        ret = x64_invoke(fn, (int)e->nargs, vals);
#else
        int d = 0;
        ret = x86_invoke(fn, is_cdecl, nslots, slots, &d);
        delta = d;
#endif
        g_veh_armed = 0;
    } else {
        g_veh_armed = 0;
        caught = 1;
        exc = g_veh_code;
    }
#endif

    *out_ret = ret;
    *out_exc = exc;
    *out_delta = delta;
    return caught;
}

static void write_line(FILE *fp, const char *line)
{
    size_t len = strlen(line);
    if (len > 0) fwrite(line, 1, len, fp);
}

static int run_child(uint32_t dll_idx, uint32_t start_off, int start_vec,
                     const char *shm_name, const char *out_path)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifdef _MSC_VER
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#else
    AddVectoredExceptionHandler(1, mat_veh);
#endif

    if (dll_idx >= MAT_DLL_COUNT) return 2;

    HANDLE hMap = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, shm_name);
    if (!hMap) return 3;
    MatShm *shm = (MatShm *)MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(MatShm));
    if (!shm) {
        CloseHandle(hMap);
        return 4;
    }

    FILE *fp = fopen(out_path, "ab");
    if (!fp) {
        UnmapViewOfFile(shm);
        CloseHandle(hMap);
        return 5;
    }
    setvbuf(fp, NULL, _IONBF, 0);

    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    if (!hNt) hNt = LoadLibraryA("ntdll.dll");
    fn_RtlGetLastNtStatus pGetLsv = hNt
        ? (fn_RtlGetLastNtStatus)(uintptr_t)GetProcAddress(hNt, "RtlGetLastNtStatus") : NULL;
    fn_RtlSetLastErrorFromStatus pSetLsv = hNt
        ? (fn_RtlSetLastErrorFromStatus)(uintptr_t)GetProcAddress(hNt, "RtlSetLastWin32ErrorAndNtStatusFromNtStatus") : NULL;

    const char *dll_name = g_mat_dlls[dll_idx];
    const MatDllRange *rng = &g_mat_ranges[dll_idx];

    /* Mark LoadLibrary phase (-1) so parent gives startup timeout and reports DllMain faults once. */
    InterlockedExchange(&shm->cursor, -1);
    InterlockedIncrement(&shm->heartbeat);

    SetLastError(0);
    HMODULE hMod = LoadLibraryA(dll_name);
    if (!hMod) {
        DWORD gle = GetLastError();
        if (start_off == 0 && start_vec == 0) {
            char line[256];
            snprintf(line, sizeof(line), "%s!%s.load\tSKIP\t-\t0x%lx\tmissing_dll\n",
                     dll_name, dll_name, (unsigned long)gle);
            write_line(fp, line);
        }
        fflush(fp);
        fclose(fp);
        InterlockedExchange(&shm->done, 1);
        UnmapViewOfFile(shm);
        CloseHandle(hMap);
        TerminateProcess(GetCurrentProcess(), 0);
        return 0;
    }

    for (uint32_t off = start_off; off < rng->count; off++) {
        const MatEntry *e = &g_mat_entries[rng->start + off];
        if (!(e->flags & THIS_ARCH_FLAG)) continue;

        FARPROC proc = GetProcAddress(hMod, e->name);
        if (!proc) {
            char line[256];
            snprintf(line, sizeof(line), "%s!%s.resolve\tSKIP\t-\t-\tmissing_export\n",
                     dll_name, e->name);
            write_line(fp, line);
            continue;
        }

        int v0 = (off == start_off) ? start_vec : 0;
        for (int v = v0; v < NUM_VECS; v++) {
            uint64_t vals[18];
            uint64_t ret = 0;
            DWORD exc = 0;
            int delta = 0;
            char line[512];

            prepare_vector_args(e, v, vals);

            InterlockedExchange(&shm->cursor, MAT_CURSOR_PACK(off, v));
            InterlockedIncrement(&shm->heartbeat);

            if (pSetLsv) pSetLsv((LONG)LSV_SENTINEL);
            SetLastError(GLE_SENTINEL);

            int caught = invoke_entry_safe((uintptr_t)proc, e, vals, &ret, &exc, &delta);
            DWORD gle = GetLastError();
            uint32_t lsv = pGetLsv ? (uint32_t)pGetLsv() : 0u;

            if (caught) {
                snprintf(line, sizeof(line), "%s!%s.%s\tEXC\t0x%08lx\t-\tlsv=-\n",
                         dll_name, e->name, g_vec_names[v], (unsigned long)exc);
            } else {
                char ret_buf[32], gle_buf[24], lsv_buf[32], delta_buf[32];
                fmt_ret(ret_buf, sizeof(ret_buf), MAT_RET_KIND(e->flags), ret);
                if (gle == GLE_SENTINEL)
                    snprintf(gle_buf, sizeof(gle_buf), "UNCHANGED");
                else
                    snprintf(gle_buf, sizeof(gle_buf), "0x%lx", (unsigned long)gle);

                if (!pGetLsv)
                    snprintf(lsv_buf, sizeof(lsv_buf), "lsv=NOEXP");
                else if (lsv == LSV_SENTINEL)
                    snprintf(lsv_buf, sizeof(lsv_buf), "lsv=UNCHANGED");
                else
                    snprintf(lsv_buf, sizeof(lsv_buf), "lsv=0x%08lx", (unsigned long)lsv);

                if (delta != 0)
                    snprintf(delta_buf, sizeof(delta_buf), ";abi_delta=%d", delta);
                else
                    delta_buf[0] = '\0';

                snprintf(line, sizeof(line), "%s!%s.%s\tOK\t%s\t%s\t%s%s\n",
                         dll_name, e->name, g_vec_names[v], ret_buf, gle_buf, lsv_buf, delta_buf);
            }
            write_line(fp, line);
            /* Mark (off, v) committed so an async kill before next iteration cannot duplicate it. */
            InterlockedExchange(&shm->cursor,
                                (LONG)((uint32_t)MAT_CURSOR_PACK(off, v) | MAT_CURSOR_DONE_BIT));
        }
    }

    fflush(fp);
    fclose(fp);
    InterlockedExchange(&shm->done, 1);
    UnmapViewOfFile(shm);
    CloseHandle(hMap);
    /* Bypass DllMain(DLL_PROCESS_DETACH) teardown after probing arbitrary DLL exports. */
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

/* ---- Parent orchestrator ---- */

typedef struct {
    int      active;
    uint32_t dll_idx;
    HANDLE   hProc;
    HANDLE   hJob;
    HANDLE   hMap;
    MatShm  *shm;
    char     shm_name[64];
    char     tmp_path[512];
    uint32_t start_off;
    int      start_vec;
    int      respawns;
    DWORD    dll_start_tick;
    LONG     last_hb;
    DWORD    last_hb_tick;
} WorkerSlot;

static uint32_t find_next_arch_entry(uint32_t dll_idx, uint32_t off)
{
    const MatDllRange *rng = &g_mat_ranges[dll_idx];
    while (off < rng->count) {
        if (g_mat_entries[rng->start + off].flags & THIS_ARCH_FLAG)
            return off;
        off++;
    }
    return rng->count;
}

static void append_tmp_line(const char *tmp_path, const char *line)
{
    FILE *fp = fopen(tmp_path, "ab");
    if (fp) {
        write_line(fp, line);
        fclose(fp);
    }
}

static void emit_cap_skips(const char *tmp_path, uint32_t dll_idx, uint32_t from_off)
{
    const MatDllRange *rng = &g_mat_ranges[dll_idx];
    const char *dll_name = g_mat_dlls[dll_idx];
    FILE *fp = fopen(tmp_path, "ab");
    if (!fp) return;
    for (uint32_t off = from_off; off < rng->count; off++) {
        const MatEntry *e = &g_mat_entries[rng->start + off];
        if (!(e->flags & THIS_ARCH_FLAG)) continue;
        char line[256];
        snprintf(line, sizeof(line), "%s!%s.cap\tSKIP\t-\t-\tdll_cap\n", dll_name, e->name);
        write_line(fp, line);
    }
    fclose(fp);
}

static void kill_worker_child(WorkerSlot *w)
{
    if (w->hJob) {
        TerminateJobObject(w->hJob, 0xDEAD0001u);
        CloseHandle(w->hJob);
        w->hJob = NULL;
    } else if (w->hProc) {
        TerminateProcess(w->hProc, 0xDEAD0001u);
    }
    if (w->hProc) {
        WaitForSingleObject(w->hProc, 2000);
        CloseHandle(w->hProc);
        w->hProc = NULL;
    }
}

static void release_slot(WorkerSlot *w)
{
    if (w->hJob)  { CloseHandle(w->hJob); w->hJob = NULL; }
    if (w->hProc) { CloseHandle(w->hProc); w->hProc = NULL; }
    if (w->shm)   { UnmapViewOfFile(w->shm); w->shm = NULL; }
    if (w->hMap)  { CloseHandle(w->hMap); w->hMap = NULL; }
    w->active = 0;
}

static int spawn_worker_child(WorkerSlot *w, const char *self_exe, uint32_t off, int vec)
{
    char cmd[1024];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;

    if (w->hJob) { CloseHandle(w->hJob); w->hJob = NULL; }

    w->start_off = off;
    w->start_vec = vec;
    InterlockedExchange(&w->shm->cursor, -1);
    InterlockedExchange(&w->shm->heartbeat, 0);
    InterlockedExchange(&w->shm->done, 0);
    w->last_hb = 0;
    w->last_hb_tick = GetTickCount();

    snprintf(cmd, sizeof(cmd),
             "\"%s\" --child --dll=%u --start=%u --vec=%d --shm=%s --out=\"%s\"",
             self_exe, (unsigned)w->dll_idx, (unsigned)off, vec, w->shm_name, w->tmp_path);

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));

    /* CREATE_NO_WINDOW isolates children from parent console; Job ensures tree cleanup. */
    if (!CreateProcessA(self_exe, cmd, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        char line[256];
        snprintf(line, sizeof(line), "%s!%s.spawn\tSKIP\t-\t0x%lx\tspawn_failed\n",
                 g_mat_dlls[w->dll_idx], g_mat_dlls[w->dll_idx], (unsigned long)GetLastError());
        append_tmp_line(w->tmp_path, line);
        return 0;
    }

    HANDLE hJob = CreateJobObjectA(NULL, NULL);
    if (hJob) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
        if (AssignProcessToJobObject(hJob, pi.hProcess)) {
            w->hJob = hJob;
        } else {
            CloseHandle(hJob);
        }
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    w->hProc = pi.hProcess;
    return 1;
}

static void handle_worker_failure(WorkerSlot *w, const char *self_exe,
                                  int is_timeout, DWORD exit_code, int wall_only)
{
    const char *dll_name = g_mat_dlls[w->dll_idx];
    const MatDllRange *rng = &g_mat_ranges[w->dll_idx];
    LONG raw_cur = InterlockedCompareExchange(&w->shm->cursor, 0, 0);
    char line[320];

    if (wall_only) {
        uint32_t cap_from = w->start_off;
        if (raw_cur >= 0) {
            uint32_t off = MAT_CURSOR_OFF(raw_cur);
            int vec = MAT_CURSOR_VEC(raw_cur);
            if (off < w->start_off) off = w->start_off;
            if (off >= rng->count) off = rng->count - 1u;
            cap_from = (vec + 1 < NUM_VECS) ? off : find_next_arch_entry(w->dll_idx, off + 1u);
        }
        emit_cap_skips(w->tmp_path, w->dll_idx, cap_from);
        release_slot(w);
        return;
    }

    if (raw_cur < 0) {
        if (is_timeout)
            snprintf(line, sizeof(line), "%s!%s.load\tTIMEOUT\t-\t-\tlsv=-\n", dll_name, dll_name);
        else
            snprintf(line, sizeof(line), "%s!%s.load\tCRASH\t0x%08lx\t-\tlsv=-\n",
                     dll_name, dll_name, (unsigned long)exit_code);
        append_tmp_line(w->tmp_path, line);
        release_slot(w);
        return;
    }

    int already_written = (((uint32_t)raw_cur & MAT_CURSOR_DONE_BIT) != 0u);
    uint32_t off = MAT_CURSOR_OFF(raw_cur);
    if (off < w->start_off) off = w->start_off;
    if (off >= rng->count) off = rng->count - 1u;

    int vec = MAT_CURSOR_VEC(raw_cur);
    if (vec < 0) vec = 0;
    if (vec >= NUM_VECS) vec = NUM_VECS - 1;

    if (!already_written) {
        const MatEntry *e = &g_mat_entries[rng->start + off];
        if (is_timeout)
            snprintf(line, sizeof(line), "%s!%s.%s\tTIMEOUT\t-\t-\tlsv=-\n",
                     dll_name, e->name, g_vec_names[vec]);
        else
            snprintf(line, sizeof(line), "%s!%s.%s\tCRASH\t0x%08lx\t-\tlsv=-\n",
                     dll_name, e->name, g_vec_names[vec], (unsigned long)exit_code);
        append_tmp_line(w->tmp_path, line);
    }

    uint32_t next_off = off;
    int next_vec = vec + 1;
    if (next_vec >= NUM_VECS) {
        next_off = find_next_arch_entry(w->dll_idx, off + 1u);
        next_vec = 0;
    }

    if (next_off >= rng->count) {
        release_slot(w);
        return;
    }

    DWORD elapsed = (DWORD)(GetTickCount() - w->dll_start_tick);
    if (w->respawns >= DLL_MAX_RESPAWNS || elapsed >= DLL_MAX_WALL_MS) {
        emit_cap_skips(w->tmp_path, w->dll_idx, next_off);
        release_slot(w);
        return;
    }

    w->respawns++;
    if (!spawn_worker_child(w, self_exe, next_off, next_vec))
        release_slot(w);
}

static void make_tmp_path(char *dst, size_t cap, const char *tmp_dir, DWORD pid, uint32_t dll_idx)
{
    snprintf(dst, cap, "%stt_mat_%lu_%u.tsv", tmp_dir, (unsigned long)pid, (unsigned)dll_idx);
}

static int parse_dll_arg(const char *arg, uint32_t *out_idx)
{
    char *end = NULL;
    unsigned long v = strtoul(arg, &end, 10);
    if (end && *end == '\0' && arg[0] != '\0') {
        if (v >= MAT_DLL_COUNT) return 0;
        *out_idx = (uint32_t)v;
        return 1;
    }
    for (uint32_t i = 0; i < MAT_DLL_COUNT; i++) {
        size_t len = strlen(arg);
        if (_stricmp(g_mat_dlls[i], arg) == 0) {
            *out_idx = i;
            return 1;
        }
        if (_strnicmp(g_mat_dlls[i], arg, len) == 0 && _stricmp(g_mat_dlls[i] + len, ".dll") == 0) {
            *out_idx = i;
            return 1;
        }
    }
    return 0;
}

static int run_parent(uint32_t start_dll, uint32_t end_dll)
{
    char self_exe[MAX_PATH];
    char tmp_dir[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    WorkerSlot slots[MAX_WORKERS];
    uint32_t next_dll = start_dll;
    uint32_t shm_seq = 0;

    if (!GetModuleFileNameA(NULL, self_exe, sizeof(self_exe))) return 1;
    DWORD tlen = GetTempPathA(sizeof(tmp_dir), tmp_dir);
    if (tlen == 0 || tlen >= sizeof(tmp_dir) - 32) {
        snprintf(tmp_dir, sizeof(tmp_dir), ".\\");
    }

    memset(slots, 0, sizeof(slots));

    for (;;) {
        for (int s = 0; s < MAX_WORKERS && next_dll < end_dll; s++) {
            if (slots[s].active) continue;
            uint32_t di = next_dll++;
            WorkerSlot *w = &slots[s];
            memset(w, 0, sizeof(*w));
            w->dll_idx = di;
            make_tmp_path(w->tmp_path, sizeof(w->tmp_path), tmp_dir, pid, di);

            FILE *tf = fopen(w->tmp_path, "wb");
            if (!tf) {
                fprintf(stderr, "matrix_oracle: cannot create temp file %s\n", w->tmp_path);
                return 1;
            }
            fclose(tf);

            uint32_t first_off = find_next_arch_entry(di, 0);
            if (first_off >= g_mat_ranges[di].count) continue;

            snprintf(w->shm_name, sizeof(w->shm_name), "tt_mat_%lu_%d_%u",
                     (unsigned long)pid, s, (unsigned)(++shm_seq));
            w->hMap = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE,
                                         0, (DWORD)sizeof(MatShm), w->shm_name);
            if (!w->hMap) continue;
            w->shm = (MatShm *)MapViewOfFile(w->hMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(MatShm));
            if (!w->shm) {
                CloseHandle(w->hMap);
                w->hMap = NULL;
                continue;
            }
            w->dll_start_tick = GetTickCount();
            w->active = 1;
            if (!spawn_worker_child(w, self_exe, first_off, 0))
                release_slot(w);
        }

        int any_active = 0;
        for (int s = 0; s < MAX_WORKERS; s++) {
            WorkerSlot *w = &slots[s];
            if (!w->active) continue;
            any_active = 1;

            DWORD wait_rc = WaitForSingleObject(w->hProc, 0);
            if (wait_rc == WAIT_OBJECT_0) {
                DWORD ec = 0;
                GetExitCodeProcess(w->hProc, &ec);
                CloseHandle(w->hProc);
                w->hProc = NULL;
                if (InterlockedCompareExchange(&w->shm->done, 0, 0) == 1)
                    release_slot(w);
                else
                    handle_worker_failure(w, self_exe, 0, ec, 0);
            } else {
                DWORD now = GetTickCount();
                LONG hb = InterlockedCompareExchange(&w->shm->heartbeat, 0, 0);
                LONG cur = InterlockedCompareExchange(&w->shm->cursor, 0, 0);
                if (hb != w->last_hb) {
                    w->last_hb = hb;
                    w->last_hb_tick = now;
                }
                DWORD limit = (hb == 0 || cur < 0) ? STARTUP_TIMEOUT_MS : HANG_TIMEOUT_MS;
                int hang_hit = ((DWORD)(now - w->last_hb_tick) >= limit);
                int wall_hit = ((DWORD)(now - w->dll_start_tick) >= DLL_MAX_WALL_MS);
                if (hang_hit || wall_hit) {
                    kill_worker_child(w);
                    if (InterlockedCompareExchange(&w->shm->done, 0, 0) == 1)
                        release_slot(w);
                    else
                        handle_worker_failure(w, self_exe, 1, 0xDEAD0001u, wall_hit && !hang_hit);
                }
            }
        }

        if (!any_active && next_dll >= end_dll) break;
        Sleep(POLL_MS);
    }

    static char copy_buf[16384];
    for (uint32_t di = start_dll; di < end_dll; di++) {
        char path[512];
        make_tmp_path(path, sizeof(path), tmp_dir, pid, di);
        FILE *fp = fopen(path, "rb");
        if (fp) {
            size_t n;
            while ((n = fread(copy_buf, 1, sizeof(copy_buf), fp)) > 0)
                fwrite(copy_buf, 1, n, stdout);
            fclose(fp);
        }
        DeleteFileA(path);
    }
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv)
{
    int is_child = 0;
    uint32_t child_dll = 0;
    uint32_t child_start = 0;
    int child_vec = 0;
    const char *shm_name = NULL;
    const char *out_path = NULL;

    uint32_t start_dll = 0;
    uint32_t end_dll = MAT_DLL_COUNT;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--child") == 0) {
            is_child = 1;
        } else if (strncmp(argv[i], "--dll=", 6) == 0) {
            if (is_child) {
                child_dll = (uint32_t)strtoul(argv[i] + 6, NULL, 10);
            } else {
                uint32_t idx = 0;
                if (!parse_dll_arg(argv[i] + 6, &idx)) {
                    fprintf(stderr, "matrix_oracle: unknown --dll=%s\n", argv[i] + 6);
                    return 2;
                }
                start_dll = idx;
                end_dll = idx + 1u;
            }
        } else if (strncmp(argv[i], "--start=", 8) == 0) {
            child_start = (uint32_t)strtoul(argv[i] + 8, NULL, 10);
        } else if (strncmp(argv[i], "--vec=", 6) == 0) {
            child_vec = (int)strtol(argv[i] + 6, NULL, 10);
        } else if (strncmp(argv[i], "--shm=", 6) == 0) {
            shm_name = argv[i] + 6;
        } else if (strncmp(argv[i], "--out=", 6) == 0) {
            out_path = argv[i] + 6;
        } else if (strncmp(argv[i], "--dll-range=", 12) == 0) {
            unsigned long a = 0, b = 0;
            if (sscanf(argv[i] + 12, "%lu,%lu", &a, &b) != 2 || a > b) {
                fprintf(stderr, "matrix_oracle: invalid --dll-range=%s\n", argv[i] + 12);
                return 2;
            }
            if (a > MAT_DLL_COUNT) a = MAT_DLL_COUNT;
            if (b > MAT_DLL_COUNT) b = MAT_DLL_COUNT;
            start_dll = (uint32_t)a;
            end_dll = (uint32_t)b;
        }
    }

    if (is_child) {
        if (!shm_name || !out_path) return 2;
        return run_child(child_dll, child_start, child_vec, shm_name, out_path);
    }
    return run_parent(start_dll, end_dll);
}
