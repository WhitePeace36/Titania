/*
 * Regression test for topic ONE-COPY (CSPD-1, CRTR-1):
 *   blocks   RtlMoveMemory, RtlCopyMemory, RtlFillMemory, RtlZeroMemory, RtlCompareMemory (ntdll/kernel32)
 *            and lstrlenA/W, lstrcpyA/W: correctness across sizes 0..300 + large, overlaps, guard pages,
 *            and x64 short-block (<= 256 B) zero-spill stack depth (no glibc XMM6-15 save).
 *   locale   msvcrt.dll and ucrtbase.dll have independent locale state (Win11 26100 RUN22 FF 2):
 *            setlocale, _wsetlocale, atof/strtod/_wtof/wcstod, localeconv, toupper/tolower/isalpha,
 *            towupper/towlower, printf/sprintf/__stdio_common_vsprintf, sscanf/__stdio_common_vsscanf,
 *            strcoll, ___lc_codepage_func, _get_current_locale, _Getdays, _configthreadlocale.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

static int fails;
#define CHECK(c, ...) do { if (!(c) && fails++ < 40) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

enum { PAGE = 4096, AREA = 3 * PAGE, TOP = 300, EDGE = 16 };
static BYTE *S, *D, noise[AREA + 256], was[2 * TOP + 64], want[2 * TOP + 64];

static BYTE *guarded(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 5 * PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    if (!p || !VirtualProtect(p, PAGE, PAGE_NOACCESS, &old) || !VirtualProtect(p + 4 * PAGE, PAGE, PAGE_NOACCESS, &old)) {
        printf("FAIL: VirtualAlloc/Protect\n");
        ExitProcess(1);
    }
    return p + PAGE;
}

static __attribute__((optimize("O1", "no-tree-loop-distribute-patterns"))) void plain_copy(BYTE *d, const BYTE *s, size_t n)
{
    while (n--) *d++ = *s++;
}

/* ================================================================== CSPD-1 */

typedef void (WINAPI *rtl_move_t)(void *, const void *, SIZE_T);
typedef void (WINAPI *rtl_fill_t)(void *, SIZE_T, BYTE);
typedef void (WINAPI *rtl_zero_t)(void *, SIZE_T);
typedef SIZE_T (WINAPI *rtl_cmp_t)(const void *, const void *, SIZE_T);

enum { BELOW = 128 };
extern SIZE_T called_win3(void *f, ULONG_PTR a, ULONG_PTR b, ULONG_PTR c);
extern void called_win2(void *f, ULONG_PTR a, ULONG_PTR b);
uint64_t kept[2][40] __attribute__((aligned(16))), flags_after;
uintptr_t below[BELOW];

#ifdef _WIN64
__asm__(
    ".text\n.globl called_win3\ncalled_win3:\n"
    " push %rbx\n push %rbp\n push %rsi\n push %rdi\n push %r12\n push %r13\n push %r14\n push %r15\n sub $0xC8, %rsp\n"
    " movups %xmm6, 0x20(%rsp)\n movups %xmm7, 0x30(%rsp)\n movups %xmm8, 0x40(%rsp)\n movups %xmm9, 0x50(%rsp)\n movups %xmm10, 0x60(%rsp)\n"
    " movups %xmm11, 0x70(%rsp)\n movups %xmm12, 0x80(%rsp)\n movups %xmm13, 0x90(%rsp)\n movups %xmm14, 0xA0(%rsp)\n movups %xmm15, 0xB0(%rsp)\n"
    " lea kept(%rip), %rax\n"
    " movups (%rax), %xmm6\n movups 16(%rax), %xmm7\n movups 32(%rax), %xmm8\n movups 48(%rax), %xmm9\n movups 64(%rax), %xmm10\n"
    " movups 80(%rax), %xmm11\n movups 96(%rax), %xmm12\n movups 112(%rax), %xmm13\n movups 128(%rax), %xmm14\n movups 144(%rax), %xmm15\n"
    " mov $-128, %r11\n1: movq $0, (%rsp,%r11,8)\n inc %r11\n jne 1b\n"
    " mov %rcx, %r10\n mov %rdx, %rcx\n mov %r8, %rdx\n mov %r9, %r8\n"
    " mov 160(%rax), %rbx\n mov 168(%rax), %rbp\n mov 176(%rax), %rsi\n mov 184(%rax), %rdi\n"
    " mov 192(%rax), %r12\n mov 200(%rax), %r13\n mov 208(%rax), %r14\n mov 216(%rax), %r15\n"
    " call *%r10\n mov %rax, %r10\n"
    " lea below+1024(%rip), %rdx\n mov $-128, %r11\n2: mov (%rsp,%r11,8), %rcx\n mov %rcx, (%rdx,%r11,8)\n inc %r11\n jne 2b\n"
    " pushfq\n pop %rcx\n mov %rcx, flags_after(%rip)\n"
    " lea kept+320(%rip), %rax\n"
    " movups %xmm6, (%rax)\n movups %xmm7, 16(%rax)\n movups %xmm8, 32(%rax)\n movups %xmm9, 48(%rax)\n movups %xmm10, 64(%rax)\n"
    " movups %xmm11, 80(%rax)\n movups %xmm12, 96(%rax)\n movups %xmm13, 112(%rax)\n movups %xmm14, 128(%rax)\n movups %xmm15, 144(%rax)\n"
    " mov %rbx, 160(%rax)\n mov %rbp, 168(%rax)\n mov %rsi, 176(%rax)\n mov %rdi, 184(%rax)\n"
    " mov %r12, 192(%rax)\n mov %r13, 200(%rax)\n mov %r14, 208(%rax)\n mov %r15, 216(%rax)\n"
    " movups 0x20(%rsp), %xmm6\n movups 0x30(%rsp), %xmm7\n movups 0x40(%rsp), %xmm8\n movups 0x50(%rsp), %xmm9\n movups 0x60(%rsp), %xmm10\n"
    " movups 0x70(%rsp), %xmm11\n movups 0x80(%rsp), %xmm12\n movups 0x90(%rsp), %xmm13\n movups 0xA0(%rsp), %xmm14\n movups 0xB0(%rsp), %xmm15\n"
    " add $0xC8, %rsp\n pop %r15\n pop %r14\n pop %r13\n pop %r12\n pop %rdi\n pop %rsi\n pop %rbp\n pop %rbx\n mov %r10, %rax\n ret\n"
    ".globl called_win2\ncalled_win2:\n jmp called_win3\n"
);
#else
__asm__(
    ".text\n.globl _called_win3\n_called_win3:\n"
    " push %ebx\n push %ebp\n push %esi\n push %edi\n mov %esp, %ebp\n"
    " mov 20(%ebp), %eax\n pushl 32(%ebp)\n pushl 28(%ebp)\n pushl 24(%ebp)\n"
    " mov _kept+160, %ebx\n mov _kept+176, %esi\n mov _kept+184, %edi\n"
    " mov $-128, %ecx\n1: movl $0, (%esp,%ecx,4)\n inc %ecx\n jne 1b\n"
    " call *%eax\n mov %ebp, %esp\n push %eax\n"
    " mov $-128, %ecx\n2: mov (%esp,%ecx,4), %edx\n mov %edx, _below+512(,%ecx,4)\n inc %ecx\n jne 2b\n"
    " pushfl\n pop %ecx\n mov %ecx, _flags_after\n"
    " mov %ebx, _kept+480\n mov %esi, _kept+496\n mov %edi, _kept+504\n"
    " pop %eax\n pop %edi\n pop %esi\n pop %ebp\n pop %ebx\n ret\n"
    ".globl _called_win2\n_called_win2:\n"
    " push %ebx\n push %ebp\n push %esi\n push %edi\n mov %esp, %ebp\n"
    " mov 20(%ebp), %eax\n pushl 28(%ebp)\n pushl 24(%ebp)\n"
    " mov _kept+160, %ebx\n mov _kept+176, %esi\n mov _kept+184, %edi\n"
    " mov $-128, %ecx\n1: movl $0, (%esp,%ecx,4)\n inc %ecx\n jne 1b\n"
    " call *%eax\n mov %ebp, %esp\n"
    " mov $-128, %ecx\n2: mov (%esp,%ecx,4), %edx\n mov %edx, _below+512(,%ecx,4)\n inc %ecx\n jne 2b\n"
    " pushfl\n pop %ecx\n mov %ecx, _flags_after\n"
    " mov %ebx, _kept+480\n mov %esi, _kept+496\n mov %edi, _kept+504\n"
    " pop %edi\n pop %esi\n pop %ebp\n pop %ebx\n ret\n"
);
#endif

static int stack_depth(void)
{
    for (int i = 0; i < BELOW; i++) if (below[i]) return BELOW - i;
    return 0;
}

static void check_kept_regs(const char *name, int n)
{
    int same = 1;
#ifdef _WIN64
    for (int i = 0; i < 28; i++) same &= kept[1][i] == kept[0][i];
#else
    same &= (uint32_t)kept[1][20] == (uint32_t)kept[0][20];
    same &= (uint32_t)kept[1][22] == (uint32_t)kept[0][22];
    same &= (uint32_t)kept[1][23] == (uint32_t)kept[0][23];
#endif
    CHECK(same && !(flags_after & 0x400), "%s(%d): reg/DF clobbered, flags=%x", name, n, (unsigned)flags_after);
}

static void test_rtl_blocks(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    rtl_move_t pMove = (rtl_move_t)GetProcAddress(ntdll, "RtlMoveMemory");
    rtl_move_t pCopy = (rtl_move_t)GetProcAddress(ntdll, "RtlCopyMemory");
    rtl_fill_t pFill = (rtl_fill_t)GetProcAddress(ntdll, "RtlFillMemory");
    rtl_zero_t pZero = (rtl_zero_t)GetProcAddress(ntdll, "RtlZeroMemory");
    rtl_cmp_t  pCmp  = (rtl_cmp_t)GetProcAddress(ntdll, "RtlCompareMemory");
    CHECK(pMove && pCopy && pFill && pZero && pCmp, "ntdll Rtl*Memory exports missing");
    if (!pMove || !pCopy || !pFill || !pZero || !pCmp) return;
    CHECK(GetProcAddress(k32, "RtlMoveMemory") != NULL && GetProcAddress(k32, "RtlZeroMemory") != NULL, "kernel32 Rtl*Memory missing");

    /* Null / zero-length edge cases */
    pMove(NULL, NULL, 0);
    pCopy(NULL, NULL, 0);
    pFill(NULL, 0, 0xAB);
    pZero(NULL, 0);
    CHECK(pCmp(NULL, NULL, 0) == 0, "RtlCompareMemory(NULL, NULL, 0) != 0");

    plain_copy(S, noise, AREA);
    rtl_move_t moves[2] = { pMove, pCopy };
    const char *mnames[2] = { "RtlMoveMemory", "RtlCopyMemory" };
    for (int m = 0; m < 2; m++) {
        for (int n = 0; n <= TOP; n++) {
            for (int at = 0; at < 4; at++) {
                BYTE *d = (at & 1) ? D : D + AREA - n;
                const BYTE *s = (at & 2) ? S : S + AREA - n;
                size_t before = (size_t)(d - D) < EDGE ? (size_t)(d - D) : EDGE;
                size_t behind = (size_t)(D + AREA - d) - (size_t)n < EDGE ? (size_t)(D + AREA - d) - (size_t)n : EDGE;
                memset(d - before, 0xEE, before + (size_t)n + behind);
                moves[m](d, s, (SIZE_T)n);
                int ok = !memcmp(d, s, (size_t)n);
                for (size_t i = 0; i < before; i++) ok &= d[-1 - (int)i] == 0xEE;
                for (size_t i = 0; i < behind; i++) ok &= d[n + i] == 0xEE;
                CHECK(ok, "%s(%d) guard at=%d", mnames[m], n, at);
            }
            /* Overlaps in both directions */
            static const int offs[] = { -257, -256, -129, -65, -33, -17, -15, -7, -1, 0, 1, 7, 15, 17, 33, 65, 129, 256, 257 };
            for (int oi = 0; oi < (int)(sizeof(offs) / sizeof(offs[0])); oi++) {
                int by = offs[oi];
                if (by < -n || by > n) continue;
                BYTE *s = S + PAGE + ((n + oi) & 15), *d = s + by, *low = S + PAGE - TOP - EDGE;
                size_t all = 2 * TOP + 2 * EDGE + 16;
                plain_copy(was, low, all);
                plain_copy(want, was, all);
                plain_copy(want + (d - low), was + (s - low), (size_t)n);
                moves[m](d, s, (SIZE_T)n);
                CHECK(!memcmp(low, want, all), "%s(%d) overlap by=%d", mnames[m], n, by);
            }
        }
        /* Large sizes > TT_BLOCK_MAX */
        static const int big[] = { 257, 512, 1024, 4096 };
        for (int i = 0; i < 4; i++) {
            int n = big[i];
            plain_copy(D, S, AREA);
            plain_copy(D + 64 + 19, S + 64, (size_t)n);
            moves[m](S + 64 + 19, S + 64, (SIZE_T)n);
            CHECK(!memcmp(S, D, AREA), "%s(%d) large overlap +19", mnames[m], n);
            plain_copy(D, S, AREA);
            plain_copy(D + 64 - 19, S + 64, (size_t)n);
            moves[m](S + 64 - 19, S + 64, (SIZE_T)n);
            CHECK(!memcmp(S, D, AREA), "%s(%d) large overlap -19", mnames[m], n);
        }
    }

    /* RtlFillMemory & RtlZeroMemory */
    for (int n = 0; n <= TOP; n++) {
        for (int a = 0; a < 18; a++) {
            BYTE *d = a < 16 ? D + PAGE - 40 + a : (a == 16 ? D : D + AREA - n);
            size_t before = a == 16 ? 0 : EDGE, behind = a == 17 ? 0 : EDGE;
            BYTE v = (BYTE)(0x5A ^ n ^ a);
            memset(d - before, (BYTE)~v, before + (size_t)n + behind);
            pFill(d, (SIZE_T)n, v);
            int ok = 1;
            for (int i = 0; i < n; i++) ok &= d[i] == v;
            for (size_t i = 0; i < before; i++) ok &= d[-1 - (int)i] == (BYTE)~v;
            for (size_t i = 0; i < behind; i++) ok &= d[n + i] == (BYTE)~v;
            CHECK(ok, "RtlFillMemory(%d) a=%d", n, a);

            memset(d - before, 0xCC, before + (size_t)n + behind);
            pZero(d, (SIZE_T)n);
            ok = 1;
            for (int i = 0; i < n; i++) ok &= d[i] == 0;
            for (size_t i = 0; i < before; i++) ok &= d[-1 - (int)i] == 0xCC;
            for (size_t i = 0; i < behind; i++) ok &= d[n + i] == 0xCC;
            CHECK(ok, "RtlZeroMemory(%d) a=%d", n, a);
        }
    }
    pFill(D, AREA, 0x77);
    CHECK(D[0] == 0x77 && !memcmp(D, D + 1, AREA - 1), "RtlFillMemory 3 pages");
    pZero(D, AREA);
    CHECK(D[0] == 0 && !memcmp(D, D + 1, AREA - 1), "RtlZeroMemory 3 pages");

    /* RtlCompareMemory: all sizes 0..TOP, mismatch at every position, plus page-end guard tests */
    for (int n = 0; n <= TOP; n++) {
        for (int pos = 0; pos <= n; pos++) {
            if (n > 80 && (n + pos) % 3) continue;
            BYTE *a = (pos & 1) ? S + AREA - n : S + PAGE - 19 + (n & 15);
            BYTE *b = (pos & 2) ? D + AREA - n : D + PAGE - 23 + (pos & 15);
            plain_copy(a, noise, (size_t)n);
            plain_copy(b, noise, (size_t)n);
            if (pos < n) b[pos] ^= 0x80;
            SIZE_T got = pCmp(a, b, (SIZE_T)n);
            CHECK(got == (SIZE_T)pos, "RtlCompareMemory(%d) pos=%d got=%u", n, pos, (unsigned)got);
        }
    }
    /* Large RtlCompareMemory (4096 bytes) across page boundaries */
    plain_copy(S, noise, AREA);
    plain_copy(D, noise, AREA);
    CHECK(pCmp(S, D, AREA) == AREA, "RtlCompareMemory full 3 pages");
    D[4095] ^= 1; CHECK(pCmp(S, D, AREA) == 4095, "RtlCompareMemory diff at 4095");
    D[4095] ^= 1; D[4096] ^= 1; CHECK(pCmp(S, D, AREA) == 4096, "RtlCompareMemory diff at 4096");
    D[4096] ^= 1; D[AREA - 1] ^= 1; CHECK(pCmp(S, D, AREA) == AREA - 1, "RtlCompareMemory diff at end");

    /* lstrlenA/W + lstrcpyA/W near guard pages & across 64..260 bytes */
    for (int n = 0; n <= TOP; n++) {
        char *sa = (char *)(S + AREA - n - 1);
        for (int i = 0; i < n; i++) sa[i] = (char)('a' + (i % 26));
        sa[n] = 0;
        CHECK(lstrlenA(sa) == n, "lstrlenA(%d) at page end", n);
        if (n <= 260) {
            char *da = (char *)(D + AREA - n - 1);
            CHECK(lstrcpyA(da, sa) == da && !memcmp(da, sa, (size_t)n + 1), "lstrcpyA(%d)", n);
        }
        WCHAR *sw = (WCHAR *)(S + AREA - (n + 1) * 2);
        for (int i = 0; i < n; i++) sw[i] = (WCHAR)('A' + (i % 26));
        sw[n] = 0;
        CHECK(lstrlenW(sw) == n, "lstrlenW(%d) at page end", n);
        if (n <= 130) {
            WCHAR *dw = (WCHAR *)(D + AREA - (n + 1) * 2);
            CHECK(lstrcpyW(dw, sw) == dw && !memcmp(dw, sw, ((size_t)n + 1) * 2), "lstrcpyW(%d)", n);
        }
    }

    /* Stack spill / callee-saved register check for short blocks (<= 256 B) */
    for (int i = 0; i < 28; i++) kept[0][i] = 0x1122334455667788ull * (unsigned)(i + 3);
    static const int sizes[] = { 0, 1, 7, 16, 32, 64, 65, 128, 255, 256, 512 };
    int most_move = 0, most_copy = 0, most_fill = 0, most_zero = 0, most_cmp = 0;
    for (int si = 0; si < (int)(sizeof(sizes) / sizeof(sizes[0])); si++) {
        int n = sizes[si];
        memset(kept[1], 0, sizeof kept[1]);
        called_win3((void *)pMove, (ULONG_PTR)(D + PAGE + 3), (ULONG_PTR)(S + PAGE + 5), (ULONG_PTR)n);
        check_kept_regs("RtlMoveMemory", n);
        if (n <= 256 && stack_depth() > most_move) most_move = stack_depth();

        memset(kept[1], 0, sizeof kept[1]);
        called_win3((void *)pCopy, (ULONG_PTR)(D + PAGE + 3), (ULONG_PTR)(S + PAGE + 5), (ULONG_PTR)n);
        check_kept_regs("RtlCopyMemory", n);
        if (n <= 256 && stack_depth() > most_copy) most_copy = stack_depth();

        memset(kept[1], 0, sizeof kept[1]);
        called_win3((void *)pFill, (ULONG_PTR)(D + PAGE + 3), (ULONG_PTR)n, 0x42);
        check_kept_regs("RtlFillMemory", n);
        if (n <= 256 && stack_depth() > most_fill) most_fill = stack_depth();

        memset(kept[1], 0, sizeof kept[1]);
        called_win2((void *)pZero, (ULONG_PTR)(D + PAGE + 3), (ULONG_PTR)n);
        check_kept_regs("RtlZeroMemory", n);
        if (n <= 256 && stack_depth() > most_zero) most_zero = stack_depth();

        memset(kept[1], 0, sizeof kept[1]);
        plain_copy(D + PAGE + 3, S + PAGE + 5, (size_t)n);
        SIZE_T cr = called_win3((void *)pCmp, (ULONG_PTR)(D + PAGE + 3), (ULONG_PTR)(S + PAGE + 5), (ULONG_PTR)n);
        check_kept_regs("RtlCompareMemory", n);
        CHECK(cr == (SIZE_T)n, "RtlCompareMemory via asm(%d) got %u", n, (unsigned)cr);
        if (n <= 256 && stack_depth() > most_cmp) most_cmp = stack_depth();
    }
    printf("Rtl*Memory stack words (<=256B): move=%d copy=%d fill=%d zero=%d cmp=%d\n",
           most_move, most_copy, most_fill, most_zero, most_cmp);
#ifdef _WIN64
    /* On x64, <= 256B fast paths must not call glibc or spill XMM6-15 (<= 2 words: call ret + thunk) */
    CHECK(most_move <= 2, "RtlMoveMemory <=256B wrote %d stack words (spills/frame)", most_move);
    CHECK(most_copy <= 2, "RtlCopyMemory <=256B wrote %d stack words (spills/frame)", most_copy);
    CHECK(most_fill <= 2, "RtlFillMemory <=256B wrote %d stack words (spills/frame)", most_fill);
    CHECK(most_zero <= 2, "RtlZeroMemory <=256B wrote %d stack words (spills/frame)", most_zero);
    CHECK(most_cmp  <= 2, "RtlCompareMemory <=256B wrote %d stack words (spills/frame)", most_cmp);
#endif
}

/* ================================================================== CRTR-1 */

typedef struct {
    char *decimal_point;
} crt_lconv_min;

typedef struct {
    const char *name;
    HMODULE mod;
    int is_ucrt;
    char *(__cdecl *setlocale)(int, const char *);
    WCHAR *(__cdecl *wsetlocale)(int, const WCHAR *);
    double (__cdecl *atof)(const char *);
    double (__cdecl *strtod)(const char *, char **);
    double (__cdecl *wtof)(const WCHAR *);
    double (__cdecl *wcstod)(const WCHAR *, WCHAR **);
    double (__cdecl *atof_l)(const char *, void *);
    crt_lconv_min *(__cdecl *localeconv)(void);
    int (__cdecl *toupper)(int);
    int (__cdecl *tolower)(int);
    int (__cdecl *isalpha)(int);
    int (__cdecl *fn_iscsym)(int);
    int (__cdecl *fn_iscsymf)(int);
    WCHAR (__cdecl *towupper)(WCHAR);
    WCHAR (__cdecl *towlower)(WCHAR);
    WCHAR (__cdecl *towctrans)(WCHAR, unsigned short);
    unsigned short (__cdecl *wctrans)(const char *);
    int (__cdecl *strcoll)(const char *, const char *);
    unsigned (__cdecl *lc_cp)(void);
    void *(__cdecl *get_cur_loc)(void);
    void (__cdecl *free_loc)(void *);
    int (__cdecl *cfg_thread)(int);
    char *(__cdecl *getdays)(void);
    size_t (__cdecl *Strftime)(char *, size_t, const char *, const void *, void *);
    size_t (__cdecl *Wcsftime)(WCHAR *, size_t, const WCHAR *, const void *, void *);
    size_t (__cdecl *mbrlen)(const char *, size_t, void *);
    size_t (__cdecl *wcsrtombs)(char *, const WCHAR **, size_t, void *);
    void (__cdecl *free_fn)(void *);
    int (__cdecl *ms_sprintf)(char *, const char *, ...);
    int (__cdecl *ms_sscanf)(const char *, const char *, ...);
    int (__cdecl *uc_vsprintf)(uint64_t, char *, size_t, const char *, void *, va_list);
    int (__cdecl *uc_vsscanf)(uint64_t, const char *, size_t, const char *, void *, va_list);
} crt_api;

static int load_crt(crt_api *a, const char *dll, int is_ucrt)
{
    memset(a, 0, sizeof *a);
    a->name = dll;
    a->is_ucrt = is_ucrt;
    a->mod = LoadLibraryA(dll);
    if (!a->mod) return 0;
#define G(field, sym) *(void **)&a->field = (void *)GetProcAddress(a->mod, sym)
    G(setlocale, "setlocale");
    G(wsetlocale, "_wsetlocale");
    G(atof, "atof");
    G(strtod, "strtod");
    G(wtof, "_wtof");
    G(wcstod, "wcstod");
    G(atof_l, "_atof_l");
    G(localeconv, "localeconv");
    G(toupper, "toupper");
    G(tolower, "tolower");
    G(isalpha, "isalpha");
    G(fn_iscsym, "__iscsym");
    G(fn_iscsymf, "__iscsymf");
    G(towupper, "towupper");
    G(towlower, "towlower");
    G(towctrans, "towctrans");
    G(wctrans, "wctrans");
    G(strcoll, "strcoll");
    G(lc_cp, "___lc_codepage_func");
    G(get_cur_loc, "_get_current_locale");
    G(free_loc, "_free_locale");
    G(cfg_thread, "_configthreadlocale");
    G(getdays, "_Getdays");
    G(Strftime, "_Strftime");
    G(Wcsftime, "_Wcsftime");
    G(mbrlen, "mbrlen");
    G(wcsrtombs, "wcsrtombs");
    G(free_fn, "free");
    G(ms_sprintf, "sprintf");
    G(ms_sscanf, "sscanf");
    G(uc_vsprintf, "__stdio_common_vsprintf");
    G(uc_vsscanf, "__stdio_common_vsscanf");
#undef G
    return a->setlocale && a->wsetlocale && a->atof && a->strtod && a->wtof && a->wcstod &&
           a->localeconv && a->toupper && a->tolower && a->isalpha && a->fn_iscsym && a->fn_iscsymf &&
           a->towupper && a->towlower && a->towctrans && a->wctrans && a->strcoll && a->lc_cp &&
           a->get_cur_loc && a->free_loc && a->cfg_thread && a->getdays && a->Strftime && a->Wcsftime &&
           a->mbrlen && a->wcsrtombs && a->free_fn;
}

static int crt_fmt_dbl(const crt_api *a, char *buf, size_t n, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r;
    if (a->is_ucrt) r = a->uc_vsprintf(2 /* _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR */, buf, n, fmt, NULL, ap);
    else { double v = va_arg(ap, double); r = a->ms_sprintf(buf, fmt, v); }
    va_end(ap);
    return r;
}

static int crt_scan_dbl(const crt_api *a, const char *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r;
    if (a->is_ucrt) r = a->uc_vsscanf(0, s, (size_t)-1, fmt, NULL, ap);
    else { double *p = va_arg(ap, double *); r = a->ms_sscanf(s, fmt, p); }
    va_end(ap);
    return r;
}

static crt_api g_ms, g_uc;

struct thread_loc_ctx {
    crt_api *own, *other;
    int ok;
};

static DWORD WINAPI thread_locale_proc(LPVOID arg)
{
    struct thread_loc_ctx *c = (struct thread_loc_ctx *)arg;
    c->ok = 1;
    /* Enable per-thread locale ONLY in own; other must remain disabled (2) */
    int prev_own = c->own->cfg_thread(1 /* _ENABLE_PER_THREAD_LOCALE */);
    int cur_other = c->other->cfg_thread(0);
    if (prev_own != 2 || cur_other != 2) {
        printf("FAIL thread cfg: %s prev=%d, %s cur=%d\n", c->own->name, prev_own, c->other->name, cur_other);
        c->ok = 0;
    }
    const char *r = c->own->setlocale(0 /* LC_ALL */, "German");
    const char *o = c->other->setlocale(0 /* LC_ALL */, NULL);
    if (!r || !strstr(r, "German") || !o || strcmp(o, "C") != 0) {
        printf("FAIL thread setlocale: own=%s other=%s\n", r ? r : "(null)", o ? o : "(null)");
        c->ok = 0;
    }
    if (c->own->atof("1,5") != 1.5 || c->other->atof("1,5") != 1.0) {
        printf("FAIL thread atof: own=%g other=%g\n", c->own->atof("1,5"), c->other->atof("1,5"));
        c->ok = 0;
    }
    if (c->own->toupper(0xE4) != 0xC4 || c->other->toupper(0xE4) != 0xE4) {
        printf("FAIL thread toupper: own=%x other=%x\n", c->own->toupper(0xE4), c->other->toupper(0xE4));
        c->ok = 0;
    }
    char buf_own[32] = "", buf_other[32] = "";
    crt_fmt_dbl(c->own, buf_own, sizeof buf_own, "%.1f", 1.5);
    crt_fmt_dbl(c->other, buf_other, sizeof buf_other, "%.1f", 1.5);
    if (strcmp(buf_own, "1,5") != 0 || strcmp(buf_other, "1.5") != 0) {
        printf("FAIL thread printf: own=%s other=%s\n", buf_own, buf_other);
        c->ok = 0;
    }
    c->own->cfg_thread(2 /* _DISABLE_PER_THREAD_LOCALE */);
    return 0;
}

static void check_crt_isolation(crt_api *own, crt_api *other)
{
    /* Reset both to C */
    CHECK(own->setlocale(0, "C") != NULL && other->setlocale(0, "C") != NULL, "reset to C failed");
    const char *set_r = own->setlocale(0 /* LC_ALL */, "German");
    CHECK(set_r && strcmp(set_r, "German_Germany.1252") == 0, "%s setlocale(German) = %s", own->name, set_r ? set_r : "(null)");
    const char *other_r = other->setlocale(0 /* LC_ALL */, NULL);
    CHECK(other_r && strcmp(other_r, "C") == 0, "%s affected %s setlocale -> %s", own->name, other->name, other_r ? other_r : "(null)");

    const WCHAR *w_own = own->wsetlocale(0, NULL), *w_other = other->wsetlocale(0, NULL);
    CHECK(w_own && wcsstr(w_own, L"German") != NULL, "%s _wsetlocale missing German", own->name);
    CHECK(w_other && wcscmp(w_other, L"C") == 0, "%s affected %s _wsetlocale", own->name, other->name);

    /* Numbers: atof, strtod, _wtof, wcstod */
    CHECK(own->atof("1,5") == 1.5 && other->atof("1,5") == 1.0, "%s->%s atof(1,5): own=%g other=%g", own->name, other->name, own->atof("1,5"), other->atof("1,5"));
    CHECK(own->atof("1.5") == 1.0 && other->atof("1.5") == 1.5, "%s->%s atof(1.5): own=%g other=%g", own->name, other->name, own->atof("1.5"), other->atof("1.5"));
    char *e1 = NULL, *e2 = NULL;
    CHECK(own->strtod("2,25", &e1) == 2.25 && other->strtod("2,25", &e2) == 2.0, "%s->%s strtod(2,25)", own->name, other->name);
    CHECK(own->wtof(L"3,5") == 3.5 && other->wtof(L"3,5") == 3.0, "%s->%s _wtof(3,5)", own->name, other->name);
    WCHAR *we1 = NULL, *we2 = NULL;
    CHECK(own->wcstod(L"4,5", &we1) == 4.5 && other->wcstod(L"4,5", &we2) == 4.0, "%s->%s wcstod(4,5)", own->name, other->name);

    /* localeconv */
    CHECK(strcmp(own->localeconv()->decimal_point, ",") == 0, "%s decimal_point='%s'", own->name, own->localeconv()->decimal_point);
    CHECK(strcmp(other->localeconv()->decimal_point, ".") == 0, "%s leaked decimal_point='%s' to %s", own->name, other->localeconv()->decimal_point, other->name);

    /* ctype & case */
    CHECK(own->toupper(0xE4) == 0xC4 && other->toupper(0xE4) == 0xE4, "%s->%s toupper(E4): own=%x other=%x", own->name, other->name, own->toupper(0xE4), other->toupper(0xE4));
    CHECK(own->tolower(0xC4) == 0xE4 && other->tolower(0xC4) == 0xC4, "%s->%s tolower(C4): own=%x other=%x", own->name, other->name, own->tolower(0xC4), other->tolower(0xC4));
    CHECK(own->isalpha(0xE4) != 0 && other->isalpha(0xE4) == 0, "%s->%s isalpha(E4): own=%d other=%d", own->name, other->name, own->isalpha(0xE4), other->isalpha(0xE4));
    CHECK(own->fn_iscsym(0xE4) != 0 && other->fn_iscsym(0xE4) == 0, "%s->%s __iscsym(E4): own=%d other=%d", own->name, other->name, own->fn_iscsym(0xE4), other->fn_iscsym(0xE4));
    CHECK(own->fn_iscsymf(0xE4) != 0 && other->fn_iscsymf(0xE4) == 0, "%s->%s __iscsymf(E4): own=%d other=%d", own->name, other->name, own->fn_iscsymf(0xE4), other->fn_iscsymf(0xE4));
    CHECK(own->towupper(0x00E4) == 0x00C4 && other->towupper(0x00E4) == 0x00E4, "%s->%s towupper(E4): own=%x other=%x", own->name, other->name, own->towupper(0x00E4), other->towupper(0x00E4));
    CHECK(own->towlower(0x00C4) == 0x00E4 && other->towlower(0x00C4) == 0x00C4, "%s->%s towlower(C4): own=%x other=%x", own->name, other->name, own->towlower(0x00C4), other->towlower(0x00C4));
    unsigned short ct_up = own->wctrans("toupper"), ct_lo = own->wctrans("tolower");
    CHECK(own->towctrans(0x00E4, ct_up) == 0x00C4 && other->towctrans(0x00E4, ct_up) == 0x00E4, "%s->%s towctrans(toupper,E4)", own->name, other->name);
    CHECK(own->towctrans(0x00C4, ct_lo) == 0x00E4 && other->towctrans(0x00C4, ct_lo) == 0x00C4, "%s->%s towctrans(tolower,C4)", own->name, other->name);

    /* printf & scanf */
    char po[32] = "", pt[32] = "";
    crt_fmt_dbl(own, po, sizeof po, "%.1f", 1.5);
    crt_fmt_dbl(other, pt, sizeof pt, "%.1f", 1.5);
    CHECK(strcmp(po, "1,5") == 0 && strcmp(pt, "1.5") == 0, "%s->%s printf(1.5): own='%s' other='%s'", own->name, other->name, po, pt);
    double so = 0, st = 0;
    CHECK(crt_scan_dbl(own, "1,5", "%lf", &so) == 1 && so == 1.5, "%s scanf(1,5)=%g", own->name, so);
    CHECK(crt_scan_dbl(other, "1,5", "%lf", &st) == 1 && st == 1.0, "%s->%s scanf(1,5)=%g", own->name, other->name, st);

    /* strcoll, ___lc_codepage_func, _get_current_locale, _Getdays */
    CHECK(own->strcoll("\xE4", "b") < 0 && other->strcoll("\xE4", "b") > 0, "%s->%s strcoll(ä, b): own=%d other=%d", own->name, other->name, own->strcoll("\xE4", "b"), other->strcoll("\xE4", "b"));
    CHECK(own->lc_cp() == 1252 && other->lc_cp() == 0, "%s->%s ___lc_codepage_func: own=%u other=%u", own->name, other->name, own->lc_cp(), other->lc_cp());
    void *lo = own->get_cur_loc(), *lt = other->get_cur_loc();
    CHECK(lo && lt && own->atof_l("1,5", lo) == 1.5 && other->atof_l("1,5", lt) == 1.0, "%s->%s _get_current_locale", own->name, other->name);
    if (lo) own->free_loc(lo);
    if (lt) other->free_loc(lt);
    char *do_ = own->getdays(), *dt_ = other->getdays();
    CHECK(do_ && strstr(do_, "Sonntag") != NULL, "%s _Getdays='%s'", own->name, do_ ? do_ : "(null)");
    CHECK(dt_ && strstr(dt_, "Sunday") != NULL, "%s leaked _Getdays='%s' to %s", own->name, dt_ ? dt_ : "(null)", other->name);
    if (do_) own->free_fn(do_);
    if (dt_) other->free_fn(dt_);
    /* _Strftime / _Wcsftime with lc == NULL must read that CRT's own LC_TIME */
    int tm_sun[9] = { 0, 0, 12, 2, 2, 103, 0, 60, 0 };
    char tbo[32] = "", tbt[32] = "";
    WCHAR wbo[32] = { 0 }, wbt[32] = { 0 };
    CHECK(own->Strftime(tbo, sizeof tbo, "%A", tm_sun, NULL) > 0 && strcmp(tbo, "Sonntag") == 0, "%s _Strftime(NULL)='%s'", own->name, tbo);
    CHECK(other->Strftime(tbt, sizeof tbt, "%A", tm_sun, NULL) > 0 && strcmp(tbt, "Sunday") == 0, "%s leaked _Strftime(NULL)='%s' to %s", own->name, tbt, other->name);
    CHECK(own->Wcsftime(wbo, 32, L"%A", tm_sun, NULL) > 0 && wcscmp(wbo, L"Sonntag") == 0, "%s _Wcsftime(NULL)", own->name);
    CHECK(other->Wcsftime(wbt, 32, L"%A", tm_sun, NULL) > 0 && wcscmp(wbt, L"Sunday") == 0, "%s leaked _Wcsftime(NULL) to %s", own->name, other->name);

    /* Reset both to C and test per-thread isolation on a worker thread */
    own->setlocale(0, "C");
    other->setlocale(0, "C");
    struct thread_loc_ctx ctx = { own, other, 0 };
    HANDLE th = CreateThread(NULL, 0, thread_locale_proc, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
    CHECK(ctx.ok, "%s->%s per-thread locale isolation failed", own->name, other->name);
    /* Main thread's global locale must still be C in both */
    CHECK(strcmp(own->setlocale(0, NULL), "C") == 0 && strcmp(other->setlocale(0, NULL), "C") == 0, "global locale changed after worker per-thread setlocale");
}

static void test_crt_locale_isolation(void)
{
    CHECK(load_crt(&g_ms, "msvcrt.dll", 0), "failed to load msvcrt.dll exports");
    CHECK(load_crt(&g_uc, "ucrtbase.dll", 1), "failed to load ucrtbase.dll exports");
    if (!g_ms.mod || !g_uc.mod) return;
    check_crt_isolation(&g_uc, &g_ms);
    check_crt_isolation(&g_ms, &g_uc);
    /* Independent internal mbrlen state & C-locale wcsrtombs(NULL, ...) EILSEQ check */
    CHECK(g_uc.setlocale(0, ".utf8") != NULL && g_ms.setlocale(0, "C") != NULL, "setup .utf8/C failed");
    CHECK(g_uc.mbrlen("\xe3\x81", 2, NULL) == (size_t)-2, "ucrt mbrlen partial UTF-8");
    CHECK(g_ms.mbrlen("a", 1, NULL) == 1, "msvcrt mbrlen in C corrupted by ucrt internal state");
    CHECK(g_uc.mbrlen("\x82", 1, NULL) == 1, "ucrt mbrlen internal state clobbered by msvcrt");
    const WCHAR *badw = L"\x0100";
    CHECK(g_ms.wcsrtombs(NULL, &badw, 0, NULL) == (size_t)-1, "msvcrt wcsrtombs(NULL) C-locale EILSEQ");
    g_uc.setlocale(0, "C");
}

int main(void)
{
    S = guarded();
    D = guarded();
    unsigned r = 1;
    for (size_t i = 0; i < sizeof noise; i++) { r = r * 1103515245u + 12345u; noise[i] = (BYTE)(r >> 16); }
    test_rtl_blocks();
    test_crt_locale_isolation();
    if (fails) { printf("TEST_ONE_COPY_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_ONE_COPY_1440 OK\n");
    return 0;
}
