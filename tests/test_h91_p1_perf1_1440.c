/*
 * Focused regression test for Bug Hunt 91 P1 H91-PRF-01 (process_env + rtl_env):
 *   1. GetEnvironmentVariableW / GetEnvironmentVariableA:
 *      - ASCII SBO fast paths (short, empty, missing, case-insensitive, too-small, NULL buf, name==buf overlap)
 *      - Boundary lengths: key 127/128/129 (cold long-key), value 255/256/512 (SBO vs heap)
 *      - Non-ASCII keys and values (W exact UTF-16, A ACP round-trip)
 *      - GetEnvironmentStringsW / FreeEnvironmentStringsW
 *   2. RtlQueryEnvironmentVariable / RtlQueryEnvironmentVariable_U:
 *      - Process env (NULL): ASCII SBO, empty, missing, long key/value, non-ASCII,
 *        buffer-too-small, exact MaximumLength (no NUL room vs with NUL room),
 *        embedded '=' after index 0, bad-pointer AV probes
 *      - Custom env block (non-NULL): normal hit + "A=B" against "A=B=C" parity
 *   3. Live guest PEB->ProcessParameters->Environment in-place mutation parity
 *      (without bumping EnvironmentVersion):
 *      - In-place value overwrite seen immediately by all 4 APIs
 *      - In-place earlier key rename seen immediately AND later key still found
 *      - In-place prefix truncation (env[0]=0, env[1]=0) hides later indexed keys
 *   4. XMM6-15 preservation on x86_64 across all target env read APIs
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } UNICODE_STRING_;

#define ST_SUCCESS            ((NTSTATUS_)0x00000000u)
#define ST_ACCESS_VIOLATION   ((NTSTATUS_)0xC0000005u)
#define ST_BUFFER_TOO_SMALL   ((NTSTATUS_)0xC0000023u)
#define ST_VARIABLE_NOT_FOUND ((NTSTATUS_)0xC0000100u)

typedef NTSTATUS_ (WINAPI *pRtlQueryEnvironmentVariable_t)(
    const WCHAR *env, const WCHAR *name, SIZE_T name_len,
    WCHAR *value, SIZE_T value_len, SIZE_T *ret);
typedef NTSTATUS_ (WINAPI *pRtlQueryEnvironmentVariable_U_t)(
    const WCHAR *env, const UNICODE_STRING_ *name, UNICODE_STRING_ *value);

static pRtlQueryEnvironmentVariable_t   pRtlQEV;
static pRtlQueryEnvironmentVariable_U_t pRtlQEV_U;

static WCHAR *get_live_peb_env(void)
{
#if defined(__x86_64__)
    uint8_t *peb = NULL;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
    if (!peb) return NULL;
    uint8_t *pp = *(uint8_t **)(peb + 0x20);
    if (!pp) return NULL;
    return *(WCHAR **)(pp + 0x80);
#elif defined(__i386__)
    uint8_t *peb = NULL;
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
    if (!peb) return NULL;
    uint8_t *pp = *(uint8_t **)(peb + 0x10);
    if (!pp) return NULL;
    return *(WCHAR **)(pp + 0x48);
#else
    return NULL;
#endif
}

static WCHAR *find_entry_in_block(WCHAR *blk, const WCHAR *prefix)
{
    size_t plen = wcslen(prefix);
    for (WCHAR *p = blk; *p; p += wcslen(p) + 1) {
        if (wcsncmp(p, prefix, plen) == 0)
            return p;
    }
    return NULL;
}

static void init_us(UNICODE_STRING_ *u, WCHAR *buf, USHORT len_bytes, USHORT max_bytes)
{
    u->Length = len_bytes;
    u->MaximumLength = max_bytes;
    u->Buffer = buf;
}

#if defined(__x86_64__)
typedef struct { uint64_t lo, hi; } xmm_val_t;

static const xmm_val_t g_xmm_expect[10] = {
    { 0x0606060606060606ULL, 0x6060606060606060ULL },
    { 0x0707070707070707ULL, 0x7070707070707070ULL },
    { 0x0808080808080808ULL, 0x8080808080808080ULL },
    { 0x0909090909090909ULL, 0x9090909090909090ULL },
    { 0x0a0a0a0a0a0a0a0aULL, 0xa0a0a0a0a0a0a0a0ULL },
    { 0x0b0b0b0b0b0b0b0bULL, 0xb0b0b0b0b0b0b0b0ULL },
    { 0x0c0c0c0c0c0c0c0cULL, 0xc0c0c0c0c0c0c0c0ULL },
    { 0x0d0d0d0d0d0d0d0dULL, 0xd0d0d0d0d0d0d0d0ULL },
    { 0x0e0e0e0e0e0e0e0eULL, 0xe0e0e0e0e0e0e0e0ULL },
    { 0x0f0f0f0f0f0f0f0fULL, 0xf0f0f0f0f0f0f0f0ULL },
};
static xmm_val_t g_xmm_after[10];

static void check_xmm6_15_preserved(const char *tag, void (*fn)(void))
{
    memset(g_xmm_after, 0, sizeof g_xmm_after);
    register void (*target)(void) __asm__("rax") = fn;
    __asm__ volatile(
        "leaq %c[exp](%%rip), %%rcx\n\t"
        "movdqu 0x00(%%rcx), %%xmm6\n\t"
        "movdqu 0x10(%%rcx), %%xmm7\n\t"
        "movdqu 0x20(%%rcx), %%xmm8\n\t"
        "movdqu 0x30(%%rcx), %%xmm9\n\t"
        "movdqu 0x40(%%rcx), %%xmm10\n\t"
        "movdqu 0x50(%%rcx), %%xmm11\n\t"
        "movdqu 0x60(%%rcx), %%xmm12\n\t"
        "movdqu 0x70(%%rcx), %%xmm13\n\t"
        "movdqu 0x80(%%rcx), %%xmm14\n\t"
        "movdqu 0x90(%%rcx), %%xmm15\n\t"
        "subq $32, %%rsp\n\t"
        "call *%%rax\n\t"
        "addq $32, %%rsp\n\t"
        "leaq %c[out](%%rip), %%rcx\n\t"
        "movdqu %%xmm6,  0x00(%%rcx)\n\t"
        "movdqu %%xmm7,  0x10(%%rcx)\n\t"
        "movdqu %%xmm8,  0x20(%%rcx)\n\t"
        "movdqu %%xmm9,  0x30(%%rcx)\n\t"
        "movdqu %%xmm10, 0x40(%%rcx)\n\t"
        "movdqu %%xmm11, 0x50(%%rcx)\n\t"
        "movdqu %%xmm12, 0x60(%%rcx)\n\t"
        "movdqu %%xmm13, 0x70(%%rcx)\n\t"
        "movdqu %%xmm14, 0x80(%%rcx)\n\t"
        "movdqu %%xmm15, 0x90(%%rcx)\n\t"
        : "+r"(target)
        : [exp] "i"(g_xmm_expect), [out] "i"(g_xmm_after)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    CHECK(memcmp(g_xmm_expect, g_xmm_after, sizeof g_xmm_expect) == 0, "XMM6-15 preserved across %s", tag);
}

static void call_gev_w(void)
{
    WCHAR b[64];
    GetEnvironmentVariableW(L"H91_ASCII_KEY", b, 64);
}
static void call_gev_a(void)
{
    char b[64];
    GetEnvironmentVariableA("H91_ASCII_KEY", b, 64);
}
static void call_ges_w(void)
{
    LPWCH s = GetEnvironmentStringsW();
    if (s) FreeEnvironmentStringsW(s);
}
static void call_rtl_qev(void)
{
    WCHAR b[64];
    SIZE_T r = 0;
    pRtlQEV(NULL, L"H91_ASCII_KEY", 13, b, 64, &r);
}
static void call_rtl_qev_u(void)
{
    WCHAR nb[] = L"H91_ASCII_KEY";
    WCHAR vb[64];
    UNICODE_STRING_ nu, vu;
    init_us(&nu, nb, 26, 28);
    init_us(&vu, vb, 0, sizeof vb);
    pRtlQEV_U(NULL, &nu, &vu);
}
#endif

static void test_k32_env_w_a(void)
{
    CHECK(SetEnvironmentVariableW(L"H91_ASCII_KEY", L"Hello_World_123"), "set ASCII var");
    CHECK(SetEnvironmentVariableW(L"H91_EMPTY_KEY", L""), "set empty var");

    /* Short ASCII W + case-insensitivity */
    WCHAR wb[64];
    DWORD n = GetEnvironmentVariableW(L"h91_ascii_key", wb, 64);
    CHECK(n == 15 && wcscmp(wb, L"Hello_World_123") == 0, "GEVW ASCII hit got %lu", (unsigned long)n);

    /* Short ASCII A + case-insensitivity */
    char ab[64];
    n = GetEnvironmentVariableA("h91_ascii_key", ab, 64);
    CHECK(n == 15 && strcmp(ab, "Hello_World_123") == 0, "GEVA ASCII hit got %lu", (unsigned long)n);

    /* name == buf overlap */
    strcpy(ab, "H91_ASCII_KEY");
    n = GetEnvironmentVariableA(ab, ab, sizeof ab);
    CHECK(n == 15 && strcmp(ab, "Hello_World_123") == 0, "GEVA name==buf overlap");
    wcscpy(wb, L"H91_ASCII_KEY");
    n = GetEnvironmentVariableW(wb, wb, 64);
    CHECK(n == 15 && wcscmp(wb, L"Hello_World_123") == 0, "GEVW name==buf overlap");

    /* Empty value */
    SetLastError(0x12345678u);
    wb[0] = L'Z';
    n = GetEnvironmentVariableW(L"H91_EMPTY_KEY", wb, 64);
    CHECK(n == 0 && wb[0] == 0 && GetLastError() == 0x12345678u, "GEVW empty val n=%lu err=%lu", (unsigned long)n, (unsigned long)GetLastError());
    n = GetEnvironmentVariableW(L"H91_EMPTY_KEY", NULL, 0);
    CHECK(n == 1, "GEVW empty val size=0 -> 1, got %lu", (unsigned long)n);

    SetLastError(0x12345678u);
    ab[0] = 'Z';
    n = GetEnvironmentVariableA("H91_EMPTY_KEY", ab, 64);
    CHECK(n == 0 && ab[0] == '\0' && GetLastError() == 0x12345678u, "GEVA empty val n=%lu err=%lu", (unsigned long)n, (unsigned long)GetLastError());
    n = GetEnvironmentVariableA("H91_EMPTY_KEY", NULL, 0);
    CHECK(n == 1, "GEVA empty val size=0 -> 1, got %lu", (unsigned long)n);

    /* Missing key */
    SetLastError(0);
    n = GetEnvironmentVariableW(L"H91_DOES_NOT_EXIST_999", wb, 64);
    CHECK(n == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "GEVW missing");
    SetLastError(0);
    n = GetEnvironmentVariableA("H91_DOES_NOT_EXIST_999", ab, 64);
    CHECK(n == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND, "GEVA missing");

    /* Too small buffer + NULL buf with sufficient size */
    wb[0] = L'Q';
    n = GetEnvironmentVariableW(L"H91_ASCII_KEY", wb, 15);
    CHECK(n == 16 && wb[0] == 0, "GEVW too-small n=%lu wb[0]=%u", (unsigned long)n, (unsigned)wb[0]);
    n = GetEnvironmentVariableA("H91_ASCII_KEY", ab, 15);
    CHECK(n == 16, "GEVA too-small n=%lu", (unsigned long)n);

    SetLastError(0);
    n = GetEnvironmentVariableW(L"H91_ASCII_KEY", NULL, 64);
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GEVW NULL buf big size");
    SetLastError(0);
    n = GetEnvironmentVariableA("H91_ASCII_KEY", NULL, 64);
    CHECK(n == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GEVA NULL buf big size");

    /* Boundary lengths: keys 127, 128, 129; values 255, 256, 400 */
    const size_t klens[3] = { 127, 128, 129 };
    const size_t vlens[3] = { 255, 256, 400 };
    for (int t = 0; t < 3; t++) {
        WCHAR wk[140], wv[420], wout[420];
        char  ak[140], av[420], aout[420];
        for (size_t i = 0; i < klens[t]; i++) {
            char c = (char)('A' + ((i + (size_t)t) % 26));
            wk[i] = (WCHAR)c;
            ak[i] = c;
        }
        wk[klens[t]] = 0;
        ak[klens[t]] = '\0';
        for (size_t i = 0; i < vlens[t]; i++) {
            char c = (char)('a' + ((i + (size_t)t) % 26));
            wv[i] = (WCHAR)c;
            av[i] = c;
        }
        wv[vlens[t]] = 0;
        av[vlens[t]] = '\0';

        CHECK(SetEnvironmentVariableW(wk, wv), "set boundary t=%d", t);
        DWORD nw = GetEnvironmentVariableW(wk, wout, 420);
        CHECK(nw == vlens[t] && wcscmp(wout, wv) == 0, "GEVW boundary t=%d got %lu", t, (unsigned long)nw);
        DWORD na = GetEnvironmentVariableA(ak, aout, 420);
        CHECK(na == vlens[t] && strcmp(aout, av) == 0, "GEVA boundary t=%d got %lu", t, (unsigned long)na);
        CHECK(SetEnvironmentVariableW(wk, NULL), "unset boundary t=%d", t);
    }

    /* Non-ASCII key & value */
    static const WCHAR w_na_key[] = { L'H', L'9', L'1', L'_', 0x00C4, 0x00D6, 0x00DC, 0 }; /* H91_ÄÖÜ */
    static const WCHAR w_na_val[] = { L'v', L'_', 0x00E4, 0x00F6, 0x00FC, 0x03A9, 0 };     /* v_äöüΩ */
    CHECK(SetEnvironmentVariableW(w_na_key, w_na_val), "set non-ASCII var");
    n = GetEnvironmentVariableW(w_na_key, wb, 64);
    CHECK(n == 6 && wcscmp(wb, w_na_val) == 0, "GEVW non-ASCII hit n=%lu", (unsigned long)n);

    /* Non-ASCII through A using ACP conversion of the same key/val */
    char a_na_key[64], a_na_val_exp[64];
    int kl = WideCharToMultiByte(CP_ACP, 0, w_na_key, -1, a_na_key, sizeof a_na_key, NULL, NULL);
    int vl = WideCharToMultiByte(CP_ACP, 0, w_na_val, -1, a_na_val_exp, sizeof a_na_val_exp, NULL, NULL);
    if (kl > 1 && vl > 1) {
        n = GetEnvironmentVariableA(a_na_key, ab, sizeof ab);
        CHECK(n == (DWORD)(vl - 1) && strcmp(ab, a_na_val_exp) == 0, "GEVA non-ASCII hit n=%lu", (unsigned long)n);
    }

    /* ASCII key with non-ASCII value (exercises vw[i] >= 0x80 -> get_env_a_finish_w_cold) */
    CHECK(SetEnvironmentVariableW(L"H91_ASCII_KEY_NAVAL", w_na_val), "set ASCII key + non-ASCII val");
    if (vl > 1) {
        n = GetEnvironmentVariableA("H91_ASCII_KEY_NAVAL", ab, sizeof ab);
        CHECK(n == (DWORD)(vl - 1) && strcmp(ab, a_na_val_exp) == 0, "GEVA ASCII-key non-ASCII-val n=%lu", (unsigned long)n);
    }

    /* GetEnvironmentStringsW contains H91_ASCII_KEY=Hello_World_123 */
    LPWCH blk = GetEnvironmentStringsW();
    CHECK(blk != NULL, "GetEnvironmentStringsW non-NULL");
    if (blk) {
        WCHAR *hit = find_entry_in_block(blk, L"H91_ASCII_KEY=");
        CHECK(hit && wcscmp(hit, L"H91_ASCII_KEY=Hello_World_123") == 0, "GetEnvironmentStringsW contains var");
        CHECK(FreeEnvironmentStringsW(blk), "FreeEnvironmentStringsW ok");
    }

    SetEnvironmentVariableW(w_na_key, NULL);
    SetEnvironmentVariableW(L"H91_ASCII_KEY_NAVAL", NULL);
}

static void test_rtl_env_queries(void)
{
    WCHAR vb[512];
    SIZE_T ret = 0;
    NTSTATUS_ st;

    /* RtlQueryEnvironmentVariable: ASCII SBO hit */
    st = pRtlQEV(NULL, L"H91_ASCII_KEY", 13, vb, 512, &ret);
    CHECK(st == ST_SUCCESS && ret == 15 && wcscmp(vb, L"Hello_World_123") == 0, "RtlQEV ASCII hit st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    /* RtlQueryEnvironmentVariable: empty value */
    vb[0] = L'X';
    st = pRtlQEV(NULL, L"H91_EMPTY_KEY", 13, vb, 512, &ret);
    CHECK(st == ST_SUCCESS && ret == 0 && vb[0] == 0, "RtlQEV empty hit st=0x%lx", (unsigned long)st);

    /* RtlQueryEnvironmentVariable: missing + empty name */
    st = pRtlQEV(NULL, L"H91_NO_SUCH_VAR", 15, vb, 512, &ret);
    CHECK(st == ST_VARIABLE_NOT_FOUND, "RtlQEV missing st=0x%lx", (unsigned long)st);
    st = pRtlQEV(NULL, L"X", 0, vb, 512, &ret);
    CHECK(st == ST_VARIABLE_NOT_FOUND, "RtlQEV len=0 st=0x%lx", (unsigned long)st);

    /* RtlQueryEnvironmentVariable: buffer too small (needs vlen + 1) */
    st = pRtlQEV(NULL, L"H91_ASCII_KEY", 13, vb, 15, &ret);
    CHECK(st == ST_BUFFER_TOO_SMALL && ret == 16, "RtlQEV too small st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);
    st = pRtlQEV(NULL, L"H91_ASCII_KEY", 13, NULL, 64, &ret);
    CHECK(st == ST_BUFFER_TOO_SMALL && ret == 16, "RtlQEV NULL buf st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);

    /* RtlQueryEnvironmentVariable_U: ASCII SBO hit + exact MaximumLength without NUL room */
    UNICODE_STRING_ nu, vu;
    WCHAR kbuf[] = L"H91_ASCII_KEY";
    init_us(&nu, kbuf, 26, 28);
    memset(vb, 0xCC, sizeof vb);
    init_us(&vu, vb, 0, 30); /* exact 15 WCHARs = 30 bytes: no room for NUL */
    st = pRtlQEV_U(NULL, &nu, &vu);
    CHECK(st == ST_SUCCESS && vu.Length == 30 && wcsncmp(vb, L"Hello_World_123", 15) == 0 && vb[15] == (WCHAR)0xCCCC,
          "RtlQEV_U exact max st=0x%lx len=%u guard=0x%x", (unsigned long)st, (unsigned)vu.Length, (unsigned)vb[15]);

    /* RtlQueryEnvironmentVariable_U: with room for NUL */
    init_us(&vu, vb, 0, 32);
    st = pRtlQEV_U(NULL, &nu, &vu);
    CHECK(st == ST_SUCCESS && vu.Length == 30 && wcscmp(vb, L"Hello_World_123") == 0, "RtlQEV_U with NUL");

    /* RtlQueryEnvironmentVariable_U: too small sets Length = need (no NUL) */
    init_us(&vu, vb, 0, 28);
    st = pRtlQEV_U(NULL, &nu, &vu);
    CHECK(st == ST_BUFFER_TOO_SMALL && vu.Length == 30, "RtlQEV_U too small st=0x%lx len=%u", (unsigned long)st, (unsigned)vu.Length);

    /* Long key (>128) & long value (>256) through both Rtl APIs */
    WCHAR lk[140], lv[400];
    for (size_t i = 0; i < 135; i++) lk[i] = (WCHAR)(L'A' + (i % 26));
    lk[135] = 0;
    for (size_t i = 0; i < 320; i++) lv[i] = (WCHAR)(L'0' + (i % 10));
    lv[320] = 0;
    CHECK(SetEnvironmentVariableW(lk, lv), "set long var for Rtl");
    st = pRtlQEV(NULL, lk, 135, vb, 512, &ret);
    CHECK(st == ST_SUCCESS && ret == 320 && wcscmp(vb, lv) == 0, "RtlQEV long key+val st=0x%lx ret=%lu", (unsigned long)st, (unsigned long)ret);
    init_us(&nu, lk, 135 * 2, 136 * 2);
    init_us(&vu, vb, 0, sizeof vb);
    st = pRtlQEV_U(NULL, &nu, &vu);
    CHECK(st == ST_SUCCESS && vu.Length == 640 && wcscmp(vb, lv) == 0, "RtlQEV_U long key+val st=0x%lx", (unsigned long)st);
    SetEnvironmentVariableW(lk, NULL);

    /* Short key with long value (>256 -> heap vw != vstack on fast path) */
    CHECK(SetEnvironmentVariableW(L"H91_LONGVAL", lv), "set short key + long val");
    st = pRtlQEV(NULL, L"H91_LONGVAL", 11, vb, 512, &ret);
    CHECK(st == ST_SUCCESS && ret == 320 && wcscmp(vb, lv) == 0, "RtlQEV short key long val");
    WCHAR sk[] = L"H91_LONGVAL";
    init_us(&nu, sk, 22, 24);
    init_us(&vu, vb, 0, sizeof vb);
    st = pRtlQEV_U(NULL, &nu, &vu);
    CHECK(st == ST_SUCCESS && vu.Length == 640 && wcscmp(vb, lv) == 0, "RtlQEV_U short key long val");
    SetEnvironmentVariableW(L"H91_LONGVAL", NULL);

    /* Custom env block (env != NULL) including embedded '=' parity */
    static const WCHAR custom_blk[] = L"CUSTOM_K=custom_v\0A=B=C\0=Z:=Z:\\root\0";
    st = pRtlQEV(custom_blk, L"CUSTOM_K", 8, vb, 512, &ret);
    CHECK(st == ST_SUCCESS && ret == 8 && wcscmp(vb, L"custom_v") == 0, "RtlQEV custom block");
    st = pRtlQEV(custom_blk, L"A=B", 3, vb, 512, &ret);
    CHECK(st == ST_SUCCESS && ret == 1 && wcscmp(vb, L"C") == 0, "RtlQEV custom A=B parity");
    WCHAR eqk[] = L"A=B";
    init_us(&nu, eqk, 6, 8);
    init_us(&vu, vb, 0, sizeof vb);
    st = pRtlQEV_U(custom_blk, &nu, &vu);
    CHECK(st == ST_SUCCESS && vu.Length == 2 && wcscmp(vb, L"C") == 0, "RtlQEV_U custom A=B parity");

    /* Embedded '=' in process env returns not found cleanly */
    st = pRtlQEV(NULL, L"H91=BAD", 7, vb, 512, &ret);
    CHECK(st == ST_VARIABLE_NOT_FOUND, "RtlQEV proc embedded =");
    WCHAR peq[] = L"H91=BAD";
    init_us(&nu, peq, 14, 16);
    init_us(&vu, vb, 0, sizeof vb);
    st = pRtlQEV_U(NULL, &nu, &vu);
    CHECK(st == ST_VARIABLE_NOT_FOUND, "RtlQEV_U proc embedded =");

    /* Bad pointer AV probes */
    st = pRtlQEV(NULL, L"H91_ASCII_KEY", 13, vb, 512, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQEV NULL ret -> AV");
    st = pRtlQEV(NULL, NULL, 5, vb, 512, &ret);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQEV NULL name -> AV");
    st = pRtlQEV_U(NULL, NULL, &vu);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQEV_U NULL name -> AV");
    st = pRtlQEV_U(NULL, &nu, NULL);
    CHECK(st == ST_ACCESS_VIOLATION, "RtlQEV_U NULL value -> AV");
}

static void test_live_peb_mutation_parity(void)
{
    CHECK(SetEnvironmentVariableW(L"H91_PEB_A", L"1111"), "set PEB_A");
    CHECK(SetEnvironmentVariableW(L"H91_PEB_B", L"2222"), "set PEB_B");
    CHECK(SetEnvironmentVariableW(L"H91_PEB_C", L"3333"), "set PEB_C");

    WCHAR *peb_env = get_live_peb_env();
    CHECK(peb_env != NULL, "live PEB->ProcessParameters->Environment non-NULL");
    if (!peb_env) return;

    WCHAR *ent_a = find_entry_in_block(peb_env, L"H91_PEB_A=");
    WCHAR *ent_b = find_entry_in_block(peb_env, L"H91_PEB_B=");
    WCHAR *ent_c = find_entry_in_block(peb_env, L"H91_PEB_C=");
    CHECK(ent_a && ent_b && ent_c, "all 3 H91_PEB_* entries found in live PEB block");
    if (!ent_a || !ent_b || !ent_c) return;

    WCHAR wb[64];
    char  ab[64];
    SIZE_T ret = 0;
    UNICODE_STRING_ nu, vu;

    /* 1. Direct in-place value overwrite in PEB->Environment (EnvironmentVersion UNCHANGED!) */
    ent_b[10] = L'9'; ent_b[11] = L'8'; ent_b[12] = L'7'; ent_b[13] = L'6';
    CHECK(GetEnvironmentVariableW(L"H91_PEB_B", wb, 64) == 4 && wcscmp(wb, L"9876") == 0,
          "GEVW sees in-place PEB value edit");
    CHECK(GetEnvironmentVariableA("H91_PEB_B", ab, 64) == 4 && strcmp(ab, "9876") == 0,
          "GEVA sees in-place PEB value edit");
    CHECK(pRtlQEV(NULL, L"H91_PEB_B", 9, wb, 64, &ret) == ST_SUCCESS && ret == 4 && wcscmp(wb, L"9876") == 0,
          "RtlQEV sees in-place PEB value edit");
    WCHAR kb[] = L"H91_PEB_B";
    init_us(&nu, kb, 18, 20);
    init_us(&vu, wb, 0, sizeof wb);
    CHECK(pRtlQEV_U(NULL, &nu, &vu) == ST_SUCCESS && vu.Length == 8 && wcscmp(wb, L"9876") == 0,
          "RtlQEV_U sees in-place PEB value edit");

    /* 2. Direct in-place earlier key rename: H91_PEB_A -> H91_PEB_X (same length) */
    ent_a[8] = L'X';
    SetLastError(0);
    CHECK(GetEnvironmentVariableW(L"H91_PEB_A", wb, 64) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "GEVW sees renamed key H91_PEB_A gone");
    CHECK(GetEnvironmentVariableW(L"H91_PEB_X", wb, 64) == 4 && wcscmp(wb, L"1111") == 0,
          "GEVW sees in-place renamed key H91_PEB_X");
    CHECK(GetEnvironmentVariableA("H91_PEB_X", ab, 64) == 4 && strcmp(ab, "1111") == 0,
          "GEVA sees in-place renamed key H91_PEB_X");
    CHECK(pRtlQEV(NULL, L"H91_PEB_X", 9, wb, 64, &ret) == ST_SUCCESS && ret == 4 && wcscmp(wb, L"1111") == 0,
          "RtlQEV sees in-place renamed key H91_PEB_X");
    /* Later key H91_PEB_C must still be found after prefix mismatch triggers linear scan fallback */
    CHECK(GetEnvironmentVariableW(L"H91_PEB_C", wb, 64) == 4 && wcscmp(wb, L"3333") == 0,
          "GEVW still finds H91_PEB_C after prefix edit");
    CHECK(pRtlQEV(NULL, L"H91_PEB_C", 9, wb, 64, &ret) == ST_SUCCESS && ret == 4 && wcscmp(wb, L"3333") == 0,
          "RtlQEV still finds H91_PEB_C after prefix edit");

    /* 3. Direct in-place truncation at peb_env[0..1] = 0,0 (EnvironmentVersion UNCHANGED!) */
    WCHAR saved0 = peb_env[0], saved1 = peb_env[1];
    peb_env[0] = 0;
    peb_env[1] = 0;
    SetLastError(0);
    CHECK(GetEnvironmentVariableW(L"H91_PEB_C", wb, 64) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "GEVW respects in-place PEB truncation");
    SetLastError(0);
    CHECK(GetEnvironmentVariableA("H91_PEB_C", ab, 64) == 0 && GetLastError() == ERROR_ENVVAR_NOT_FOUND,
          "GEVA respects in-place PEB truncation");
    CHECK(pRtlQEV(NULL, L"H91_PEB_C", 9, wb, 64, &ret) == ST_VARIABLE_NOT_FOUND,
          "RtlQEV respects in-place PEB truncation");
    WCHAR kc[] = L"H91_PEB_C";
    init_us(&nu, kc, 18, 20);
    init_us(&vu, wb, 0, sizeof wb);
    CHECK(pRtlQEV_U(NULL, &nu, &vu) == ST_VARIABLE_NOT_FOUND,
          "RtlQEV_U respects in-place PEB truncation");

    /* Restore original PEB bytes and clean up */
    peb_env[0] = saved0;
    peb_env[1] = saved1;
    ent_a[8] = L'A';
    ent_b[10] = L'2'; ent_b[11] = L'2'; ent_b[12] = L'2'; ent_b[13] = L'2';

    CHECK(GetEnvironmentVariableW(L"H91_PEB_C", wb, 64) == 4 && wcscmp(wb, L"3333") == 0,
          "GEVW sees restored PEB block");
    SetEnvironmentVariableW(L"H91_PEB_A", NULL);
    SetEnvironmentVariableW(L"H91_PEB_B", NULL);
    SetEnvironmentVariableW(L"H91_PEB_C", NULL);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pRtlQEV   = (pRtlQueryEnvironmentVariable_t)(void *)GetProcAddress(ntdll, "RtlQueryEnvironmentVariable");
    pRtlQEV_U = (pRtlQueryEnvironmentVariable_U_t)(void *)GetProcAddress(ntdll, "RtlQueryEnvironmentVariable_U");
    CHECK(pRtlQEV && pRtlQEV_U, "ntdll env exports resolved");
    if (!pRtlQEV || !pRtlQEV_U) return 1;

    test_k32_env_w_a();
    test_rtl_env_queries();
    test_live_peb_mutation_parity();

#if defined(__x86_64__)
    check_xmm6_15_preserved("GetEnvironmentVariableW", call_gev_w);
    check_xmm6_15_preserved("GetEnvironmentVariableA", call_gev_a);
    check_xmm6_15_preserved("GetEnvironmentStringsW",  call_ges_w);
    check_xmm6_15_preserved("RtlQueryEnvironmentVariable",   call_rtl_qev);
    check_xmm6_15_preserved("RtlQueryEnvironmentVariable_U", call_rtl_qev_u);
#endif

    SetEnvironmentVariableW(L"H91_ASCII_KEY", NULL);
    SetEnvironmentVariableW(L"H91_EMPTY_KEY", NULL);

    if (g_fail == 0)
        printf("TEST_H91_P1_PERF1_1440 OK (%d checks)\n", g_pass);
    else
        printf("TEST_H91_P1_PERF1_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
