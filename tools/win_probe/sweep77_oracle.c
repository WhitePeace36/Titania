/*
 * sweep77_oracle.c - Sweep Pack 77: Shell32-PIDL-Path/NCrypt-CNG-Sign/D3DCompiler-HLSL/OleAcc-Variant/
 *                    DnsApi-NetApi-Offline Fuzzer #43
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.shell_pidl    (200 steps): shell32 ILCreateFromPathW/ILClone/ILCloneFirst/ILCombine/ILFindLastID/
 *                                      ILFindChild/ILIsEqual/ILIsParent/ILRemoveLastID/ILGetSize/ILFree on PIDL slots of
 *                                      a private tree inside the temp dir (only depths relative to that tree's root are
 *                                      logged), PathCchCanonicalizeEx/CombineEx/AppendEx/RemoveFileSpec/
 *                                      RemoveBackslashEx/AddBackslashEx/RenameExtension/StripToRoot/SkipRoot and
 *                                      PathIsUNCEx on a carried path buffer (api-ms-win-core-path-l1-1-0; there is no
 *                                      pathcch.dll, pathcch.lib links the API set)
 *   2. fuzz.ncrypt_cng    (200 steps): ncrypt MS_KEY_STORAGE_PROVIDER ephemeral (NULL-name) RSA and ECDSA_P256 keys:
 *                                      create/set/get property/finalize, sign/verify with PKCS1/PSS/ECDSA and tampered
 *                                      signatures, RSA/ECC public (and policy-gated private) blob export + import,
 *                                      NCryptIsAlgSupported, NCryptFreeObject. Keys and signatures are never logged,
 *                                      only status codes, deterministic sizes, blob magics and verify results.
 *   3. fuzz.d3dcomp_hlsl  (200 steps): d3dcompiler_47 D3DCompile of valid/invalid vs_5_0/ps_5_0/cs_5_0 shaders with
 *                                      macros and flags, D3DPreprocess, D3DReflect (ID3D11ShaderReflection GetDesc/
 *                                      GetConstantBufferByIndex/GetResourceBindingDesc/GetThreadGroupSize),
 *                                      D3DGetBlobPart, D3DStripShader, D3DCreateBlob. Only HRESULTs, reflection
 *                                      counts and signature presence are logged, never bytecode bytes or sizes.
 *   4. fuzz.oleacc_prop   (200 steps): oleacc GetRoleTextW/GetStateTextW (valid/out-of-range, short buffers),
 *                                      AccessibleObjectFromWindow on a hidden window + IAccessible get_accRole/
 *                                      get_accState/get_accChildCount/get_accName, oleaut32 SafeArrayCreateVector/
 *                                      AccessData/UnaccessData/Lock/Unlock/GetElement/PutElement/Redim/PtrOfIndex
 *                                      over VT_I4/VT_R8/VT_BSTR/VT_VARIANT slots (lock counts tracked by the pack)
 *   5. fuzz.dns_net_off   (200 steps): dnsapi DnsValidateName_W (domain/label/hostname formats, label 63/64, long,
 *                                      hyphen, underscore names) and DnsNameCompare_W, netapi32 NetApiBufferAllocate/
 *                                      Reallocate/Size/Free on a carried buffer, iphlpapi ConvertLengthToIpv4Mask/
 *                                      ConvertIpv4MaskToLength and ParseNetworkString (IPv4/IPv6/named/port/prefix).
 *                                      Nothing touches the network.
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, temp paths, key material, signatures, the current time or host settings.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleacc.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357373753574545ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t fnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }
static uint32_t wfnv(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* Payload bytes come from a private LCG so they never consume g_rng after the API calls began. */
static void fill_bytes(BYTE *p, size_t n, uint32_t seed)
{
    uint32_t s = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; i++) { s = s * 1103515245u + 12345u; p[i] = (BYTE)(s >> 16); }
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))


typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

/* Offset of a returned pointer inside a buffer (-1 NULL, -2 outside). */
static long woff(const WCHAR *base, const WCHAR *p, size_t n)
{
    if (!p) return -1;
    if (p < base || p > base + n) return -2;
    return (long)(p - base);
}

/* =========================================================================
 * DOMAIN 1: shell32 PIDLs + PathCch helpers (200 steps)
 * ========================================================================= */
static void *(WINAPI *p_ILCreateFromPathW)(const WCHAR *);
static void *(WINAPI *p_ILClone)(const void *);
static void *(WINAPI *p_ILCloneFirst)(const void *);
static void *(WINAPI *p_ILCombine)(const void *, const void *);
static void *(WINAPI *p_ILFindLastID)(const void *);
static void *(WINAPI *p_ILFindChild)(const void *, const void *);
static BOOL (WINAPI *p_ILIsEqual)(const void *, const void *);
static BOOL (WINAPI *p_ILIsParent)(const void *, const void *, BOOL);
static BOOL (WINAPI *p_ILRemoveLastID)(void *);
static UINT (WINAPI *p_ILGetSize)(const void *);
static void (WINAPI *p_ILFree)(void *);
static HRESULT (WINAPI *p_PathCchCanonicalizeEx)(WCHAR *, size_t, const WCHAR *, ULONG);
static HRESULT (WINAPI *p_PathCchCombineEx)(WCHAR *, size_t, const WCHAR *, const WCHAR *, ULONG);
static HRESULT (WINAPI *p_PathCchAppendEx)(WCHAR *, size_t, const WCHAR *, ULONG);
static HRESULT (WINAPI *p_PathCchRemoveFileSpec)(WCHAR *, size_t);
static HRESULT (WINAPI *p_PathCchRemoveBackslashEx)(WCHAR *, size_t, WCHAR **, size_t *);
static HRESULT (WINAPI *p_PathCchAddBackslashEx)(WCHAR *, size_t, WCHAR **, size_t *);
static HRESULT (WINAPI *p_PathCchRenameExtension)(WCHAR *, size_t, const WCHAR *);
static HRESULT (WINAPI *p_PathCchStripToRoot)(WCHAR *, size_t);
static HRESULT (WINAPI *p_PathCchSkipRoot)(const WCHAR *, const WCHAR **);
static BOOL (WINAPI *p_PathIsUNCEx)(const WCHAR *, const WCHAR **);

#define PC_MAX 32768 /* PATHCCH_MAX_CCH */
static const WCHAR *const kTreeRel[8] = { L"", L"a", L"a\\b", L"a\\f1.txt", L"a\\b\\f2.dat", L"c", L"missing.x",
                                          L"a\\..\\c" };
static const WCHAR *const kPc[12] = { L"C:\\a\\b\\..\\c.txt", L"C:\\", L"\\\\server\\share\\dir\\f.ext",
                                      L"\\\\?\\C:\\x\\.\\y", L"\\\\?\\UNC\\srv\\sh\\p", L"rel\\path\\", L"C:", L"",
                                      L"..\\..\\up", L"C:\\dir\\file.tar.gz", L"\\\\srv", NULL /* long path */ };
static const WCHAR *const kPcMore[8] = { L"sub\\file.txt", L"..\\x", L"\\abs", L"D:\\other", L"", NULL, L"..",
                                         L"\\\\s\\sh" };
static const WCHAR *const kPcExt[6] = { L".txt", L"dat", L"", L".", L".toolongextensionname", NULL };
static const ULONG kPcFl[8] = { 0, 1, 8, 0x10, 0x20, 0x21, 4, 0x80000000u };
static const size_t kPcCch[5] = { MAX_PATH, 8, 0, PC_MAX, 1 };

static struct {
    WCHAR root[MAX_PATH + 8]; /* private tree root; never logged */
    void *rootpidl;
    int rootcnt;
    void *pidl[4];
    WCHAR cur[PC_MAX];        /* carried PathCch buffer */
    WCHAR out[PC_MAX];
    WCHAR longp[320];
} S1;

static int pidl_count(const void *p)
{
    if (!p) return -1;
    const BYTE *b = (const BYTE *)p;
    int n = 0;
    for (;;) {
        USHORT cb;
        memcpy(&cb, b, sizeof(cb));
        if (!cb || n >= 128) break;
        b += cb;
        n++;
    }
    return n;
}

static UINT pidl_bytes(const void *p)
{
    if (!p) return 0;
    const BYTE *b = (const BYTE *)p;
    for (int n = 0; n < 128; n++) {
        USHORT cb;
        memcpy(&cb, b, sizeof(cb));
        if (!cb) return (UINT)(b - (const BYTE *)p) + 2;
        b += cb;
    }
    return 0;
}

/* Depth relative to the private tree root: the temp path depth is host specific. */
static int rel(const void *p) { return p ? pidl_count(p) - S1.rootcnt : -99; }

static void tree_path(WCHAR *dst, const WCHAR *r)
{
    _snwprintf(dst, MAX_PATH * 2, L"%ls%ls%ls", S1.root, r[0] ? L"\\" : L"", r);
    dst[MAX_PATH * 2 - 1] = 0;
}

static void tree_make(int on)
{
    WCHAR p[MAX_PATH * 2];
    static const WCHAR *const kDirs[3] = { L"a", L"a\\b", L"c" }, *const kFiles[2] = { L"a\\f1.txt", L"a\\b\\f2.dat" };
    if (on) {
        CreateDirectoryW(S1.root, NULL);
        for (int i = 0; i < 3; i++) { tree_path(p, kDirs[i]); CreateDirectoryW(p, NULL); }
        for (int i = 0; i < 2; i++) {
            tree_path(p, kFiles[i]);
            HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    } else {
        for (int i = 1; i >= 0; i--) { tree_path(p, kFiles[i]); DeleteFileW(p); }
        for (int i = 2; i >= 0; i--) { tree_path(p, kDirs[i]); RemoveDirectoryW(p); }
        RemoveDirectoryW(S1.root);
    }
}

static void slot_put(int i, void *p)
{
    if (S1.pidl[i]) p_ILFree(S1.pidl[i]);
    S1.pidl[i] = p;
}

static void pidl_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    void *pa = S1.pidl[a % 4], *pb = S1.pidl[b % 4];
    if (!pa && op >= 1 && op <= 8 && (d & 1)) op = 0; /* refill empty slots so the PIDL ops see state */
    if (op == 0) {
        WCHAR p[MAX_PATH * 2];
        tree_path(p, kTreeRel[c % 8]);
        void *n = p_ILCreateFromPathW(p);
        int r = rel(n);
        if (n) slot_put(a % 4, n);
        snprintf(v, vn, "ilpath:%u->%u:%d:%d", c % 8, a % 4, n != NULL, r);
    } else if (op == 1) {
        void *n = p_ILClone(pa);
        int eq = n && pa ? p_ILIsEqual(n, pa) : -1, r = rel(n);
        if (n) slot_put(b % 4, n);
        snprintf(v, vn, "ilclone:%u->%u:%d:%d:%d", a % 4, b % 4, n != NULL, r, eq);
    } else if (op == 2) {
        void *f = p_ILCloneFirst(pa ? pa : S1.rootpidl), *rf = p_ILCloneFirst(S1.rootpidl);
        int eq = f && rf ? p_ILIsEqual(f, rf) : -1;
        snprintf(v, vn, "ilfirst:%u:%d:%d:%d", a % 4, pa != NULL, pidl_count(f), eq);
        if (f) p_ILFree(f);
        if (rf) p_ILFree(rf);
    } else if (op == 3) {
        /* Combine a slot with the part of another slot below the root: every stored PIDL stays rooted. */
        const void *tail = pb ? p_ILFindChild(S1.rootpidl, pb) : NULL;
        uint32_t nulls = d % 4;
        const void *x = nulls == 1 ? NULL : pa, *y = nulls == 2 ? NULL : tail;
        void *n = p_ILCombine(x, y);
        int cnt = pidl_count(n), r = n && x ? rel(n) : cnt;
        if (n && x && nulls == 0) slot_put(c % 4, n);
        else if (n) p_ILFree(n);
        snprintf(v, vn, "ilcombine:%u:%u:%u->%u:%d:%d:%d", a % 4, b % 4, nulls, c % 4, n != NULL, rel(pa),
                 n ? r : -99);
    } else if (op == 4) {
        void *last = pa ? p_ILFindLastID(pa) : NULL;
        long idx = -99;
        if (last) {
            const BYTE *q = (const BYTE *)pa;
            long i = 0;
            while (q != (const BYTE *)last && i < 128) { USHORT cb; memcpy(&cb, q, 2); if (!cb) break; q += cb; i++; }
            idx = q == (const BYTE *)last ? i - S1.rootcnt : -98;
        }
        snprintf(v, vn, "illast:%u:%d:%ld:%d", a % 4, rel(pa), idx, last ? pidl_count(last) : -1);
    } else if (op == 5) {
        const void *par = d & 1 ? S1.rootpidl : pa;
        const void *ch = pb ? p_ILFindChild(par, pb) : NULL;
        long idx = -99;
        if (ch) {
            const BYTE *q = (const BYTE *)pb;
            long i = 0;
            while (q != (const BYTE *)ch && i < 128) { USHORT cb; memcpy(&cb, q, 2); if (!cb) break; q += cb; i++; }
            idx = q == (const BYTE *)ch ? i - S1.rootcnt : -98;
        }
        snprintf(v, vn, "ilchild:%u:%u:%u:%d:%d:%ld", a % 4, b % 4, d & 1, par != NULL, ch != NULL, idx);
    } else if (op == 6) {
        int p0 = pa && pb ? p_ILIsParent(pa, pb, FALSE) : -1, p1 = pa && pb ? p_ILIsParent(pa, pb, TRUE) : -1;
        int eq = pa && pb ? p_ILIsEqual(pa, pb) : -1;
        int pr = pa ? p_ILIsParent(S1.rootpidl, pa, d & 1) : -1;
        snprintf(v, vn, "ilparent:%u:%u:%d:%d:%d:%d", a % 4, b % 4, p0, p1, eq, pr);
    } else if (op == 7) {
        if (pa && rel(pa) > 0) {
            BOOL r = p_ILRemoveLastID(pa);
            snprintf(v, vn, "ilremove:%u:%d:%d", a % 4, r, rel(pa));
        } else {
            snprintf(v, vn, "ilremove:%u:floor:%d", a % 4, pa != NULL);
        }
    } else if (op == 8) {
        UINT sz = p_ILGetSize(pa), rs = p_ILGetSize(S1.rootpidl);
        snprintf(v, vn, "ilsize:%u:%d:%d:%d", a % 4, pa ? (int)(sz == pidl_bytes(pa)) : (int)sz,
                 pa ? (int)(sz > rs) - (int)(sz < rs) : -9, (int)(rs == pidl_bytes(S1.rootpidl)));
    } else if (op == 9) {
        p_ILFree(NULL);
        slot_put(a % 4, NULL);
        snprintf(v, vn, "ilfree:%u", a % 4);
    } else if (op == 10) {
        const WCHAR *in = d & 1 ? S1.cur : (kPc[b % 12] ? kPc[b % 12] : S1.longp);
        size_t cch = kPcCch[c % 5];
        ULONG fl = kPcFl[(c >> 4) % 8];
        S1.out[0] = L'#';
        S1.out[1] = 0;
        HRESULT hr = p_PathCchCanonicalizeEx(S1.out, cch, in, fl);
        snprintf(v, vn, "canon:%u:%u:%lu:%lX:%08lX:%u:%08X", d & 1 ? 99u : b % 12, (unsigned)cch, H(fl), H(hr),
                 H(S1.out[0]), (unsigned)wcsnlen(S1.out, PC_MAX), wfnv(S1.out));
        if (SUCCEEDED(hr)) wcscpy(S1.cur, S1.out);
    } else if (op == 11) {
        const WCHAR *in = d & 1 ? S1.cur : kPc[b % 12];
        const WCHAR *more = kPcMore[(c >> 3) % 8];
        size_t cch = kPcCch[c % 5];
        ULONG fl = kPcFl[(c >> 6) % 8];
        S1.out[0] = L'#';
        S1.out[1] = 0;
        HRESULT hr = p_PathCchCombineEx(S1.out, cch, in, more, fl);
        snprintf(v, vn, "combine:%u:%u:%u:%lu:%08lX:%u:%08X", d & 1 ? 99u : b % 12, (c >> 3) % 8, (unsigned)cch, H(fl),
                 H(hr), (unsigned)wcsnlen(S1.out, PC_MAX), wfnv(S1.out));
        if (SUCCEEDED(hr)) wcscpy(S1.cur, S1.out);
    } else if (op == 12) {
        if (!(d & 3)) wcscpy(S1.cur, kPc[b % 12] ? kPc[b % 12] : S1.longp);
        const WCHAR *more = kPcMore[(c >> 3) % 8];
        size_t cch = kPcCch[c % 5];
        ULONG fl = kPcFl[(c >> 6) % 8];
        HRESULT hr = p_PathCchAppendEx(S1.cur, cch, more, fl);
        snprintf(v, vn, "append:%u:%u:%u:%lu:%08lX:%u:%08X", d & 3 ? 99u : b % 12, (c >> 3) % 8, (unsigned)cch, H(fl),
                 H(hr), (unsigned)wcsnlen(S1.cur, PC_MAX), wfnv(S1.cur));
    } else if (op == 13) {
        if (!(d & 3)) wcscpy(S1.cur, kPc[b % 12] ? kPc[b % 12] : S1.longp);
        size_t cch = c & 8 ? wcslen(S1.cur) + 1 : kPcCch[c % 5];
        WCHAR *end = NULL;
        size_t rem = 0x5A5A;
        uint32_t kind = (c >> 4) % 3;
        HRESULT hr;
        if (kind == 0) hr = p_PathCchRemoveFileSpec(S1.cur, cch);
        else if (kind == 1) hr = p_PathCchRemoveBackslashEx(S1.cur, cch, &end, &rem);
        else hr = p_PathCchAddBackslashEx(S1.cur, cch, &end, &rem);
        snprintf(v, vn, "trim:%u:%u:%u:%08lX:%ld:%ld:%u:%08X", d & 3 ? 99u : b % 12, kind, c & 8 ? 9999u : (unsigned)cch,
                 H(hr), woff(S1.cur, end, PC_MAX), (long)rem, (unsigned)wcsnlen(S1.cur, PC_MAX), wfnv(S1.cur));
    } else if (op == 14) {
        if (!(d & 3)) wcscpy(S1.cur, kPc[b % 12] ? kPc[b % 12] : S1.longp);
        size_t cch = kPcCch[c % 5];
        HRESULT hr = p_PathCchRenameExtension(S1.cur, cch, kPcExt[(c >> 3) % 6]);
        snprintf(v, vn, "renext:%u:%u:%u:%08lX:%u:%08X", d & 3 ? 99u : b % 12, (c >> 3) % 6, (unsigned)cch, H(hr),
                 (unsigned)wcsnlen(S1.cur, PC_MAX), wfnv(S1.cur));
    } else {
        if (!(d & 3)) wcscpy(S1.cur, kPc[b % 12] ? kPc[b % 12] : S1.longp);
        const WCHAR *end = NULL, *srv = NULL;
        HRESULT hs = p_PathCchSkipRoot(S1.cur, &end);
        long eo = woff(S1.cur, end, PC_MAX);
        BOOL unc = p_PathIsUNCEx(S1.cur, &srv);
        long so = woff(S1.cur, srv, PC_MAX);
        HRESULT hr = S_FALSE;
        if (c & 1) hr = p_PathCchStripToRoot(S1.cur, kPcCch[(c >> 1) % 5]);
        snprintf(v, vn, "root:%u:%08lX:%ld:%d:%ld:%u:%08lX:%u:%08X", d & 3 ? 99u : b % 12, H(hs), eo, unc, so,
                 c & 1 ? (unsigned)kPcCch[(c >> 1) % 5] : 0u, H(hr), (unsigned)wcsnlen(S1.cur, PC_MAX), wfnv(S1.cur));
    }
}

static void fuzz_shell_pidl(void)
{
    const uint64_t seed = 0x53485049444C3737ULL;
    HMODULE m = LoadLibraryA("shell32.dll"), pm = LoadLibraryA("api-ms-win-core-path-l1-1-0.dll");
    if (!pm) pm = LoadLibraryA("kernelbase.dll");
    LOAD(m, ILCreateFromPathW); LOAD(m, ILClone); LOAD(m, ILCloneFirst); LOAD(m, ILCombine); LOAD(m, ILFindLastID);
    LOAD(m, ILFindChild); LOAD(m, ILIsEqual); LOAD(m, ILIsParent); LOAD(m, ILRemoveLastID); LOAD(m, ILGetSize);
    LOAD(m, ILFree);
    LOAD(pm, PathCchCanonicalizeEx); LOAD(pm, PathCchCombineEx); LOAD(pm, PathCchAppendEx); LOAD(pm, PathCchRemoveFileSpec);
    LOAD(pm, PathCchRemoveBackslashEx); LOAD(pm, PathCchAddBackslashEx); LOAD(pm, PathCchRenameExtension);
    LOAD(pm, PathCchStripToRoot); LOAD(pm, PathCchSkipRoot); LOAD(pm, PathIsUNCEx);
    int ok = p_ILCreateFromPathW && p_ILClone && p_ILCloneFirst && p_ILCombine && p_ILFindLastID && p_ILFindChild &&
             p_ILIsEqual && p_ILIsParent && p_ILRemoveLastID && p_ILGetSize && p_ILFree && p_PathCchCanonicalizeEx &&
             p_PathCchCombineEx && p_PathCchAppendEx && p_PathCchRemoveFileSpec && p_PathCchRemoveBackslashEx &&
             p_PathCchAddBackslashEx && p_PathCchRenameExtension && p_PathCchStripToRoot && p_PathCchSkipRoot &&
             p_PathIsUNCEx;
    memset(&S1, 0, sizeof(S1));
    wcscpy(S1.longp, L"C:\\");
    for (int i = 0; i < 300; i++) S1.longp[3 + i] = (WCHAR)(L'a' + i % 26);
    wcscpy(S1.cur, kPc[0]);
    if (ok) {
        WCHAR tmp[MAX_PATH + 1];
        DWORD n = GetTempPathW(MAX_PATH, tmp);
        /* Per-process name: parallel x86/x64 runs never share the tree. Not logged. */
        if (n && n < MAX_PATH - 24) _snwprintf(S1.root, MAX_PATH, L"%lssw77pidl_%lu", tmp, H(GetCurrentProcessId()));
        tree_make(1);
        S1.rootpidl = S1.root[0] ? p_ILCreateFromPathW(S1.root) : NULL;
        S1.rootcnt = pidl_count(S1.rootpidl);
        if (!S1.rootpidl) ok = 0;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.shell_pidl.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        pidl_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (p_ILFree) {
        for (int i = 0; i < 4; i++) if (S1.pidl[i]) p_ILFree(S1.pidl[i]);
        if (S1.rootpidl) p_ILFree(S1.rootpidl);
    }
    if (S1.root[0]) tree_make(0);
}

/* =========================================================================
 * DOMAIN 2: ncrypt CNG key storage, export/import and signing (200 steps)
 * ========================================================================= */
static SECURITY_STATUS (WINAPI *p_NCryptOpenStorageProvider)(NCRYPT_PROV_HANDLE *, LPCWSTR, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptCreatePersistedKey)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE *, LPCWSTR, LPCWSTR,
                                                            DWORD, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptSetProperty)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptGetProperty)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD *, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptFinalizeKey)(NCRYPT_KEY_HANDLE, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptSignHash)(NCRYPT_KEY_HANDLE, VOID *, PBYTE, DWORD, PBYTE, DWORD, DWORD *, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptVerifySignature)(NCRYPT_KEY_HANDLE, VOID *, PBYTE, DWORD, PBYTE, DWORD, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptExportKey)(NCRYPT_KEY_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *,
                                                   PBYTE, DWORD, DWORD *, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptImportKey)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR, NCryptBufferDesc *,
                                                   NCRYPT_KEY_HANDLE *, PBYTE, DWORD, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptIsAlgSupported)(NCRYPT_PROV_HANDLE, LPCWSTR, DWORD);
static SECURITY_STATUS (WINAPI *p_NCryptFreeObject)(NCRYPT_HANDLE);

static const WCHAR *const kNcAlg[2] = { L"RSA", L"ECDSA_P256" };
static const WCHAR *const kNcIsAlg[8] = { L"RSA", L"ECDSA_P256", L"ECDSA_P384", L"ECDH_P256", L"DSA", L"AES", L"SHA256",
                                          L"SW77_BOGUS" };
static const WCHAR *const kNcProp[9] = { NCRYPT_ALGORITHM_GROUP_PROPERTY, NCRYPT_ALGORITHM_PROPERTY,
                                         NCRYPT_LENGTH_PROPERTY, NCRYPT_BLOCK_LENGTH_PROPERTY,
                                         NCRYPT_EXPORT_POLICY_PROPERTY, NCRYPT_KEY_USAGE_PROPERTY,
                                         NCRYPT_LENGTHS_PROPERTY, L"SW77Bogus", NCRYPT_KEY_TYPE_PROPERTY };
static const WCHAR *const kNcBlob[5] = { BCRYPT_RSAPUBLIC_BLOB, BCRYPT_ECCPUBLIC_BLOB, BCRYPT_RSAPRIVATE_BLOB,
                                         BCRYPT_ECCPRIVATE_BLOB, L"SW77BLOB" };

static struct {
    NCRYPT_PROV_HANDLE prov;
    NCRYPT_KEY_HANDLE key[2], pub[2];
    int state[2];              /* 0 none, 1 created, 2 finalized */
    BYTE sig[2][512];
    DWORD siglen[2];
    uint32_t sighash[2];       /* seed of the signed hash */
    uint32_t sigpad[2];        /* padding kind used for the stored signature */
} S2;

static void nc_free(NCRYPT_KEY_HANDLE *h)
{
    if (*h) p_NCryptFreeObject(*h);
    *h = 0;
}

/* Padding kind: 0 PKCS1 SHA-256, 1 PSS SHA-256 salt 32, 2 none (flags 0), 3 PKCS1 without info. */
static void *nc_pad(uint32_t kind, DWORD *fl, BCRYPT_PKCS1_PADDING_INFO *pk, BCRYPT_PSS_PADDING_INFO *ps)
{
    pk->pszAlgId = BCRYPT_SHA256_ALGORITHM;
    ps->pszAlgId = BCRYPT_SHA256_ALGORITHM;
    ps->cbSalt = 32;
    if (kind == 0) { *fl = BCRYPT_PAD_PKCS1; return pk; }
    if (kind == 1) { *fl = BCRYPT_PAD_PSS; return ps; }
    *fl = kind == 3 ? BCRYPT_PAD_PKCS1 : 0;
    return NULL;
}

static void nc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t s = a & 1;
    NCRYPT_KEY_HANDLE key = S2.key[s];
    if (!S2.state[s] && (op == 4 || op == 6) && (d & 2)) op = 2; /* make a finalized key first */
    if (op == 5 && !S2.siglen[s]) op = S2.state[s] == 2 ? 4 : 2; /* finalize/sign first so verify has a signature */
    if (op == 0) {
        NCRYPT_KEY_HANDLE h = 0;
        const WCHAR *alg = c % 8 == 0 ? L"SW77_BOGUS" : kNcAlg[s];
        SECURITY_STATUS st = p_NCryptCreatePersistedKey(S2.prov, &h, alg, NULL, 0, 0);
        if (st == ERROR_SUCCESS && h) {
            nc_free(&S2.key[s]);
            S2.key[s] = h;
            S2.state[s] = 1;
            S2.siglen[s] = 0;
        } else nc_free(&h);
        snprintf(v, vn, "create:%u:%d:%08lX:%d", s, c % 8 == 0, H(st), S2.state[s]);
    } else if (op == 1) {
        static const DWORD kLen[5] = { 2048, 1024, 1000, 256, 2048 };
        static const DWORD kPol[3] = { NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG | NCRYPT_ALLOW_EXPORT_FLAG, 0,
                                       NCRYPT_ALLOW_EXPORT_FLAG };
        static const DWORD kUse[3] = { NCRYPT_ALLOW_ALL_USAGES, NCRYPT_ALLOW_SIGNING_FLAG, 0x80000000u };
        uint32_t kind = b % 4;
        DWORD val = kind == 0 ? kLen[c % 5] : kind == 1 ? kPol[c % 3] : kind == 2 ? kUse[c % 3] : 0;
        const WCHAR *prop = kind == 0 ? NCRYPT_LENGTH_PROPERTY : kind == 1 ? NCRYPT_EXPORT_POLICY_PROPERTY :
                            kind == 2 ? NCRYPT_KEY_USAGE_PROPERTY : L"SW77Bogus";
        DWORD cb = d % 5 == 0 ? 2 : sizeof(DWORD);
        SECURITY_STATUS st = key ? p_NCryptSetProperty(key, prop, (PBYTE)&val, cb, 0) : -1;
        snprintf(v, vn, "setprop:%u:%d:%u:%lu:%lu:%08lX", s, S2.state[s], kind, H(val), H(cb), H(st));
    } else if (op == 2) {
        SECURITY_STATUS sc = 0;
        if (!S2.state[s]) {
            NCRYPT_KEY_HANDLE h = 0;
            sc = p_NCryptCreatePersistedKey(S2.prov, &h, kNcAlg[s], NULL, 0, 0);
            if (sc == ERROR_SUCCESS && h) { S2.key[s] = h; S2.state[s] = 1; }
            else nc_free(&h);
            if (S2.state[s] && !s && (c & 1)) {
                DWORD len = 1024; /* half the RSA keygen cost on half of the fresh keys */
                p_NCryptSetProperty(S2.key[s], NCRYPT_LENGTH_PROPERTY, (PBYTE)&len, sizeof(len), 0);
            }
            if (S2.state[s] && (c & 2)) {
                DWORD pol = NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG | NCRYPT_ALLOW_EXPORT_FLAG;
                p_NCryptSetProperty(S2.key[s], NCRYPT_EXPORT_POLICY_PROPERTY, (PBYTE)&pol, sizeof(pol), 0);
            }
        }
        int pre = S2.state[s];
        SECURITY_STATUS st = S2.key[s] ? p_NCryptFinalizeKey(S2.key[s], NCRYPT_SILENT_FLAG) : -1;
        if (st == ERROR_SUCCESS && S2.state[s] == 1) S2.state[s] = 2;
        snprintf(v, vn, "final:%u:%08lX:%d:%u:%08lX:%d", s, H(sc), pre, c & 3, H(st), S2.state[s]);
    } else if (op == 3) {
        int onprov = d % 4 == 0;
        uint32_t pi = b % 9;
        static const DWORD kCb[3] = { 256, 2, 0 };
        DWORD cbo = kCb[c % 3], got = 0xA5A5;
        BYTE buf[256];
        memset(buf, 0xCC, sizeof(buf));
        const WCHAR *prop = onprov && pi == 8 ? NCRYPT_NAME_PROPERTY : onprov && pi == 7 ? NCRYPT_IMPL_TYPE_PROPERTY : kNcProp[pi];
        NCRYPT_HANDLE h = onprov ? S2.prov : key;
        SECURITY_STATUS st = h ? p_NCryptGetProperty(h, prop, cbo ? buf : NULL, cbo, &got, 0) : -1;
        uint32_t hv = st == ERROR_SUCCESS && cbo && got <= sizeof(buf) ? fnv(buf, got) : 0;
        DWORD dw = 0;
        if (st == ERROR_SUCCESS && cbo && got >= 4) memcpy(&dw, buf, 4);
        snprintf(v, vn, "getprop:%u:%d:%d:%u:%lu:%08lX:%lu:%08lX:%08X", s, onprov, S2.state[s], pi, H(cbo), H(st), H(got),
                 H(dw), hv);
    } else if (op == 4) {
        BYTE hash[32];
        BCRYPT_PKCS1_PADDING_INFO pk;
        BCRYPT_PSS_PADDING_INFO ps;
        DWORD fl, cb = 0, cb2 = 0;
        uint32_t kind = s ? (d % 4 == 0 ? 3u : 2u) : c % 4;
        void *pad = nc_pad(kind, &fl, &pk, &ps);
        DWORD hl = d % 7 == 0 ? 20 : 32;
        fill_bytes(hash, sizeof(hash), b);
        SECURITY_STATUS s1 = key ? p_NCryptSignHash(key, pad, hash, hl, NULL, 0, &cb, fl) : -1;
        SECURITY_STATUS s2 = -1;
        if (s1 == ERROR_SUCCESS && cb <= 512) {
            s2 = p_NCryptSignHash(key, pad, hash, hl, S2.sig[s], 512, &cb2, fl);
            if (s2 == ERROR_SUCCESS && hl == 32) { S2.siglen[s] = cb2; S2.sighash[s] = b; S2.sigpad[s] = kind; }
        }
        snprintf(v, vn, "sign:%u:%d:%u:%lu:%08lX:%lu:%08lX:%lu", s, S2.state[s], kind, H(hl), H(s1), H(cb), H(s2), H(cb2));
    } else if (op == 5) {
        BYTE hash[32], sig[512];
        BCRYPT_PKCS1_PADDING_INFO pk;
        BCRYPT_PSS_PADDING_INFO ps;
        DWORD fl;
        uint32_t mode = c % 8 < 4 ? 0 : c % 4; /* 0 ok, 1 flipped signature byte, 2 other hash, 3 truncated signature */
        int usepub = (d & 1) && S2.pub[s];
        NCRYPT_KEY_HANDLE h = usepub ? S2.pub[s] : key;
        DWORD n = S2.siglen[s];
        if (!n || !h) { snprintf(v, vn, "verify:%u:nosig:%d", s, h != 0); return; }
        void *pad = nc_pad(S2.sigpad[s], &fl, &pk, &ps);
        fill_bytes(hash, sizeof(hash), mode == 2 ? S2.sighash[s] + 1 : S2.sighash[s]);
        memcpy(sig, S2.sig[s], n);
        if (mode == 1) sig[(b % n)] ^= 0x01;
        SECURITY_STATUS st = p_NCryptVerifySignature(h, pad, hash, 32, sig, mode == 3 ? n - 1 : n, fl);
        snprintf(v, vn, "verify:%u:%d:%u:%u:%08lX", s, usepub, S2.sigpad[s], mode, H(st));
    } else if (op == 6) {
        uint32_t bi = b % 5;
        const WCHAR *bt = bi < 2 ? kNcBlob[s] : bi == 4 ? kNcBlob[4] : kNcBlob[2 + s];
        DWORD cb = 0, cb2 = 0, magic = 0;
        BYTE buf[2048];
        SECURITY_STATUS s1 = key ? p_NCryptExportKey(key, 0, bt, NULL, NULL, 0, &cb, 0) : -1, s2 = -1, s3 = -1;
        if (s1 == ERROR_SUCCESS && cb <= sizeof(buf)) {
            s2 = p_NCryptExportKey(key, 0, bt, NULL, buf, sizeof(buf), &cb2, 0);
            if (s2 == ERROR_SUCCESS && cb2 >= 4) memcpy(&magic, buf, 4);
            if (s2 == ERROR_SUCCESS && bi < 2) {
                /* d & 4: import the blob under the other key type's blob name (mismatch). */
                NCRYPT_KEY_HANDLE h = 0;
                s3 = p_NCryptImportKey(S2.prov, 0, d & 4 ? kNcBlob[!s] : bt, NULL, &h, buf, cb2, 0);
                if (s3 == ERROR_SUCCESS && h) { nc_free(&S2.pub[s]); S2.pub[s] = h; }
                else nc_free(&h);
            }
        }
        snprintf(v, vn, "export:%u:%d:%u:%08lX:%lu:%08lX:%lu:%08lX:%d:%08lX", s, S2.state[s], bi < 2 ? 0u : bi, H(s1), H(cb),
                 H(s2), H(cb2), H(magic), bi < 2 ? (int)((d >> 2) & 1) : -1, H(s3));
    } else if (op == 7) {
        DWORD fl = d % 5 == 0 ? 0x1u : 0;
        SECURITY_STATUS st = p_NCryptIsAlgSupported(S2.prov, kNcIsAlg[b % 8], fl);
        SECURITY_STATUS s0 = p_NCryptIsAlgSupported(0, kNcIsAlg[b % 8], 0);
        snprintf(v, vn, "isalg:%u:%lu:%08lX:%08lX", b % 8, H(fl), H(st), H(s0));
    } else if (op == 8) {
        uint32_t w = c % 5 > 2 ? 2 : c % 5;
        SECURITY_STATUS st;
        if (w == 0) { st = S2.key[s] ? p_NCryptFreeObject(S2.key[s]) : -1; S2.key[s] = 0; S2.state[s] = 0; S2.siglen[s] = 0; }
        else if (w == 1) { st = S2.pub[s] ? p_NCryptFreeObject(S2.pub[s]) : -1; S2.pub[s] = 0; }
        else st = p_NCryptFreeObject(0);
        snprintf(v, vn, "free:%u:%u:%08lX", s, w, H(st));
    } else {
        /* Misuse on null handles and empty hashes. */
        BYTE hash[32], sig[512];
        DWORD cb = 0xA5A5, fl;
        BCRYPT_PKCS1_PADDING_INFO pk;
        BCRYPT_PSS_PADDING_INFO ps;
        void *pad = nc_pad(s ? 2 : 0, &fl, &pk, &ps);
        fill_bytes(hash, sizeof(hash), c);
        uint32_t w = b % 4;
        SECURITY_STATUS st;
        if (w == 0) st = p_NCryptSignHash(0, pad, hash, 32, sig, sizeof(sig), &cb, fl);
        else if (w == 1) st = key ? p_NCryptSignHash(key, pad, hash, 0, sig, sizeof(sig), &cb, fl) : -1;
        else if (w == 2) st = p_NCryptExportKey(0, 0, kNcBlob[s], NULL, NULL, 0, &cb, 0);
        else st = key ? p_NCryptSignHash(key, pad, hash, 32, sig, 8, &cb, fl) : -1;
        snprintf(v, vn, "misuse:%u:%u:%d:%08lX:%lu", s, w, S2.state[s], H(st), w == 1 || w == 3 ? H(cb) : 0ul);
    }
}

static void fuzz_ncrypt_cng(void)
{
    const uint64_t seed = 0x4E43525950543737ULL;
    HMODULE m = LoadLibraryA("ncrypt.dll");
    LOAD(m, NCryptOpenStorageProvider); LOAD(m, NCryptCreatePersistedKey); LOAD(m, NCryptSetProperty);
    LOAD(m, NCryptGetProperty); LOAD(m, NCryptFinalizeKey); LOAD(m, NCryptSignHash); LOAD(m, NCryptVerifySignature);
    LOAD(m, NCryptExportKey); LOAD(m, NCryptImportKey); LOAD(m, NCryptIsAlgSupported); LOAD(m, NCryptFreeObject);
    int ok = p_NCryptOpenStorageProvider && p_NCryptCreatePersistedKey && p_NCryptSetProperty && p_NCryptGetProperty &&
             p_NCryptFinalizeKey && p_NCryptSignHash && p_NCryptVerifySignature && p_NCryptExportKey && p_NCryptImportKey &&
             p_NCryptIsAlgSupported && p_NCryptFreeObject;
    memset(&S2, 0, sizeof(S2));
    if (ok) ok = p_NCryptOpenStorageProvider(&S2.prov, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS && S2.prov;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.ncrypt_cng.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        nc_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (!ok) return;
    for (int i = 0; i < 2; i++) { nc_free(&S2.key[i]); nc_free(&S2.pub[i]); }
    p_NCryptFreeObject(S2.prov);
}

/* =========================================================================
 * DOMAIN 3: d3dcompiler_47 compile/preprocess/reflect/blob parts (200 steps)
 * ========================================================================= */
static HRESULT (WINAPI *p_D3DCompile)(const void *, SIZE_T, const char *, const void *, void *, const char *,
                                      const char *, UINT, UINT, void **, void **);
static HRESULT (WINAPI *p_D3DPreprocess)(const void *, SIZE_T, const char *, const void *, void *, void **, void **);
static HRESULT (WINAPI *p_D3DReflect)(const void *, SIZE_T, const GUID *, void **);
static HRESULT (WINAPI *p_D3DGetBlobPart)(const void *, SIZE_T, UINT, UINT, void **);
static HRESULT (WINAPI *p_D3DStripShader)(const void *, SIZE_T, UINT, void **);
static HRESULT (WINAPI *p_D3DCreateBlob)(SIZE_T, void **);

static const GUID SW_IID_ID3D11ShaderReflection =
    { 0x8D536CA1u, 0x0CCAu, 0x4956u, { 0xA8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };

typedef struct { const char *Name; const char *Definition; } SW_MACRO;
typedef struct {
    UINT Version; const char *Creator; UINT Flags; UINT ConstantBuffers; UINT BoundResources;
    UINT InputParameters; UINT OutputParameters; UINT rest[48];
} SW_SHDESC;
typedef struct { const char *Name; UINT Type; UINT Variables; UINT Size; UINT uFlags; } SW_CBDESC;
typedef struct {
    const char *Name; UINT Type; UINT BindPoint; UINT BindCount; UINT uFlags; UINT ReturnType; UINT Dimension;
    UINT NumSamples;
} SW_BINDDESC;
typedef void *(STDMETHODCALLTYPE *PFN_BPtr)(void *);
typedef SIZE_T (STDMETHODCALLTYPE *PFN_BSize)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetDesc)(void *, void *);
typedef void *(STDMETHODCALLTYPE *PFN_GetCB)(void *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBind)(void *, UINT, SW_BINDDESC *);
typedef UINT (STDMETHODCALLTYPE *PFN_GetTGS)(void *, UINT *, UINT *, UINT *);

static const char *const kHlsl[6] = {
    /* 0 VS: cbuffer + matrix, SCALE defaults to 1 */
    "#ifndef SCALE\n#define SCALE 1.0\n#endif\n"
    "cbuffer CB0 : register(b0) { float4x4 M; float4 tint; };\n"
    "struct VO { float4 p : SV_Position; float4 c : COLOR0; };\n"
    "VO main(float4 p : POSITION, float4 c : COLOR0) { VO o; o.p = mul(p, M); o.c = c * tint * SCALE; return o; }\n",
    /* 1 PS: texture + sampler + cbuffer */
    "Texture2D t0 : register(t0);\nSamplerState s0 : register(s0);\n"
    "cbuffer PSCB : register(b1) { float4 mulc; float bias; };\n"
    "float4 main(float4 pos : SV_Position, float2 uv : TEXCOORD0) : SV_Target { return t0.Sample(s0, uv) * mulc + bias; }\n",
    /* 2 CS: UAV, MUL must be defined */
    "RWStructuredBuffer<uint> outb : register(u0);\n"
    "[numthreads(8, 4, 1)] void main(uint3 id : SV_DispatchThreadID) { outb[id.x + id.y * 8] = id.x * MUL; }\n",
    /* 3 syntax error */
    "float4 main( : SV_Target { return 0; }\n",
    /* 4 undefined identifier */
    "float4 main(float4 p : POSITION) : SV_Position { return sw77_undefined(p); }\n",
    /* 5 forced #error */
    "#ifdef FAIL\n#error sw77 forced failure\n#endif\nfloat4 main(float4 p : POSITION) : SV_Position { return p; }\n",
};
static const char *const kTgt77[5] = { "vs_5_0", "ps_5_0", "cs_5_0", "xs_5_0", "vs_4_0" };
static const SW_MACRO kDefs0[1] = { { NULL, NULL } };
static const SW_MACRO kDefs1[3] = { { "SCALE", "2.5" }, { "MUL", "3" }, { NULL, NULL } };
static const SW_MACRO kDefs2[2] = { { "FAIL", "1" }, { NULL, NULL } };
static const UINT kCFl[8] = { 0, 1u << 2, 1u << 11, 1u << 0, 1u << 15, 1u << 18, 1u << 3, (1u << 0) | (1u << 2) };
static const BYTE kGarbage[32] = { 'D', 'X', 'B', 'C', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                   13, 14, 15, 16, 1, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0 };

static struct {
    void *blob[3];
    uint32_t src[3], tgt[3];
} S3;

static const SW_MACRO *d3d_defs(uint32_t i) { return i == 0 ? NULL : i == 1 ? kDefs0 : i == 2 ? kDefs1 : kDefs2; }

/* Bytecode of a slot, or garbage when the slot is empty. */
static const void *d3d_code(uint32_t slot, SIZE_T *n)
{
    void *b = S3.blob[slot];
    if (!b) { *n = sizeof(kGarbage); return kGarbage; }
    *n = VCALL(b, 4, PFN_BSize)(b);
    return VCALL(b, 3, PFN_BPtr)(b);
}

static int blob_find(void *b, const char *want)
{
    if (!b) return -1;
    const char *p = (const char *)VCALL(b, 3, PFN_BPtr)(b);
    SIZE_T n = VCALL(b, 4, PFN_BSize)(b), wl = strlen(want);
    for (SIZE_T i = 0; p && i + wl <= n; i++) if (!memcmp(p + i, want, wl)) return 1;
    return 0;
}

static void d3d_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t slot = a % 3;
    if (op <= 1) {
        /* Mostly matching source/target pairs so reflection has real shaders to work on. */
        uint32_t si = b % 6, ti = c & 1 ? (si < 3 ? si : 0) : c % 5, di = si == 2 && (c & 1) ? 2 : d % 4;
        UINT fl = kCFl[(d >> 2) % 8];
        void *code = NULL, *err = NULL;
        HRESULT hr = p_D3DCompile(kHlsl[si], strlen(kHlsl[si]), "sw77.hlsl", d3d_defs(di), NULL, "main", kTgt77[ti], fl, 0,
                                  &code, &err);
        int hc = code != NULL, he = err != NULL;
        com_rel(err);
        if (SUCCEEDED(hr) && code) { com_rel(S3.blob[slot]); S3.blob[slot] = code; S3.src[slot] = si; S3.tgt[slot] = ti; }
        else com_rel(code);
        snprintf(v, vn, "comp:%u:%u:%u:%u->%u:%08lX:%d:%d", si, ti, di, fl, slot, H(hr), hc, he);
    } else if (op == 2) {
        uint32_t si = b % 6, di = d % 4;
        void *out = NULL, *err = NULL;
        HRESULT hr = p_D3DPreprocess(kHlsl[si], strlen(kHlsl[si]), "sw77.hlsl", d3d_defs(di), NULL, &out, &err);
        int e1 = blob_find(out, "2.5"), e2 = blob_find(out, "sw77_undefined"), he = err != NULL;
        com_rel(out);
        com_rel(err);
        snprintf(v, vn, "pre:%u:%u:%08lX:%d:%d:%d", si, di, H(hr), e1, e2, he);
    } else if (op == 3) {
        SIZE_T n;
        const void *p = d3d_code(slot, &n);
        void *r = NULL;
        HRESULT hr = p_D3DReflect(p, n, &SW_IID_ID3D11ShaderReflection, &r);
        SW_SHDESC sd;
        memset(&sd, 0, sizeof(sd));
        HRESULT hd = r ? VCALL(r, 3, PFN_GetDesc)(r, &sd) : E_FAIL;
        snprintf(v, vn, "refl:%u:%d:%u:%08lX:%08lX:%X:%u:%u:%u:%u", slot, S3.blob[slot] != NULL, S3.src[slot], H(hr), H(hd),
                 sd.Version, sd.ConstantBuffers, sd.BoundResources, sd.InputParameters, sd.OutputParameters);
        if (r && (sd.Version >> 16) == 5) { /* compute shader: thread group size */
            UINT x = 0, y = 0, z = 0, t = VCALL(r, 20, PFN_GetTGS)(r, &x, &y, &z);
            size_t l = strlen(v);
            snprintf(v + l, vn - l, ":tg%u:%u:%u:%u", t, x, y, z);
        }
        com_rel(r);
    } else if (op == 4) {
        SIZE_T n;
        const void *p = d3d_code(slot, &n);
        void *r = NULL;
        HRESULT hr = p_D3DReflect(p, n, &SW_IID_ID3D11ShaderReflection, &r);
        uint32_t idx = c % 4;
        SW_CBDESC cd;
        SW_BINDDESC bd;
        memset(&cd, 0, sizeof(cd));
        memset(&bd, 0, sizeof(bd));
        HRESULT hc = E_FAIL, hb = E_FAIL;
        if (r) {
            void *cb = VCALL(r, 4, PFN_GetCB)(r, idx);
            hc = cb ? VCALL(cb, 0, PFN_GetDesc)(cb, &cd) : E_POINTER;
            hb = VCALL(r, 6, PFN_GetBind)(r, idx, &bd);
        }
        /* Names live inside the reflection object: hash them before the release. */
        uint32_t cn = SUCCEEDED(hc) && cd.Name ? fnv(cd.Name, strlen(cd.Name)) : 0u;
        uint32_t bn = SUCCEEDED(hb) && bd.Name ? fnv(bd.Name, strlen(bd.Name)) : 0u;
        com_rel(r);
        snprintf(v, vn, "reflrsc:%u:%d:%u:%u:%08lX:%08lX:%08X:%u:%u:%u:%08lX:%08X:%u:%u:%u:%u", slot, S3.blob[slot] != NULL,
                 S3.src[slot], idx, H(hr), H(hc), cn, cd.Type,
                 cd.Variables, cd.Size, H(hb), bn, bd.Type,
                 bd.BindPoint, bd.BindCount, bd.Dimension);
    } else if (op == 5) {
        static const UINT kPart[6] = { 1, 2, 0, 4, 3, 0x7FFF }; /* input sig, output sig, in+out, all, patch, bogus */
        SIZE_T n;
        const void *p = d3d_code(slot, &n);
        UINT part = kPart[c % 6], fl = d % 6 == 0 ? 1u : 0u;
        void *bp = NULL;
        HRESULT hr = p_D3DGetBlobPart(p, n, part, fl, &bp);
        int has = bp ? VCALL(bp, 4, PFN_BSize)(bp) > 0 : -1;
        int isg = bp ? blob_find(bp, "ISGN") || blob_find(bp, "ISG1") : -1;
        int osg = bp ? blob_find(bp, "OSGN") || blob_find(bp, "OSG5") || blob_find(bp, "OSG1") : -1;
        com_rel(bp);
        snprintf(v, vn, "part:%u:%d:%u:%u:%u:%08lX:%d:%d:%d", slot, S3.blob[slot] != NULL, S3.src[slot], part, fl, H(hr), has,
                 isg, osg);
    } else if (op == 6) {
        static const UINT kStrip[6] = { 1, 2, 4, 8, 3, 0 };
        SIZE_T n;
        const void *p = d3d_code(slot, &n);
        UINT fl = kStrip[c % 6];
        void *sb = NULL, *r = NULL;
        HRESULT hr = p_D3DStripShader(p, n, fl, &sb);
        int le = sb ? VCALL(sb, 4, PFN_BSize)(sb) <= n : -1;
        HRESULT hr2 = sb ? p_D3DReflect(VCALL(sb, 3, PFN_BPtr)(sb), VCALL(sb, 4, PFN_BSize)(sb),
                                        &SW_IID_ID3D11ShaderReflection, &r) : E_FAIL;
        com_rel(r);
        com_rel(sb);
        snprintf(v, vn, "strip:%u:%d:%u:%08lX:%d:%08lX", slot, S3.blob[slot] != NULL, fl, H(hr), le, H(hr2));
    } else if (op == 7) {
        static const SIZE_T kSz[4] = { 0, 1, 17, 4096 };
        SIZE_T want = kSz[c % 4];
        void *bl = NULL;
        HRESULT hr = p_D3DCreateBlob(want, &bl);
        int szok = -1, rt = -1;
        if (bl) {
            BYTE *p = (BYTE *)VCALL(bl, 3, PFN_BPtr)(bl);
            SIZE_T n = VCALL(bl, 4, PFN_BSize)(bl);
            szok = n == want;
            if (p && n == want && n) {
                fill_bytes(p, n, d);
                BYTE chk[4096];
                fill_bytes(chk, n, d);
                rt = !memcmp(p, chk, n);
            }
        }
        com_rel(bl);
        snprintf(v, vn, "blob:%u:%08lX:%d:%d", (unsigned)want, H(hr), szok, rt);
    } else {
        /* Misuse: empty source, garbage containers, NULL outputs. */
        uint32_t w = c % 5;
        HRESULT hr;
        void *o = NULL, *e = NULL;
        if (w == 0) hr = p_D3DCompile(kHlsl[0], 0, NULL, NULL, NULL, "main", "vs_5_0", 0, 0, &o, &e);
        else if (w == 1) hr = p_D3DReflect(kGarbage, sizeof(kGarbage), &SW_IID_ID3D11ShaderReflection, &o);
        else if (w == 2) hr = p_D3DGetBlobPart(kGarbage, sizeof(kGarbage), 1, 0, &o);
        else if (w == 3) hr = p_D3DStripShader(kGarbage, 4, 1, &o);
        else hr = p_D3DCompile(kHlsl[0], strlen(kHlsl[0]), NULL, NULL, NULL, "nosuchentry", "vs_5_0", 0, 0, &o, &e);
        int ho = o != NULL, he = e != NULL;
        com_rel(o);
        com_rel(e);
        snprintf(v, vn, "misuse:%u:%08lX:%d:%d", w, H(hr), ho, he);
    }
}

static void fuzz_d3dcomp_hlsl(void)
{
    const uint64_t seed = 0x44334448534C3737ULL;
    HMODULE m = LoadLibraryA("d3dcompiler_47.dll");
    LOAD(m, D3DCompile); LOAD(m, D3DPreprocess); LOAD(m, D3DReflect); LOAD(m, D3DGetBlobPart); LOAD(m, D3DStripShader);
    LOAD(m, D3DCreateBlob);
    int ok = p_D3DCompile && p_D3DPreprocess && p_D3DReflect && p_D3DGetBlobPart && p_D3DStripShader && p_D3DCreateBlob;
    memset(&S3, 0, sizeof(S3));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[240];
        snprintf(k, sizeof(k), "fuzz.d3dcomp_hlsl.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(9), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        d3d_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    for (int i = 0; i < 3; i++) com_rel(S3.blob[i]);
}

/* =========================================================================
 * DOMAIN 4: oleacc role/state text + IAccessible proxies, oleaut32 SAFEARRAY vectors (200 steps)
 * ========================================================================= */
static UINT (WINAPI *p_GetRoleTextW)(DWORD, LPWSTR, UINT);
static UINT (WINAPI *p_GetStateTextW)(DWORD, LPWSTR, UINT);
static HRESULT (WINAPI *p_AccessibleObjectFromWindow)(HWND, DWORD, const GUID *, void **);
static ATOM (WINAPI *p_RegisterClassW)(const WNDCLASSW *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static BOOL (WINAPI *p_SetWindowTextW)(HWND, LPCWSTR);
static HRESULT (WINAPI *p_CoInitializeEx)(LPVOID, DWORD);
static void (WINAPI *p_CoUninitialize)(void);
static SAFEARRAY *(WINAPI *p_SafeArrayCreateVector)(VARTYPE, LONG, ULONG);
static HRESULT (WINAPI *p_SafeArrayAccessData)(SAFEARRAY *, void **);
static HRESULT (WINAPI *p_SafeArrayUnaccessData)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayLock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayUnlock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayGetElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayRedim)(SAFEARRAY *, SAFEARRAYBOUND *);
static HRESULT (WINAPI *p_SafeArrayPtrOfIndex)(SAFEARRAY *, LONG *, void **);
static HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *);
static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);
static void (WINAPI *p_SysFreeString)(BSTR);
static HRESULT (WINAPI *p_VariantClear)(VARIANTARG *);

static const GUID SW_IID_IAccessible = { 0x618736E0u, 0x3C3Du, 0x11CFu, { 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const VARTYPE kSaVt[4] = { VT_I4, VT_R8, VT_BSTR, VT_VARIANT };
static const WCHAR *const kAccTxt[6] = { L"sw77 acc", L"", L"Title \x00e4\x00f6\x00fc", L"&File", L"x", L"Accessible Name" };
static const WCHAR *const kSaStr[4] = { L"alpha", L"", L"\x00df\x20ac", L"a longer string value" };

static struct {
    HWND wnd, child[3];
    int nchild;
    SAFEARRAY *sa[4];
    int locks[4];             /* lock + access-data count the pack holds per slot */
} S4;

static uint32_t txt_hash(const WCHAR *b, UINT n) { return fnv(b, wcsnlen(b, n) * sizeof(WCHAR)); }

/* Deterministic digest of one element; strings are hashed, never logged. */
static uint32_t sa_elem_hash(VARTYPE vt, const void *p)
{
    if (vt == VT_I4) { LONG x; memcpy(&x, p, 4); return (uint32_t)x; }
    if (vt == VT_R8) { double x; memcpy(&x, p, 8); return (uint32_t)(LONG)(x * 4.0); }
    if (vt == VT_BSTR) { BSTR s; memcpy(&s, p, sizeof(s)); return s ? 0x10000000u | wfnv(s) >> 4 : 0u; }
    const VARIANT *va = (const VARIANT *)p;
    uint32_t t = (uint32_t)V_VT(va) << 24;
    if (V_VT(va) == VT_I4) return t | ((uint32_t)V_I4(va) & 0xFFFFFFu);
    if (V_VT(va) == VT_BSTR) return t | (V_BSTR(va) ? wfnv(V_BSTR(va)) & 0xFFFFFFu : 0u);
    return t;
}

static void sa_drop(int i)
{
    if (!S4.sa[i]) return;
    for (; S4.locks[i] > 0; S4.locks[i]--) p_SafeArrayUnlock(S4.sa[i]);
    p_SafeArrayDestroy(S4.sa[i]);
    S4.sa[i] = NULL;
    S4.locks[i] = 0;
}

static void acc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t si = a % 4;
    SAFEARRAY *sa = S4.sa[si];
    VARTYPE vt = kSaVt[si];
    if (!sa && op >= 5 && op <= 8) op = 4; /* create the vector first */
    if (op == 0 || op == 1) {
        static const UINT kCch[4] = { 0, 64, 4, 1 };
        DWORD id;
        if (op == 0) { static const DWORD kR[4] = { 0, 0x41, 0xFFFF, 0x7FFFFFFF }; id = b % 5 ? b % 0x41 : kR[c % 4]; }
        else { static const DWORD kS[4] = { 0, 0x3, 0x80000000u, 0x7FFFFFFF }; id = b % 5 ? 1u << (b % 31) : kS[c % 4]; }
        UINT cch = kCch[d % 4];
        WCHAR buf[64];
        wmemset(buf, L'#', 64);
        UINT r = op == 0 ? p_GetRoleTextW(id, cch ? buf : NULL, cch) : p_GetStateTextW(id, cch ? buf : NULL, cch);
        snprintf(v, vn, "%s:%lX:%u:%u:%08X:%04X", op == 0 ? "role" : "state", H(id), cch, r, cch ? txt_hash(buf, cch) : 0u,
                 cch ? buf[0] : 0u);
    } else if (op == 2) {
        static const LONG kObj[4] = { OBJID_CLIENT, OBJID_WINDOW, OBJID_CLIENT, 0x1234 };
        LONG obj = kObj[b % 4];
        IAccessible *acc = NULL;
        HRESULT hr = p_AccessibleObjectFromWindow(S4.wnd, (DWORD)obj, &SW_IID_IAccessible, (void **)&acc);
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL;
        long role = -1, state = -1, kids = -1;
        uint32_t nh = 0;
        if (acc) {
            VARIANT self, out;
            memset(&self, 0, sizeof(self));
            V_VT(&self) = VT_I4;
            V_I4(&self) = c % 7 == 0 ? 99 : CHILDID_SELF; /* 99: a child id that does not exist */
            memset(&out, 0, sizeof(out));
            h1 = acc->lpVtbl->get_accRole(acc, self, &out);
            if (h1 == S_OK && V_VT(&out) == VT_I4) role = V_I4(&out);
            p_VariantClear(&out);
            h2 = acc->lpVtbl->get_accState(acc, self, &out);
            if (h2 == S_OK && V_VT(&out) == VT_I4) state = V_I4(&out) & ~(STATE_SYSTEM_FOCUSED | STATE_SYSTEM_HOTTRACKED);
            p_VariantClear(&out);
            h3 = acc->lpVtbl->get_accChildCount(acc, &kids);
            BSTR name = NULL;
            h4 = acc->lpVtbl->get_accName(acc, self, &name);
            nh = name ? wfnv(name) : 0;
            if (name) p_SysFreeString(name);
            acc->lpVtbl->Release(acc);
        }
        snprintf(v, vn, "accobj:%ld:%d:%u:%08lX:%08lX:%ld:%08lX:%lX:%08lX:%ld:%08lX:%08X", (long)obj, S4.nchild, c % 7 == 0,
                 H(hr), H(h1), role, H(h2), H(state), H(h3), kids, H(h4), nh);
    } else if (op == 3) {
        uint32_t w = b % 3;
        BOOL r = FALSE;
        if (w == 0) r = p_SetWindowTextW(S4.wnd, kAccTxt[c % 6]);
        else if (w == 1 && S4.nchild < 3) {
            HWND h = p_CreateWindowExW(0, L"STATIC", kAccTxt[c % 6], WS_CHILD | (c & 8 ? WS_VISIBLE : 0), 0, 0, 20, 10,
                                       S4.wnd, NULL, NULL, NULL);
            if (h) S4.child[S4.nchild++] = h;
            r = h != NULL;
        } else if (S4.nchild > 0) {
            r = p_DestroyWindow(S4.child[--S4.nchild]);
            S4.child[S4.nchild] = NULL;
        }
        snprintf(v, vn, "wnd:%u:%u:%d:%d", w, c % 6, r, S4.nchild);
    } else if (op == 4) {
        static const LONG kLb[3] = { 0, 1, -5 };
        static const ULONG kN[4] = { 0, 1, 4, 16 };
        LONG lb = kLb[b % 3];
        ULONG n = kN[c % 4];
        VARTYPE cvt = d % 9 == 0 ? (VARTYPE)VT_EMPTY : vt; /* VT_EMPTY vectors are invalid */
        SAFEARRAY *nsa = p_SafeArrayCreateVector(cvt, lb, n);
        if (nsa) { sa_drop(si); S4.sa[si] = nsa; }
        snprintf(v, vn, "create:%u:%u:%ld:%lu:%d:%u:%lu:%04X:%ld:%lu:%lu", si, cvt, (long)lb, H(n), nsa != NULL,
                 nsa ? nsa->cDims : 0u, nsa ? H(nsa->cbElements) : 0ul, nsa ? nsa->fFeatures : 0u,
                 nsa ? (long)nsa->rgsabound[0].lLbound : 0L, nsa ? H(nsa->rgsabound[0].cElements) : 0ul,
                 nsa ? H(nsa->cLocks) : 0ul);
    } else if (op == 5 || op == 10) {
        if (!sa) { snprintf(v, vn, "putget:%u:nosa", si); return; }
        LONG lb = sa->rgsabound[0].lLbound, cnt = (LONG)sa->rgsabound[0].cElements;
        LONG idx = lb + (LONG)(b % (uint32_t)(cnt + 2)) - 1; /* one below and one past the range too */
        BYTE elem[sizeof(VARIANT)];
        HRESULT hp;
        if (vt == VT_I4) { LONG x = (LONG)c - 30000; hp = p_SafeArrayPutElement(sa, &idx, &x); }
        else if (vt == VT_R8) { double x = (double)c / 4.0; hp = p_SafeArrayPutElement(sa, &idx, &x); }
        else if (vt == VT_BSTR) {
            BSTR s = p_SysAllocString(kSaStr[c % 4]);
            hp = p_SafeArrayPutElement(sa, &idx, s);
            p_SysFreeString(s);
        } else {
            VARIANT x;
            memset(&x, 0, sizeof(x));
            if (c & 1) { V_VT(&x) = VT_I4; V_I4(&x) = (LONG)c; }
            else { V_VT(&x) = VT_BSTR; V_BSTR(&x) = p_SysAllocString(kSaStr[c % 4]); }
            hp = p_SafeArrayPutElement(sa, &idx, &x);
            p_VariantClear(&x);
        }
        LONG gidx = d & 1 ? idx : lb + (LONG)(d % (uint32_t)(cnt + 1));
        memset(elem, 0, sizeof(elem));
        HRESULT hg = p_SafeArrayGetElement(sa, &gidx, elem);
        uint32_t eh = hg == S_OK ? sa_elem_hash(vt, elem) : 0;
        if (hg == S_OK && vt == VT_BSTR) { BSTR s; memcpy(&s, elem, sizeof(s)); p_SysFreeString(s); }
        if (hg == S_OK && vt == VT_VARIANT) p_VariantClear((VARIANT *)elem);
        snprintf(v, vn, "putget:%u:%ld:%ld:%08lX:%ld:%08lX:%08X:%lu", si, (long)(idx - lb), (long)cnt, H(hp),
                 (long)(gidx - lb), H(hg), eh, H(sa->cLocks));
    } else if (op == 6) {
        if (!sa) { snprintf(v, vn, "access:%u:nosa", si); return; }
        void *p = NULL;
        HRESULT ha = p_SafeArrayAccessData(sa, &p);
        uint32_t h = 2166136261u;
        if (ha == S_OK) {
            S4.locks[si]++;
            ULONG n = sa->rgsabound[0].cElements;
            for (ULONG i = 0; p && i < n && i < 64; i++) {
                uint32_t e = sa_elem_hash(vt, (BYTE *)p + (size_t)i * sa->cbElements);
                h = fnv_acc(h, &e, 4);
            }
        }
        HRESULT hu = S_FALSE;
        if (ha == S_OK && !(c & 1)) { hu = p_SafeArrayUnaccessData(sa); if (hu == S_OK) S4.locks[si]--; }
        else if (c % 5 == 1) { hu = p_SafeArrayUnaccessData(sa); if (hu == S_OK) S4.locks[si]--; }
        snprintf(v, vn, "access:%u:%08lX:%d:%08X:%08lX:%lu:%d", si, H(ha), p == sa->pvData, ha == S_OK ? h : 0u, H(hu),
                 H(sa->cLocks), S4.locks[si]);
    } else if (op == 7) {
        if (!sa) { snprintf(v, vn, "lock:%u:nosa", si); return; }
        uint32_t w = b % 4;
        HRESULT hr;
        if (w <= 1) { hr = p_SafeArrayLock(sa); if (hr == S_OK) S4.locks[si]++; }
        else if (w == 2) { hr = p_SafeArrayUnlock(sa); if (hr == S_OK) S4.locks[si]--; }
        else {
            hr = p_SafeArrayDestroy(sa); /* fails with DISP_E_ARRAYISLOCKED while the pack holds locks */
            if (hr == S_OK) { S4.sa[si] = NULL; S4.locks[si] = 0; }
        }
        snprintf(v, vn, "lock:%u:%u:%08lX:%lu:%d", si, w, H(hr), S4.sa[si] ? H(sa->cLocks) : 0ul, S4.locks[si]);
    } else if (op == 8) {
        if (!sa) { snprintf(v, vn, "redim:%u:nosa", si); return; }
        static const ULONG kN[5] = { 0, 2, 8, 32, 5 };
        SAFEARRAYBOUND nb;
        nb.cElements = kN[b % 5];
        nb.lLbound = c % 4 == 0 ? 3 : sa->rgsabound[0].lLbound;
        HRESULT hr = p_SafeArrayRedim(sa, &nb);
        LONG lb = sa->rgsabound[0].lLbound, cnt = (LONG)sa->rgsabound[0].cElements;
        LONG idx = lb + (LONG)(d % (uint32_t)(cnt + 2)) - 1;
        void *pe = NULL;
        HRESULT hp = p_SafeArrayPtrOfIndex(sa, &idx, &pe);
        long off = hp == S_OK && pe && sa->pvData && sa->cbElements ?
                   (long)(((BYTE *)pe - (BYTE *)sa->pvData) / (ptrdiff_t)sa->cbElements) : -1;
        snprintf(v, vn, "redim:%u:%lu:%ld:%08lX:%ld:%lu:%ld:%08lX:%ld", si, H(nb.cElements), (long)nb.lLbound, H(hr), (long)lb,
                 H(cnt), (long)(idx - lb), H(hp), off);
    } else {
        int had = sa != NULL, held = S4.locks[si];
        sa_drop(si);
        HRESULT hn = p_SafeArrayDestroy(NULL);
        snprintf(v, vn, "destroy:%u:%d:%d:%08lX", si, had, held, H(hn));
    }
}

static void fuzz_oleacc_prop(void)
{
    const uint64_t seed = 0x4F4C454143433737ULL;
    HMODULE ma = LoadLibraryA("oleacc.dll"), mu = LoadLibraryA("user32.dll"), mo = LoadLibraryA("ole32.dll");
    HMODULE mt = LoadLibraryA("oleaut32.dll");
    LOAD(ma, GetRoleTextW); LOAD(ma, GetStateTextW); LOAD(ma, AccessibleObjectFromWindow);
    LOAD(mu, RegisterClassW); LOAD(mu, UnregisterClassW); LOAD(mu, CreateWindowExW); LOAD(mu, DestroyWindow);
    LOAD(mu, SetWindowTextW); LOAD(mo, CoInitializeEx); LOAD(mo, CoUninitialize);
    LOAD(mt, SafeArrayCreateVector); LOAD(mt, SafeArrayAccessData); LOAD(mt, SafeArrayUnaccessData); LOAD(mt, SafeArrayLock);
    LOAD(mt, SafeArrayUnlock); LOAD(mt, SafeArrayGetElement); LOAD(mt, SafeArrayPutElement); LOAD(mt, SafeArrayRedim);
    LOAD(mt, SafeArrayPtrOfIndex); LOAD(mt, SafeArrayDestroy); LOAD(mt, SysAllocString); LOAD(mt, SysFreeString);
    LOAD(mt, VariantClear);
    FARPROC defproc = mu ? GetProcAddress(mu, "DefWindowProcW") : NULL;
    int ok = p_GetRoleTextW && p_GetStateTextW && p_AccessibleObjectFromWindow && p_RegisterClassW && p_UnregisterClassW &&
             p_CreateWindowExW && p_DestroyWindow && p_SetWindowTextW && p_CoInitializeEx && p_CoUninitialize &&
             p_SafeArrayCreateVector && p_SafeArrayAccessData && p_SafeArrayUnaccessData && p_SafeArrayLock &&
             p_SafeArrayUnlock && p_SafeArrayGetElement && p_SafeArrayPutElement && p_SafeArrayRedim &&
             p_SafeArrayPtrOfIndex && p_SafeArrayDestroy && p_SysAllocString && p_SysFreeString && p_VariantClear && defproc;
    memset(&S4, 0, sizeof(S4));
    HRESULT hci = E_FAIL;
    WNDCLASSW wcl;
    memset(&wcl, 0, sizeof(wcl));
    wcl.lpszClassName = L"SW77AccWnd";
    wcl.hInstance = GetModuleHandleW(NULL);
    memcpy(&wcl.lpfnWndProc, &defproc, sizeof(defproc));
    if (ok) {
        hci = p_CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        p_RegisterClassW(&wcl);
        S4.wnd = p_CreateWindowExW(0, wcl.lpszClassName, kAccTxt[0], WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL,
                                   wcl.hInstance, NULL);
        ok = S4.wnd != NULL;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.oleacc_prop.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        acc_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (p_SafeArrayDestroy && p_SafeArrayUnlock) for (int i = 0; i < 4; i++) sa_drop(i);
    if (S4.wnd) p_DestroyWindow(S4.wnd); /* also destroys the children */
    if (p_UnregisterClassW) p_UnregisterClassW(wcl.lpszClassName, wcl.hInstance);
    if (SUCCEEDED(hci)) p_CoUninitialize();
}

/* =========================================================================
 * DOMAIN 5: dnsapi name validation, netapi32 buffers, iphlpapi masks + ParseNetworkString (200 steps)
 * ========================================================================= */
static LONG (WINAPI *p_DnsValidateName_W)(PCWSTR, int);
static BOOL (WINAPI *p_DnsNameCompare_W)(PCWSTR, PCWSTR);
static DWORD (WINAPI *p_NetApiBufferAllocate)(DWORD, LPVOID *);
static DWORD (WINAPI *p_NetApiBufferReallocate)(LPVOID, DWORD, LPVOID *);
static DWORD (WINAPI *p_NetApiBufferSize)(LPVOID, LPDWORD);
static DWORD (WINAPI *p_NetApiBufferFree)(LPVOID);
static DWORD (WINAPI *p_ConvertLengthToIpv4Mask)(ULONG, PULONG);
static DWORD (WINAPI *p_ConvertIpv4MaskToLength)(ULONG, PUINT8);

/* NET_ADDRESS_INFO (iphlpapi.h): the union starts after the 4-byte format; 2 x 262 WCHARs is its largest member. */
typedef struct {
    int Format;
    union { struct { WCHAR Address[256]; WCHAR Port[6]; } named; BYTE ip[28]; } u;
} SW_NET_ADDRESS_INFO;
static DWORD (WINAPI *p_ParseNetworkString)(const WCHAR *, DWORD, SW_NET_ADDRESS_INFO *, USHORT *, BYTE *);

static WCHAR g_lab63[80], g_lab64[80], g_long[300];
static const WCHAR *const kDn[18] = { L"example.com", L"a-b.example.org.", L"-bad.com", L"under_score.com", g_lab63, g_lab64,
                                      g_long, L"*.wild.com", L"_srv._tcp.example.com", L"", L"a..b", L"1234", L"x.123",
                                      L"\x00fc" L"ber.de", L"host", L"a b.com", L"trailing-.com", L"." };
static const WCHAR *const kDnCmp[8] = { L"Example.COM", L"example.com.", L"example.co", L"EXAMPLE.com..", L"", L"host",
                                        L"HOST.", L"\x00dc" L"BER.de" };
static const WCHAR *const kNs[16] = { L"192.168.1.1", L"192.168.1.1:8080", L"10.0.0.0/8", L"[::1]:443", L"fe80::1%3",
                                      L"::1", L"2001:db8::/32", L"host.example.com", L"host.example.com:80", L"256.1.1.1",
                                      L"1.2.3", L"[::1]", L":80", L"", L"a_b.com:99999", L"0x7f.1" };
static const DWORD kNsTypes[10] = { 0x1, 0x2, 0x4, 0x8, 0x20, 0x80, 0x100, 0x200, 0x3FF, 0x2 | 0x20 | 0x200 };
static const ULONG kMasks[8] = { 0x00FFFFFFu, 0xFFFFFFFFu, 0, 0x00FEFFFFu, 0x0000FFFFu, 0xFF00FF00u, 0x80u, 0xF0FFFFFFu };

static struct {
    BYTE *buf;      /* carried NetApi buffer */
    DWORD len;      /* bytes the pack filled */
} S5;

static void dn_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    (void)a;
    if (op <= 1) {
        uint32_t ni = b % 18;
        int fmt = c % 9 == 0 ? 99 : (int)(c % 6);
        LONG st = p_DnsValidateName_W(kDn[ni], fmt);
        snprintf(v, vn, "valid:%u:%d:%ld", ni, fmt, (long)st);
    } else if (op == 2) {
        const WCHAR *x = d & 1 ? kDn[b % 18] : kDnCmp[b % 8], *y = kDnCmp[c % 8];
        BOOL r = p_DnsNameCompare_W(x, y);
        snprintf(v, vn, "cmp:%u:%u:%u:%d", d & 1, d & 1 ? b % 18 : b % 8, c % 8, r);
    } else if (op == 3 || op == 4) {
        static const DWORD kSz[6] = { 0, 1, 16, 100, 4096, 65536 };
        DWORD want = kSz[b % 6], got = 0xA5A5, sz = 0xA5A5;
        DWORD st, ss = 0xFFFF;
        int keep = -1;
        LPVOID np = NULL;
        if (op == 3 || !S5.buf) {
            st = p_NetApiBufferAllocate(want, &np);
            if (st == 0 && np) {
                if (S5.buf) p_NetApiBufferFree(S5.buf);
                S5.buf = (BYTE *)np;
                S5.len = want;
                fill_bytes(S5.buf, want, c);
            }
        } else {
            st = p_NetApiBufferReallocate(S5.buf, want, &np);
            if (st == 0 && np) { S5.buf = (BYTE *)np; S5.len = want; keep = 1; }
            else if (st == 0) { S5.buf = NULL; S5.len = 0; keep = 0; } /* a size-0 reallocation may free */
        }
        if (S5.buf) ss = p_NetApiBufferSize(S5.buf, &sz);
        got = S5.buf ? S5.len : 0;
        snprintf(v, vn, "buf:%u:%lu:%lu:%d:%lu:%lu:%lu:%d", op, H(want), H(st), np != NULL, H(got), H(ss), H(sz), keep);
    } else if (op == 5) {
        /* Content survives a reallocation: refill, grow/shrink, compare the common prefix. */
        DWORD st = 0xFFFF, want = 8 + b % 512;
        int same = -1;
        if (S5.buf && S5.len) {
            DWORD n = S5.len < want ? S5.len : want;
            fill_bytes(S5.buf, S5.len, c);
            LPVOID np = NULL;
            st = p_NetApiBufferReallocate(S5.buf, want, &np);
            if (st == 0 && np) {
                BYTE chk[520];
                fill_bytes(chk, n, c);
                same = !memcmp(np, chk, n);
                S5.buf = (BYTE *)np;
                S5.len = want;
            }
        }
        snprintf(v, vn, "realloc:%lu:%lu:%d", H(want), H(st), same);
    } else if (op == 6) {
        uint32_t w = c % 3;
        DWORD st, sz = 0xA5A5, ss = 0xFFFF;
        if (w == 0) { st = p_NetApiBufferFree(S5.buf); S5.buf = NULL; S5.len = 0; }
        else if (w == 1) st = p_NetApiBufferFree(NULL);
        else { LPVOID np = NULL; st = p_NetApiBufferReallocate(NULL, 32, &np); if (np) ss = p_NetApiBufferSize(np, &sz); if (np) p_NetApiBufferFree(np); }
        snprintf(v, vn, "free:%u:%lu:%lu:%lu", w, H(st), H(ss), H(sz));
    } else if (op == 7) {
        ULONG len = b % 36, mask = 0xA5A5A5A5u;
        UINT8 back = 0xEE;
        DWORD s1 = p_ConvertLengthToIpv4Mask(len, &mask), s2 = 0xFFFF;
        if (s1 == 0) s2 = p_ConvertIpv4MaskToLength(mask, &back);
        snprintf(v, vn, "len2mask:%lu:%lu:%08lX:%lu:%u", H(len), H(s1), H(mask), H(s2), back);
    } else if (op == 8) {
        ULONG mask = kMasks[b % 8];
        UINT8 len = 0xEE;
        DWORD st = p_ConvertIpv4MaskToLength(mask, &len);
        snprintf(v, vn, "mask2len:%08lX:%lu:%u", H(mask), H(st), len);
    } else {
        uint32_t si = b % 16, ti = c % 10;
        SW_NET_ADDRESS_INFO info;
        USHORT port = 0xA5A5;
        BYTE prefix = 0xEE;
        memset(&info, 0, sizeof(info));
        int nul = d % 5 == 0;
        DWORD st = p_ParseNetworkString(kNs[si], kNsTypes[ti], nul ? NULL : &info, nul ? NULL : &port, nul ? NULL : &prefix);
        uint32_t ah = 0;
        USHORT fam = 0;
        if (st == 0 && !nul) {
            if (info.Format == 1) ah = wfnv(info.u.named.Address) ^ wfnv(info.u.named.Port);
            else { memcpy(&fam, info.u.ip, 2); ah = fnv(info.u.ip, sizeof(info.u.ip)); }
        }
        snprintf(v, vn, "parse:%u:%lX:%d:%lu:%d:%u:%08X:%u:%u", si, H(kNsTypes[ti]), nul, H(st), info.Format, fam, ah, port,
                 prefix);
    }
}

static void fuzz_dns_net_off(void)
{
    const uint64_t seed = 0x444E534E45543737ULL;
    HMODULE md = LoadLibraryA("dnsapi.dll"), mn = LoadLibraryA("netapi32.dll"), mi = LoadLibraryA("iphlpapi.dll");
    LOAD(md, DnsValidateName_W); LOAD(md, DnsNameCompare_W);
    LOAD(mn, NetApiBufferAllocate); LOAD(mn, NetApiBufferReallocate); LOAD(mn, NetApiBufferSize); LOAD(mn, NetApiBufferFree);
    LOAD(mi, ConvertLengthToIpv4Mask); LOAD(mi, ConvertIpv4MaskToLength); LOAD(mi, ParseNetworkString);
    int ok = p_DnsValidateName_W && p_DnsNameCompare_W && p_NetApiBufferAllocate && p_NetApiBufferReallocate &&
             p_NetApiBufferSize && p_NetApiBufferFree && p_ConvertLengthToIpv4Mask && p_ConvertIpv4MaskToLength &&
             p_ParseNetworkString;
    memset(&S5, 0, sizeof(S5));
    for (int i = 0; i < 63; i++) g_lab63[i] = g_lab64[i] = (WCHAR)(L'a' + i % 26);
    wcscpy(g_lab63 + 63, L".com");
    g_lab64[63] = L'z';
    wcscpy(g_lab64 + 64, L".com");
    for (int i = 0; i < 260; i++) g_long[i] = i % 10 == 9 ? L'.' : (WCHAR)(L'a' + i % 26);
    g_long[260] = 0;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[200];
        snprintf(k, sizeof(k), "fuzz.dns_net_off.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(11), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        dn_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S5.buf && p_NetApiBufferFree) p_NetApiBufferFree(S5.buf);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep77_oracle: 5 stateful Shell32-PIDL-Path/NCrypt-CNG-Sign/D3DCompiler-HLSL/OleAcc-Variant/"
           "DnsApi-NetApi-Offline fuzzers x 200 steps = 1000 transitions\n");
    fuzz_shell_pidl();
    fuzz_ncrypt_cng();
    fuzz_d3dcomp_hlsl();
    fuzz_oleacc_prop();
    fuzz_dns_net_off();
    fflush(stdout);
    return 0;
}
