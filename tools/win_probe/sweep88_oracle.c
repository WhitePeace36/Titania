/*
 * sweep88_oracle.c - Sweep Pack 88: NT-Registry/Console-ScreenBuffer-Input/User32-Hooks-Messages/OLE-Variant-Conversions/
 *                    Winsock-Extended-IO Fuzzer #54
 *
 * Five stateful domains (200 x 5 = 1,000 steps), headless and loopback only:
 *   1. fuzz.nt_reg_tx     (200 steps): NtCreateKey/NtOpenKeyEx (options, access, nested and odd names, 300-character
 *                                      names), NtSetValueKey/NtQueryValueKey (all types, short data, every information
 *                                      class and short buffers), NtEnumerateKey/NtEnumerateValueKey, NtQueryKey
 *                                      (classes 0-9), NtDeleteValueKey, NtDeleteKey (and writes to a deleted key),
 *                                      NtRenameKey, RegGetValueW RRF_RT_* / RRF_NOEXPAND / RRF_ZEROONFAILURE / subkey
 *                                      WOW64 flags, REG_OPTION_VOLATILE (KeyFlagsInformation, non-volatile children),
 *                                      REG_LINK keys (SymbolicLinkValue, REG_OPTION_OPEN_LINK), KEY_WOW64_32KEY/64KEY and
 *                                      invalid arguments. Everything lives below HKCU\Software\TitaniaProbe\sw88 and is
 *                                      deleted before and after the domain.
 *   2. fuzz.k32_console   (200 steps): private screen buffers (never made active): Get/SetConsoleScreenBufferInfo(Ex),
 *                                      SetConsoleScreenBufferSize, cursor position/info, Write/ReadConsoleOutputW,
 *                                      -OutputCharacterW, -OutputAttribute, FillConsoleOutput*, ScrollConsoleScreenBufferW
 *                                      (clip, fill), Get/SetConsoleMode, and the input queue: Write/Peek/ReadConsoleInputW,
 *                                      GetNumberOfConsoleInputEvents, FlushConsoleInputBuffer (key and mouse records only)
 *   3. fuzz.u32_msg_hook  (200 steps): thread-local WH_CALLWNDPROC/CALLWNDPROCRET/GETMESSAGE/CBT/MSGFILTER hooks with
 *                                      CallNextHookEx traces, UnhookWindowsHookEx, SendMessageTimeoutW, SendNotifyMessageW,
 *                                      PostThreadMessageW, cross-thread sends with InSendMessageEx/ReplyMessage,
 *                                      Set/Get/RemovePropW, EnumPropsExW, RegisterWindowMessageW, IsWindowUnicode,
 *                                      GetWindowThreadProcessId, GWLP_USERDATA and cbWndExtra slots (message-only windows)
 *   4. fuzz.ole_var_conv  (200 steps): VariantChangeTypeEx between numeric/string/date/bool/decimal/currency types,
 *                                      VarAdd/Sub/Mul/Div/Mod/Neg/Abs/Int/Fix/Round, VarCmp, VarDecFromStr/VarBstrFromDec/
 *                                      VarR8FromStr, VarDateFromUdate/VarUdateFromDate, VarFormat/VarFormatNumber, and
 *                                      SafeArrayCreate/Redim/PutElement/GetElement/AccessData/Lock/Copy/GetLBound/GetUBound
 *                                      misuse, all under LCIDs 0x0409 and 0x0407 with LOCALE_NOUSEROVERRIDE
 *   5. fuzz.ws2_ext_io    (200 steps): 127.0.0.1/::1 only, port 0: WSASendMsg/WSARecvMsg with IP_PKTINFO/IP_TOS/
 *                                      IPV6_PKTINFO control data, ConnectEx/AcceptEx/GetAcceptExSockaddrs,
 *                                      SO_UPDATE_ACCEPT/CONNECT_CONTEXT, DisconnectEx + TF_REUSE_SOCKET, WSAPoll edge cases,
 *                                      WSAEventSelect/WSAEnumNetworkEvents, SIO_UDP_CONNRESET and TransmitFile from a
 *                                      temporary file. Every wait is bounded and every socket is closed with an RST.
 *
 * Static imports: ONLY kernel32.dll + CRT (everything else via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "no*" rows so the pack always emits exactly 1,000 rows. Only deterministic fields are
 * logged: never pointers, handles, port numbers, user SIDs, times or ticks.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357383853574545ULL;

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
#define LOADORD(mod, var, ord) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), (LPCSTR)(ULONG_PTR)(ord)) : NULL; \
                                    memcpy(&(var), &fp_, sizeof(fp_)); } while (0)


static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }


/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for tag names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F) ? (char)s[i] : '?';
    o[i] = 0;
}


typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

/* The pack's only setjmp/__try loop. Step functions are reached through a pointer, so no domain setup is inlined
 * into the frame longjmp returns to. */
static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        /* volatile: live across setjmp */
        volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        fn(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 1: native NT and Win32 registry semantics under HKCU\Software\TitaniaProbe\sw88 (200 steps)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } SW_USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; SW_USTR *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQoS; } SW_OA;

static SW_NTSTATUS (WINAPI *p_NtCreateKey)(HANDLE *, ACCESS_MASK, SW_OA *, ULONG, SW_USTR *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_NtOpenKeyEx)(HANDLE *, ACCESS_MASK, SW_OA *, ULONG);
static SW_NTSTATUS (WINAPI *p_NtSetValueKey)(HANDLE, SW_USTR *, ULONG, ULONG, const void *, ULONG);
static SW_NTSTATUS (WINAPI *p_NtQueryValueKey)(HANDLE, SW_USTR *, int, void *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_NtEnumerateKey)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_NtEnumerateValueKey)(HANDLE, ULONG, int, void *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_NtQueryKey)(HANDLE, int, void *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_NtDeleteValueKey)(HANDLE, SW_USTR *);
static SW_NTSTATUS (WINAPI *p_NtDeleteKey)(HANDLE);
static SW_NTSTATUS (WINAPI *p_NtRenameKey)(HANDLE, SW_USTR *);
static SW_NTSTATUS (WINAPI *p_NtClose)(HANDLE);
static LONG (WINAPI *p_RegCreateKeyExW)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, void *, HKEY *, DWORD *);
static LONG (WINAPI *p_RegOpenKeyExW)(HKEY, LPCWSTR, DWORD, REGSAM, HKEY *);
static LONG (WINAPI *p_RegCloseKey)(HKEY);
static LONG (WINAPI *p_RegSetValueExW)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
static LONG (WINAPI *p_RegGetValueW)(HKEY, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
static LONG (WINAPI *p_RegDeleteKeyW)(HKEY, LPCWSTR);
static LONG (WINAPI *p_RegDeleteTreeW)(HKEY, LPCWSTR);

#define SW_KEY_ALL 0xF003F
#define SW_KEY_READ 0x20019
#define SW_KEY_CREATE_LINK 0x0020

static WCHAR g_long_name[301];

static struct {
    HKEY base;
    HANDLE k[3];
    WCHAR base_nt[400];
    BYTE buf[1024];
} R1;

static void us_init(SW_USTR *u, const WCHAR *s)
{
    size_t n = s ? wcslen(s) * 2 : 0;
    u->Length = (USHORT)(n > 0xFFFC ? 0xFFFC : n);
    u->MaximumLength = (USHORT)(u->Length + (s ? 2 : 0));
    u->Buffer = (PWSTR)s;
}

static void oa_init(SW_OA *oa, SW_USTR *u, HANDLE root, const WCHAR *name)
{
    us_init(u, name);
    memset(oa, 0, sizeof(*oa));
    oa->Length = sizeof(*oa);
    oa->RootDirectory = root;
    oa->ObjectName = u;
    oa->Attributes = 0x40; /* OBJ_CASE_INSENSITIVE */
}

static const WCHAR *rk_name(uint32_t k)
{
    static const WCHAR *const kN[10] = { L"a", L"b", L"Vol", L"a\\x", L"", L"b\\", NULL, L"Vol\\x", L"Ren", L"r\\y" };
    return k % 10 == 6 ? g_long_name : kN[k % 10];
}

static void rk_close(int i)
{
    if (R1.k[i]) p_NtClose(R1.k[i]);
    R1.k[i] = NULL;
}

/* Name of a key relative to the base: the part after "\TitaniaProbe\sw88" (never the user SID). */
static void rk_rel(HANDLE h, char *o, size_t on)
{
    ULONG rl = 0;
    SW_NTSTATUS st = p_NtQueryKey(h, 3 /* KeyNameInformation */, R1.buf, sizeof(R1.buf) - 2, &rl);
    if (st < 0) { snprintf(o, on, "n%08lX", H(st)); return; }
    ULONG n;
    memcpy(&n, R1.buf, 4);
    if (n > sizeof(R1.buf) - 6) n = sizeof(R1.buf) - 6;
    WCHAR *w = (WCHAR *)(R1.buf + 4);
    w[n / 2] = 0;
    const WCHAR *p = NULL;
    for (WCHAR *q = w; *q; q++) if (!_wcsnicmp(q, L"\\TitaniaProbe\\sw88", 18)) p = q + 18;
    w2a(p ? p : L"?", 64, o, on);
    if (!o[0]) snprintf(o, on, "<base>");
}

/* Everything lives below the base key: the link goes first (opened as itself, so the tree walk never follows it),
 * then the base's subtree and values. */
static void rk_cleanup(void)
{
    HANDLE h = NULL;
    SW_USTR u;
    SW_OA oa;
    for (int i = 0; i < 3; i++) rk_close(i);
    oa_init(&oa, &u, R1.base, L"Lnk");
    if (p_NtOpenKeyEx(&h, 0x10000 /* DELETE */, &oa, 0x8 /* REG_OPTION_OPEN_LINK */) >= 0) { p_NtDeleteKey(h); p_NtClose(h); }
    p_RegDeleteTreeW(R1.base, NULL);
}

static void rk_value_data(int type, uint32_t sel, const void **data, ULONG *size)
{
    static const WCHAR sz[] = L"hello sw88";
    static const WCHAR ex[] = L"%NOVAR_SW88%\\sub";
    static const WCHAR multi[] = L"a\0bb\0\0";
    static BYTE bin[16];
    static DWORD dw;
    static ULONGLONG qw;
    for (int i = 0; i < 16; i++) bin[i] = (BYTE)(i * 17 + sel);
    dw = 0x87000000u | (sel & 0xFFFF);
    qw = ((ULONGLONG)dw << 32) | 0x88;
    int trim = (sel >> 8) & 1; /* string without its terminator / short integer */
    switch (type) {
    case REG_SZ: *data = sz; *size = sizeof(sz) - (trim ? 2 : 0); break;
    case REG_EXPAND_SZ: *data = ex; *size = sizeof(ex); break;
    case REG_MULTI_SZ: *data = multi; *size = sizeof(multi) - (trim ? 2 : 0); break;
    case REG_DWORD: case REG_DWORD_BIG_ENDIAN: *data = &dw; *size = trim ? 3 : 4; break;
    case REG_QWORD: *data = &qw; *size = trim ? 4 : 8; break;
    case REG_BINARY: *data = bin; *size = sel % 17; break;
    default: *data = NULL; *size = 0; break;
    }
}

static const WCHAR *const kVal[5] = { L"", L"v1", L"V1", L"dw", L"sw88 value with spaces" };
static const int kRegType[8] = { REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_DWORD, REG_QWORD, REG_BINARY, REG_NONE,
                                 REG_DWORD_BIG_ENDIAN };

static HANDLE rk_slot(uint32_t s) { return (s % 4) == 3 ? (HANDLE)R1.base : R1.k[s % 3]; }

static void rk_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    SW_USTR u;
    SW_OA oa;
    char nm[80];
    ULONG rl = 0xDEAD;
    if (op == 0) {
        static const WCHAR cls[] = L"cls88";
        SW_USTR cu;
        HANDLE h = NULL;
        ULONG disp = 0xDEAD, opts = (a % 10 == 2 || (c & 4)) ? 1 /* VOLATILE */ : 0;
        oa_init(&oa, &u, R1.base, rk_name(a));
        us_init(&cu, cls);
        SW_NTSTATUS st = p_NtCreateKey(&h, (c & 8) ? SW_KEY_READ : SW_KEY_ALL, &oa, 0, (b & 1) ? &cu : NULL, opts, &disp);
        int slot = (int)(d % 3);
        if (st >= 0) { rk_close(slot); R1.k[slot] = h; rk_rel(h, nm, sizeof(nm)); }
        else snprintf(nm, sizeof(nm), "-");
        snprintf(v, vn, "create:%lu,cls%lu,vol%lu,ro%lu,s%d:%08lX:disp%lu:%s", H(a % 10), H(b & 1), H(opts), H((c >> 3) & 1), slot, H(st),
                 st >= 0 ? H(disp) : 0UL, nm);
    } else if (op == 1) {
        static const ACCESS_MASK kAcc[4] = { SW_KEY_READ, SW_KEY_ALL, 0x1 /* QUERY_VALUE */, 0 };
        static const ULONG kOpt[3] = { 0, 0x8 /* OPEN_LINK */, 0x4 /* BACKUP_RESTORE */ };
        HANDLE h = NULL;
        oa_init(&oa, &u, (c & 7) == 0 ? NULL : (HANDLE)R1.base, rk_name(a));
        SW_NTSTATUS st = p_NtOpenKeyEx(&h, kAcc[b % 4], &oa, kOpt[(b >> 2) % 3]);
        if (st >= 0) { rk_rel(h, nm, sizeof(nm)); p_NtClose(h); }
        else snprintf(nm, sizeof(nm), "-");
        snprintf(v, vn, "open:%lu,acc%lX,opt%lX,root%d:%08lX:%s", H(a % 10), H(kAcc[b % 4]), H(kOpt[(b >> 2) % 3]), (c & 7) != 0, H(st), nm);
    } else if (op == 2) {
        HANDLE h = rk_slot(d);
        int type = kRegType[b % 8];
        const void *data;
        ULONG size;
        rk_value_data(type, c, &data, &size);
        us_init(&u, kVal[a % 5]);
        SW_NTSTATUS st = h ? p_NtSetValueKey(h, &u, 0, (ULONG)type, data, size) : (SW_NTSTATUS)0xC0000008;
        snprintf(v, vn, "setval:%lu,s%lu,t%d,n%lu:%08lX", H(a % 5), H(d % 4), type, H(size), H(st));
    } else if (op == 3) {
        static const ULONG kCap[4] = { 0, 8, 12, 512 };
        HANDLE h = rk_slot(d);
        int cls = (int)(b % 5); /* Basic, Full, Partial, Partial_Align64, invalid 4 */
        ULONG cap = kCap[c % 4];
        us_init(&u, kVal[a % 5]);
        memset(R1.buf, 0xCC, 512);
        SW_NTSTATUS st = h ? p_NtQueryValueKey(h, &u, cls == 4 ? 9 : cls, cap ? R1.buf : NULL, cap, &rl) : (SW_NTSTATUS)0xC0000008;
        ULONG f[4] = { 0, 0, 0, 0 };
        uint32_t dh = 0;
        if (st >= 0) {
            memcpy(f, R1.buf, cls == 0 ? 12 : 16);
            /* Full: TitleIndex, Type, DataOffset, DataLength; Partial: TitleIndex, Type, DataLength; Basic: TitleIndex, Type, NameLength */
            if (cls == 2 && f[2] <= cap - 12) dh = afnv(R1.buf + 12, f[2]);
            if (cls == 3 && f[1] <= cap - 8) dh = afnv(R1.buf + 8, f[1]); /* ALIGN64: Type, DataLength, Data */
            if (cls == 1 && f[2] < cap && f[3] <= cap - f[2]) dh = afnv(R1.buf + f[2], f[3]);
        }
        snprintf(v, vn, "queryval:%lu,s%lu,c%d,cap%lu:%08lX:rl%lu:t%lu,%lu,%lu:%08lX", H(a % 5), H(d % 4), cls, H(cap), H(st), H(rl), H(f[1]),
                 H(f[2]), H(f[3]), H(dh));
    } else if (op == 4 || op == 5) {
        static const ULONG kCap[3] = { 0, 20, 512 };
        HANDLE h = (d & 3) ? (HANDLE)R1.base : rk_slot(d >> 2);
        ULONG idx = a % 6, cap = kCap[c % 3];
        int cls = (int)(b % 5);
        if (op == 4 && cls > 2) cls = 10; /* Basic/Node/Full, else invalid (Name would carry the user SID) */
        memset(R1.buf, 0, 512);
        SW_NTSTATUS st = !h ? (SW_NTSTATUS)0xC0000008 : op == 4 ? p_NtEnumerateKey(h, idx, cls, cap ? R1.buf : NULL, cap, &rl)
                                                               : p_NtEnumerateValueKey(h, idx, cls > 3 ? 9 : cls, cap ? R1.buf : NULL, cap, &rl);
        nm[0] = 0;
        ULONG f[6] = { 0, 0, 0, 0, 0, 0 };
        if (st >= 0) {
            if (op == 4 && (cls == 0 || cls == 1)) {
                /* Basic: LastWriteTime, TitleIndex, NameLength, Name / Node: ..., ClassOffset, ClassLength, NameLength, Name */
                ULONG off = cls == 0 ? 12 : 20, nl;
                memcpy(&nl, R1.buf + off, 4);
                if (nl <= cap - off - 4) { WCHAR w[64]; memset(w, 0, sizeof(w)); memcpy(w, R1.buf + off + 4, nl < 126 ? nl : 126); w2a(w, 64, nm, sizeof(nm)); }
                f[0] = nl;
            } else if (op == 4) {
                memcpy(f, R1.buf + 8, cap - 8 < 24 ? cap - 8 : 24); /* counts after LastWriteTime */
            } else if (cls == 0 || cls == 1) {
                /* Basic: TitleIndex, Type, NameLength, Name / Full: TitleIndex, Type, DataOffset, DataLength, NameLength, Name */
                ULONG off = cls == 0 ? 8 : 16, nl;
                memcpy(f, R1.buf, 16);
                memcpy(&nl, R1.buf + off, 4);
                if (nl <= cap - off - 4) { WCHAR w[64]; memset(w, 0, sizeof(w)); memcpy(w, R1.buf + off + 4, nl < 126 ? nl : 126); w2a(w, 64, nm, sizeof(nm)); }
            } else {
                memcpy(f, R1.buf, 12);
            }
        }
        snprintf(v, vn, "%s:i%lu,c%d,cap%lu,s%lu:%08lX:rl%lu:%lu,%lu,%lu,%lu,%lu:%s", op == 4 ? "enumkey" : "enumval", H(idx), cls, H(cap),
                 H((d & 3) ? 9 : (d >> 2) % 4), H(st), st >= 0 || st == (SW_NTSTATUS)0x80000005 || st == (SW_NTSTATUS)0xC0000023 ? H(rl) : 0UL,
                 H(f[0]), H(f[1]), H(f[2]), H(f[3]), H(f[4]), nm);
    } else if (op == 6) {
        static const ULONG kCap[3] = { 0, 16, 512 };
        HANDLE h = rk_slot(d);
        int cls = (int)(a % 10);
        ULONG cap = kCap[b % 3];
        memset(R1.buf, 0, 512);
        SW_NTSTATUS st = h ? p_NtQueryKey(h, cls, cap ? R1.buf : NULL, cap, &rl) : (SW_NTSTATUS)0xC0000008;
        ULONG f[10];
        memset(f, 0, sizeof(f));
        nm[0] = 0;
        if (st >= 0 && cls == 3) rk_rel(h, nm, sizeof(nm));
        else if (st >= 0 && (cls == 2 || cls == 4)) memcpy(f, R1.buf + 8, 32); /* skip LastWriteTime */
        else if (st >= 0) memcpy(f, R1.buf, cap < 16 ? cap : 16);
        if (cls == 0 || cls == 1) f[0] = f[1] = 0; /* LastWriteTime */
        snprintf(v, vn, "querykey:%d,cap%lu,s%lu:%08lX:rl%lu:%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu:%s", cls, H(cap), H(d % 4), H(st),
                 cls == 3 || cls == 7 ? 0UL : H(rl), H(f[0]), H(f[1]), H(f[2]), H(f[3]), H(f[4]), H(f[5]), H(f[6]), H(f[7]), nm);
    } else if (op == 7) {
        HANDLE h = rk_slot(d);
        SW_NTSTATUS st, s2 = 0;
        int del = (a & 3) == 0 && (d % 4) != 3;
        if (del && h) rk_rel(h, nm, sizeof(nm));
        if (del && h && !strcmp(nm, "<base>")) {
            snprintf(v, vn, "delkey:s%lu:base", H(d % 4)); /* a slot opened with an empty name is the base itself */
            return;
        }
        if (del) {
            st = h ? p_NtDeleteKey(h) : (SW_NTSTATUS)0xC0000008;
            us_init(&u, L"v1");
            s2 = h ? p_NtSetValueKey(h, &u, 0, REG_DWORD, &a, 4) : 0; /* on a deleted key */
        } else {
            us_init(&u, kVal[b % 5]);
            st = h ? p_NtDeleteValueKey(h, &u) : (SW_NTSTATUS)0xC0000008;
        }
        snprintf(v, vn, "%s:%lu,s%lu:%08lX,%08lX", del ? "delkey" : "delval", H(b % 5), H(d % 4), H(st), H(s2));
    } else if (op == 8) {
        /* renames only a direct child ("r" or "Ren", created on demand), so every outcome stays below the base */
        static const WCHAR *const kRen[6] = { L"Ren", L"r", L"a", L"", L"x\\y", L"REN" };
        HANDLE h = NULL;
        ULONG disp = 0;
        oa_init(&oa, &u, R1.base, (b & 1) ? L"Ren" : L"r");
        SW_NTSTATUS s0 = p_NtCreateKey(&h, SW_KEY_ALL, &oa, 0, NULL, 0, &disp);
        SW_NTSTATUS st = 0;
        snprintf(nm, sizeof(nm), "-");
        if (s0 >= 0) {
            us_init(&u, kRen[a % 6]);
            st = p_NtRenameKey(h, &u);
            rk_rel(h, nm, sizeof(nm));
            p_NtClose(h);
        }
        snprintf(v, vn, "rename:%lu,%lu:%08lX,d%lu:%08lX:%s", H(b & 1), H(a % 6), H(s0), s0 >= 0 ? H(disp) : 0UL, H(st), nm);
    } else if (op == 9) {
        static const DWORD kRrf[9] = { 0x2, 0x4, 0x10000004, 0x18, 0x48, 0xFFFF, 0x8, 0x20, 0x20000018 };
        static const WCHAR *const kSub[4] = { NULL, L"a", L"b", L"nosuch" };
        static const DWORD kCb[4] = { 0, 4, 22, 512 };
        DWORD type = 0xDEAD, cb = kCb[c % 4], fl = kRrf[b % 9];
        memset(R1.buf, 0xCC, 512);
        LONG e = p_RegGetValueW(R1.base, kSub[d % 4], kVal[a % 5], fl, &type, (c % 4) ? R1.buf : NULL, &cb);
        char val[40] = "-";
        if (e == 0 && (c % 4)) {
            if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) w2a((const WCHAR *)R1.buf, cb / 2, val, sizeof(val));
            else snprintf(val, sizeof(val), "%08lX", H(afnv(R1.buf, cb < 512 ? cb : 512)));
        } else if (e != 0 && (fl & 0x20000000) && (c % 4)) {
            snprintf(val, sizeof(val), "z%02X", R1.buf[0]); /* RRF_ZEROONFAILURE */
        }
        snprintf(v, vn, "regget:%lu,%lu,%lX,cb%lu:%ld:t%lu,cb%lu:%s", H(a % 5), H(d % 4), H(fl), H(kCb[c % 4]), (long)e, H(type), H(cb), val);
    } else if (op == 10) {
        HKEY h = NULL, h2 = NULL;
        DWORD disp = 0xDEAD, disp2 = 0xDEAD;
        LONG e1 = p_RegCreateKeyExW(R1.base, L"Vol", 0, NULL, (a & 1) ? 1 /* VOLATILE */ : 0, KEY_ALL_ACCESS, NULL, &h, &disp);
        LONG e2 = h ? p_RegCreateKeyExW(h, (b & 1) ? L"x" : L"y", 0, NULL, (c & 1) ? 1 : 0, KEY_ALL_ACCESS, NULL, &h2, &disp2) : -1;
        ULONG fl[3] = { 0xDEAD, 0xDEAD, 0xDEAD };
        SW_NTSTATUS st = h ? p_NtQueryKey(h, 5 /* KeyFlagsInformation */, fl, sizeof(fl), &rl) : 0;
        if (h2) p_RegCloseKey(h2);
        if (h) p_RegCloseKey(h);
        snprintf(v, vn, "volatile:%lu,%lu,%lu:%ld,d%lu:%ld,d%lu:fl%08lX,%lX,%lX", H(a & 1), H(b & 1), H(c & 1), (long)e1, H(disp), (long)e2,
                 e2 == 0 ? H(disp2) : 0UL, H(st), st >= 0 ? H(fl[0]) : 0UL, st >= 0 ? H(fl[1]) : 0UL);
    } else if (op == 11) {
        int k = (int)(c % 4);
        SW_NTSTATUS st = 0, s2 = 0;
        HANDLE h = NULL;
        char n2[80] = "-";
        if (k == 0) {
            ULONG disp = 0xDEAD;
            WCHAR target[460];
            _snwprintf(target, 459, L"%s\\%s", R1.base_nt, (a & 1) ? L"a" : L"b");
            target[459] = 0;
            oa_init(&oa, &u, R1.base, L"Lnk");
            st = p_NtCreateKey(&h, SW_KEY_ALL | SW_KEY_CREATE_LINK, &oa, 0, NULL, 0x2 /* CREATE_LINK */ | ((b & 1) ? 1 : 0), &disp);
            if (st >= 0) {
                us_init(&u, L"SymbolicLinkValue");
                s2 = p_NtSetValueKey(h, &u, 0, REG_LINK, target, (ULONG)(wcslen(target) * 2));
                p_NtClose(h);
            }
            snprintf(nm, sizeof(nm), "to%c,d%lu", (a & 1) ? 'a' : 'b', st >= 0 ? H(disp) : 0UL);
        } else if (k == 1 || k == 2) {
            oa_init(&oa, &u, R1.base, L"Lnk");
            st = p_NtOpenKeyEx(&h, SW_KEY_READ, &oa, k == 2 ? 0x8 /* OPEN_LINK */ : 0);
            if (st >= 0) {
                rk_rel(h, nm, sizeof(nm));
                us_init(&u, L"SymbolicLinkValue");
                ULONG f[3] = { 0, 0, 0 };
                s2 = p_NtQueryValueKey(h, &u, 2, R1.buf, 512, &rl);
                if (s2 >= 0) memcpy(f, R1.buf, 12);
                snprintf(n2, sizeof(n2), "t%lu,n%lu", H(f[1]), s2 >= 0 && f[2] > 4 ? 1UL : 0UL);
                p_NtClose(h);
            } else {
                snprintf(nm, sizeof(nm), "-");
            }
        } else {
            HKEY hk = NULL;
            DWORD type = 0xDEAD, cb = 64;
            LONG e = p_RegOpenKeyExW(R1.base, L"Lnk", 0, KEY_READ, &hk);
            st = e;
            if (!e) { s2 = p_RegGetValueW(hk, NULL, kVal[a % 5], RRF_RT_ANY, &type, R1.buf, &cb); p_RegCloseKey(hk); }
            snprintf(nm, sizeof(nm), "t%lu", H(type));
        }
        snprintf(v, vn, "link:%d:%08lX,%08lX:%s:%s", k, H(st), H(s2), nm, n2);
    } else if (op == 12) {
        static const REGSAM kW[4] = { 0, 0x200 /* WOW64_32KEY */, 0x100 /* WOW64_64KEY */, 0x300 };
        HKEY h = NULL;
        REGSAM w = kW[a % 4];
        LONG e = p_RegOpenKeyExW(R1.base, (b & 1) ? L"a" : L"b", 0, KEY_READ | KEY_SET_VALUE | w, &h);
        LONG e2 = -1, e3 = -1;
        DWORD got = 0xDEAD, cb = 4;
        if (!e) {
            DWORD val = c;
            e2 = p_RegSetValueExW(h, L"w64", 0, REG_DWORD, (const BYTE *)&val, 4);
            e3 = p_RegGetValueW(R1.base, (b & 1) ? L"a" : L"b", L"w64", RRF_RT_DWORD | ((d & 1) ? 0x20000 : 0x10000), NULL, &got, &cb);
            p_RegCloseKey(h);
        }
        HKEY hc = NULL;
        DWORD disp = 0xDEAD;
        LONG e4 = p_RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaProbe\\sw88\\b", 0, NULL, 0, KEY_READ | w, NULL, &hc, &disp);
        if (hc) p_RegCloseKey(hc);
        snprintf(v, vn, "wow64:%lX,%lu:%ld:%ld,%ld,%d:%ld,d%lu", H(w), H(b & 1), (long)e, (long)e2, (long)e3, e3 == 0 && got == c, (long)e4,
                 e4 == 0 ? H(disp) : 0UL);
    } else {
        int k = (int)(a % 8);
        SW_NTSTATUS st = 0;
        HANDLE h = NULL;
        if (k == 0) {
            us_init(&u, L"v1");
            st = p_NtSetValueKey(R1.base, &u, 0, REG_BINARY, NULL, 4); /* NULL data, non-zero size */
        } else if (k == 1) {
            static WCHAR big[16400];
            for (int i = 0; i < 16399; i++) big[i] = L'n';
            big[16399] = 0;
            us_init(&u, big); /* value name longer than 16383 characters */
            st = p_NtSetValueKey(R1.base, &u, 0, REG_DWORD, &a, 4);
        } else if (k == 2) {
            us_init(&u, L"v1");
            u.Length = 3; /* odd byte length */
            st = p_NtQueryValueKey(R1.base, &u, 2, R1.buf, 64, &rl);
        } else if (k == 3) {
            st = p_NtQueryKey(NULL, 0, R1.buf, 64, &rl);
        } else if (k == 4) {
            st = p_NtEnumerateKey(R1.base, 0x7FFFFFFF, 0, R1.buf, 64, &rl);
        } else if (k == 5) {
            st = p_NtCreateKey(&h, SW_KEY_ALL, NULL, 0, NULL, 0, NULL);
            if (st >= 0) p_NtClose(h);
        } else if (k == 6) {
            oa_init(&oa, &u, R1.base, L"a");
            oa.Length = 12; /* invalid OBJECT_ATTRIBUTES size */
            st = p_NtOpenKeyEx(&h, SW_KEY_READ, &oa, 0);
            if (st >= 0) p_NtClose(h);
        } else {
            us_init(&u, L"dw");
            st = p_NtQueryValueKey(R1.base, &u, 2, R1.buf, 64, NULL); /* no result length */
        }
        snprintf(v, vn, "args:%d:%08lX", k, H(st));
    }
}

static void fuzz_nt_reg_tx(void)
{
    const uint64_t seed = 0x8801BE60A0000001ULL;
    HMODULE mn = GetModuleHandleW(L"ntdll.dll"), ma = LoadLibraryA("advapi32.dll");
    char stage[48] = "noapi";
    int ok = 0;
    LOAD(mn, NtCreateKey); LOAD(mn, NtOpenKeyEx); LOAD(mn, NtSetValueKey); LOAD(mn, NtQueryValueKey); LOAD(mn, NtEnumerateKey);
    LOAD(mn, NtEnumerateValueKey); LOAD(mn, NtQueryKey); LOAD(mn, NtDeleteValueKey); LOAD(mn, NtDeleteKey); LOAD(mn, NtRenameKey);
    LOAD(mn, NtClose);
    LOAD(ma, RegCreateKeyExW); LOAD(ma, RegOpenKeyExW); LOAD(ma, RegCloseKey); LOAD(ma, RegSetValueExW); LOAD(ma, RegGetValueW);
    LOAD(ma, RegDeleteKeyW); LOAD(ma, RegDeleteTreeW);
    memset(&R1, 0, sizeof(R1));
    for (int i = 0; i < 300; i++) g_long_name[i] = (WCHAR)('A' + i % 26);
    g_long_name[300] = 0;
    if (p_NtCreateKey && p_NtOpenKeyEx && p_NtSetValueKey && p_NtQueryValueKey && p_NtEnumerateKey && p_NtEnumerateValueKey &&
        p_NtQueryKey && p_NtDeleteValueKey && p_NtDeleteKey && p_NtRenameKey && p_NtClose && p_RegCreateKeyExW && p_RegOpenKeyExW &&
        p_RegCloseKey && p_RegSetValueExW && p_RegGetValueW && p_RegDeleteKeyW && p_RegDeleteTreeW) {
        DWORD disp = 0;
        LONG e = p_RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaProbe\\sw88", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &R1.base, &disp);
        if (!e) {
            ULONG rl = 0, n = 0;
            rk_cleanup(); /* leftovers of an aborted run */
            if (p_NtQueryKey(R1.base, 3, R1.buf, sizeof(R1.buf) - 2, &rl) >= 0) {
                memcpy(&n, R1.buf, 4);
                if (n < sizeof(R1.base_nt) - 2) memcpy(R1.base_nt, R1.buf + 4, n);
            }
        }
        ok = !e && R1.base_nt[0];
        snprintf(stage, sizeof(stage), "noreg:%ld", (long)e);
    }
    run_domain("nt_reg_tx", seed, 14, ok, stage, rk_step);
    if (R1.base) {
        rk_cleanup();
        p_RegCloseKey(R1.base);
        p_RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaProbe\\sw88");
        p_RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaProbe"); /* only if empty */
    }
}

/* =========================================================================
 * DOMAIN 2: console screen buffers and the input queue (200 steps)
 * ========================================================================= */
/* Private screen buffers are never made active, so nothing is shown and the window/font of the host console only
 * matter through the initial copy, which setup normalizes (window 20x10, buffer 40x20, cursor 25%, attribute 7,
 * blank). Input records written by the domain are key and mouse events; everything else in the queue (focus, menu,
 * buffer-size events from a real console window) is filtered out before logging. Ctrl+C is never written. */
static struct {
    HANDLE out[2], in;
    DWORD in_mode0;
    int have_in_mode;
    CHAR_INFO ci[80 * 40];
    WCHAR wb[512];
    WORD ab[512];
    INPUT_RECORD ir[64];
} C2;

static int con_norm(HANDLE h)
{
    SMALL_RECT w = { 0, 0, 19, 9 };
    COORD sz = { 40, 20 }, org = { 0, 0 };
    CONSOLE_CURSOR_INFO cci = { 25, TRUE };
    DWORD n = 0;
    if (!SetConsoleWindowInfo(h, TRUE, &w)) return 1;
    if (!SetConsoleScreenBufferSize(h, sz)) return 2;
    if (!SetConsoleWindowInfo(h, TRUE, &w)) return 3;
    if (!SetConsoleCursorPosition(h, org) || !SetConsoleCursorInfo(h, &cci) || !SetConsoleTextAttribute(h, 7)) return 4;
    if (!FillConsoleOutputCharacterW(h, L' ', 800, org, &n) || !FillConsoleOutputAttribute(h, 7, 800, org, &n)) return 5;
    if (!SetConsoleMode(h, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT)) return 6;
    return 0;
}

/* size, cursor, attribute and window of a buffer (never dwMaximumWindowSize: it depends on the font and display) */
static void con_info(HANDLE h, char *o, size_t on)
{
    CONSOLE_SCREEN_BUFFER_INFO i;
    memset(&i, 0, sizeof(i));
    if (!GetConsoleScreenBufferInfo(h, &i)) { snprintf(o, on, "gi%lu", H(GetLastError())); return; }
    snprintf(o, on, "%dx%d,c%d.%d,a%X,w%d.%d.%d.%d", i.dwSize.X, i.dwSize.Y, i.dwCursorPosition.X, i.dwCursorPosition.Y, i.wAttributes,
             i.srWindow.Left, i.srWindow.Top, i.srWindow.Right, i.srWindow.Bottom);
}

/* FNV of the top-left (at most 80x40) cells: characters and attributes */
static uint32_t con_hash(HANDLE h)
{
    CONSOLE_SCREEN_BUFFER_INFO i;
    if (!GetConsoleScreenBufferInfo(h, &i)) return 0;
    COORD sz = { (SHORT)(i.dwSize.X < 80 ? i.dwSize.X : 80), (SHORT)(i.dwSize.Y < 40 ? i.dwSize.Y : 40) }, org = { 0, 0 };
    SMALL_RECT r = { 0, 0, (SHORT)(sz.X - 1), (SHORT)(sz.Y - 1) };
    if (!ReadConsoleOutputW(h, C2.ci, sz, org, &r)) return 1;
    uint32_t f = 2166136261u;
    for (int k = 0; k < sz.X * sz.Y; k++) {
        f = fnv_acc(f, &C2.ci[k].Char.UnicodeChar, 2);
        f = fnv_acc(f, &C2.ci[k].Attributes, 2);
    }
    return f;
}

static void con_rec(INPUT_RECORD *r, uint32_t sel, int i)
{
    memset(r, 0, sizeof(*r));
    if ((sel >> i) & 1) {
        r->EventType = MOUSE_EVENT;
        r->Event.MouseEvent.dwMousePosition.X = (SHORT)(i * 3 + (sel & 7));
        r->Event.MouseEvent.dwMousePosition.Y = (SHORT)(i + 1);
        r->Event.MouseEvent.dwButtonState = (sel >> 4) & 3;
        r->Event.MouseEvent.dwEventFlags = (sel >> 6) & 3;
    } else {
        r->EventType = KEY_EVENT;
        r->Event.KeyEvent.bKeyDown = (BOOL)((sel >> (i + 8)) & 1);
        r->Event.KeyEvent.wRepeatCount = (WORD)(1 + ((sel >> 3) & 1));
        r->Event.KeyEvent.wVirtualKeyCode = (WORD)(0x41 + (sel + (uint32_t)i) % 26);
        r->Event.KeyEvent.uChar.UnicodeChar = (WCHAR)(L'a' + (sel + (uint32_t)i) % 26);
        r->Event.KeyEvent.dwControlKeyState = (sel >> 12) & 0x10; /* SHIFT_PRESSED or nothing */
    }
}

/* key/mouse records of a peek/read result: count and hash */
static uint32_t con_rec_hash(const INPUT_RECORD *r, DWORD n, DWORD *kept)
{
    uint32_t f = 2166136261u;
    *kept = 0;
    for (DWORD i = 0; i < n; i++) {
        if (r[i].EventType == KEY_EVENT) {
            const KEY_EVENT_RECORD *k = &r[i].Event.KeyEvent;
            DWORD t[6] = { 1, (DWORD)k->bKeyDown, k->wRepeatCount, k->wVirtualKeyCode, k->uChar.UnicodeChar, k->dwControlKeyState };
            f = fnv_acc(f, t, sizeof(t));
        } else if (r[i].EventType == MOUSE_EVENT) {
            const MOUSE_EVENT_RECORD *m = &r[i].Event.MouseEvent;
            DWORD t[5] = { 2, (DWORD)m->dwMousePosition.X, (DWORD)m->dwMousePosition.Y, m->dwButtonState, m->dwEventFlags };
            f = fnv_acc(f, t, sizeof(t));
        } else {
            continue;
        }
        (*kept)++;
    }
    return f;
}

static const SHORT kConDim[8] = { 10, 20, 40, 80, 1, 0, 32767, 200 };
static const SHORT kConCo[8] = { 0, 1, 5, 19, 39, -1, 40, 100 };

static void con_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    HANDLE h = C2.out[d & 1];
    char inf[64];
    BOOL r;
    DWORD e, n = 0xDEAD;
    if (op == 0) {
        CONSOLE_SCREEN_BUFFER_INFO i;
        int k = (int)(a % 4); /* buffer, the input handle (wrong type), NULL info, invalid handle */
        SetLastError(0xDEAD);
        r = GetConsoleScreenBufferInfo(k == 1 ? C2.in : k == 3 ? INVALID_HANDLE_VALUE : h, k == 2 ? NULL : &i);
        e = GetLastError();
        con_info(h, inf, sizeof(inf));
        snprintf(v, vn, "info:%d,s%lu:%d,%lu:%s", k, H(d & 1), r, r ? 0UL : H(e), inf);
    } else if (op == 1) {
        if (a % 8 == 7) {
            int z = con_norm(h);
            con_info(h, inf, sizeof(inf));
            snprintf(v, vn, "norm:s%lu:%d:%s:%08lX", H(d & 1), z, inf, H(con_hash(h)));
            return;
        }
        COORD sz = { kConDim[a % 8], kConDim[b % 8] };
        SetLastError(0xDEAD);
        r = SetConsoleScreenBufferSize(h, sz);
        e = GetLastError();
        con_info(h, inf, sizeof(inf));
        snprintf(v, vn, "size:%d.%d,s%lu:%d,%lu:%s:%08lX", sz.X, sz.Y, H(d & 1), r, r ? 0UL : H(e), inf, H(con_hash(h)));
    } else if (op == 2) {
        static const DWORD kSz[6] = { 0, 1, 25, 100, 101, 50 };
        COORD p = { kConCo[a % 8], kConCo[b % 8] };
        CONSOLE_CURSOR_INFO ci = { kSz[c % 6], (BOOL)((c >> 3) & 1) }, g = { 0xDEAD, 7 };
        SetLastError(0xDEAD);
        BOOL r1 = SetConsoleCursorPosition(h, p);
        DWORD e1 = GetLastError();
        SetLastError(0xDEAD);
        BOOL r2 = SetConsoleCursorInfo(h, &ci);
        DWORD e2 = GetLastError();
        BOOL r3 = GetConsoleCursorInfo(h, &g);
        con_info(h, inf, sizeof(inf));
        snprintf(v, vn, "cursor:%d.%d,%lu.%d:%d,%lu:%d,%lu:%d,%lu,%d:%s", p.X, p.Y, H(ci.dwSize), ci.bVisible, r1, r1 ? 0UL : H(e1), r2,
                 r2 ? 0UL : H(e2), r3, H(g.dwSize), g.bVisible, inf);
    } else if (op == 3 || op == 4) {
        static const SHORT kBs[5] = { 4, 8, 1, 0, 30 };
        COORD bs = { kBs[a % 5], kBs[(a >> 3) % 5] }, bc = { (SHORT)((b & 3) == 3 ? 5 : b & 1), (SHORT)((b >> 2) & 1) };
        SMALL_RECT rg = { kConCo[c % 8], kConCo[(c >> 3) % 8], 0, 0 };
        rg.Right = (SHORT)(rg.Left + kBs[(c >> 6) % 5]);
        rg.Bottom = (SHORT)(rg.Top + kBs[(c >> 9) % 5]);
        if ((c >> 12) & 1) { SHORT t = rg.Left; rg.Left = rg.Right; rg.Right = t; } /* inverted rectangle */
        SMALL_RECT in = rg;
        for (int k = 0; k < 30 * 30; k++) {
            C2.ci[k].Char.UnicodeChar = (WCHAR)(L'A' + (k + (int)d) % 26);
            C2.ci[k].Attributes = (WORD)((k + (int)(d >> 4)) & 0xFF);
        }
        SetLastError(0xDEAD);
        r = op == 3 ? WriteConsoleOutputW(h, C2.ci, bs, bc, &rg) : ReadConsoleOutputW(h, C2.ci, bs, bc, &rg);
        e = GetLastError();
        uint32_t f = op == 4 ? afnv(C2.ci, sizeof(CHAR_INFO) * 30 * 30) : con_hash(h);
        snprintf(v, vn, "%s:b%d.%d,%d.%d,r%d.%d.%d.%d,s%lu:%d,%lu:r%d.%d.%d.%d:%08lX", op == 3 ? "wout" : "rout", bs.X, bs.Y, bc.X, bc.Y,
                 in.Left, in.Top, in.Right, in.Bottom, H(d & 1), r, r ? 0UL : H(e), rg.Left, rg.Top, rg.Right, rg.Bottom, H(f));
    } else if (op == 5 || op == 6) {
        static const DWORD kLen[6] = { 0, 1, 7, 40, 100, 900 };
        COORD p = { kConCo[a % 8], kConCo[(a >> 3) % 8] };
        DWORD len = kLen[b % 6];
        int attr = (int)((b >> 3) & 1);
        for (int k = 0; k < 512; k++) { C2.wb[k] = (WCHAR)(L'a' + (k + (int)c) % 26); C2.ab[k] = (WORD)((k * 3 + (int)c) & 0xFF); }
        if (len > 512) len = 512; /* our buffers; the console clips at the end of its own */
        SetLastError(0xDEAD);
        if (op == 5) r = attr ? WriteConsoleOutputAttribute(h, C2.ab, len, p, &n) : WriteConsoleOutputCharacterW(h, C2.wb, len, p, &n);
        else r = attr ? ReadConsoleOutputAttribute(h, C2.ab, len, p, &n) : ReadConsoleOutputCharacterW(h, C2.wb, len, p, &n);
        e = GetLastError();
        uint32_t f = op == 5 ? con_hash(h) : attr ? afnv(C2.ab, (n < 512 ? n : 512) * 2) : afnv(C2.wb, (n < 512 ? n : 512) * 2);
        snprintf(v, vn, "%s%s:%d.%d,n%lu,s%lu:%d,%lu:n%lu:%08lX", op == 5 ? "wr" : "rd", attr ? "attr" : "char", p.X, p.Y, H(len), H(d & 1), r,
                 r ? 0UL : H(e), H(n), H(f));
    } else if (op == 7) {
        static const DWORD kLen[5] = { 0, 1, 39, 41, 100000 };
        COORD p = { kConCo[a % 8], kConCo[(a >> 3) % 8] };
        DWORD len = kLen[b % 5];
        int attr = (int)((b >> 3) & 1);
        SetLastError(0xDEAD);
        r = attr ? FillConsoleOutputAttribute(h, (WORD)(c & 0xFFFF), len, p, &n)
                 : FillConsoleOutputCharacterW(h, (WCHAR)(L'0' + c % 10), len, p, &n);
        e = GetLastError();
        snprintf(v, vn, "fill%s:%d.%d,n%lu,s%lu:%d,%lu:n%lu:%08lX", attr ? "attr" : "char", p.X, p.Y, H(len), H(d & 1), r, r ? 0UL : H(e),
                 H(n), H(con_hash(h)));
    } else if (op == 8) {
        SMALL_RECT sc = { kConCo[a % 8], kConCo[(a >> 3) % 8], 0, 0 }, cl = { 2, 1, 30, 12 };
        sc.Right = (SHORT)(sc.Left + (b % 12));
        sc.Bottom = (SHORT)(sc.Top + ((b >> 4) % 8));
        COORD dst = { kConCo[c % 8], kConCo[(c >> 3) % 8] };
        CHAR_INFO fl;
        fl.Char.UnicodeChar = L'#';
        fl.Attributes = (WORD)(0x10 + (c >> 6) % 8);
        SetLastError(0xDEAD);
        r = ScrollConsoleScreenBufferW(h, &sc, ((b >> 8) & 1) ? &cl : NULL, dst, &fl);
        e = GetLastError();
        snprintf(v, vn, "scroll:%d.%d.%d.%d,%d.%d,cl%lu,s%lu:%d,%lu:%08lX", sc.Left, sc.Top, sc.Right, sc.Bottom, dst.X, dst.Y, H((b >> 8) & 1),
                 H(d & 1), r, r ? 0UL : H(e), H(con_hash(h)));
    } else if (op == 9) {
        static const DWORD kOut[6] = { 0, 1, 3, 7, 0xF, 0x1F };
        static const DWORD kIn[6] = { 0, 0x7, 0x87, 0x1F7, 0x200, 0x10000 };
        int inp = (int)(a & 1);
        DWORD m = inp ? kIn[b % 6] : kOut[b % 6], g = 0xDEAD;
        HANDLE t = inp ? C2.in : h;
        SetLastError(0xDEAD);
        r = SetConsoleMode(t, m);
        e = GetLastError();
        BOOL r2 = GetConsoleMode(t, &g);
        snprintf(v, vn, "mode:%s,%lX,s%lu:%d,%lu:%d,%lX", inp ? "in" : "out", H(m), H(d & 1), r, r ? 0UL : H(e), r2, r2 ? H(g) : 0UL);
        if (inp && C2.have_in_mode) SetConsoleMode(C2.in, C2.in_mode0); /* the input mode belongs to the whole console */
    } else if (op == 10) {
        DWORD cnt = (DWORD)(a % 9), kept = 0;
        INPUT_RECORD w[8];
        for (DWORD i = 0; i < 8; i++) con_rec(&w[i], b, (int)i);
        SetLastError(0xDEAD);
        r = WriteConsoleInputW((c & 7) == 7 ? h : C2.in, w, cnt, &n);
        e = GetLastError();
        DWORD pn = 0;
        PeekConsoleInputW(C2.in, C2.ir, 64, &pn);
        uint32_t f = con_rec_hash(C2.ir, pn, &kept);
        snprintf(v, vn, "wrin:%lu,%s:%d,%lu:n%lu:q%lu:%08lX", H(cnt), (c & 7) == 7 ? "out" : "in", r, r ? 0UL : H(e), r ? H(n) : 0UL, H(kept), H(f));
    } else if (op == 11) {
        DWORD want = a % 6, pn = 0, kept = 0, kept2 = 0;
        int rd = (int)(b & 1);
        PeekConsoleInputW(C2.in, C2.ir, 64, &pn);
        SetLastError(0xDEAD);
        if (rd && pn == 0) {
            r = -1; /* ReadConsoleInputW would block on an empty queue */
            n = 0;
        } else if (rd) {
            r = ReadConsoleInputW(C2.in, C2.ir, want ? want : 1, &n);
        } else {
            r = PeekConsoleInputW(C2.in, C2.ir, want, &n);
        }
        e = GetLastError();
        uint32_t f = con_rec_hash(C2.ir, r == TRUE && n <= 64 ? n : 0, &kept);
        PeekConsoleInputW(C2.in, C2.ir, 64, &pn);
        uint32_t f2 = con_rec_hash(C2.ir, pn, &kept2);
        snprintf(v, vn, "%s:%lu:%d,%lu:k%lu,%08lX:q%lu,%08lX", rd ? "rdin" : "peek", H(want), r, r == TRUE ? 0UL : H(e), H(kept), H(f), H(kept2), H(f2));
    } else if (op == 12) {
        int k = (int)(a % 6);
        DWORD pn = 0, kept = 0;
        SetLastError(0xDEAD);
        if (k == 0) r = FlushConsoleInputBuffer(C2.in);
        else if (k == 1) r = FlushConsoleInputBuffer(h);
        else if (k == 2) r = GetNumberOfConsoleInputEvents(h, &n);
        else if (k == 3) r = WriteConsoleInputW(C2.in, NULL, 0, &n);
        else if (k == 4) r = PeekConsoleInputW(INVALID_HANDLE_VALUE, C2.ir, 4, &n);
        else r = GetNumberOfConsoleInputEvents(NULL, &n);
        e = GetLastError();
        PeekConsoleInputW(C2.in, C2.ir, 64, &pn);
        con_rec_hash(C2.ir, pn, &kept);
        snprintf(v, vn, "inq:%d:%d,%lu:q%lu", k, r, r ? 0UL : H(e), H(kept));
    } else {
        static const char *const kTxt[6] = { "hello", "a\tb\r\nc", "\x1b[2;3Hxy", "\x1b[31mred\x1b[0m", "\x1b[5S", "0123456789012345678901234567890123456789012" };
        static const DWORD kMode[3] = { 3, 7, 1 };
        WCHAR w[64];
        const char *s = kTxt[a % 6];
        int len = 0;
        for (; s[len] && len < 63; len++) w[len] = (WCHAR)(unsigned char)s[len];
        DWORD m = kMode[b % 3];
        SetConsoleMode(h, m);
        SetLastError(0xDEAD);
        r = WriteConsoleW((c & 7) == 7 ? C2.in : h, w, (DWORD)len, &n, NULL);
        e = GetLastError();
        SetConsoleMode(h, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT);
        con_info(h, inf, sizeof(inf));
        snprintf(v, vn, "wcon:%lu,m%lX,%s,s%lu:%d,%lu:n%lu:%s:%08lX", H(a % 6), H(m), (c & 7) == 7 ? "in" : "out", H(d & 1), r, r ? 0UL : H(e),
                 r ? H(n) : 0UL, inf, H(con_hash(h)));
    }
}

static void fuzz_k32_console(void)
{
    const uint64_t seed = 0x8802C0750E000002ULL;
    char stage[48] = "nocon";
    int ok = 0, alloc = 0;
    HANDLE s_in = GetStdHandle(STD_INPUT_HANDLE), s_out = GetStdHandle(STD_OUTPUT_HANDLE), s_err = GetStdHandle(STD_ERROR_HANDLE);
    memset(&C2, 0, sizeof(C2));
    C2.in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (C2.in == INVALID_HANDLE_VALUE && AllocConsole()) {
        alloc = 1;
        /* AllocConsole repoints the std handles; the CRT keeps writing to the original stdout, restore the rest too */
        SetStdHandle(STD_INPUT_HANDLE, s_in);
        SetStdHandle(STD_OUTPUT_HANDLE, s_out);
        SetStdHandle(STD_ERROR_HANDLE, s_err);
        C2.in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    }
    if (C2.in != INVALID_HANDLE_VALUE) {
        C2.have_in_mode = GetConsoleMode(C2.in, &C2.in_mode0);
        FlushConsoleInputBuffer(C2.in);
        int z = 0;
        for (int i = 0; i < 2 && !z; i++) {
            C2.out[i] = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                                  CONSOLE_TEXTMODE_BUFFER, NULL);
            z = C2.out[i] == INVALID_HANDLE_VALUE ? 9 : con_norm(C2.out[i]);
        }
        ok = !z;
        snprintf(stage, sizeof(stage), "nobuf:%d:%lu", z, H(GetLastError()));
    } else {
        C2.in = NULL;
    }
    run_domain("k32_console", seed, 14, ok, stage, con_step);
    for (int i = 0; i < 2; i++)
        if (C2.out[i] && C2.out[i] != INVALID_HANDLE_VALUE) CloseHandle(C2.out[i]);
    if (C2.in) {
        FlushConsoleInputBuffer(C2.in);
        if (C2.have_in_mode) SetConsoleMode(C2.in, C2.in_mode0);
        CloseHandle(C2.in);
    }
    if (alloc) FreeConsole();
}

/* =========================================================================
 * DOMAIN 3: thread-local hooks, sent/posted/notify messages, props and window data (200 steps)
 * ========================================================================= */
/* Only message-only windows of the classes SW88Main/SW88Ansi, only thread-local hooks of this thread, never a
 * broadcast. Hooks log a trace (hook, code, message, wParam, result, window) of the messages they see, filtered to
 * the domain's own windows and messages, as a count and an FNV hash. A helper thread owns one more window for the
 * cross-thread sends; every wait for it is bounded (2 s). */
static ATOM (WINAPI *p_RegisterClassExW)(const WNDCLASSEXW *);
static ATOM (WINAPI *p_RegisterClassExA)(const WNDCLASSEXA *);
static BOOL (WINAPI *p_UnregisterClassW)(LPCWSTR, HINSTANCE);
static BOOL (WINAPI *p_UnregisterClassA)(LPCSTR, HINSTANCE);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static HWND (WINAPI *p_CreateWindowExA)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
static HHOOK (WINAPI *p_SetWindowsHookExW)(int, HOOKPROC, HINSTANCE, DWORD);
static BOOL (WINAPI *p_UnhookWindowsHookEx)(HHOOK);
static LRESULT (WINAPI *p_CallNextHookEx)(HHOOK, int, WPARAM, LPARAM);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static LRESULT (WINAPI *p_SendMessageTimeoutW)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR);
static BOOL (WINAPI *p_SendNotifyMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_PostMessageW)(HWND, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_PostThreadMessageW)(DWORD, UINT, WPARAM, LPARAM);
static BOOL (WINAPI *p_PeekMessageW)(MSG *, HWND, UINT, UINT, UINT);
static BOOL (WINAPI *p_GetMessageW)(MSG *, HWND, UINT, UINT);
static LRESULT (WINAPI *p_DispatchMessageW)(const MSG *);
static DWORD (WINAPI *p_MsgWaitForMultipleObjects)(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
static DWORD (WINAPI *p_InSendMessageEx)(LPVOID);
static BOOL (WINAPI *p_ReplyMessage)(LRESULT);
static BOOL (WINAPI *p_CallMsgFilterW)(MSG *, int);
static BOOL (WINAPI *p_SetPropW)(HWND, LPCWSTR, HANDLE);
static HANDLE (WINAPI *p_GetPropW)(HWND, LPCWSTR);
static HANDLE (WINAPI *p_RemovePropW)(HWND, LPCWSTR);
static int (WINAPI *p_EnumPropsExW)(HWND, PROPENUMPROCEXW, LPARAM);
static UINT (WINAPI *p_RegisterWindowMessageW)(LPCWSTR);
static BOOL (WINAPI *p_IsWindowUnicode)(HWND);
static DWORD (WINAPI *p_GetWindowThreadProcessId)(HWND, LPDWORD);
static int (WINAPI *p_GetClassNameW)(HWND, LPWSTR, int);
static int (WINAPI *p_GetWindowTextW)(HWND, LPWSTR, int);
/* SetWindowLongPtrW/GetWindowLongPtrW are macros for the LONG versions on x86 (user32 has no such exports there) */
static LONG_PTR (WINAPI *p_SetWLP)(HWND, int, LONG_PTR);
static LONG_PTR (WINAPI *p_GetWLP)(HWND, int);

#define HK_REQ (WM_APP + 0x30) /* thread message to the helper: send to the main window */
#define HK_SYNC (WM_APP + 0x0F)

static const int kHkType[5] = { WH_CALLWNDPROC, WH_CALLWNDPROCRET, WH_GETMESSAGE, WH_CBT, WH_MSGFILTER };

static struct {
    HWND main, child, ansi, w2;
    HHOOK hk[6];
    int hk_type[6];
    UINT reg;
    DWORD main_tid;
    volatile DWORD helper_tid;
    HANDLE helper, ready, done;
    /* trace */
    int armed, skip_next, rewrite;
    uint32_t nt, th;
    /* what the window procedure saw, [0] this thread, [1] the helper */
    volatile DWORD ism[2], ism2[2], rep[2], hits[2];
    /* helper's send to the main window */
    volatile LRESULT xr;
    volatile DWORD_PTR xres;
    volatile DWORD xerr;
    /* EnumPropsExW */
    uint32_t pn, ph, pstop;
} U3;

static int hk_idx(HWND h)
{
    WCHAR cls[16];
    if (!h) return 4;
    if (h == U3.main) return 0;
    if (h == U3.child) return 1;
    if (h == U3.ansi) return 2;
    if (h == U3.w2) return 3;
    if (p_GetClassNameW(h, cls, 16) >= 4 && !_wcsnicmp(cls, L"SW88", 4)) return 5;
    return -1;
}

static uint32_t hk_canon(UINT m)
{
    if (m >= WM_APP && m < WM_APP + 0x40) return m;
    if (U3.reg && m == U3.reg) return 0x1FFFF;
    if (m == WM_NCCREATE || m == WM_CREATE || m == WM_DESTROY || m == WM_NCDESTROY || m == WM_SETTEXT || m == WM_GETTEXT ||
        m == WM_GETTEXTLENGTH)
        return m;
    return 0;
}

static void hk_rec(int type, int code, HWND hw, UINT msg, WPARAM wp, LRESULT lr)
{
    if (!U3.armed || GetCurrentThreadId() != U3.main_tid) return;
    int ix = hk_idx(hw);
    uint32_t m = hk_canon(msg);
    if (ix < 0 || (!m && type != WH_CBT)) return;
    uint32_t e[6] = { (uint32_t)type, (uint32_t)code, m, (uint32_t)(wp & 0xFFFF), (uint32_t)(lr & 0xFFFF), (uint32_t)ix };
    if (U3.nt < 64) U3.th = fnv_acc(U3.th, e, sizeof(e));
    U3.nt++;
}

static LRESULT hk_next(int code, WPARAM w, LPARAM l, LRESULT skipped)
{
    return U3.skip_next ? skipped : p_CallNextHookEx(NULL, code, w, l);
}

static LRESULT CALLBACK hk_cwp(int code, WPARAM w, LPARAM l)
{
    const CWPSTRUCT *s = (const CWPSTRUCT *)l;
    if (code >= 0 && s) hk_rec(WH_CALLWNDPROC, code, s->hwnd, s->message, s->wParam, (LRESULT)w);
    return hk_next(code, w, l, 0);
}

static LRESULT CALLBACK hk_cwpr(int code, WPARAM w, LPARAM l)
{
    const CWPRETSTRUCT *s = (const CWPRETSTRUCT *)l;
    if (code >= 0 && s) hk_rec(WH_CALLWNDPROCRET, code, s->hwnd, s->message, s->wParam, s->lResult);
    return hk_next(code, w, l, 0);
}

static LRESULT CALLBACK hk_gm(int code, WPARAM w, LPARAM l)
{
    MSG *s = (MSG *)l;
    if (code >= 0 && s) {
        hk_rec(WH_GETMESSAGE, code, s->hwnd, s->message, s->wParam, (LRESULT)w);
        if (U3.rewrite && s->message == WM_APP + 5) s->message = WM_APP + 0x3D; /* hooks may change the message */
    }
    return hk_next(code, w, l, 0);
}

static LRESULT CALLBACK hk_cbt(int code, WPARAM w, LPARAM l)
{
    if (code == HCBT_CREATEWND || code == HCBT_DESTROYWND) hk_rec(WH_CBT, code, (HWND)w, 0, 0, 0);
    return hk_next(code, w, l, 0);
}

static LRESULT CALLBACK hk_mf(int code, WPARAM w, LPARAM l)
{
    const MSG *s = (const MSG *)l;
    if (s) hk_rec(WH_MSGFILTER, code, s->hwnd, s->message, s->wParam, 0);
    return hk_next(code, w, l, 1); /* non-zero: the hook processed the message */
}

static HOOKPROC hk_proc(int type)
{
    return type == WH_CALLWNDPROC ? hk_cwp : type == WH_CALLWNDPROCRET ? hk_cwpr : type == WH_GETMESSAGE ? hk_gm : type == WH_CBT ? hk_cbt : hk_mf;
}

static LRESULT CALLBACK hk_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == HK_SYNC) return 0; /* only orders the helper's queue; keeps what the notify before it recorded */
    if ((m >= WM_APP && m < WM_APP + 0x40) || (U3.reg && m == U3.reg)) {
        int t = GetCurrentThreadId() != U3.main_tid;
        U3.ism[t] = p_InSendMessageEx(NULL);
        U3.hits[t]++;
        if (w & 0x100) {
            U3.rep[t] = (DWORD)p_ReplyMessage(0x77);
            U3.ism2[t] = p_InSendMessageEx(NULL);
        }
        return (LRESULT)((l ^ 0x5500) + (LPARAM)(m - WM_APP));
    }
    return p_DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI hk_helper(LPVOID unused)
{
    MSG m;
    (void)unused;
    U3.helper_tid = GetCurrentThreadId();
    U3.w2 = p_CreateWindowExW(0, L"SW88Main", L"w2", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    p_PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); /* the thread has a queue before "ready" */
    SetEvent(U3.ready);
    while (p_GetMessageW(&m, NULL, 0, 0) > 0) {
        if (!m.hwnd && m.message == HK_REQ) {
            DWORD_PTR res = 0xDEAD;
            SetLastError(0xDEAD);
            U3.xr = p_SendMessageTimeoutW(U3.main, (UINT)(WM_APP + 0x20 + (m.lParam & 3)), m.wParam, 0x1234, SMTO_NORMAL, 2000, &res);
            U3.xerr = GetLastError();
            U3.xres = res;
            SetEvent(U3.done);
        } else {
            p_DispatchMessageW(&m);
        }
    }
    if (U3.w2) p_DestroyWindow(U3.w2);
    return 0;
}

/* removes every posted message of the domain's range from this thread's queue (not traced) */
static void hk_drain(void)
{
    MSG m;
    int armed = U3.armed;
    U3.armed = 0;
    for (int i = 0; i < 256 && p_PeekMessageW(&m, NULL, WM_APP, WM_APP + 0x3F, PM_REMOVE); i++) {}
    U3.armed = armed;
}

static BOOL CALLBACK hk_enum_props(HWND h, LPWSTR name, HANDLE data, ULONG_PTR lp)
{
    char a[40];
    (void)h;
    (void)lp;
    if (IS_INTRESOURCE(name)) {
        if ((ULONG_PTR)name != 0x1234) return TRUE; /* integer atoms other than ours */
        snprintf(a, sizeof(a), "#1234");
    } else {
        w2a(name, 32, a, sizeof(a));
        if (_strnicmp(a, "sw88", 4)) return TRUE; /* properties the system set */
        for (char *p = a; *p; p++) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32); /* case of the first atom registration */
    }
    ULONG_PTR dv = (ULONG_PTR)data;
    U3.ph = fnv_acc(U3.ph, a, strlen(a));
    U3.ph = fnv_acc(U3.ph, &dv, sizeof(dv));
    U3.pn++;
    return U3.pstop && U3.pn >= U3.pstop ? FALSE : TRUE;
}

static const WCHAR *const kPropName[6] = { L"sw88a", L"SW88A", L"sw88b", L"sw88 c", L"", (const WCHAR *)(ULONG_PTR)0x1234 };

static HWND hk_target(uint32_t s)
{
    s %= 5;
    return s == 0 ? U3.main : s == 1 ? U3.child : s == 2 ? U3.ansi : s == 3 ? U3.main : NULL;
}

static void hk_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    DWORD e;
    U3.nt = 0;
    U3.th = 2166136261u;
    U3.skip_next = (int)((c >> 4) & 1);
    U3.rewrite = (int)((c >> 5) & 1);
    for (int t = 0; t < 2; t++) U3.ism[t] = U3.ism2[t] = U3.rep[t] = U3.hits[t] = 0xDEAD;
    U3.hits[0] = U3.hits[1] = 0;
    if (op == 0) {
        int slot = (int)(d % 6), k = (int)(a % 8), type = k < 5 ? kHkType[k] : k == 5 ? 99 : kHkType[b % 5];
        DWORD tid = k == 6 ? 0 : k == 7 ? U3.helper_tid : U3.main_tid; /* global without module / another thread */
        int had = U3.hk[slot] != NULL;
        if (had) p_UnhookWindowsHookEx(U3.hk[slot]);
        U3.hk[slot] = NULL;
        SetLastError(0xDEAD);
        HHOOK h = p_SetWindowsHookExW(type, hk_proc(type), NULL, tid);
        e = GetLastError();
        if (h && tid != U3.main_tid) { p_UnhookWindowsHookEx(h); h = (HHOOK)1; } /* never leave a hook outside this thread */
        else if (h) { U3.hk[slot] = h; U3.hk_type[slot] = type; }
        snprintf(v, vn, "sethook:%d,%d,slot%d,had%d:%d,%lu", type, k, slot, had, h != NULL, h ? 0UL : H(e));
        if (h == (HHOOK)1) snprintf(v + strlen(v), vn - strlen(v), ":outside");
    } else if (op == 1) {
        int slot = (int)(d % 6);
        HHOOK h = U3.hk[slot];
        SetLastError(0xDEAD);
        BOOL r = p_UnhookWindowsHookEx((a & 3) == 3 ? NULL : h);
        e = GetLastError();
        if (h && (a & 3) != 3) {
            U3.hk[slot] = NULL;
            SetLastError(0xDEAD);
            BOOL r2 = (a & 4) ? p_UnhookWindowsHookEx(h) : -1; /* the same handle again, right away */
            snprintf(v, vn, "unhook:slot%d,t%d:%d,%lu:%d,%lu", slot, U3.hk_type[slot], r, r ? 0UL : H(e), r2, r2 == FALSE ? H(GetLastError()) : 0UL);
        } else {
            snprintf(v, vn, "unhook:slot%d,%s:%d,%lu", slot, h ? "null" : "empty", r, r ? 0UL : H(e));
        }
    } else if (op == 2 || op == 3) {
        static const UINT kFl[5] = { SMTO_NORMAL, SMTO_BLOCK, SMTO_ABORTIFHUNG, SMTO_NOTIMEOUTIFNOTHUNG | SMTO_ERRORONEXIT, 0x100 };
        HWND h = hk_target(a);
        UINT m = (b & 7) == 7 ? U3.reg : (UINT)(WM_APP + (b & 3));
        WPARAM wp = (WPARAM)((c & 0x1FF) | 0x100 * ((c >> 6) & 1));
        LPARAM lp = (LPARAM)(d & 0xFFF);
        int mode = op == 3 ? 3 : (int)((b >> 3) % 3);
        DWORD_PTR res = 0xDEAD;
        LRESULT r;
        U3.armed = 1;
        SetLastError(0xDEAD);
        if (mode == 0) r = p_SendMessageW(h, m, wp, lp);
        else if (mode == 1) r = p_SendMessageTimeoutW(h, m, wp, lp, kFl[(b >> 5) % 5], 0, &res);
        else if (mode == 2) r = p_SendMessageTimeoutW(h, m, wp, lp, kFl[(b >> 5) % 5], 100, NULL);
        else r = p_SendNotifyMessageW(h, m, wp, lp);
        e = GetLastError();
        U3.armed = 0;
        snprintf(v, vn, "%s:%lu,%s,m%d,%lu:%lX,%lu:res%lX:w%lu,ism%lX,rep%lX,%lX:t%lu,%08lX", op == 3 ? "notify" : "send", H(a % 5),
                 m == U3.reg ? "reg" : "app", mode, H(mode == 1 || mode == 2 ? kFl[(b >> 5) % 5] : 0), H(r), H(e == 0xDEAD ? 0 : e), H(res),
                 H(U3.hits[0]), H(U3.ism[0]), H(U3.rep[0]), H(U3.ism2[0]), H(U3.nt), H(U3.th));
    } else if (op == 4) {
        static const UINT kRm[3] = { PM_NOREMOVE, PM_REMOVE, PM_REMOVE | PM_NOYIELD };
        int k = (int)(a % 5);
        UINT m = (UINT)(WM_APP + 5 + (b % 3));
        BOOL r;
        U3.armed = 1;
        SetLastError(0xDEAD);
        if (k == 0) r = p_PostMessageW(U3.main, m, b & 0xFF, 0);
        else if (k == 1) r = p_PostMessageW(NULL, m, b & 0xFF, 0); /* a thread message */
        else if (k == 2) r = p_PostThreadMessageW(U3.main_tid, m, b & 0xFF, 0);
        else if (k == 3) r = p_PostThreadMessageW(0, m, b & 0xFF, 0);
        else r = p_PostMessageW(U3.child, m, b & 0xFF, 0);
        e = GetLastError();
        MSG msg;
        memset(&msg, 0, sizeof(msg));
        HWND fw = (c & 3) == 0 ? NULL : (c & 3) == 1 ? U3.main : (c & 3) == 2 ? (HWND)-1 : U3.child;
        UINT lo = (c & 4) ? WM_APP + 6 : WM_APP, hi = (c & 8) ? WM_APP + 6 : WM_APP + 0x3F;
        BOOL pr = p_PeekMessageW(&msg, fw, lo, hi, kRm[(c >> 6) % 3]);
        U3.armed = 0;
        int ix = pr ? hk_idx(msg.hwnd) : -2;
        snprintf(v, vn, "post:%d,%lX,f%lu,%lX-%lX,rm%lu:%d,%lu:%d,%lX,%lu,w%d:t%lu,%08lX", k, H(m - WM_APP), H(c & 3), H(lo - WM_APP), H(hi - WM_APP),
                 H((c >> 6) % 3), r, r ? 0UL : H(e), pr, pr ? H(msg.message - WM_APP) : 0UL, pr ? H(msg.wParam) : 0UL, ix, H(U3.nt), H(U3.th));
        hk_drain();
    } else if (op == 5) {
        static const int kCode[5] = { MSGF_DIALOGBOX, MSGF_MENU, MSGF_SCROLLBAR, 0x1000, -1 };
        MSG msg;
        memset(&msg, 0, sizeof(msg));
        msg.hwnd = hk_target(a);
        msg.message = (UINT)(WM_APP + (b & 7));
        msg.wParam = c & 0xFF;
        U3.armed = 1;
        BOOL r = p_CallMsgFilterW(&msg, kCode[d % 5]);
        U3.armed = 0;
        snprintf(v, vn, "msgfilter:%lu,%d:%d:t%lu,%08lX", H(a % 5), kCode[d % 5], r, H(U3.nt), H(U3.th));
    } else if (op == 6 || op == 7) {
        static const UINT kFl[4] = { SMTO_NORMAL, SMTO_BLOCK, SMTO_ABORTIFHUNG | SMTO_NOTIMEOUTIFNOTHUNG, SMTO_ERRORONEXIT };
        WPARAM wp = (WPARAM)((a & 0xFF) | ((b & 1) ? 0x100 : 0));
        DWORD_PTR res = 0xDEAD, res2 = 0xDEAD;
        LRESULT r;
        SetLastError(0xDEAD);
        if (op == 6) {
            r = p_SendMessageTimeoutW(U3.w2, (UINT)(WM_APP + (c & 3)), wp, (LPARAM)(d & 0xFFF), kFl[(c >> 2) % 4], 2000, &res);
            e = GetLastError();
            /* ReplyMessage releases this thread before the helper records what it saw: wait for its handler to end */
            p_SendMessageTimeoutW(U3.w2, HK_SYNC, 0, 0, SMTO_NORMAL, 2000, &res2);
            SetLastError(e);
        } else {
            r = p_SendNotifyMessageW(U3.w2, (UINT)(WM_APP + (c & 3)), wp, (LPARAM)(d & 0xFFF));
            p_SendMessageTimeoutW(U3.w2, HK_SYNC, 0, 0, SMTO_NORMAL, 2000, &res2); /* sent messages are handled in order */
        }
        e = GetLastError();
        snprintf(v, vn, "%s:%lX,%lu:%lX,%lu:res%lX:w%lu,ism%lX,rep%lX,%lX", op == 6 ? "xsend" : "xnotify", H(wp), H((c >> 2) % 4), H(r),
                 op == 6 && !r ? H(e) : 0UL, op == 6 ? H(res) : H(res2), H(U3.hits[1]), H(U3.ism[1]), H(U3.rep[1]), H(U3.ism2[1]));
    } else if (op == 8) {
        WPARAM wp = (WPARAM)((a & 0xFF) | ((b & 1) ? 0x100 : 0));
        ResetEvent(U3.done);
        U3.xr = 0xDEAD;
        U3.armed = 1;
        BOOL pr = p_PostThreadMessageW(U3.helper_tid, HK_REQ, wp, (LPARAM)(c & 3));
        int got = 0;
        DWORD t0 = GetTickCount();
        while (pr && GetTickCount() - t0 < 4000) {
            DWORD w = p_MsgWaitForMultipleObjects(1, &U3.done, FALSE, 500, QS_SENDMESSAGE);
            if (w == WAIT_OBJECT_0) { got = 1; break; }
            MSG m;
            p_PeekMessageW(&m, NULL, WM_APP + 0x3E, WM_APP + 0x3E, PM_NOREMOVE); /* handles the incoming send */
        }
        U3.armed = 0;
        snprintf(v, vn, "xrecv:%lX,%lu:%d,%d:%lX,%lu,res%lX:w%lu,ism%lX,rep%lX,%lX:t%lu,%08lX", H(wp), H(c & 3), pr, got, got ? H(U3.xr) : 0UL,
                 got && !U3.xr ? H(U3.xerr) : 0UL, got ? H(U3.xres) : 0UL, H(U3.hits[0]), H(U3.ism[0]), H(U3.rep[0]), H(U3.ism2[0]), H(U3.nt),
                 H(U3.th));
    } else if (op == 9) {
        HWND h = hk_target(d);
        const WCHAR *nm = kPropName[a % 6];
        int k = (int)(b % 3);
        HANDLE data = (HANDLE)(ULONG_PTR)(0x880000u + (c & 0xFFFF));
        SetLastError(0xDEAD);
        ULONG_PTR r = k == 0 ? (ULONG_PTR)p_SetPropW(h, nm, data) : k == 1 ? (ULONG_PTR)p_GetPropW(h, nm) : (ULONG_PTR)p_RemovePropW(h, nm);
        e = GetLastError();
        HANDLE g = h ? p_GetPropW(h, nm) : NULL;
        snprintf(v, vn, "prop:%s,%lu,%lu:%lX,%lu:%lX", k == 0 ? "set" : k == 1 ? "get" : "rem", H(a % 6), H(d % 5), H(r), r ? 0UL : H(e == 0xDEAD ? 0 : e),
                 H((ULONG_PTR)g));
    } else if (op == 10) {
        HWND h = hk_target(d);
        U3.pn = 0;
        U3.ph = 2166136261u;
        U3.pstop = a % 3;
        SetLastError(0xDEAD);
        int r = h ? p_EnumPropsExW(h, hk_enum_props, 0) : -2;
        snprintf(v, vn, "enumprops:%lu,stop%lu:%d:n%lu,%08lX", H(d % 5), H(U3.pstop), r, H(U3.pn), H(U3.ph));
    } else if (op == 11) {
        static const WCHAR *const kReg[4] = { L"SW88_Probe_Message", L"sw88_probe_message", L"", L"SW88_Other" };
        int k = (int)(a % 6);
        DWORD pid = 0xDEAD, tid;
        SetLastError(0xDEAD);
        if (k < 4) {
            UINT r = p_RegisterWindowMessageW(kReg[k]);
            e = GetLastError();
            snprintf(v, vn, "regmsg:%d:%d,%d,%lu", k, r >= 0xC000 && r <= 0xFFFF, r == U3.reg, r ? 0UL : H(e));
        } else if (k == 4) {
            HWND h = hk_target(b);
            BOOL r = p_IsWindowUnicode(h);
            e = GetLastError();
            snprintf(v, vn, "isuni:%lu:%d,%lu", H(b % 5), r, r ? 0UL : H(e == 0xDEAD ? 0 : e));
        } else {
            HWND h = (b % 6) == 5 ? U3.w2 : hk_target(b);
            tid = p_GetWindowThreadProcessId(h, (c & 1) ? NULL : &pid);
            e = GetLastError();
            snprintf(v, vn, "wtpid:%lu:%s,%s,%lu", H(b % 6), tid == U3.main_tid ? "main" : tid == U3.helper_tid ? "helper" : tid ? "other" : "0",
                     (c & 1) ? "nopid" : pid == GetCurrentProcessId() ? "self" : pid == 0xDEAD ? "unset" : "other", tid ? 0UL : H(e));
        }
    } else if (op == 12) {
#ifdef _WIN64
        static const int kOff[8] = { 0, 8, 4, 16, GWLP_USERDATA, 9, -1, 12 };
#else
        static const int kOff[8] = { 0, 4, 8, 12, GWLP_USERDATA, 16, -1, 13 };
#endif
        HWND h = hk_target(d);
        int off = kOff[a % 8];
        LONG_PTR val = (LONG_PTR)(0x88000000u + (b & 0xFFFF));
        int set = (int)(c & 1);
        SetLastError(0);
        LONG_PTR r = set ? p_SetWLP(h, off, val) : p_GetWLP(h, off);
        e = GetLastError();
        SetLastError(0);
        LONG_PTR g = h ? p_GetWLP(h, off) : 0;
        DWORD e2 = GetLastError();
        snprintf(v, vn, "wlp:%s,%d,%lu:%lX,%lu:%lX,%lu", set ? "set" : "get", off, H(d % 5), H((ULONG_PTR)r), H(e), H((ULONG_PTR)g), H(e2));
    } else {
        int k = (int)(a % 4);
        BOOL r = TRUE;
        U3.armed = 1;
        SetLastError(0xDEAD);
        if (k == 0 && !U3.child) {
            U3.child = p_CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"SW88Main", L"c", WS_CHILD, 0, 0, 10, 10, U3.main, (HMENU)7, NULL, NULL);
            r = U3.child != NULL;
        } else if (k == 0 || k == 1) {
            HWND ch = U3.child;
            r = p_DestroyWindow(ch);
            U3.child = NULL;
        } else {
            static const WCHAR kTxt[3][12] = { L"sw88 text", L"", L"0123456789A" };
            WCHAR buf[16];
            memset(buf, 0, sizeof(buf));
            HWND h = k == 2 ? U3.ansi : U3.main;
            p_SendMessageW(h, WM_SETTEXT, 0, (LPARAM)kTxt[b % 3]);
            LRESULT len = p_SendMessageW(h, WM_GETTEXTLENGTH, 0, 0);
            int got = p_GetWindowTextW(h, buf, (int)(c % 17));
            char t[20];
            w2a(buf, 16, t, sizeof(t));
            U3.armed = 0;
            snprintf(v, vn, "text:%s,%lu,cap%lu:%ld,%d:%s:t%lu,%08lX", k == 2 ? "ansi" : "main", H(b % 3), H(c % 17), (long)len, got, t, H(U3.nt),
                     H(U3.th));
            return;
        }
        e = GetLastError();
        U3.armed = 0;
        snprintf(v, vn, "child:%d:%d,%lu:t%lu,%08lX", k, r, r ? 0UL : H(e), H(U3.nt), H(U3.th));
    }
}

static void fuzz_u32_msg_hook(void)
{
    const uint64_t seed = 0x8803B00C5E000003ULL;
    HMODULE mu = LoadLibraryA("user32.dll");
    char stage[48] = "noapi";
    int ok = 0, cls_w = 0, cls_a = 0;
    LOAD(mu, RegisterClassExW); LOAD(mu, RegisterClassExA); LOAD(mu, UnregisterClassW); LOAD(mu, UnregisterClassA);
    LOAD(mu, CreateWindowExW); LOAD(mu, CreateWindowExA); LOAD(mu, DestroyWindow); LOAD(mu, DefWindowProcW);
    LOAD(mu, SetWindowsHookExW); LOAD(mu, UnhookWindowsHookEx); LOAD(mu, CallNextHookEx); LOAD(mu, SendMessageW);
    LOAD(mu, SendMessageTimeoutW); LOAD(mu, SendNotifyMessageW); LOAD(mu, PostMessageW); LOAD(mu, PostThreadMessageW);
    LOAD(mu, PeekMessageW); LOAD(mu, GetMessageW); LOAD(mu, DispatchMessageW); LOAD(mu, MsgWaitForMultipleObjects);
    LOAD(mu, InSendMessageEx); LOAD(mu, ReplyMessage); LOAD(mu, CallMsgFilterW); LOAD(mu, SetPropW); LOAD(mu, GetPropW);
    LOAD(mu, RemovePropW); LOAD(mu, EnumPropsExW); LOAD(mu, RegisterWindowMessageW); LOAD(mu, IsWindowUnicode);
    LOAD(mu, GetWindowThreadProcessId); LOAD(mu, GetClassNameW); LOAD(mu, GetWindowTextW);
#ifdef _WIN64
    LOADORD(mu, p_SetWLP, "SetWindowLongPtrW");
    LOADORD(mu, p_GetWLP, "GetWindowLongPtrW");
#else
    LOADORD(mu, p_SetWLP, "SetWindowLongW");
    LOADORD(mu, p_GetWLP, "GetWindowLongW");
#endif
    FARPROC fp_defa = mu ? GetProcAddress(mu, "DefWindowProcA") : NULL;
    memset(&U3, 0, sizeof(U3));
    U3.main_tid = GetCurrentThreadId();
    if (p_RegisterClassExW && p_RegisterClassExA && p_UnregisterClassW && p_UnregisterClassA && p_CreateWindowExW && p_CreateWindowExA &&
        p_DestroyWindow && p_DefWindowProcW && p_SetWindowsHookExW && p_UnhookWindowsHookEx && p_CallNextHookEx && p_SendMessageW &&
        p_SendMessageTimeoutW && p_SendNotifyMessageW && p_PostMessageW && p_PostThreadMessageW && p_PeekMessageW && p_GetMessageW &&
        p_DispatchMessageW && p_MsgWaitForMultipleObjects && p_InSendMessageEx && p_ReplyMessage && p_CallMsgFilterW && p_SetPropW &&
        p_GetPropW && p_RemovePropW && p_EnumPropsExW && p_RegisterWindowMessageW && p_IsWindowUnicode && p_GetWindowThreadProcessId &&
        p_GetClassNameW && p_GetWindowTextW && p_SetWLP && p_GetWLP && fp_defa) {
        WNDCLASSEXW wc;
        WNDCLASSEXA wa;
        memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = hk_wndproc;
        wc.cbWndExtra = 16;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SW88Main";
        memset(&wa, 0, sizeof(wa));
        wa.cbSize = sizeof(wa);
        memcpy(&wa.lpfnWndProc, &fp_defa, sizeof(fp_defa));
        wa.hInstance = wc.hInstance;
        wa.lpszClassName = "SW88Ansi";
        cls_w = p_RegisterClassExW(&wc) != 0;
        cls_a = p_RegisterClassExA(&wa) != 0;
        U3.reg = p_RegisterWindowMessageW(L"SW88_Probe_Message");
        U3.main = cls_w ? p_CreateWindowExW(0, L"SW88Main", L"m", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL) : NULL;
        U3.ansi = cls_a ? p_CreateWindowExA(0, "SW88Ansi", "a", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL) : NULL;
        U3.child = U3.main ? p_CreateWindowExW(WS_EX_NOPARENTNOTIFY, L"SW88Main", L"c", WS_CHILD, 0, 0, 10, 10, U3.main, (HMENU)7, NULL, NULL) : NULL;
        U3.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
        U3.done = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (U3.main && U3.ansi && U3.child && U3.reg && U3.ready && U3.done) {
            U3.helper = CreateThread(NULL, 0, hk_helper, NULL, 0, NULL);
            ok = U3.helper && WaitForSingleObject(U3.ready, 5000) == WAIT_OBJECT_0 && U3.w2;
        }
        snprintf(stage, sizeof(stage), "nowin:%d%d%d%d%d:%lu", cls_w, cls_a, U3.main != NULL, U3.child != NULL, U3.w2 != NULL, H(GetLastError()));
    }
    run_domain("u32_msg_hook", seed, 14, ok, stage, hk_step);
    U3.armed = 0;
    for (int i = 0; i < 6; i++)
        if (U3.hk[i]) p_UnhookWindowsHookEx(U3.hk[i]);
    if (U3.helper) {
        if (U3.helper_tid) p_PostThreadMessageW(U3.helper_tid, WM_QUIT, 0, 0);
        WaitForSingleObject(U3.helper, 5000);
        CloseHandle(U3.helper);
    }
    if (U3.main) {
        for (int i = 0; i < 6; i++) p_RemovePropW(U3.main, kPropName[i]);
        if (U3.child) for (int i = 0; i < 6; i++) p_RemovePropW(U3.child, kPropName[i]);
        if (U3.ansi) for (int i = 0; i < 6; i++) p_RemovePropW(U3.ansi, kPropName[i]);
    }
    if (U3.child) p_DestroyWindow(U3.child);
    if (U3.main) p_DestroyWindow(U3.main);
    if (U3.ansi) p_DestroyWindow(U3.ansi);
    hk_drain();
    if (cls_w) p_UnregisterClassW(L"SW88Main", GetModuleHandleW(NULL));
    if (cls_a) p_UnregisterClassA("SW88Ansi", GetModuleHandleW(NULL));
    if (U3.ready) CloseHandle(U3.ready);
    if (U3.done) CloseHandle(U3.done);
}

/* =========================================================================
 * DOMAIN 4: OLE Automation variant conversions, arithmetic, formatting and SAFEARRAYs (200 steps)
 * ========================================================================= */
/* Conversions use LCID 0x0409 or 0x0407 with LOCALE_NOUSEROVERRIDE / VARIANT_NOUSEROVERRIDE; VarFormat and
 * VarFormatNumber take the user default locale (the runner's, fixed). Floating results are logged as their exact
 * bit patterns. */
static HRESULT (WINAPI *p_VariantChangeTypeEx)(VARIANT *, const VARIANT *, LCID, USHORT, VARTYPE);
static HRESULT (WINAPI *p_VariantClear)(VARIANT *);
static HRESULT (WINAPI *p_VarCmp)(VARIANT *, VARIANT *, LCID, ULONG);
static HRESULT (WINAPI *p_VarRound)(VARIANT *, int, VARIANT *);
static HRESULT (WINAPI *p_VarDecFromStr)(LPCOLESTR, LCID, ULONG, DECIMAL *);
static HRESULT (WINAPI *p_VarBstrFromDec)(const DECIMAL *, LCID, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarR8FromStr)(LPCOLESTR, LCID, ULONG, double *);
static HRESULT (WINAPI *p_VarBstrFromR8)(double, LCID, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarDateFromUdate)(UDATE *, ULONG, DATE *);
static HRESULT (WINAPI *p_VarUdateFromDate)(DATE, ULONG, UDATE *);
static HRESULT (WINAPI *p_VarFormat)(VARIANT *, LPOLESTR, int, int, ULONG, BSTR *);
static HRESULT (WINAPI *p_VarFormatNumber)(VARIANT *, int, int, int, int, ULONG, BSTR *);
static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);
static void (WINAPI *p_SysFreeString)(BSTR);
static UINT (WINAPI *p_SysStringLen)(BSTR);
static SAFEARRAY *(WINAPI *p_SafeArrayCreate)(VARTYPE, UINT, SAFEARRAYBOUND *);
static SAFEARRAY *(WINAPI *p_SafeArrayCreateVector)(VARTYPE, LONG, ULONG);
static HRESULT (WINAPI *p_SafeArrayDestroy)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayRedim)(SAFEARRAY *, SAFEARRAYBOUND *);
static HRESULT (WINAPI *p_SafeArrayPutElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayGetElement)(SAFEARRAY *, LONG *, void *);
static HRESULT (WINAPI *p_SafeArrayAccessData)(SAFEARRAY *, void **);
static HRESULT (WINAPI *p_SafeArrayUnaccessData)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayLock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayUnlock)(SAFEARRAY *);
static HRESULT (WINAPI *p_SafeArrayCopy)(SAFEARRAY *, SAFEARRAY **);
static HRESULT (WINAPI *p_SafeArrayGetLBound)(SAFEARRAY *, UINT, LONG *);
static HRESULT (WINAPI *p_SafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);
static UINT (WINAPI *p_SafeArrayGetDim)(SAFEARRAY *);
static UINT (WINAPI *p_SafeArrayGetElemsize)(SAFEARRAY *);

typedef HRESULT (WINAPI *PFN_VarBin)(VARIANT *, VARIANT *, VARIANT *);
typedef HRESULT (WINAPI *PFN_VarUn)(VARIANT *, VARIANT *);
static PFN_VarBin g_varbin[13];
static PFN_VarUn g_varun[5];
static const char *const kVarBin[13] = { "VarAdd", "VarSub", "VarMul", "VarDiv", "VarMod", "VarIdiv", "VarPow", "VarAnd", "VarOr", "VarXor",
                                         "VarCat", "VarEqv", "VarImp" };
static const char *const kVarUn[5] = { "VarNeg", "VarAbs", "VarInt", "VarFix", "VarNot" };

/* VariantInit is an oleaut32 import; an empty VARIANT is all zero */
#define OV_INIT(pv) memset((pv), 0, sizeof(VARIANT))

static struct {
    SAFEARRAY *sa[3];
    VARTYPE vt[3];
    int locks[3];
} O4;

static void ov_hex64(const void *p, char *o, size_t on)
{
    uint64_t x;
    memcpy(&x, p, 8);
    snprintf(o, on, "%08lX%08lX", H(x >> 32), H(x & 0xFFFFFFFFu));
}

static void ov_bstr(BSTR b, char *o, size_t on)
{
    char t[48];
    w2a(b, 40, t, sizeof(t));
    snprintf(o, on, "%u'%s'", b ? p_SysStringLen(b) : 0u, t);
}

static void ov_dec(const DECIMAL *d, char *o, size_t on)
{
    snprintf(o, on, "s%u,g%X,%lX,%lX,%lX", d->scale, d->sign, H(d->Hi32), H(d->Mid32), H(d->Lo32));
}

static void ov_desc(const VARIANT *v, char *o, size_t on)
{
    char t[64];
    VARTYPE vt = V_VT(v);
    switch (vt) {
    case VT_EMPTY: snprintf(t, sizeof(t), "-"); break;
    case VT_NULL: snprintf(t, sizeof(t), "null"); break;
    case VT_I1: snprintf(t, sizeof(t), "%d", V_I1(v)); break;
    case VT_UI1: snprintf(t, sizeof(t), "%u", V_UI1(v)); break;
    case VT_I2: snprintf(t, sizeof(t), "%d", V_I2(v)); break;
    case VT_UI2: snprintf(t, sizeof(t), "%u", V_UI2(v)); break;
    case VT_I4: case VT_INT: snprintf(t, sizeof(t), "%ld", (long)V_I4(v)); break;
    case VT_UI4: case VT_UINT: snprintf(t, sizeof(t), "%lu", H(V_UI4(v))); break;
    case VT_R4: { uint32_t x; float f = V_R4(v); memcpy(&x, &f, 4); snprintf(t, sizeof(t), "%08lX", H(x)); break; }
    case VT_I8: ov_hex64(&V_I8(v), t, sizeof(t)); break;
    case VT_UI8: ov_hex64(&V_UI8(v), t, sizeof(t)); break;
    case VT_R8: ov_hex64(&V_R8(v), t, sizeof(t)); break;
    case VT_DATE: ov_hex64(&V_DATE(v), t, sizeof(t)); break;
    case VT_CY: ov_hex64(&V_CY(v), t, sizeof(t)); break;
    case VT_BOOL: snprintf(t, sizeof(t), "%d", V_BOOL(v)); break;
    case VT_ERROR: snprintf(t, sizeof(t), "%08lX", H(V_ERROR(v))); break;
    case VT_BSTR: ov_bstr(V_BSTR(v), t, sizeof(t)); break;
    case VT_DECIMAL: ov_dec(&V_DECIMAL(v), t, sizeof(t)); break;
    default: t[0] = 0; break;
    }
    snprintf(o, on, "%u:%s", vt, t);
}

static const WCHAR *const kVarStr[9] = { L"12.5", L"1,5", L"abc", L"", L" 7 ", L"&H1F", L"True", L"1.234,5", L"2024-02-29 13:45" };

static void ov_make(VARIANT *v, uint32_t sel)
{
    memset(v, 0, sizeof(*v));
    switch (sel % 28) {
    case 0: V_VT(v) = VT_EMPTY; break;
    case 1: V_VT(v) = VT_NULL; break;
    case 2: V_VT(v) = VT_I2; V_I2(v) = -7; break;
    case 3: V_VT(v) = VT_I4; V_I4(v) = 123456; break;
    case 4: V_VT(v) = VT_I4; V_I4(v) = (LONG)0x80000000u; break;
    case 5: V_VT(v) = VT_R4; V_R4(v) = 1.5f; break;
    case 6: V_VT(v) = VT_R8; V_R8(v) = 2.5; break;
    case 7: V_VT(v) = VT_R8; V_R8(v) = -0.5; break;
    case 8: V_VT(v) = VT_R8; V_R8(v) = 1e300; break;
    case 9: V_VT(v) = VT_CY; V_CY(v).int64 = 12345678; break;
    case 10: V_VT(v) = VT_DATE; V_DATE(v) = 45000.75; break;
    case 18: V_VT(v) = VT_BOOL; V_BOOL(v) = VARIANT_TRUE; break;
    case 19: V_VT(v) = VT_DECIMAL; V_DECIMAL(v).scale = 2; V_DECIMAL(v).Lo32 = 12345; break; /* 123.45; sets vt again below */
    case 20: V_VT(v) = VT_UI1; V_UI1(v) = 200; break;
    case 21: V_VT(v) = VT_I8; V_I8(v) = 0x123456789LL; break;
    case 22: V_VT(v) = VT_ERROR; V_ERROR(v) = DISP_E_PARAMNOTFOUND; break;
    case 23: V_VT(v) = VT_R8; V_R8(v) = -0.0; break;
    case 24: V_VT(v) = VT_UI4; V_UI4(v) = 4000000000u; break;
    case 25: V_VT(v) = VT_I1; V_I1(v) = -128; break;
    case 26: V_VT(v) = VT_R8; V_R8(v) = 0.125; break;
    default: V_VT(v) = VT_BSTR; V_BSTR(v) = p_SysAllocString(kVarStr[sel % 28 == 27 ? 8 : sel % 28 - 11]); break; /* 11-17, 27 */
    }
    if (sel % 28 == 19) V_VT(v) = VT_DECIMAL; /* the DECIMAL overlays the whole VARIANT including vt */
}

static void ov_free(BSTR *b)
{
    if (*b) p_SysFreeString(*b);
    *b = NULL;
}

static const VARTYPE kVt[16] = { VT_I2, VT_I4, VT_R4, VT_R8, VT_CY, VT_DATE, VT_BSTR, VT_BOOL, VT_DECIMAL, VT_I1, VT_UI1, VT_UI4, VT_I8,
                                 VT_EMPTY, VT_NULL, VT_DISPATCH };

static void sa_val(VARTYPE vt, uint32_t s, void *buf, VARIANT *tmp, BSTR *bs)
{
    *bs = NULL;
    memset(tmp, 0, sizeof(*tmp));
    if (vt == VT_I4) { LONG x = (LONG)(s * 7u - 3u); memcpy(buf, &x, 4); }
    else if (vt == VT_R8) { double x = (double)(int)(s % 100) / 4.0; memcpy(buf, &x, 8); }
    else if (vt == VT_UI1) { BYTE x = (BYTE)s; memcpy(buf, &x, 1); }
    else if (vt == VT_BSTR) *bs = p_SysAllocString(kVarStr[s % 9]);
    else if (vt == VT_VARIANT) ov_make(tmp, s);
    else { DECIMAL x; memset(&x, 0, sizeof(x)); x.scale = (BYTE)(s % 4); x.Lo32 = s; memcpy(buf, &x, sizeof(x)); }
}

static void ov_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    LCID lc = (d & 1) ? 0x0407 : 0x0409;
    VARIANT l, r, o;
    char s1[80], s2[80];
    HRESULT hr, h2 = 0;
    BSTR bs = NULL;
    OV_INIT(&o);
    if (op <= 3) {
        ov_make(&l, a);
        ov_make(&r, b);
    } else {
        OV_INIT(&l);
        OV_INIT(&r);
    }
    if (op == 0) {
        static const USHORT kFl[5] = { 0, VARIANT_NOUSEROVERRIDE, VARIANT_ALPHABOOL, VARIANT_LOCALBOOL, 0x8000 };
        VARTYPE vt = kVt[c % 16];
        USHORT fl = (USHORT)(kFl[(c >> 4) % 5] | VARIANT_NOUSEROVERRIDE);
        int inplace = (int)((c >> 8) & 1);
        hr = inplace ? p_VariantChangeTypeEx(&l, &l, lc, fl, vt) : p_VariantChangeTypeEx(&o, &l, lc, fl, vt);
        ov_desc(inplace ? &l : &o, s1, sizeof(s1));
        snprintf(v, vn, "chg:%lu>%u,%X,%lX,ip%d:%08lX:%s", H(a % 28), vt, fl, H(lc), inplace, H(hr), s1);
    } else if (op == 1) {
        int k = (int)(c % 13);
        hr = g_varbin[k](&l, &r, &o);
        ov_desc(&o, s1, sizeof(s1));
        snprintf(v, vn, "%s:%lu,%lu:%08lX:%s", kVarBin[k] + 3, H(a % 28), H(b % 28), H(hr), s1);
    } else if (op == 2) {
        int k = (int)(c % 6);
        int dig = (int)((b % 6)) - 1;
        hr = k == 5 ? p_VarRound(&l, dig, &o) : g_varun[k](&l, &o);
        ov_desc(&o, s1, sizeof(s1));
        snprintf(v, vn, "%s:%lu,%d:%08lX:%s", k == 5 ? "Round" : kVarUn[k] + 3, H(a % 28), k == 5 ? dig : 0, H(hr), s1);
    } else if (op == 3) {
        static const ULONG kCf[4] = { 0, NORM_IGNORECASE, NORM_IGNOREWIDTH | NORM_IGNORECASE, 0x80000000u /* NOUSEROVERRIDE */ };
        hr = p_VarCmp(&l, &r, lc, kCf[c % 4]);
        snprintf(v, vn, "cmp:%lu,%lu,%lX,%lX:%08lX", H(a % 28), H(b % 28), H(kCf[c % 4]), H(lc), H(hr));
    } else if (op == 4) {
        static const WCHAR *const kDec[10] = { L"123.45", L"-0.0001", L"79228162514264337593543950335", L"79228162514264337593543950336",
                                               L"1e5", L"1,5", L"  42  ", L"0.0000000000000000000000000001", L"1.5.5", L"$12" };
        DECIMAL dec;
        memset(&dec, 0xCC, sizeof(dec));
        hr = p_VarDecFromStr(kDec[a % 10], lc, LOCALE_NOUSEROVERRIDE | ((b & 1) ? 0x400 /* VAR_LOCALBOOL */ : 0), &dec);
        if (hr >= 0) {
            ov_dec(&dec, s1, sizeof(s1));
            h2 = p_VarBstrFromDec(&dec, (c & 1) ? 0x0407 : 0x0409, LOCALE_NOUSEROVERRIDE, &bs);
            ov_bstr(h2 >= 0 ? bs : NULL, s2, sizeof(s2));
            ov_free(&bs);
        } else {
            snprintf(s1, sizeof(s1), "-");
            snprintf(s2, sizeof(s2), "-");
        }
        snprintf(v, vn, "decstr:%lu,%lX:%08lX:%s:%08lX:%s", H(a % 10), H(lc), H(hr), s1, H(h2), s2);
    } else if (op == 5) {
        static const WCHAR *const kR8[10] = { L"2.5", L"-1e-310", L"1.7976931348623157e308", L"1e309", L"0.1", L"1,25", L"1.000.000",
                                              L"&HFF", L"-0", L"3.14159265358979" };
        double x = 0;
        hr = p_VarR8FromStr(kR8[a % 10], lc, LOCALE_NOUSEROVERRIDE, &x);
        ov_hex64(&x, s1, sizeof(s1));
        h2 = p_VarBstrFromR8(hr >= 0 ? x : (double)(int)(b % 1000) / 8.0, (c & 1) ? 0x0407 : 0x0409, LOCALE_NOUSEROVERRIDE, &bs);
        ov_bstr(h2 >= 0 ? bs : NULL, s2, sizeof(s2));
        ov_free(&bs);
        snprintf(v, vn, "r8str:%lu,%lX:%08lX:%s:%08lX:%s", H(a % 10), H(lc), H(hr), hr >= 0 ? s1 : "-", H(h2), s2);
    } else if (op == 6 || op == 7) {
        static const ULONG kUf[4] = { 0, VAR_TIMEVALUEONLY, VAR_DATEVALUEONLY, 0x4 /* VAR_VALIDDATE */ };
        DATE dt = 0;
        UDATE ud;
        memset(&ud, 0, sizeof(ud));
        if (op == 6) {
            static const WORD kY[6] = { 2024, 2023, 99, 1899, 10000, 100 };
            static const WORD kMo[5] = { 2, 12, 13, 0, 1 };
            static const WORD kD[5] = { 29, 31, 0, 1, 32 };
            ud.st.wYear = kY[a % 6];
            ud.st.wMonth = kMo[(a >> 4) % 5];
            ud.st.wDay = kD[b % 5];
            ud.st.wHour = (WORD)(c % 26);
            ud.st.wMinute = (WORD)((c >> 5) % 61);
            ud.st.wSecond = (WORD)((c >> 11) % 61);
            ud.st.wMilliseconds = (WORD)((b >> 4) % 1001);
            ud.st.wDayOfWeek = 6;
            ud.wDayOfYear = 300;
            hr = p_VarDateFromUdate(&ud, kUf[d % 4], &dt);
            ov_hex64(&dt, s1, sizeof(s1));
        } else {
            static const double kDt[10] = { 0.0, -0.25, -1.5, 2958465.0, 2958466.0, -657434.0, -657435.0, 45351.999999, 1.0 / 3.0, 60.5 };
            dt = kDt[a % 10];
            hr = 0;
            snprintf(s1, sizeof(s1), "%lu", H(a % 10));
        }
        memset(&ud, 0xCC, sizeof(ud));
        h2 = p_VarUdateFromDate(dt, kUf[(d >> 2) % 4], &ud);
        if (h2 >= 0)
            snprintf(s2, sizeof(s2), "%u-%u-%u %u:%u:%u.%u,w%u,y%u", ud.st.wYear, ud.st.wMonth, ud.st.wDay, ud.st.wHour, ud.st.wMinute, ud.st.wSecond,
                     ud.st.wMilliseconds, ud.st.wDayOfWeek, ud.wDayOfYear);
        else
            snprintf(s2, sizeof(s2), "-");
        snprintf(v, vn, "%s:%lX,%lX:%08lX:%s:%08lX:%s", op == 6 ? "udate" : "fromdate", H(kUf[d % 4]), H(kUf[(d >> 2) % 4]), H(hr),
                 hr >= 0 ? s1 : "-", H(h2), s2);
    } else if (op == 8) {
        static const WCHAR *const kFmt[12] = { L"0.00", L"#,##0", L"yyyy-mm-dd", L"Currency", L"Percent", L"@@@!", L">", L"", NULL, L"0.0E+00",
                                               L"hh:nn:ss AM/PM", L"\"x\"0;(0);\"zero\"" };
        WCHAR fmt[40];
        const WCHAR *f = kFmt[b % 12];
        if (f) { wcsncpy(fmt, f, 39); fmt[39] = 0; }
        ov_make(&l, a);
        hr = p_VarFormat(&l, f ? fmt : NULL, (int)(c % 9), (int)((c >> 4) % 5), (c >> 8) & 1 ? 0x20 /* VAR_FORMAT_NOSUBSTITUTE */ : 0, &bs);
        ov_bstr(hr >= 0 ? bs : NULL, s1, sizeof(s1));
        ov_free(&bs);
        snprintf(v, vn, "fmt:%lu,%lu,%lu,%lu:%08lX:%s", H(a % 28), H(b % 12), H(c % 9), H((c >> 4) % 5), H(hr), s1);
    } else if (op == 9) {
        static const int kTri[4] = { -2, -1, 0, 3 }; /* tristate: use default, true, false, invalid */
        ov_make(&l, a);
        int dig = (int)(b % 6) - 2;
        hr = p_VarFormatNumber(&l, dig, kTri[c % 4], kTri[(c >> 2) % 4], kTri[(c >> 4) % 4], 0, &bs);
        ov_bstr(hr >= 0 ? bs : NULL, s1, sizeof(s1));
        ov_free(&bs);
        snprintf(v, vn, "fmtnum:%lu,%d,%d,%d,%d:%08lX:%s", H(a % 28), dig, kTri[c % 4], kTri[(c >> 2) % 4], kTri[(c >> 4) % 4], H(hr), s1);
    } else if (op == 10) {
        static const VARTYPE kSaVt[8] = { VT_I4, VT_BSTR, VT_VARIANT, VT_R8, VT_UI1, VT_DECIMAL, VT_EMPTY, VT_NULL };
        int slot = (int)(d % 3);
        VARTYPE vt = kSaVt[a % 8];
        SAFEARRAYBOUND bd[2] = { { (ULONG)(b % 6), (LONG)(b >> 3) % 6 - 2 }, { (ULONG)(c % 5), (LONG)(c >> 3) % 4 - 1 } };
        UINT dims = (UINT)((c >> 6) % 3);
        hr = 0;
        if (O4.sa[slot] && !O4.locks[slot]) { hr = p_SafeArrayDestroy(O4.sa[slot]); O4.sa[slot] = NULL; }
        SAFEARRAY *sa = O4.sa[slot] ? NULL : (c >> 9) & 1 ? p_SafeArrayCreateVector(vt, bd[0].lLbound, bd[0].cElements) : p_SafeArrayCreate(vt, dims, bd);
        if (sa) { O4.sa[slot] = sa; O4.vt[slot] = vt; }
        snprintf(v, vn, "sacreate:s%d,vt%u,d%u,%lu.%ld,%lu.%ld,%s:%08lX:%d:dim%u,es%u,f%X", slot, vt, (c >> 9) & 1 ? 1u : dims, H(bd[0].cElements),
                 (long)bd[0].lLbound, H(bd[1].cElements), (long)bd[1].lLbound, (c >> 9) & 1 ? "vec" : "arr", H(hr), sa != NULL,
                 sa ? p_SafeArrayGetDim(sa) : 0u, sa ? p_SafeArrayGetElemsize(sa) : 0u, sa ? (unsigned)sa->fFeatures : 0u);
    } else if (op == 11) {
        int slot = (int)(d % 3), put = (int)(a & 1);
        SAFEARRAY *sa = O4.sa[slot];
        LONG idx[2] = { (LONG)(b % 8) - 2, (LONG)(c % 6) - 1 };
        BYTE buf[16];
        VARIANT tmp;
        memset(buf, 0, sizeof(buf));
        if (!sa) { snprintf(v, vn, "saelem:s%d:empty:%08lX", slot, H(p_SafeArrayGetElement(NULL, idx, buf))); return; }
        VARTYPE vt = O4.vt[slot];
        if (put) {
            sa_val(vt, a >> 1, buf, &tmp, &bs);
            hr = p_SafeArrayPutElement(sa, idx, vt == VT_BSTR ? (void *)bs : vt == VT_VARIANT ? (void *)&tmp : (void *)buf);
            ov_free(&bs);
            p_VariantClear(&tmp);
            snprintf(s1, sizeof(s1), "-");
        } else {
            memset(buf, 0, sizeof(buf));
            if (vt == VT_VARIANT) {
                OV_INIT(&tmp);
                hr = p_SafeArrayGetElement(sa, idx, &tmp);
                ov_desc(&tmp, s1, sizeof(s1));
                p_VariantClear(&tmp);
            } else if (vt == VT_BSTR) {
                hr = p_SafeArrayGetElement(sa, idx, &bs);
                ov_bstr(hr >= 0 ? bs : NULL, s1, sizeof(s1));
                ov_free(&bs);
            } else {
                hr = p_SafeArrayGetElement(sa, idx, buf);
                snprintf(s1, sizeof(s1), "%08lX", H(afnv(buf, 16)));
            }
        }
        snprintf(v, vn, "saelem:%s,s%d,vt%u,%ld.%ld:%08lX:%s", put ? "put" : "get", slot, vt, (long)idx[0], (long)idx[1], H(hr), s1);
    } else if (op == 12) {
        int slot = (int)(d % 3), k = (int)(a % 6);
        SAFEARRAY *sa = O4.sa[slot];
        void *pd = NULL;
        uint32_t f = 0;
        if (k == 0) { hr = p_SafeArrayLock(sa); if (hr >= 0) O4.locks[slot]++; }
        else if (k == 1) { hr = p_SafeArrayUnlock(sa); if (hr >= 0 && O4.locks[slot]) O4.locks[slot]--; }
        else if (k == 2) {
            hr = p_SafeArrayAccessData(sa, &pd);
            if (hr >= 0) {
                VARTYPE vt = O4.vt[slot];
                if (vt == VT_I4 || vt == VT_R8 || vt == VT_UI1 || vt == VT_DECIMAL) {
                    size_t n = p_SafeArrayGetElemsize(sa);
                    for (UINT i = 0; i < sa->cDims; i++) n *= sa->rgsabound[i].cElements;
                    f = afnv(pd, n < 4096 ? n : 4096);
                }
                if (b & 1) O4.locks[slot]++; /* left accessed: later destroy/redim see a locked array */
                else h2 = p_SafeArrayUnaccessData(sa);
            }
        } else if (k == 3) {
            SAFEARRAYBOUND nb = { (ULONG)(b % 7), (LONG)(c % 4) - 1 };
            hr = p_SafeArrayRedim(sa, &nb);
        } else if (k == 4) {
            hr = p_SafeArrayDestroy(sa);
            if (hr >= 0) { O4.sa[slot] = NULL; O4.locks[slot] = 0; }
        } else {
            hr = p_SafeArrayUnaccessData(sa);
            if (hr >= 0 && O4.locks[slot]) O4.locks[slot]--;
        }
        LONG lb = 0x7777, ub = 0x7777;
        HRESULT hl = O4.sa[slot] ? p_SafeArrayGetLBound(O4.sa[slot], 1, &lb) : 0, hu = O4.sa[slot] ? p_SafeArrayGetUBound(O4.sa[slot], 1, &ub) : 0;
        snprintf(v, vn, "salock:%d,s%d,%d:%08lX,%08lX:%08lX:%08lX,%08lX:%ld..%ld:l%d", k, slot, sa != NULL, H(hr), H(h2), H(f), H(hl), H(hu),
                 (long)lb, (long)ub, O4.locks[slot]);
    } else {
        int slot = (int)(d % 3), k = (int)(a % 4);
        SAFEARRAY *sa = O4.sa[slot], *cp = NULL;
        LONG bnd = 0x7777;
        if (k == 0) {
            hr = p_SafeArrayCopy(sa, &cp);
            uint32_t f = 0;
            UINT dims = 0;
            if (hr >= 0 && cp) {
                dims = p_SafeArrayGetDim(cp);
                VARTYPE vt = O4.vt[slot];
                if (vt == VT_I4 || vt == VT_R8 || vt == VT_UI1 || vt == VT_DECIMAL) {
                    size_t n = p_SafeArrayGetElemsize(cp);
                    for (UINT i = 0; i < cp->cDims; i++) n *= cp->rgsabound[i].cElements;
                    f = afnv(cp->pvData, cp->pvData ? (n < 4096 ? n : 4096) : 0);
                }
                h2 = p_SafeArrayDestroy(cp);
            }
            snprintf(v, vn, "sacopy:s%d,%d:%08lX:%d,dim%u,%08lX:%08lX", slot, sa != NULL, H(hr), cp != NULL, dims, H(f), H(h2));
        } else {
            UINT dim = (UINT)(b % 4);
            hr = k == 1 ? p_SafeArrayGetLBound(sa, dim, &bnd) : k == 2 ? p_SafeArrayGetUBound(sa, dim, &bnd)
                                                                       : p_SafeArrayGetLBound(sa, dim, NULL);
            snprintf(v, vn, "sabound:%d,s%d,%d,dim%u:%08lX:%ld:%u", k, slot, sa != NULL, dim, H(hr), (long)bnd, sa ? p_SafeArrayGetDim(sa) : 0u);
        }
    }
    p_VariantClear(&o);
    p_VariantClear(&l);
    p_VariantClear(&r);
}

static void fuzz_ole_var_conv(void)
{
    const uint64_t seed = 0x8804A1E0CA000004ULL;
    HMODULE mo = LoadLibraryA("oleaut32.dll");
    char stage[48] = "noapi";
    int ok = 1;
    LOAD(mo, VariantChangeTypeEx); LOAD(mo, VariantClear); LOAD(mo, VarCmp); LOAD(mo, VarRound); LOAD(mo, VarDecFromStr);
    LOAD(mo, VarBstrFromDec); LOAD(mo, VarR8FromStr); LOAD(mo, VarBstrFromR8); LOAD(mo, VarDateFromUdate); LOAD(mo, VarUdateFromDate);
    LOAD(mo, VarFormat); LOAD(mo, VarFormatNumber); LOAD(mo, SysAllocString); LOAD(mo, SysFreeString); LOAD(mo, SysStringLen);
    LOAD(mo, SafeArrayCreate); LOAD(mo, SafeArrayCreateVector); LOAD(mo, SafeArrayDestroy); LOAD(mo, SafeArrayRedim);
    LOAD(mo, SafeArrayPutElement); LOAD(mo, SafeArrayGetElement); LOAD(mo, SafeArrayAccessData); LOAD(mo, SafeArrayUnaccessData);
    LOAD(mo, SafeArrayLock); LOAD(mo, SafeArrayUnlock); LOAD(mo, SafeArrayCopy); LOAD(mo, SafeArrayGetLBound); LOAD(mo, SafeArrayGetUBound);
    LOAD(mo, SafeArrayGetDim); LOAD(mo, SafeArrayGetElemsize);
    for (int i = 0; i < 13; i++) {
        FARPROC fp = mo ? GetProcAddress(mo, kVarBin[i]) : NULL;
        memcpy(&g_varbin[i], &fp, sizeof(fp));
        ok &= g_varbin[i] != NULL;
    }
    for (int i = 0; i < 5; i++) {
        FARPROC fp = mo ? GetProcAddress(mo, kVarUn[i]) : NULL;
        memcpy(&g_varun[i], &fp, sizeof(fp));
        ok &= g_varun[i] != NULL;
    }
    ok &= p_VariantChangeTypeEx && p_VariantClear && p_VarCmp && p_VarRound && p_VarDecFromStr && p_VarBstrFromDec && p_VarR8FromStr &&
          p_VarBstrFromR8 && p_VarDateFromUdate && p_VarUdateFromDate && p_VarFormat && p_VarFormatNumber && p_SysAllocString &&
          p_SysFreeString && p_SysStringLen && p_SafeArrayCreate && p_SafeArrayCreateVector && p_SafeArrayDestroy && p_SafeArrayRedim &&
          p_SafeArrayPutElement && p_SafeArrayGetElement && p_SafeArrayAccessData && p_SafeArrayUnaccessData && p_SafeArrayLock &&
          p_SafeArrayUnlock && p_SafeArrayCopy && p_SafeArrayGetLBound && p_SafeArrayGetUBound && p_SafeArrayGetDim && p_SafeArrayGetElemsize;
    memset(&O4, 0, sizeof(O4));
    run_domain("ole_var_conv", seed, 14, ok, stage, ov_step);
    for (int i = 0; i < 3; i++) {
        if (!O4.sa[i]) continue;
        while (O4.locks[i]-- > 0) p_SafeArrayUnlock(O4.sa[i]);
        p_SafeArrayDestroy(O4.sa[i]);
    }
}

/* =========================================================================
 * DOMAIN 5: Winsock extended I/O on 127.0.0.1 / ::1 (200 steps)
 * ========================================================================= */
/* Loopback only, every port is 0 (ephemeral) and never logged (only "same port" booleans). Every wait is bounded
 * (WSAPoll / overlapped events, at most 2 s); a timed-out overlapped operation is cancelled and its socket closed
 * before the OVERLAPPED is reused. TCP sockets are closed with an RST (linger 0), so nothing piles up in
 * TIME_WAIT; DisconnectEx runs only after the peer's FIN, so its socket never enters TIME_WAIT either. */
#ifndef IP_RECVTOS
#define IP_RECVTOS 40
#endif
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif

static int (WINAPI *p_WSAStartup)(WORD, LPWSADATA);
static int (WINAPI *p_WSACleanup)(void);
static SOCKET (WINAPI *p_WSASocketW)(int, int, int, LPWSAPROTOCOL_INFOW, GROUP, DWORD);
static int (WINAPI *p_closesocket)(SOCKET);
static int (WINAPI *p_bind)(SOCKET, const struct sockaddr *, int);
static int (WINAPI *p_listen)(SOCKET, int);
static int (WINAPI *p_connect)(SOCKET, const struct sockaddr *, int);
static SOCKET (WINAPI *p_accept)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_getsockname)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_getpeername)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_setsockopt)(SOCKET, int, int, const char *, int);
static int (WINAPI *p_getsockopt)(SOCKET, int, int, char *, int *);
static int (WINAPI *p_ioctlsocket)(SOCKET, long, u_long *);
static int (WINAPI *p_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int (WINAPI *p_send)(SOCKET, const char *, int, int);
static int (WINAPI *p_recv)(SOCKET, char *, int, int);
static int (WINAPI *p_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
static int (WINAPI *p_recvfrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
static int (WINAPI *p_shutdown)(SOCKET, int);
static int (WINAPI *p_WSAPoll)(LPWSAPOLLFD, ULONG, INT);
static int (WINAPI *p_WSAEventSelect)(SOCKET, WSAEVENT, long);
static int (WINAPI *p_WSAEnumNetworkEvents)(SOCKET, WSAEVENT, LPWSANETWORKEVENTS);
static int (WINAPI *p_WSAGetLastError)(void);
static BOOL (WINAPI *p_WSAGetOverlappedResult)(SOCKET, LPWSAOVERLAPPED, LPDWORD, BOOL, LPDWORD);
static int (WINAPI *p_WSASendMsg)(SOCKET, LPWSAMSG, DWORD, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int (WINAPI *p_WSARecvMsg)(SOCKET, LPWSAMSG, LPDWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static BOOL (WINAPI *p_AcceptEx)(SOCKET, SOCKET, PVOID, DWORD, DWORD, DWORD, LPDWORD, LPOVERLAPPED);
static void (WINAPI *p_GetAcceptExSockaddrs)(PVOID, DWORD, DWORD, DWORD, struct sockaddr **, LPINT, struct sockaddr **, LPINT);
static BOOL (WINAPI *p_ConnectEx)(SOCKET, const struct sockaddr *, int, PVOID, DWORD, LPDWORD, LPOVERLAPPED);
static BOOL (WINAPI *p_DisconnectEx)(SOCKET, LPOVERLAPPED, DWORD, DWORD);
static BOOL (WINAPI *p_TransmitFile)(SOCKET, HANDLE, DWORD, DWORD, LPOVERLAPPED, LPTRANSMIT_FILE_BUFFERS, DWORD);

#define WS_ADDRLEN (sizeof(struct sockaddr_in) + 16)

static struct {
    SOCKET lis, u4r, u4s, u6r, u6s, c, a;
    struct sockaddr_in lis_addr;
    HANDLE ev[2], nev, file;
    OVERLAPPED ov[2];
    BYTE buf[16384], ctl[256];
    BYTE abuf[64 + 2 * WS_ADDRLEN];
} W5;

static void ws_lo4(struct sockaddr_in *a)
{
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    a->sin_addr.s_addr = 0x0100007Fu; /* 127.0.0.1 in network order on little-endian x86 */
}

static void ws_lo6(struct sockaddr_in6 *a)
{
    memset(a, 0, sizeof(*a));
    a->sin6_family = AF_INET6;
    a->sin6_addr.s6_addr[15] = 1;
}

static SOCKET ws_sock(int af, int type)
{
    return p_WSASocketW(af, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED);
}

static SOCKET ws_bound(int af, int type)
{
    SOCKET s = ws_sock(af, type);
    struct sockaddr_in6 a6;
    struct sockaddr_in a4;
    if (s == INVALID_SOCKET) return s;
    ws_lo4(&a4);
    ws_lo6(&a6);
    if (p_bind(s, af == AF_INET6 ? (struct sockaddr *)&a6 : (struct sockaddr *)&a4, af == AF_INET6 ? (int)sizeof(a6) : (int)sizeof(a4))) {
        p_closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static void ws_close(SOCKET *s)
{
    if (*s == INVALID_SOCKET) return;
    struct linger lg = { 1, 0 }; /* RST: no TIME_WAIT */
    p_setsockopt(*s, SOL_SOCKET, SO_LINGER, (const char *)&lg, sizeof(lg));
    p_closesocket(*s);
    *s = INVALID_SOCKET;
}

static USHORT ws_port(SOCKET s)
{
    struct sockaddr_in6 a;
    int l = sizeof(a);
    memset(&a, 0, sizeof(a));
    if (p_getsockname(s, (struct sockaddr *)&a, &l)) return 0;
    return a.sin6_port; /* same offset in sockaddr_in */
}

static int ws_poll1(SOCKET s, short ev, int ms)
{
    WSAPOLLFD p;
    p.fd = s;
    p.events = ev;
    p.revents = 0;
    int r = p_WSAPoll(&p, 1, ms);
    return r < 0 ? -p_WSAGetLastError() : r == 0 ? 0 : p.revents;
}

/* the overlapped slot i, reset with its event */
static OVERLAPPED *ws_ov(int i, DWORD off)
{
    memset(&W5.ov[i], 0, sizeof(OVERLAPPED));
    ResetEvent(W5.ev[i]);
    W5.ov[i].hEvent = W5.ev[i];
    W5.ov[i].Offset = off;
    return &W5.ov[i];
}

/* Error of an overlapped call as logged: whether Windows completes it inline or returns WSA_IO_PENDING depends on
 * timing, so both are 0. */
static int ws_overr(BOOL ok)
{
    int e = ok ? 0 : p_WSAGetLastError();
    return e == WSA_IO_PENDING ? 0 : e;
}

/* Result of an overlapped call queued on *s (the listener for AcceptEx) with ws_overr error err: 0 or a WSA error;
 * a call still pending after 2 s is cancelled and *s closed (becomes INVALID_SOCKET) so the OVERLAPPED is free
 * again; that reports 1. The shared listener is never closed (AcceptEx callers close their accept socket). */
static int ws_ovdone(int err, SOCKET *s, int i, DWORD *bytes)
{
    DWORD fl = 0;
    *bytes = 0;
    if (err) return err;
    if (WaitForSingleObject(W5.ev[i], 2000) != WAIT_OBJECT_0) {
        CancelIoEx((HANDLE)*s, &W5.ov[i]);
        if (s != &W5.lis) ws_close(s);
        WaitForSingleObject(W5.ev[i], 2000);
        return 1;
    }
    if (!p_WSAGetOverlappedResult(*s, &W5.ov[i], bytes, FALSE, &fl)) return p_WSAGetLastError();
    return 0;
}

/* reads whatever is (or within ms becomes) readable, up to want bytes; FNV of the bytes in *h */
static int ws_recv_all(SOCKET s, int want, int ms, uint32_t *h)
{
    int got = 0;
    *h = 2166136261u;
    while (got < want && got < (int)sizeof(W5.buf)) {
        int pv = ws_poll1(s, POLLRDNORM, ms);
        if (pv <= 0 || !(pv & (POLLRDNORM | POLLHUP))) break;
        int n = p_recv(s, (char *)W5.buf, (int)sizeof(W5.buf) - got < want - got ? (int)sizeof(W5.buf) - got : want - got, 0);
        if (n <= 0) break;
        *h = fnv_acc(*h, W5.buf, (size_t)n);
        got += n;
    }
    return got;
}

static void ws_drain_udp(SOCKET s)
{
    for (int i = 0; i < 64 && ws_poll1(s, POLLRDNORM, 0) > 0; i++)
        if (p_recv(s, (char *)W5.buf, (int)sizeof(W5.buf), 0) < 0 && p_WSAGetLastError() != WSAEMSGSIZE) break;
}

static void ws_close_pair(void)
{
    ws_close(&W5.c);
    ws_close(&W5.a);
}

/* connected TCP pair through ConnectEx + AcceptEx; returns a short status into o */
static void ws_make_pair(uint32_t sendlen, int upd_a, int upd_c, char *o, size_t on)
{
    DWORD ab = 0, cb = 0, got = 0;
    ws_close_pair();
    SOCKET c = ws_bound(AF_INET, SOCK_STREAM), a = ws_sock(AF_INET, SOCK_STREAM);
    if (c == INVALID_SOCKET || a == INVALID_SOCKET) {
        snprintf(o, on, "nosock:%d", p_WSAGetLastError());
        ws_close(&c);
        ws_close(&a);
        return;
    }
    BYTE sb[16];
    for (int i = 0; i < 16; i++) sb[i] = (BYTE)(0x30 + i);
    DWORD rcv = sendlen ? 16 : 0; /* AcceptEx with a receive buffer completes on the first data only */
    memset(W5.abuf, 0, sizeof(W5.abuf));
    BOOL ra = p_AcceptEx(W5.lis, a, W5.abuf, rcv, WS_ADDRLEN, WS_ADDRLEN, &got, ws_ov(0, 0));
    int ea = ws_overr(ra);
    BOOL rc = p_ConnectEx(c, (const struct sockaddr *)&W5.lis_addr, sizeof(W5.lis_addr), sendlen ? sb : NULL, sendlen, NULL, ws_ov(1, 0));
    int ec = ws_overr(rc);
    int dc = ws_ovdone(ec, &c, 1, &cb);
    int da = ws_ovdone(ea, &W5.lis, 0, &ab);
    char sa[48] = "-";
    if (!da) {
        struct sockaddr *loc = NULL, *rem = NULL;
        INT ll = 0, rl = 0;
        p_GetAcceptExSockaddrs(W5.abuf, rcv, WS_ADDRLEN, WS_ADDRLEN, &loc, &ll, &rem, &rl);
        const struct sockaddr_in *l4 = (const struct sockaddr_in *)loc, *r4 = (const struct sockaddr_in *)rem;
        snprintf(sa, sizeof(sa), "%d,%d,%d,%d,%d", ll, rl, l4 && l4->sin_port == W5.lis_addr.sin_port,
                 r4 && r4->sin_addr.s_addr == 0x0100007Fu, r4 && c != INVALID_SOCKET && r4->sin_port == ws_port(c));
    }
    struct sockaddr_in pn;
    int pl = sizeof(pn), pa0 = 0, pa1 = 0, pc = 0, ua = 0, uc = 0;
    if (!da) {
        pa0 = p_getpeername(a, (struct sockaddr *)&pn, &pl) ? p_WSAGetLastError() : 0;
        if (upd_a) ua = p_setsockopt(a, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (const char *)&W5.lis, sizeof(SOCKET)) ? p_WSAGetLastError() : 0;
        pl = sizeof(pn);
        pa1 = p_getpeername(a, (struct sockaddr *)&pn, &pl) ? p_WSAGetLastError() : 0;
    }
    if (!dc) {
        if (upd_c) uc = p_setsockopt(c, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) ? p_WSAGetLastError() : 0;
        pl = sizeof(pn);
        pc = p_getpeername(c, (struct sockaddr *)&pn, &pl) ? p_WSAGetLastError() : 0;
    }
    snprintf(o, on, "ax%d,%d,b%lu,%08lX:cx%d,%d,b%lu:%s:pa%d,%d,u%d:pc%d,u%d", ea, da, H(ab), H(da ? 0 : afnv(W5.abuf, ab < 16 ? ab : 16)), ec, dc,
             H(cb), sa, pa0, pa1, ua, pc, uc);
    if (!da && !dc) { W5.c = c; W5.a = a; }
    else { ws_close(&c); ws_close(&a); }
}

/* summary of received control messages */
static void ws_cmsg(WSAMSG *m, char *o, size_t on)
{
    size_t used = 0;
    o[0] = 0;
    if (!m->Control.len || !m->Control.buf) return;
    for (WSACMSGHDR *h = WSA_CMSG_FIRSTHDR(m); h && used + 32 < on; h = WSA_CMSG_NXTHDR(m, h)) {
        long val = -1;
        if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO && h->cmsg_len >= WSA_CMSG_LEN(sizeof(IN_PKTINFO))) {
            IN_PKTINFO pi;
            memcpy(&pi, WSA_CMSG_DATA(h), sizeof(pi));
            val = (pi.ipi_addr.s_addr == 0x0100007Fu) * 10 + (pi.ipi_ifindex != 0);
        } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO && h->cmsg_len >= WSA_CMSG_LEN(sizeof(IN6_PKTINFO))) {
            IN6_PKTINFO pi;
            memcpy(&pi, WSA_CMSG_DATA(h), sizeof(pi));
            val = (pi.ipi6_addr.s6_addr[15] == 1 && pi.ipi6_addr.s6_addr[0] == 0) * 10 + (pi.ipi6_ifindex != 0);
        } else if (h->cmsg_len >= WSA_CMSG_LEN(1)) {
            val = *(const BYTE *)WSA_CMSG_DATA(h); /* IP_TOS / hop limit: first byte */
        }
        used += (size_t)snprintf(o + used, on - used, "%d.%d.%lu=%ld;", h->cmsg_level, h->cmsg_type, H(h->cmsg_len), val);
    }
}

static void ws_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s1[200];
    DWORD n1 = 0, n2 = 0;
    int pair = W5.c != INVALID_SOCKET && W5.a != INVALID_SOCKET;
    (void)d;
    if (op == 0 || op == 1) {
        static const DWORD kLen[6] = { 0, 1, 7, 100, 1472, 33 };
        static const ULONG kRb[4] = { 0, 4, 64, 2048 };
        static const ULONG kCb[4] = { 0, 8, 32, 128 };
        int v6 = op == 1;
        SOCKET sr = v6 ? W5.u6r : W5.u4r, ss = v6 ? W5.u6s : W5.u4s;
        if (sr == INVALID_SOCKET || ss == INVALID_SOCKET) { snprintf(v, vn, "udpmsg:%d:nosock", v6); return; }
        ws_drain_udp(sr);
        int lvl = v6 ? IPPROTO_IPV6 : IPPROTO_IP;
        DWORD on = b & 1, on2 = (b >> 1) & 1;
        int e1 = p_setsockopt(sr, lvl, v6 ? IPV6_PKTINFO : IP_PKTINFO, (const char *)&on, 4) ? p_WSAGetLastError() : 0;
        int e2 = p_setsockopt(sr, lvl, v6 ? IPV6_HOPLIMIT : IP_RECVTOS, (const char *)&on2, 4) ? p_WSAGetLastError() : 0;
        struct sockaddr_in6 dst;
        int dl = sizeof(dst);
        p_getsockname(sr, (struct sockaddr *)&dst, &dl);
        DWORD len = kLen[a % 6];
        for (DWORD i = 0; i < len; i++) W5.buf[i] = (BYTE)(i * 13 + a);
        int split = (int)((b >> 2) & 1);
        WSABUF wb[2] = { { split ? len / 2 : len, (CHAR *)W5.buf }, { len - len / 2, (CHAR *)W5.buf + len / 2 } };
        WSAMSG m;
        memset(&m, 0, sizeof(m));
        m.name = (LPSOCKADDR)&dst;
        m.namelen = dl;
        m.lpBuffers = wb;
        m.dwBufferCount = split ? 2 : 1;
        BYTE sctl[64];
        memset(sctl, 0, sizeof(sctl));
        if ((b >> 3) & 1) { /* ask for the loopback source address explicitly */
            m.Control.buf = (CHAR *)sctl;
            WSACMSGHDR *h = (WSACMSGHDR *)sctl;
            if (v6) {
                IN6_PKTINFO pi;
                memset(&pi, 0, sizeof(pi));
                pi.ipi6_addr.s6_addr[15] = 1;
                h->cmsg_level = IPPROTO_IPV6;
                h->cmsg_type = IPV6_PKTINFO;
                h->cmsg_len = WSA_CMSG_LEN(sizeof(pi));
                memcpy(WSA_CMSG_DATA(h), &pi, sizeof(pi));
                m.Control.len = (ULONG)WSA_CMSG_SPACE(sizeof(pi));
            } else {
                IN_PKTINFO pi;
                memset(&pi, 0, sizeof(pi));
                pi.ipi_addr.s_addr = 0x0100007Fu;
                h->cmsg_level = IPPROTO_IP;
                h->cmsg_type = IP_PKTINFO;
                h->cmsg_len = WSA_CMSG_LEN(sizeof(pi));
                memcpy(WSA_CMSG_DATA(h), &pi, sizeof(pi));
                m.Control.len = (ULONG)WSA_CMSG_SPACE(sizeof(pi));
            }
        }
        int rs = p_WSASendMsg(ss, &m, 0, &n1, NULL, NULL);
        int es = rs ? p_WSAGetLastError() : 0;
        int pv = ws_poll1(sr, POLLRDNORM, rs ? 0 : 2000);
        struct sockaddr_in6 from;
        memset(&from, 0, sizeof(from));
        BYTE rbuf[2048];
        memset(rbuf, 0, sizeof(rbuf));
        WSABUF rb = { kRb[c % 4], (CHAR *)rbuf };
        WSAMSG rm;
        memset(&rm, 0, sizeof(rm));
        memset(W5.ctl, 0, sizeof(W5.ctl));
        rm.name = (LPSOCKADDR)&from;
        rm.namelen = sizeof(from);
        rm.lpBuffers = &rb;
        rm.dwBufferCount = 1;
        rm.Control.buf = kCb[(c >> 2) % 4] ? (CHAR *)W5.ctl : NULL;
        rm.Control.len = kCb[(c >> 2) % 4];
        rm.dwFlags = (c >> 4) & 1 ? MSG_PEEK : 0;
        int rr = pv > 0 ? p_WSARecvMsg(sr, &rm, &n2, NULL, NULL) : -2;
        int er = rr == SOCKET_ERROR ? p_WSAGetLastError() : 0;
        ws_cmsg(&rm, s1, sizeof(s1));
        snprintf(v, vn, "udpmsg:%d,%lu,pk%lu,%lu,sc%lu,rb%lu,cb%lu,pe%lu:%d,%d:%d,%d,%lu:%X:%d,%d,%lu,f%lX,cl%lu,fr%d,%d:%08lX:%s", v6, H(len), H(on),
                 H(on2), H((b >> 3) & 1), H(kRb[c % 4]), H(kCb[(c >> 2) % 4]), H((c >> 4) & 1), e1, e2, rs, es, H(n1), pv, rr, er, H(n2),
                 H(rm.dwFlags), H(rm.Control.len), from.sin6_family, rm.namelen, H(afnv(rbuf, n2 < kRb[c % 4] ? n2 : kRb[c % 4])), s1);
    } else if (op == 2) {
        static const DWORD kSend[4] = { 0, 1, 5, 16 };
        ws_make_pair(kSend[a % 4], (int)(b & 1), (int)((b >> 1) & 1), s1, sizeof(s1));
        snprintf(v, vn, "pair:%lu,ua%lu,uc%lu:%s:%d", H(kSend[a % 4]), H(b & 1), H((b >> 1) & 1), s1, W5.c != INVALID_SOCKET);
    } else if (!pair && (op == 3 || op == 4 || op == 5 || op == 6 || op == 8)) {
        snprintf(v, vn, "nopair:%lu", H(op));
    } else if (op == 3) {
        static const int kN[5] = { 1, 10, 1000, 8000, 0 };
        SOCKET tx = (a & 1) ? W5.a : W5.c, rx = (a & 1) ? W5.c : W5.a;
        int n = kN[b % 5];
        for (int i = 0; i < n; i++) W5.buf[i] = (BYTE)(i * 7 + b);
        int rs = p_send(tx, (const char *)W5.buf, n, 0);
        int es = rs < 0 ? p_WSAGetLastError() : 0;
        int pv = ws_poll1(rx, POLLRDNORM, rs > 0 ? 2000 : 0);
        int pv2 = ws_poll1(rx, POLLRDNORM | POLLWRNORM, 0);
        int pk = -1;
        if ((c & 1) && pv > 0) pk = p_recv(rx, (char *)W5.buf, 64, MSG_PEEK);
        uint32_t h;
        int got = ws_recv_all(rx, rs > 0 ? rs : 0, 1000, &h);
        snprintf(v, vn, "tcpio:%lu,%d:%d,%d:pv%X,%X:pk%d:%d,%08lX", H(a & 1), n, rs, es, pv, pv2, pk, got, H(h));
    } else if (op == 4) {
        int k = (int)(a % 3);
        int rs = k == 0 ? p_shutdown(W5.c, SD_SEND) : k == 1 ? p_shutdown(W5.c, SD_BOTH) : p_shutdown(W5.c, 3);
        int es = rs ? p_WSAGetLastError() : 0;
        int pv = ws_poll1(W5.a, POLLRDNORM, k == 2 || rs ? 0 : 2000);
        int rr = pv > 0 ? p_recv(W5.a, (char *)W5.buf, 64, 0) : -2;
        int er = rr < 0 ? p_WSAGetLastError() : 0;
        int sr = p_send(W5.c, "x", 1, 0);
        int se = sr < 0 ? p_WSAGetLastError() : 0;
        int pc = ws_poll1(W5.c, POLLRDNORM | POLLWRNORM, 0);
        snprintf(v, vn, "shut:%d:%d,%d:pv%X:%d,%d:%d,%d:pc%X", k, rs, es, pv, rr, rr == -2 ? 0 : er, sr, se, pc);
        if (rr > 0) { uint32_t h; ws_recv_all(W5.a, 1 << 20, 0, &h); }
    } else if (op == 5) {
        int reuse = (int)(a & 1);
        int rs = p_shutdown(W5.a, SD_SEND);
        int pv = ws_poll1(W5.c, POLLRDNORM, 2000);
        uint32_t h;
        ws_recv_all(W5.c, 1 << 20, 0, &h); /* data still queued before the FIN */
        BOOL rd = p_DisconnectEx(W5.c, ws_ov(1, 0), reuse ? TF_REUSE_SOCKET : 0, 0);
        int ed = ws_overr(rd);
        int dd = ws_ovdone(ed, &W5.c, 1, &n1);
        snprintf(s1, sizeof(s1), "-");
        if (reuse && !dd && W5.c != INVALID_SOCKET) {
            /* a reused socket connects again (it stays bound) */
            SOCKET na = ws_sock(AF_INET, SOCK_STREAM);
            ws_close(&W5.a);
            BOOL ra = p_AcceptEx(W5.lis, na, W5.abuf, 0, WS_ADDRLEN, WS_ADDRLEN, &n2, ws_ov(0, 0));
            int ea = ws_overr(ra);
            BOOL rc = p_ConnectEx(W5.c, (const struct sockaddr *)&W5.lis_addr, sizeof(W5.lis_addr), NULL, 0, NULL, ws_ov(1, 0));
            int ec = ws_overr(rc);
            DWORD cb = 0, ab = 0;
            int dc = ws_ovdone(ec, &W5.c, 1, &cb), da = ws_ovdone(ea, &W5.lis, 0, &ab);
            W5.a = na;
            snprintf(s1, sizeof(s1), "re:%d,%d:%d,%d", ec, dc, ea, da);
            if (dc || da) ws_close_pair();
            else p_setsockopt(W5.a, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (const char *)&W5.lis, sizeof(SOCKET));
        } else {
            ws_close_pair();
        }
        snprintf(v, vn, "disc:%d:%d,pv%X:%d,%d:%s", reuse, rs, pv, ed, dd, s1);
    } else if (op == 6) {
        static const long kMask[4] = { FD_READ | FD_WRITE | FD_CLOSE, FD_READ, FD_WRITE | FD_CLOSE, FD_OOB | FD_ACCEPT | FD_CONNECT };
        SOCKET tg = (a & 1) ? W5.a : W5.c, pe = (a & 1) ? W5.c : W5.a;
        long mask = kMask[b % 4];
        int k = (int)(c % 3);
        ResetEvent(W5.nev);
        int rs = p_WSAEventSelect(tg, W5.nev, mask);
        int es = rs ? p_WSAGetLastError() : 0;
        int act = k == 1 ? p_send(pe, "hello", 5, 0) : k == 2 ? p_shutdown(pe, SD_SEND) : 0;
        int pv = ws_poll1(tg, POLLRDNORM, k ? 2000 : 0);
        int pw = ws_poll1(tg, POLLWRNORM, 0);
        u_long avail = 0;
        p_ioctlsocket(tg, FIONREAD, &avail);
        /* Network events may be recorded asynchronously: wait (at most 1 s) until the ones the socket's state implies
         * show up, and log only those, so the row never depends on timing. */
        long want = mask & ((avail ? FD_READ : 0) | (pv > 0 && (pv & POLLHUP) ? FD_CLOSE : 0) | (pw > 0 && (pw & POLLWRNORM) ? FD_WRITE : 0));
        long got = 0;
        int re = 0, ee = 0, er[3] = { -1, -1, -1 };
        DWORD t0 = GetTickCount();
        do {
            WSANETWORKEVENTS ne;
            memset(&ne, 0, sizeof(ne));
            re = p_WSAEnumNetworkEvents(tg, W5.nev, &ne);
            if (re) { ee = p_WSAGetLastError(); break; }
            static const int kBit[3] = { FD_READ_BIT, FD_WRITE_BIT, FD_CLOSE_BIT };
            for (int i = 0; i < 3; i++)
                if ((ne.lNetworkEvents & (1L << kBit[i])) && !(got & (1L << kBit[i]))) er[i] = ne.iErrorCode[kBit[i]];
            got |= ne.lNetworkEvents;
            if ((got & want) == want) break;
            Sleep(10);
        } while (GetTickCount() - t0 < 1000);
        p_WSAEventSelect(tg, NULL, 0);
        u_long nb = 0;
        p_ioctlsocket(tg, FIONBIO, &nb); /* back to blocking */
        uint32_t h;
        ws_recv_all(tg, 1 << 20, 0, &h);
        snprintf(v, vn, "evsel:%lu,%lX,%d:%d,%d:%d:pv%X,%X,a%d:%d,%d:want%lX,got%lX,r%d,w%d,c%d", H(a & 1), H((unsigned long)mask), k, rs, es, act, pv, pw,
                 avail != 0, re, ee, H((unsigned long)want), H((unsigned long)(got & want)), want & FD_READ ? er[0] : -1, want & FD_WRITE ? er[1] : -1,
                 want & FD_CLOSE ? er[2] : -1);
    } else if (op == 7) {
        SOCKET s = ws_bound(AF_INET, SOCK_DGRAM), dead = ws_bound(AF_INET, SOCK_DGRAM);
        if (s == INVALID_SOCKET || dead == INVALID_SOCKET) {
            snprintf(v, vn, "connreset:nosock");
            if (s != INVALID_SOCKET) p_closesocket(s);
            if (dead != INVALID_SOCKET) p_closesocket(dead);
            return;
        }
        struct sockaddr_in da, self;
        int dl = sizeof(da), sl = sizeof(self);
        p_getsockname(dead, (struct sockaddr *)&da, &dl);
        p_getsockname(s, (struct sockaddr *)&self, &sl);
        p_closesocket(dead); /* nobody listens on its port now */
        int k = (int)(a % 3); /* default (on), off, on */
        BOOL en = k != 1;
        DWORD rb = 0;
        int ri = k ? p_WSAIoctl(s, SIO_UDP_CONNRESET, &en, sizeof(en), NULL, 0, &rb, NULL, NULL) : 0;
        int ei = ri ? p_WSAGetLastError() : 0;
        int r1 = p_sendto(s, "ping", 4, 0, (const struct sockaddr *)&da, dl);
        int pv = ws_poll1(s, POLLRDNORM, en ? 1000 : 100);
        u_long nb = 1;
        p_ioctlsocket(s, FIONBIO, &nb);
        int r2 = p_recvfrom(s, (char *)W5.buf, 64, 0, NULL, NULL);
        int e2 = r2 < 0 ? p_WSAGetLastError() : 0;
        int r3 = p_sendto(s, "self", 4, 0, (const struct sockaddr *)&self, sl);
        int pv3 = ws_poll1(s, POLLRDNORM, 2000);
        int r4 = p_recvfrom(s, (char *)W5.buf, 64, 0, NULL, NULL);
        int e4 = r4 < 0 ? p_WSAGetLastError() : 0;
        p_closesocket(s);
        snprintf(v, vn, "connreset:%d:%d,%d:%d:pv%X:%d,%d:%d:pv%X:%d,%d", k, ri, ei, r1, pv, r2, e2, r3, pv3, r4, e4);
    } else if (op == 8) {
        static const DWORD kNb[4] = { 0, 100, 5000, 1 };
        static const DWORD kOff[5] = { 0, 10, 999, 1000, 2000 };
        SOCKET tx = (a & 1) ? W5.a : W5.c, rx = (a & 1) ? W5.c : W5.a;
        DWORD nb = kNb[b % 4], off = kOff[c % 5];
        char head[5] = "HEAD", tail[3] = "TL";
        TRANSMIT_FILE_BUFFERS tb = { (a & 2) ? head : NULL, (a & 2) ? 4u : 0u, (a & 4) ? tail : NULL, (a & 4) ? 2u : 0u };
        DWORD fl = (b >> 2) & 1 ? TF_WRITE_BEHIND : 0;
        if (!W5.file) { snprintf(v, vn, "tfile:nofile"); return; }
        BOOL rt = p_TransmitFile(tx, W5.file, nb, 0, ws_ov(1, off), (a & 6) ? &tb : NULL, fl);
        int et = ws_overr(rt);
        SOCKET txs = tx;
        int dt = ws_ovdone(et, &txs, 1, &n1);
        if (txs == INVALID_SOCKET) { if (tx == W5.a) W5.a = INVALID_SOCKET; else W5.c = INVALID_SOCKET; }
        DWORD body = off >= 1000 ? 0 : nb && nb < 1000 - off ? nb : 1000 - off;
        int want = (int)(tb.HeadLength + body + tb.TailLength);
        uint32_t h;
        int got = ws_recv_all(rx, want, 2000, &h);
        snprintf(v, vn, "tfile:%lu,%lu,%lu,h%lu,t%lu,f%lX:%d,%d,b%lu:%d/%d,%08lX", H(a & 1), H(nb), H(off), H(tb.HeadLength), H(tb.TailLength), H(fl),
                 et, dt, H(n1), got, want, H(h));
        if (got >= want) { ws_recv_all(rx, 1 << 20, 0, &h); }
    } else if (op == 9) {
        static const int kOpt[10][2] = { { SOL_SOCKET, SO_RCVBUF }, { SOL_SOCKET, SO_SNDBUF }, { SOL_SOCKET, SO_LINGER }, { IPPROTO_TCP, TCP_NODELAY },
                                         { SOL_SOCKET, SO_REUSEADDR }, { SOL_SOCKET, SO_EXCLUSIVEADDRUSE }, { IPPROTO_IP, IP_TOS },
                                         { IPPROTO_IPV6, IPV6_V6ONLY }, { 0x7777, 1 }, { SOL_SOCKET, SO_TYPE } };
        static const int kLen[4] = { 4, 1, 0, 8 };
        int six = (int)(a % 10), tcp = (int)((a >> 4) & 1);
        int v6 = kOpt[six][0] == IPPROTO_IPV6;
        SOCKET s = ws_sock(v6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM);
        if (s == INVALID_SOCKET) { snprintf(v, vn, "sockopt:%d:nosock", six); return; }
        BYTE ob[16];
        memset(ob, 0, sizeof(ob));
        int ol = (int)sizeof(ob);
        int g0 = p_getsockopt(s, kOpt[six][0], kOpt[six][1], (char *)ob, &ol);
        int ge0 = g0 ? p_WSAGetLastError() : 0;
        uint32_t v0 = 0;
        memcpy(&v0, ob, 4);
        DWORD val = (b % 3) == 0 ? 0 : (b % 3) == 1 ? 1 : 8192;
        if (kOpt[six][1] == SO_LINGER) { struct linger lg = { 1, (u_short)(b % 5) }; memcpy(ob, &lg, sizeof(lg)); }
        else memcpy(ob, &val, 4);
        int sl = kOpt[six][1] == SO_LINGER && kLen[c % 4] == 4 ? (int)sizeof(struct linger) : kLen[c % 4];
        int s0 = p_setsockopt(s, kOpt[six][0], kOpt[six][1], (const char *)ob, sl);
        int se = s0 ? p_WSAGetLastError() : 0;
        memset(ob, 0, sizeof(ob));
        ol = (c >> 2) & 1 ? 2 : (int)sizeof(ob); /* short optlen */
        int g1 = p_getsockopt(s, kOpt[six][0], kOpt[six][1], (char *)ob, &ol);
        int ge1 = g1 ? p_WSAGetLastError() : 0;
        uint32_t v1 = 0;
        memcpy(&v1, ob, 4);
        ws_close(&s);
        snprintf(v, vn, "sockopt:%d,%s,%lu,sl%d:%d,%d,%lX:%d,%d:%d,%d,ol%d,%lX", six, tcp ? "tcp" : "udp", H(val), sl, g0, ge0, g0 ? 0UL : H(v0), s0, se, g1,
                 ge1, ol, g1 ? 0UL : H(v1));
    } else if (op == 10) {
        int k = (int)(a % 8);
        WSAPOLLFD p[3];
        memset(p, 0, sizeof(p));
        SOCKET u = ws_sock(AF_INET, SOCK_DGRAM);
        ULONG nfds = 1;
        p[0].fd = u;
        p[0].events = POLLRDNORM | POLLWRNORM;
        if (k == 1) p[0].fd = INVALID_SOCKET;
        else if (k == 2) p[0].events = POLLPRI;
        else if (k == 3) p[0].events = 0;
        else if (k == 4) { p[0].fd = W5.lis; p[0].events = POLLRDNORM; }
        else if (k == 5) { p[1].fd = INVALID_SOCKET; p[1].events = POLLRDNORM; p[2].fd = W5.lis; p[2].events = POLLRDNORM | POLLWRNORM; nfds = 3; }
        else if (k == 6) nfds = 0;
        else if (k == 7) p[0].events = (SHORT)(POLLRDNORM | 0x4000);
        int r = k == 6 && (b & 1) ? p_WSAPoll(NULL, 1, 0) : p_WSAPoll(p, nfds, 0);
        int e = r < 0 ? p_WSAGetLastError() : 0;
        ws_close(&u);
        snprintf(v, vn, "poll:%d,%lu:%d,%d:%X,%X,%X", k, H(nfds), r, e, (unsigned)(USHORT)p[0].revents, (unsigned)(USHORT)p[1].revents,
                 (unsigned)(USHORT)p[2].revents);
    } else if (op == 11) {
        int k = (int)(a % 6);
        WSAMSG m;
        WSABUF wb = { 4, (CHAR *)"abcd" };
        struct sockaddr_in dst;
        memset(&m, 0, sizeof(m));
        int dl = sizeof(dst);
        p_getsockname(W5.u4r, (struct sockaddr *)&dst, &dl);
        m.name = (LPSOCKADDR)&dst;
        m.namelen = dl;
        m.lpBuffers = &wb;
        m.dwBufferCount = 1;
        SOCKET s = W5.u4s;
        int r, e;
        if (k == 0) r = p_WSASendMsg(s, NULL, 0, &n1, NULL, NULL);
        else if (k == 1) { m.namelen = 3; r = p_WSASendMsg(s, &m, 0, &n1, NULL, NULL); }
        else if (k == 2) {
            memset(W5.ctl, 0, sizeof(W5.ctl));
            ((WSACMSGHDR *)W5.ctl)->cmsg_len = 400; /* longer than the buffer */
            m.Control.buf = (CHAR *)W5.ctl;
            m.Control.len = 16;
            r = p_WSASendMsg(s, &m, 0, &n1, NULL, NULL);
        } else if (k == 3) r = p_WSASendMsg(pair ? W5.c : s, &m, 0, &n1, NULL, NULL); /* a stream socket */
        else if (k == 4) r = p_WSASendMsg(s, &m, MSG_OOB, &n1, NULL, NULL);
        else {
            memset(&m, 0, sizeof(m));
            m.lpBuffers = &wb;
            m.dwBufferCount = 1;
            wb.buf = (CHAR *)W5.buf;
            SOCKET t = pair ? W5.a : W5.lis;
            u_long nb = 1;
            p_ioctlsocket(t, FIONBIO, &nb); /* a stream socket may wait for data instead of failing: never block */
            r = p_WSARecvMsg(t, &m, &n2, NULL, NULL);
            e = r ? p_WSAGetLastError() : 0;
            nb = 0;
            p_ioctlsocket(t, FIONBIO, &nb);
            snprintf(v, vn, "msgerr:%d,p%d:%d,%d", k, pair, r, e);
            return;
        }
        e = r ? p_WSAGetLastError() : 0;
        ws_drain_udp(W5.u4r);
        snprintf(v, vn, "msgerr:%d,p%d:%d,%d", k, pair, r, e);
    } else if (op == 12) {
        int k = (int)(a % 5);
        SOCKET s = k == 0 ? ws_sock(AF_INET, SOCK_STREAM) : ws_bound(AF_INET, SOCK_STREAM);
        SOCKET t = ws_sock(AF_INET, SOCK_STREAM);
        BOOL r = FALSE;
        int e = 0, dd = -1;
        if (k == 0 || k == 1) { /* ConnectEx on an unbound socket / to an IPv6 address from an IPv4 socket */
            struct sockaddr_in6 a6;
            ws_lo6(&a6);
            r = k == 0 ? p_ConnectEx(s, (const struct sockaddr *)&W5.lis_addr, sizeof(W5.lis_addr), NULL, 0, NULL, ws_ov(1, 0))
                       : p_ConnectEx(s, (const struct sockaddr *)&a6, sizeof(a6), NULL, 0, NULL, ws_ov(1, 0));
            e = ws_overr(r);
            dd = ws_ovdone(e, &s, 1, &n1);
        } else if (k == 2) { /* AcceptEx on a socket that is not listening */
            r = p_AcceptEx(s, t, W5.abuf, 0, WS_ADDRLEN, WS_ADDRLEN, &n1, ws_ov(0, 0));
            e = ws_overr(r);
            dd = ws_ovdone(e, &s, 0, &n1);
        } else if (k == 3) { /* address lengths below the minimum */
            r = p_AcceptEx(W5.lis, t, W5.abuf, 0, 8, 8, &n1, ws_ov(0, 0));
            e = ws_overr(r);
            dd = ws_ovdone(e, &W5.lis, 0, &n1);
        } else { /* SO_UPDATE_ACCEPT_CONTEXT on a socket that was never accepted */
            r = p_setsockopt(t, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (const char *)&W5.lis, sizeof(SOCKET)) == 0;
            e = r ? 0 : p_WSAGetLastError();
        }
        ws_close(&s);
        ws_close(&t);
        snprintf(v, vn, "ctxerr:%d:%d,%d", k, e, dd);
    } else {
        SOCKET s = ws_sock(AF_INET, SOCK_STREAM);
        if (s == INVALID_SOCKET) { snprintf(v, vn, "nbconn:nosock"); return; }
        u_long nb = 1;
        p_ioctlsocket(s, FIONBIO, &nb);
        int r = p_connect(s, (const struct sockaddr *)&W5.lis_addr, sizeof(W5.lis_addr));
        int e = r ? p_WSAGetLastError() : 0;
        int r2 = p_connect(s, (const struct sockaddr *)&W5.lis_addr, sizeof(W5.lis_addr)); /* again while pending or done */
        int e2 = r2 ? p_WSAGetLastError() : 0;
        int pv = ws_poll1(s, POLLWRNORM, 2000);
        int r3 = p_connect(s, (const struct sockaddr *)&W5.lis_addr, sizeof(W5.lis_addr));
        int e3 = r3 ? p_WSAGetLastError() : 0;
        int pl = ws_poll1(W5.lis, POLLRDNORM, 2000);
        struct sockaddr_in pa;
        int al = sizeof(pa);
        SOCKET ac = pl > 0 ? p_accept(W5.lis, (struct sockaddr *)&pa, &al) : INVALID_SOCKET;
        int same = ac != INVALID_SOCKET && pa.sin_addr.s_addr == 0x0100007Fu && pa.sin_port == ws_port(s);
        ws_close(&ac);
        ws_close(&s);
        /* the second connect races the handshake (WSAEALREADY while pending, WSAEISCONN once done): both log as "busy" */
        int busy = !r2 || e2 == WSAEALREADY || e2 == WSAEINVAL || e2 == WSAEISCONN;
        snprintf(v, vn, "nbconn:%d,%d:%s:pv%X:%d,%d:pl%X:%d", r, e, busy ? "busy" : "err", pv, r3, e3, pl, same);
    }
}

static void fuzz_ws2_ext_io(void)
{
    const uint64_t seed = 0x8805B5E7D0000005ULL;
    HMODULE mw = LoadLibraryA("ws2_32.dll"), mm = LoadLibraryA("mswsock.dll");
    char stage[48] = "noapi";
    int ok = 0, started = 0;
    WSADATA wd;
    LOAD(mw, WSAStartup); LOAD(mw, WSACleanup); LOAD(mw, WSASocketW); LOAD(mw, closesocket); LOAD(mw, bind); LOAD(mw, listen);
    LOAD(mw, connect); LOAD(mw, accept); LOAD(mw, getsockname); LOAD(mw, getpeername); LOAD(mw, setsockopt); LOAD(mw, getsockopt);
    LOAD(mw, ioctlsocket); LOAD(mw, WSAIoctl); LOAD(mw, send); LOAD(mw, recv); LOAD(mw, sendto); LOAD(mw, recvfrom); LOAD(mw, shutdown);
    LOAD(mw, WSAPoll); LOAD(mw, WSAEventSelect); LOAD(mw, WSAEnumNetworkEvents); LOAD(mw, WSAGetLastError); LOAD(mw, WSAGetOverlappedResult);
    LOAD(mw, WSASendMsg);
    (void)mm;
    memset(&W5, 0, sizeof(W5));
    W5.lis = W5.u4r = W5.u4s = W5.u6r = W5.u6s = W5.c = W5.a = INVALID_SOCKET;
    if (p_WSAStartup && p_WSACleanup && p_WSASocketW && p_closesocket && p_bind && p_listen && p_connect && p_accept && p_getsockname &&
        p_getpeername && p_setsockopt && p_getsockopt && p_ioctlsocket && p_WSAIoctl && p_send && p_recv && p_sendto && p_recvfrom &&
        p_shutdown && p_WSAPoll && p_WSAEventSelect && p_WSAEnumNetworkEvents && p_WSAGetLastError && p_WSAGetOverlappedResult && p_WSASendMsg) {
        int e = p_WSAStartup(MAKEWORD(2, 2), &wd);
        started = !e;
        snprintf(stage, sizeof(stage), "nowsa:%d", e);
    }
    if (started) {
        static const GUID kG[5] = { WSAID_WSARECVMSG, WSAID_ACCEPTEX, WSAID_GETACCEPTEXSOCKADDRS, WSAID_CONNECTEX, WSAID_DISCONNECTEX };
        static const GUID kTf = WSAID_TRANSMITFILE;
        void *const dst[5] = { &p_WSARecvMsg, &p_AcceptEx, &p_GetAcceptExSockaddrs, &p_ConnectEx, &p_DisconnectEx };
        W5.lis = ws_bound(AF_INET, SOCK_STREAM);
        int ext = W5.lis != INVALID_SOCKET;
        for (int i = 0; i < 6 && ext; i++) {
            void *fp = NULL;
            DWORD rb = 0;
            GUID g = i < 5 ? kG[i] : kTf;
            ext = !p_WSAIoctl(W5.lis, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof(g), &fp, sizeof(fp), &rb, NULL, NULL) && fp;
            memcpy(i < 5 ? dst[i] : (void *)&p_TransmitFile, &fp, sizeof(fp));
        }
        int dl = sizeof(W5.lis_addr);
        int lst = ext && !p_listen(W5.lis, 8) && !p_getsockname(W5.lis, (struct sockaddr *)&W5.lis_addr, &dl);
        W5.u4r = ws_bound(AF_INET, SOCK_DGRAM);
        W5.u4s = ws_bound(AF_INET, SOCK_DGRAM);
        W5.u6r = ws_bound(AF_INET6, SOCK_DGRAM);
        W5.u6s = ws_bound(AF_INET6, SOCK_DGRAM);
        u_long nb = 1;
        if (W5.u4r != INVALID_SOCKET) p_ioctlsocket(W5.u4r, FIONBIO, &nb);
        if (W5.u6r != INVALID_SOCKET) p_ioctlsocket(W5.u6r, FIONBIO, &nb);
        W5.ev[0] = CreateEventW(NULL, TRUE, FALSE, NULL);
        W5.ev[1] = CreateEventW(NULL, TRUE, FALSE, NULL);
        W5.nev = CreateEventW(NULL, TRUE, FALSE, NULL);
        /* TransmitFile source: 1,000 pattern bytes in a temporary file deleted on close */
        WCHAR tp[MAX_PATH + 20];
        DWORD tl = GetTempPathW(MAX_PATH, tp);
        if (tl && tl < MAX_PATH) {
            wcscat(tp, L"sw88_tf.tmp");
            HANDLE f = CreateFileW(tp, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                BYTE fb[1000];
                DWORD wr = 0;
                for (int i = 0; i < 1000; i++) fb[i] = (BYTE)(i * 31 + 7);
                if (WriteFile(f, fb, sizeof(fb), &wr, NULL) && wr == sizeof(fb)) W5.file = f;
                else CloseHandle(f);
            }
        }
        ok = ext && lst && W5.u4r != INVALID_SOCKET && W5.u4s != INVALID_SOCKET && W5.ev[0] && W5.ev[1] && W5.nev;
        snprintf(stage, sizeof(stage), "nosock:%d,%d,%d,%d", ext, lst, W5.u4r != INVALID_SOCKET, W5.u4s != INVALID_SOCKET);
    }
    run_domain("ws2_ext_io", seed, 14, ok, stage, ws_step);
    if (started) {
        ws_close_pair();
        ws_close(&W5.lis);
        ws_close(&W5.u4r);
        ws_close(&W5.u4s);
        ws_close(&W5.u6r);
        ws_close(&W5.u6s);
        p_WSACleanup();
    }
    for (int i = 0; i < 2; i++)
        if (W5.ev[i]) CloseHandle(W5.ev[i]);
    if (W5.nev) CloseHandle(W5.nev);
    if (W5.file) CloseHandle(W5.file);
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
    printf("# sweep88_oracle: 5 stateful NT-Registry/Console-ScreenBuffer-Input/User32-Hooks-Messages/OLE-Variant-Conversions/"
           "Winsock-Extended-IO fuzzers x 200 steps = 1000 transitions\n");
    fuzz_nt_reg_tx();
    fuzz_k32_console();
    fuzz_u32_msg_hook();
    fuzz_ole_var_conv();
    fuzz_ws2_ext_io();
    fflush(stdout);
    return 0;
}
