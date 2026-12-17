/*
 * sweep86_oracle.c - Sweep Pack 86: NTDLL-Token-Security/User32-Cursor-Icon/Kernel32-Pipe-TempPath-Dir/
 *                    WS2-UDP-TCP-Loopback/GDI-Poly-Ellipse-Raster Fuzzer #52
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.nt_sec_tok  (200 steps): NtOpenProcessTokenEx/NtOpenThreadTokenEx (with SetThreadToken impersonation,
 *                                    always reverted), NtDuplicateToken (primary/impersonation, SQOS levels,
 *                                    EffectiveOnly), NtQueryInformationToken over 16 classes and invalid ones with
 *                                    zero/short/need-1/full buffers, NtAdjustPrivilegesToken on a duplicate only,
 *                                    absolute SD + ACL building (InitializeAcl, AddAccessAllowed/DeniedAceEx,
 *                                    Set*Dacl/Owner/Group), MakeSelfRelativeSD, GetSecurityDescriptorControl and
 *                                    AccessCheck. Logged: statuses, lengths, counts, attributes, privilege LUIDs and
 *                                    well-known SIDs; machine SIDs (domain part), logon SIDs and all LUIDs never.
 *   2. fuzz.u32_cur_ico (200 steps): CreateIconIndirect, CreateIconFromResourceEx (icon/cursor, 1/32 bpp, versions,
 *                                    truncated), CopyImage (RETURNORG/DELETEORG/MONOCHROME/CREATEDIBSECTION),
 *                                    GetIconInfo/GetIconInfoExW, DestroyIcon/DestroyCursor (also the active cursor
 *                                    and shared icons), SetCursor/GetCursor (invalid handle), DrawIconEx and
 *                                    DrawStateW (icon/bitmap, DSS_*) onto a 48x48 32bpp DIB section (pixel hashes)
 *   3. fuzz.k32_proc_io (200 steps): overlapped named pipes (byte/message type and read modes, NOWAIT, instances,
 *                                    quotas), ConnectNamedPipe/DisconnectNamedPipe, zero-byte and partial message
 *                                    I/O, PeekNamedPipe, Set/GetNamedPipeHandleStateW, GetNamedPipeInfo,
 *                                    TransactNamedPipe, broken pipes, anonymous pipes (CreatePipe), disk-file
 *                                    rejection; GetTempPathW/GetTempPath2W with TMP/TEMP variants (restored),
 *                                    GetDiskFreeSpace(Ex)W roots, CreateDirectoryW with invalid NTFS names, streams
 *                                    and \\?\ names in a pack directory. Pending I/O is cancelled at once: no step waits.
 *   4. fuzz.ws2_udp_ov  (200 steps): loopback-only Winsock2: UDP connect to 0.0.0.0/[::]/AF_UNSPEC/127.0.0.2/port 0,
 *                                    sendto/WSASendTo (overlapped) up to 70000 bytes, recvfrom after select, ICMP
 *                                    port-unreachable resets with SIO_UDP_CONNRESET on/off, get/setsockopt (SO_TYPE,
 *                                    SO_ERROR, SO_MAX_MSG_SIZE, IP_TTL, IPV6_V6ONLY, ...), WSAIoctl FIONBIO/FIONREAD,
 *                                    bind conflicts, overlapped WSARecvFrom completion/cancel, a TCP pair. Ports and
 *                                    addresses are never logged (only "matches the pack socket" flags).
 *   5. fuzz.gdi_poly_el (200 steps): GDI Rectangle/RoundRect/Ellipse/Arc/Chord/Pie/Polygon/PolyPolygon/Polyline/
 *                                    PolyBezier/SetPixel/GetPixel with carried ROP2, poly fill mode, arc direction,
 *                                    graphics mode and world transform onto a 64x64 32bpp DIB section; every step
 *                                    logs the CRC32 of the whole pixel buffer.
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, LUIDs, ports, user names, machine SIDs, temp or profile paths, free
 * space or the current time. No step blocks: sockets are read only after select, pipes are overlapped and
 * anonymous pipes are peeked before reads and kept far below their quota.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357383653574545ULL;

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

static ULONG get32(const BYTE *p) { ULONG x; memcpy(&x, p, 4); return x; }

static const char *okerr(BOOL r, DWORD e, char *o, size_t on)
{
    if (r) snprintf(o, on, "1");
    else snprintf(o, on, "0/%lu", H(e));
    return o;
}

/* =========================================================================
 * DOMAIN 1: ntdll tokens (open/duplicate/query/adjust) and advapi32 SD/ACL/AccessCheck (200 steps)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;
typedef struct { ULONG Length; HANDLE RootDirectory; void *ObjectName; ULONG Attributes; void *Sd, *Qos; } SW_OA;
typedef struct { DWORD Length; int ImpersonationLevel; BOOLEAN ContextTrackingMode, EffectiveOnly; } SW_SQOS;

static SW_NTSTATUS (WINAPI *p_NtOpenProcessTokenEx)(HANDLE, ACCESS_MASK, ULONG, HANDLE *);
static SW_NTSTATUS (WINAPI *p_NtOpenThreadTokenEx)(HANDLE, ACCESS_MASK, BOOLEAN, ULONG, HANDLE *);
static SW_NTSTATUS (WINAPI *p_NtDuplicateToken)(HANDLE, ACCESS_MASK, SW_OA *, BOOLEAN, int, HANDLE *);
static SW_NTSTATUS (WINAPI *p_NtQueryInformationToken)(HANDLE, int, void *, ULONG, ULONG *);
static SW_NTSTATUS (WINAPI *p_NtAdjustPrivilegesToken)(HANDLE, BOOLEAN, TOKEN_PRIVILEGES *, ULONG, TOKEN_PRIVILEGES *, ULONG *);
static SW_NTSTATUS (WINAPI *p_NtClose)(HANDLE);
static BOOL (WINAPI *p_SetThreadToken)(PHANDLE, HANDLE);
static BOOL (WINAPI *p_AccessCheck)(PSECURITY_DESCRIPTOR, HANDLE, DWORD, PGENERIC_MAPPING, PPRIVILEGE_SET, LPDWORD, LPDWORD, LPBOOL);
static BOOL (WINAPI *p_MakeSelfRelativeSD)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR, LPDWORD);
static BOOL (WINAPI *p_AddAccessAllowedAceEx)(PACL, DWORD, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_AddAccessDeniedAceEx)(PACL, DWORD, DWORD, DWORD, PSID);
static BOOL (WINAPI *p_GetSecurityDescriptorControl)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR_CONTROL, LPDWORD);
static BOOL (WINAPI *p_InitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
static BOOL (WINAPI *p_SetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorOwner)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static BOOL (WINAPI *p_SetSecurityDescriptorGroup)(PSECURITY_DESCRIPTOR, PSID, BOOL);
static BOOL (WINAPI *p_InitializeAcl)(PACL, DWORD, DWORD);
static BOOL (WINAPI *p_IsValidSecurityDescriptor)(PSECURITY_DESCRIPTOR);
static DWORD (WINAPI *p_GetSecurityDescriptorLength)(PSECURITY_DESCRIPTOR);

/* Well-known SIDs as little-endian DWORDs: Everyone, BUILTIN\Administrators, BUILTIN\Users, LocalSystem, Null. */
static DWORD kSidEveryone[3] = { 0x00000101, 0x01000000, 0 };
static DWORD kSidAdmins[4] = { 0x00000201, 0x05000000, 32, 544 };
static DWORD kSidUsers[4] = { 0x00000201, 0x05000000, 32, 545 };
static DWORD kSidSystem[3] = { 0x00000101, 0x05000000, 18 };
static DWORD kSidNull[3] = { 0x00000101, 0, 0 };
static PSID const kSids[5] = { kSidEveryone, kSidAdmins, kSidUsers, kSidSystem, kSidNull };

static const int kTokCls[18] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 18, 19, 20, 25, 0, 200 };
static const ACCESS_MASK kTokAcc[6] = { TOKEN_QUERY, TOKEN_QUERY | TOKEN_QUERY_SOURCE, TOKEN_QUERY | TOKEN_DUPLICATE,
                                        TOKEN_DUPLICATE, 0, TOKEN_ADJUST_PRIVILEGES };
static const DWORD kPrivLuid[8] = { 19 /* Shutdown */, 23 /* ChangeNotify */, 25 /* Undock */, 33 /* IncWorkingSet */,
                                    34 /* TimeZone */, 20 /* Debug */, 7 /* Tcb */, 999 };

static struct {
    HANDLE tok[3]; /* 0: process token, 1: primary duplicate (adjusted), 2: impersonation duplicate */
    ACCESS_MASK tok0_acc;
    SECURITY_DESCRIPTOR sd;
    union { DWORD align; BYTE b[65536]; } acl;
    union { DWORD align; BYTE b[4096]; } rel;
    union { ULONG64 align; BYTE b[8192]; } q;
} S1;

static void tok_close(int i)
{
    if (S1.tok[i]) p_NtClose(S1.tok[i]);
    S1.tok[i] = NULL;
}

/* SID shape: well-known SIDs in full; machine/domain SIDs keep only RIDs below 1000; logon SIDs are named only. */
static int in_q(const BYTE *p, size_t n, const BYTE *end) { return p >= S1.q.b && p <= end && (size_t)(end - p) >= n; }

static void sid_desc(const BYTE *sid, const BYTE *end, char *o, size_t on)
{
    if (!sid || !in_q(sid, 8, end)) { snprintf(o, on, "nosid"); return; }
    int n = sid[1];
    if (sid + 8 + 4 * n > end || n > 15) { snprintf(o, on, "badsid"); return; }
    DWORD s0 = n ? get32(sid + 8) : 0, last = n ? get32(sid + 8 + 4 * (n - 1)) : 0;
    if (n >= 2 && s0 == 21) {
        if (last < 1000) snprintf(o, on, "S%u-%d-21-D-%lu", sid[7], n, H(last));
        else snprintf(o, on, "S%u-%d-21-D-U", sid[7], n);
        return;
    }
    if (n >= 1 && s0 == 5 && sid[7] == 5) { snprintf(o, on, "S5-%d-logon", n); return; }
    size_t k = (size_t)snprintf(o, on, "S%u", sid[7]);
    for (int i = 0; i < n && k < on; i++) k += (size_t)snprintf(o + k, on - k, "-%lu", H(get32(sid + 8 + 4 * i)));
}

static void tok_summary(int cls, ULONG len, char *o, size_t on)
{
    const BYTE *b = S1.q.b, *end = S1.q.b + (len < sizeof(S1.q.b) ? len : sizeof(S1.q.b));
    char sd[48];
    o[0] = 0;
    if (cls == 1 || cls == 4 || cls == 5 || cls == 25) {
        const BYTE *sid = NULL;
        memcpy(&sid, b, sizeof(sid));
        sid_desc(sid, end, sd, sizeof(sd));
        if (cls == 1 || cls == 25) snprintf(o, on, "%s,a%lX", sd, H(get32(b + sizeof(void *))));
        else snprintf(o, on, "%s", sd);
    } else if (cls == 2 || cls == 11) {
        DWORD n = get32(b), en = 0, integ = 0;
        uint32_t h = 2166136261u;
        size_t stride = 2 * sizeof(void *), base = sizeof(void *); /* SID_AND_ATTRIBUTES array after the count */
        for (DWORD i = 0; i < n && i < 256 && b + base + (i + 1) * stride <= end; i++) {
            const BYTE *e = b + base + i * stride, *sid = NULL;
            DWORD at = get32(e + sizeof(void *));
            memcpy(&sid, e, sizeof(sid));
            sid_desc(sid, end, sd, sizeof(sd));
            h = fnv_acc(fnv_acc(h, sd, strlen(sd)), &at, 4);
            en += (at & SE_GROUP_ENABLED) != 0;
            integ += (at & SE_GROUP_INTEGRITY) != 0;
        }
        snprintf(o, on, "n%lu,en%lu,int%lu,%08lX", H(n), H(en), H(integ), H(h));
    } else if (cls == 3) {
        DWORD n = get32(b), en = 0;
        uint32_t h = 2166136261u;
        for (DWORD i = 0; i < n && i < 64 && b + 4 + (i + 1) * 12 <= end; i++) {
            DWORD lo = get32(b + 4 + i * 12), at = get32(b + 4 + i * 12 + 8);
            h = fnv_acc(fnv_acc(h, &lo, 4), &at, 4);
            en += (at & SE_PRIVILEGE_ENABLED) != 0;
        }
        snprintf(o, on, "n%lu,en%lu,%08lX", H(n), H(en), H(h));
    } else if (cls == 6) {
        const BYTE *acl = NULL;
        memcpy(&acl, b, sizeof(acl));
        if (!acl || !in_q(acl, 8, end)) { snprintf(o, on, "nodacl"); return; }
        USHORT cnt;
        memcpy(&cnt, acl + 4, 2);
        size_t k = (size_t)snprintf(o, on, "rev%u,n%u", acl[0], cnt);
        const BYTE *ace = acl + 8;
        for (USHORT i = 0; i < cnt && i < 6 && in_q(ace, 8, end) && k < on; i++) {
            USHORT asz;
            memcpy(&asz, ace + 2, 2);
            sid_desc(ace + 8, end, sd, sizeof(sd));
            k += (size_t)snprintf(o + k, on - k, "|t%u,f%X,m%lX,%s", ace[0], ace[1], H(get32(ace + 4)), sd);
            if (asz < 8) break;
            ace += asz;
        }
    } else if (cls == 7) {
        char nm[9];
        for (int i = 0; i < 8; i++) nm[i] = (b[i] >= 0x20 && b[i] < 0x7F) ? (char)b[i] : '.';
        nm[8] = 0;
        snprintf(o, on, "src'%s'", nm);
    } else if (cls == 8 || cls == 9 || cls == 12 || cls == 18 || cls == 20) {
        snprintf(o, on, "v%lu", H(get32(b)));
    } else if (cls == 10) {
        /* TOKEN_STATISTICS minus the LUIDs */
        snprintf(o, on, "exp%lX,t%lu,l%lu,dc%lu,da%lu,g%lu,p%lu", H(get32(b + 20)), H(get32(b + 24)), H(get32(b + 28)),
                 H(get32(b + 32)), H(get32(b + 36)), H(get32(b + 40)), H(get32(b + 44)));
    } else if (cls == 19) {
        HANDLE h = NULL;
        memcpy(&h, b, sizeof(h));
        snprintf(o, on, "linked%d", h != NULL);
        if (h) p_NtClose(h);
    }
}

/* Absolute SD state: DACL on the pack ACL, owner Administrators, group Users. */
static void sd_reset(void)
{
    p_InitializeSecurityDescriptor(&S1.sd, SECURITY_DESCRIPTOR_REVISION);
    p_InitializeAcl((PACL)S1.acl.b, 256, ACL_REVISION);
    p_SetSecurityDescriptorDacl(&S1.sd, TRUE, (PACL)S1.acl.b, FALSE);
    p_SetSecurityDescriptorOwner(&S1.sd, kSidAdmins, FALSE);
    p_SetSecurityDescriptorGroup(&S1.sd, kSidUsers, FALSE);
}

static void acl_info(char *o, size_t on)
{
    USHORT sz, cnt;
    memcpy(&sz, S1.acl.b + 2, 2);
    memcpy(&cnt, S1.acl.b + 4, 2);
    snprintf(o, on, "acl%u,%u,%u", S1.acl.b[0], sz, cnt);
}

static void tok_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char r1[24], ai[32];
    int s = (int)(a % 3);
    if (op == 0) {
        static const ULONG kAttr[4] = { 0, 2 /* OBJ_INHERIT */, 0x200 /* OBJ_KERNEL_HANDLE */, 0x40 /* OBJ_CASE_INSENSITIVE */ };
        ACCESS_MASK acc = kTokAcc[b % 6];
        HANDLE proc = (c % 3) == 0 ? GetCurrentProcess() : (c % 3) == 1 ? (HANDLE)(LONG_PTR)-2 /* thread pseudo */ : NULL;
        HANDLE h = NULL;
        SW_NTSTATUS st = p_NtOpenProcessTokenEx(proc, acc, kAttr[d % 4], &h);
        if (st >= 0 && h) { tok_close(0); S1.tok[0] = h; S1.tok0_acc = acc; }
        snprintf(v, vn, "open:p%lu,acc%lX,at%lX:%08lX:%d", H(c % 3), H(acc), H(kAttr[d % 4]), H(st), h != NULL);
    } else if (op == 1) {
        /* thread token without and with impersonation (always reverted before the step ends) */
        int imp = (b & 1) && S1.tok[2];
        BOOL si = imp ? p_SetThreadToken(NULL, S1.tok[2]) : FALSE;
        HANDLE h = NULL;
        SW_NTSTATUS st = p_NtOpenThreadTokenEx(GetCurrentThread(), TOKEN_QUERY, (BOOLEAN)(c & 1), 0, &h);
        ULONG lvl = 0xDEAD, typ = 0xDEAD, rl = 0;
        if (st >= 0 && h) {
            p_NtQueryInformationToken(h, 9, &lvl, 4, &rl);
            p_NtQueryInformationToken(h, 8, &typ, 4, &rl);
            p_NtClose(h);
        }
        if (imp) p_SetThreadToken(NULL, NULL);
        snprintf(v, vn, "thread:imp%d,%d,self%lu:%08lX:lvl%lX,t%lX", imp, si, H(c & 1), H(st), H(lvl), H(typ));
    } else if (op == 2) {
        static const int kLvl[5] = { 0, 1, 2, 3, 7 };
        static const int kType[3] = { 1 /* Primary */, 2 /* Impersonation */, 3 };
        SW_OA oa;
        SW_SQOS q;
        int type = kType[b % 3], lvl = kLvl[c % 5], useq = (d & 3) != 0;
        BOOLEAN eff = (BOOLEAN)((d >> 2) & 1);
        memset(&oa, 0, sizeof(oa));
        memset(&q, 0, sizeof(q));
        oa.Length = sizeof(oa);
        q.Length = sizeof(q);
        q.ImpersonationLevel = lvl;
        if (useq) oa.Qos = &q;
        HANDLE h = NULL, src = S1.tok[s];
        SW_NTSTATUS st = p_NtDuplicateToken(src, TOKEN_ALL_ACCESS, (d & 8) ? NULL : &oa, eff, type, &h);
        int slot = type == 1 ? 1 : 2;
        if (st >= 0 && h && type != 3) { tok_close(slot); S1.tok[slot] = h; }
        else if (h) p_NtClose(h);
        snprintf(v, vn, "dup:src%d%s,t%d,l%d,q%d,oa%d,eff%d:%08lX:%d", s, src ? "" : "null", type, lvl, useq, (d & 8) == 0,
                 eff, H(st), h != NULL);
    } else if (op >= 3 && op <= 6) {
        int cls = kTokCls[b % 18];
        uint32_t m = c % 4;
        ULONG need = 0, rl = 0xDEAD, len;
        if (m == 0) len = 0;
        else if (m == 1) len = 4;
        else if (m == 2) {
            p_NtQueryInformationToken(S1.tok[s], cls, NULL, 0, &need);
            len = need ? need - 1 : 0;
        } else len = sizeof(S1.q.b);
        if (len > sizeof(S1.q.b)) len = sizeof(S1.q.b);
        memset(S1.q.b, 0, sizeof(S1.q.b));
        SW_NTSTATUS st = p_NtQueryInformationToken(S1.tok[s], cls, len ? S1.q.b : NULL, len, (d & 7) ? &rl : NULL);
        char sm[200] = "-";
        if (st >= 0 && len) tok_summary(cls, len, sm, sizeof(sm));
        snprintf(v, vn, "query:t%d%s,c%d,m%lu:%08lX:rl%lX:%s", s, S1.tok[s] ? "" : "null", cls, H(m), H(st), H((d & 7) ? rl : 0), sm);
    } else if (op == 7) {
        /* only the primary duplicate is ever changed; the process token only when opened without ADJUST access */
        static const DWORD kAt[4] = { 0, SE_PRIVILEGE_ENABLED, SE_PRIVILEGE_REMOVED, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        int use0 = (a & 4) && !(S1.tok0_acc & TOKEN_ADJUST_PRIVILEGES);
        HANDLE h = use0 ? S1.tok[0] : S1.tok[1];
        union { TOKEN_PRIVILEGES tp; BYTE b[64]; } in, prev;
        int n = 1 + (int)(b % 3);
        memset(&in, 0, sizeof(in));
        memset(&prev, 0xCC, sizeof(prev));
        in.tp.PrivilegeCount = (DWORD)n;
        for (int i = 0; i < n; i++) {
            LUID_AND_ATTRIBUTES la;
            la.Luid.LowPart = kPrivLuid[(c >> (i * 3)) % 8];
            la.Luid.HighPart = 0;
            la.Attributes = kAt[(d >> (i * 2)) % 4];
            memcpy(in.b + 4 + i * 12, &la, 12);
        }
        static const ULONG kPrev[3] = { 0, 4, 64 };
        ULONG pl = kPrev[(d >> 8) % 3], rl = 0xDEAD;
        BOOLEAN all = (BOOLEAN)((d >> 10) % 4 == 0);
        SW_NTSTATUS st = p_NtAdjustPrivilegesToken(h, all, &in.tp, pl, pl ? &prev.tp : NULL, (d & 0x800) ? &rl : NULL);
        DWORD pc = pl && st >= 0 ? prev.tp.PrivilegeCount : 0xDEAD;
        snprintf(v, vn, "adjust:%s%s,n%d,all%d,pl%lu:%08lX:rl%lX:prev%lX", use0 ? "proc" : "dup", h ? "" : "null", n, all, H(pl),
                 H(st), H((d & 0x800) ? rl : 0), H(pc));
    } else if (op == 8) {
        static const DWORD kRev[4] = { ACL_REVISION, ACL_REVISION_DS, 1, 5 };
        static const DWORD kFl[7] = { 0, 1, 2, 3, 0xB, 0x10, 0xC0 };
        static const DWORD kMask[5] = { GENERIC_ALL, 1 /* FILE_READ_DATA */, 0x1F01FF, 0, MAXIMUM_ALLOWED };
        int deny = (a & 8) != 0;
        DWORD rev = kRev[b % 4], fl = kFl[c % 7], mask = kMask[d % 5];
        PSID sid = kSids[(d >> 4) % 5];
        BOOL r = deny ? p_AddAccessDeniedAceEx((PACL)S1.acl.b, rev, fl, mask, sid) : p_AddAccessAllowedAceEx((PACL)S1.acl.b, rev, fl, mask, sid);
        DWORD e = GetLastError();
        acl_info(ai, sizeof(ai));
        snprintf(v, vn, "ace:%s,r%lu,f%lX,m%lX,sid%lu:%s:%s", deny ? "deny" : "allow", H(rev), H(fl), H(mask), H((d >> 4) % 5),
                 okerr(r, e, r1, sizeof(r1)), ai);
    } else if (op == 9) {
        static const DWORD kSz[8] = { 7, 8, 16, 64, 1024, 65532, 65533, 70000 };
        static const DWORD kRev[3] = { ACL_REVISION, ACL_REVISION_DS, 3 };
        DWORD sz = kSz[b % 8], rev = kRev[c % 3];
        BOOL r = p_InitializeAcl((PACL)S1.acl.b, sz, rev);
        DWORD e = GetLastError();
        if (!r) p_InitializeAcl((PACL)S1.acl.b, 256, ACL_REVISION); /* keep a valid ACL behind the SD */
        acl_info(ai, sizeof(ai));
        snprintf(v, vn, "initacl:%lu,r%lu:%s:%s", H(sz), H(rev), okerr(r, e, r1, sizeof(r1)), ai);
    } else if (op == 10) {
        static const DWORD kLen[4] = { 0, 20, 0xFFFF, 4096 };
        DWORD ln = kLen[b % 4], need = 0;
        if (ln == 0xFFFF) { p_MakeSelfRelativeSD(&S1.sd, NULL, &need); ln = need < sizeof(S1.rel.b) ? need : sizeof(S1.rel.b); }
        memset(S1.rel.b, 0, sizeof(S1.rel.b));
        DWORD io = ln;
        BOOL r = p_MakeSelfRelativeSD(&S1.sd, ln ? S1.rel.b : NULL, &io);
        DWORD e = GetLastError();
        SECURITY_DESCRIPTOR_CONTROL ctl = 0;
        DWORD srev = 0;
        BOOL rc = r && p_GetSecurityDescriptorControl(S1.rel.b, &ctl, &srev);
        DWORD io2 = 2048;
        BOOL r2 = r && io <= 2048 ? p_MakeSelfRelativeSD(S1.rel.b, S1.rel.b + 2048, &io2) : FALSE; /* already self-relative */
        DWORD e2 = GetLastError();
        snprintf(v, vn, "mkrel:%lu:%s:len%lu:ctl%d,%X,r%lu:valid%d,%lu:again%s", H(b % 4), okerr(r, e, r1, sizeof(r1)), H(io), rc,
                 ctl, H(srev), r ? p_IsValidSecurityDescriptor(S1.rel.b) : -1, H(r ? p_GetSecurityDescriptorLength(S1.rel.b) : 0),
                 okerr(r2, e2, ai, sizeof(ai)));
    } else if (op == 11) {
        int k = (int)(b % 6);
        BOOL r;
        if (k == 0) r = p_SetSecurityDescriptorDacl(&S1.sd, TRUE, (PACL)S1.acl.b, (BOOL)(c & 1));
        else if (k == 1) r = p_SetSecurityDescriptorDacl(&S1.sd, TRUE, NULL, FALSE); /* NULL DACL */
        else if (k == 2) r = p_SetSecurityDescriptorDacl(&S1.sd, FALSE, NULL, FALSE);
        else if (k == 3) r = p_SetSecurityDescriptorOwner(&S1.sd, (c & 1) ? NULL : kSids[c % 5], (BOOL)((c >> 1) & 1));
        else if (k == 4) r = p_SetSecurityDescriptorGroup(&S1.sd, (c & 1) ? NULL : kSids[c % 5], (BOOL)((c >> 1) & 1));
        else { sd_reset(); r = TRUE; }
        DWORD e = GetLastError();
        SECURITY_DESCRIPTOR_CONTROL ctl = 0;
        DWORD srev = 0;
        BOOL rc = p_GetSecurityDescriptorControl(&S1.sd, &ctl, &srev);
        snprintf(v, vn, "setsd:%d,%lu:%s:ctl%d,%X,r%lu:valid%d", k, H(c % 8), okerr(r, e, r1, sizeof(r1)), rc, ctl, H(srev),
                 p_IsValidSecurityDescriptor(&S1.sd));
    } else if (op == 12) {
        static const DWORD kDes[6] = { MAXIMUM_ALLOWED, GENERIC_READ, 1 /* FILE_READ_DATA */, 3, WRITE_DAC, ACCESS_SYSTEM_SECURITY };
        static const DWORD kPsl[3] = { 0, 20, 64 };
        GENERIC_MAPPING gm = { 0x120089, 0x120116, 0x1200A0, 0x1F01FF };
        union { PRIVILEGE_SET ps; BYTE b[64]; } pset;
        DWORD des = kDes[b % 6], psl = kPsl[c % 3], granted = 0xDEAD;
        BOOL status = 7;
        int rel = (d & 1) != 0;
        memset(&pset, 0, sizeof(pset));
        if (rel) {
            DWORD io = sizeof(S1.rel.b);
            if (!p_MakeSelfRelativeSD(&S1.sd, S1.rel.b, &io)) rel = 2;
        }
        int t = (a >> 2) % 3 == 0 ? 0 : 2;
        SetLastError(0);
        BOOL r = rel == 2 ? FALSE : p_AccessCheck(rel ? (PSECURITY_DESCRIPTOR)S1.rel.b : &S1.sd, S1.tok[t], des, &gm, &pset.ps, &psl,
                                                 &granted, &status);
        DWORD e = GetLastError();
        snprintf(v, vn, "access:t%d%s,rel%d,des%lX,psl%lu:%s:gr%lX,st%d", t, S1.tok[t] ? "" : "null", rel, H(des), H(kPsl[c % 3]),
                 okerr(r, e, r1, sizeof(r1)), H(r ? granted : 0), r ? status : -1);
    } else if (op == 13) {
        /* duplicates only, and rarely: the process token is replaced by op 0, duplicates by op 2 */
        s = 1 + (int)(a & 1);
        int drop = (b & 3) == 0;
        if (drop) tok_close(s);
        SW_NTSTATUS st = p_NtClose((HANDLE)(ULONG_PTR)0x7FFFFFF8); /* never a live handle */
        snprintf(v, vn, "close:t%d,%d:bad%08lX", s, drop, H(st));
    } else {
        /* op 14: query the same class on all three tokens with a full buffer */
        int cls = kTokCls[b % 16];
        size_t n = (size_t)snprintf(v, vn, "all:c%d", cls);
        for (int t = 0; t < 3 && n < vn; t++) {
            ULONG rl = 0;
            char sm[120] = "-";
            memset(S1.q.b, 0, sizeof(S1.q.b));
            SW_NTSTATUS st = p_NtQueryInformationToken(S1.tok[t], cls, S1.q.b, sizeof(S1.q.b), &rl);
            if (st >= 0) tok_summary(cls, rl, sm, sizeof(sm));
            n += (size_t)snprintf(v + n, vn - n, "|%08lX:%.60s", H(st), sm);
        }
    }
}

static void fuzz_nt_sec_tok(void)
{
    const uint64_t seed = 0x8601A7C5E0C40001ULL;
    HMODULE mn = GetModuleHandleW(L"ntdll.dll"), ma = LoadLibraryA("advapi32.dll");
    LOAD(mn, NtOpenProcessTokenEx); LOAD(mn, NtOpenThreadTokenEx); LOAD(mn, NtDuplicateToken); LOAD(mn, NtQueryInformationToken);
    LOAD(mn, NtAdjustPrivilegesToken); LOAD(mn, NtClose);
    LOAD(ma, SetThreadToken); LOAD(ma, AccessCheck); LOAD(ma, MakeSelfRelativeSD); LOAD(ma, AddAccessAllowedAceEx);
    LOAD(ma, AddAccessDeniedAceEx); LOAD(ma, GetSecurityDescriptorControl); LOAD(ma, InitializeSecurityDescriptor);
    LOAD(ma, SetSecurityDescriptorDacl); LOAD(ma, SetSecurityDescriptorOwner); LOAD(ma, SetSecurityDescriptorGroup);
    LOAD(ma, InitializeAcl); LOAD(ma, IsValidSecurityDescriptor); LOAD(ma, GetSecurityDescriptorLength);
    int ok = p_NtOpenProcessTokenEx && p_NtOpenThreadTokenEx && p_NtDuplicateToken && p_NtQueryInformationToken &&
             p_NtAdjustPrivilegesToken && p_NtClose && p_SetThreadToken && p_AccessCheck && p_MakeSelfRelativeSD &&
             p_AddAccessAllowedAceEx && p_AddAccessDeniedAceEx && p_GetSecurityDescriptorControl &&
             p_InitializeSecurityDescriptor && p_SetSecurityDescriptorDacl && p_SetSecurityDescriptorOwner &&
             p_SetSecurityDescriptorGroup && p_InitializeAcl && p_IsValidSecurityDescriptor && p_GetSecurityDescriptorLength;
    memset(&S1, 0, sizeof(S1));
    if (ok) {
        /* start: query-able process token, a primary duplicate and an identification-level impersonation token */
        SW_OA oa;
        SW_SQOS q;
        memset(&oa, 0, sizeof(oa));
        memset(&q, 0, sizeof(q));
        oa.Length = sizeof(oa);
        q.Length = sizeof(q);
        q.ImpersonationLevel = 2 /* SecurityImpersonation */;
        oa.Qos = &q;
        S1.tok0_acc = TOKEN_QUERY | TOKEN_DUPLICATE;
        if (p_NtOpenProcessTokenEx(GetCurrentProcess(), S1.tok0_acc, 0, &S1.tok[0]) < 0) S1.tok[0] = NULL;
        SW_OA oa1;
        memset(&oa1, 0, sizeof(oa1));
        oa1.Length = sizeof(oa1);
        if (S1.tok[0] && p_NtDuplicateToken(S1.tok[0], TOKEN_ALL_ACCESS, &oa1, FALSE, 1, &S1.tok[1]) < 0) S1.tok[1] = NULL;
        if (S1.tok[0] && p_NtDuplicateToken(S1.tok[0], TOKEN_ALL_ACCESS, &oa, FALSE, 2, &S1.tok[2]) < 0) S1.tok[2] = NULL;
        sd_reset();
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.nt_sec_tok.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        tok_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok) {
        p_SetThreadToken(NULL, NULL);
        for (int i = 0; i < 3; i++) tok_close(i);
    }
}

/* =========================================================================
 * DOMAIN 2: user32 icons and cursors (create/copy/query/destroy/SetCursor/DrawIconEx/DrawStateW) (200 steps)
 * ========================================================================= */
static HICON (WINAPI *p_CreateIconIndirect)(ICONINFO *);
static HICON (WINAPI *p_CreateIconFromResourceEx)(PBYTE, DWORD, BOOL, DWORD, int, int, UINT);
static HANDLE (WINAPI *p_CopyImage)(HANDLE, UINT, int, int, UINT);
static BOOL (WINAPI *p_GetIconInfo)(HICON, ICONINFO *);
static BOOL (WINAPI *p_GetIconInfoExW)(HICON, ICONINFOEXW *);
static BOOL (WINAPI *p_DestroyIcon)(HICON);
static BOOL (WINAPI *p_DestroyCursor)(HCURSOR);
static HCURSOR (WINAPI *p_SetCursor)(HCURSOR);
static HCURSOR (WINAPI *p_GetCursor)(void);
static BOOL (WINAPI *p_DrawIconEx)(HDC, int, int, HICON, int, int, UINT, HBRUSH, UINT);
static BOOL (WINAPI *p_DrawStateW)(HDC, HBRUSH, DRAWSTATEPROC, LPARAM, WPARAM, int, int, int, int, UINT);
static HICON (WINAPI *p_LoadIconW)(HINSTANCE, LPCWSTR);
static HCURSOR (WINAPI *p_LoadCursorW)(HINSTANCE, LPCWSTR);
static HBITMAP (WINAPI *p_CreateBitmap)(int, int, UINT, UINT, const void *);
static HBITMAP (WINAPI *p_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static BOOL (WINAPI *p_DeleteDC)(HDC);
static int (WINAPI *p_GetDIBits)(HDC, HBITMAP, UINT, UINT, void *, BITMAPINFO *, UINT);
static BOOL (WINAPI *p_GdiFlush)(void);
static HBRUSH (WINAPI *p_CreateSolidBrush)(COLORREF);
static int (WINAPI *p_GetObjectW)(HANDLE, int, void *);
static BOOL (WINAPI *p_PatBlt)(HDC, int, int, int, int, DWORD);

static struct {
    HICON ic[4];
    int ic_cur[4];
    HBITMAP bm[2];
    HDC dc;
    HBITMAP dib, old;
    DWORD *px;
    HBRUSH br;
    HICON shared_icon;
    HCURSOR shared_cur;
} S2;
static BYTE g_icores[8192];

/* Canvas hash: 48x48 32bpp top-down DIB section. */
static uint32_t ci_canvas(void)
{
    p_GdiFlush();
    return S2.px ? afnv(S2.px, 48 * 48 * 4) : 0;
}

static uint32_t ci_bmp_hash(HDC dc, HBITMAP bm, char *o, size_t on)
{
    static DWORD px[64 * 64];
    BITMAP b;
    BITMAPINFO bi;
    memset(&b, 0, sizeof(b));
    if (!bm || !p_GetObjectW(bm, sizeof(b), &b)) { snprintf(o, on, "-"); return 0; }
    snprintf(o, on, "%ldx%ld,%u", (long)b.bmWidth, (long)b.bmHeight, b.bmBitsPixel);
    if (b.bmWidth <= 0 || b.bmWidth > 64 || b.bmHeight <= 0 || b.bmHeight > 64) return 0;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = b.bmWidth;
    bi.bmiHeader.biHeight = -b.bmHeight;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    memset(px, 0, sizeof(px));
    int lines = p_GetDIBits(dc, bm, 0, (UINT)b.bmHeight, px, &bi, DIB_RGB_COLORS);
    return fnv_acc(afnv(px, (size_t)b.bmWidth * (size_t)b.bmHeight * 4), &lines, sizeof(lines));
}

/* GetIconInfo summary: kind, hotspot, color/mask bitmap shapes and pixel hashes (bitmaps deleted after). */
static void ci_info(HICON h, char *o, size_t on)
{
    ICONINFO ii;
    char cs[24], ms[24];
    memset(&ii, 0, sizeof(ii));
    SetLastError(0);
    if (!p_GetIconInfo(h, &ii)) { snprintf(o, on, "info0/%lu", H(GetLastError())); return; }
    uint32_t hc = ci_bmp_hash(S2.dc, ii.hbmColor, cs, sizeof(cs)), hm = ci_bmp_hash(S2.dc, ii.hbmMask, ms, sizeof(ms));
    snprintf(o, on, "i%d,hs%lu,%lu,c%s:%08lX,m%s:%08lX", ii.fIcon, H(ii.xHotspot), H(ii.yHotspot), cs, H(hc), ms, H(hm));
    if (ii.hbmColor) p_DeleteObject(ii.hbmColor);
    if (ii.hbmMask) p_DeleteObject(ii.hbmMask);
}

static void ci_set(int i, HICON h, int cur)
{
    if (S2.ic[i] && S2.ic[i] != h) p_DestroyIcon(S2.ic[i]);
    S2.ic[i] = h;
    S2.ic_cur[i] = cur;
}

/* Icon/cursor resource bits: [hotspot] + BITMAPINFOHEADER (double height) + [palette] + XOR rows + AND rows. */
static DWORD ci_resource(int cur, int w, int bpp, BYTE seed)
{
    BYTE *o = g_icores;
    size_t off = 0;
    if (cur) { USHORT hs[2] = { 3, 5 }; memcpy(o, hs, 4); off = 4; }
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = w;
    bih.biHeight = 2 * w;
    bih.biPlanes = 1;
    bih.biBitCount = (WORD)bpp;
    bih.biCompression = BI_RGB;
    memcpy(o + off, &bih, sizeof(bih));
    off += sizeof(bih);
    if (bpp == 1) { static const BYTE pal[8] = { 0, 0, 0, 0, 255, 255, 255, 0 }; memcpy(o + off, pal, 8); off += 8; }
    size_t xs = (size_t)((w * bpp + 31) / 32) * 4, as = (size_t)((w + 31) / 32) * 4;
    for (int y = 0; y < w; y++)
        for (size_t x = 0; x < xs; x++) o[off + (size_t)y * xs + x] = (BYTE)(bpp == 1 ? ((y & 2) ? 0xF0 : 0x0F) ^ seed : x * 9 + y * 5 + seed) | (bpp == 32 && x % 4 == 3 ? 0xFF : 0);
    off += xs * (size_t)w;
    for (int y = 0; y < w; y++) for (size_t x = 0; x < as; x++) o[off + (size_t)y * as + x] = (BYTE)((y < w / 4) ? 0xFF : (x == 0 ? 0x80 : 0));
    off += as * (size_t)w;
    return (DWORD)off;
}

static HICON ci_indirect(int fIcon, int w, int h, int ck, int mk, DWORD hx, DWORD hy, DWORD *err)
{
    static DWORD bits[32 * 32];
    static BYTE mask[4 * 64];
    ICONINFO ii;
    HBITMAP color = NULL, msk = NULL;
    for (int i = 0; i < w * h; i++) bits[i] = 0xFF000000u | (DWORD)(i * 2654435761u >> 8);
    for (int i = 0; i < 4 * 64; i++) mask[i] = (BYTE)(i % 8 < 2 ? 0xFF : (i & 1) ? 0xAA : 0);
    if (ck == 1) color = p_CreateBitmap(w, h, 1, 32, bits);
    else if (ck == 2) {
        BITMAPINFO bi;
        void *pv = NULL;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = w;
        bi.bmiHeader.biHeight = -h;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        color = p_CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &pv, NULL, 0);
        if (color && pv) memcpy(pv, bits, (size_t)w * (size_t)h * 4);
    }
    if (mk == 1) msk = p_CreateBitmap(w, h, 1, 1, mask);
    else if (mk == 2) msk = p_CreateBitmap(w, h * 2, 1, 1, mask); /* monochrome icon: AND over XOR */
    ii.fIcon = fIcon;
    ii.xHotspot = hx;
    ii.yHotspot = hy;
    ii.hbmColor = color;
    ii.hbmMask = msk;
    SetLastError(0);
    HICON r = p_CreateIconIndirect(&ii);
    *err = GetLastError();
    if (color) p_DeleteObject(color);
    if (msk) p_DeleteObject(msk);
    return r;
}

static void ci_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char inf[120];
    int s = (int)(a % 4);
    HICON cur = S2.ic[s];
    if (op == 0) {
        static const int kW[3][2] = { { 16, 16 }, { 32, 32 }, { 24, 16 } };
        int sz = (int)(b % 3), ck = (int)(c % 3), mk = (int)((c >> 2) % 3), fIcon = (d & 1) != 0;
        DWORD e = 0;
        HICON h = ci_indirect(fIcon, kW[sz][0], kW[sz][1], ck, mk, d % 40, (d >> 6) % 40, &e);
        if (h) { ci_set(s, h, !fIcon); ci_info(h, inf, sizeof(inf)); }
        snprintf(v, vn, "indirect:%d,i%d,sz%d,c%d,m%d:%d/%lu:%s", s, fIcon, sz, ck, mk, h != NULL, H(h ? 0 : e), h ? inf : "-");
    } else if (op == 1) {
        static const DWORD kVer[4] = { 0x00030000, 0x00020000, 0x00010000, 0 };
        static const int kCx[3] = { 0, 16, 32 };
        static const UINT kFl[4] = { 0, 1 /* LR_MONOCHROME */, 0x40 /* LR_DEFAULTSIZE */, 0x2000 /* LR_CREATEDIBSECTION */ };
        int is_cur = (b & 1) != 0, bpp = (b & 2) ? 1 : 32, w = (b & 4) ? 32 : 16;
        DWORD full = ci_resource(is_cur, w, bpp, (BYTE)d);
        DWORD sz = (c % 4) == 0 ? full : (c % 4) == 1 ? 40 + (is_cur ? 4 : 0) : (c % 4) == 2 ? full - 1 : 0;
        int cx = kCx[(c >> 2) % 3];
        UINT fl = kFl[(c >> 4) % 4];
        SetLastError(0);
        HICON h = p_CreateIconFromResourceEx(g_icores, sz, !is_cur, kVer[d % 4], cx, cx, fl);
        DWORD e = GetLastError();
        if (h) { ci_set(s, h, is_cur); ci_info(h, inf, sizeof(inf)); }
        snprintf(v, vn, "fromres:%d,cur%d,bpp%d,w%d,sz%lu,v%lX,cx%d,f%X:%d/%lu:%s", s, is_cur, bpp, w, H(sz == full ? 9999 : sz),
                 H(kVer[d % 4]), cx, fl, h != NULL, H(h ? 0 : e), h ? inf : "-");
    } else if (op == 2) {
        static const UINT kType[3] = { IMAGE_ICON, IMAGE_CURSOR, IMAGE_BITMAP };
        static const int kCx[3] = { 0, 16, 48 };
        static const UINT kFl[6] = { 0, LR_COPYRETURNORG, LR_COPYDELETEORG, LR_MONOCHROME, LR_CREATEDIBSECTION,
                                     LR_COPYRETURNORG | LR_COPYDELETEORG };
        if (!cur) { snprintf(v, vn, "copy:%d:none", s); return; }
        UINT ty = kType[b % 3], fl = kFl[c % 6];
        int cx = kCx[d % 3];
        SetLastError(0);
        HICON h = (HICON)p_CopyImage(cur, ty, cx, cx, fl);
        DWORD e = GetLastError();
        int same = h == cur;
        int orig_alive = 1;
        if (h && !same) {
            ICONINFO ii;
            orig_alive = p_GetIconInfo(cur, &ii) != 0;
            if (orig_alive) { if (ii.hbmColor) p_DeleteObject(ii.hbmColor); if (ii.hbmMask) p_DeleteObject(ii.hbmMask); }
            else S2.ic[s] = NULL; /* deleted by LR_COPYDELETEORG */
            ci_set((s + 1) % 4, h, ty == IMAGE_CURSOR);
        }
        if (h) ci_info(h, inf, sizeof(inf));
        snprintf(v, vn, "copy:%d,t%u,cx%d,f%X:%d/%lu:same%d,orig%d:%s", s, ty, cx, fl, h != NULL, H(h ? 0 : e), same, orig_alive,
                 h ? inf : "-");
    } else if (op == 3) {
        HICON h = (b % 4) == 0 ? S2.shared_icon : (b % 4) == 1 ? (HICON)S2.shared_cur : cur;
        if (!h) { snprintf(v, vn, "info:%d:none", s); return; }
        ci_info(h, inf, sizeof(inf));
        snprintf(v, vn, "info:%d,k%lu:%s", s, H(b % 4), inf);
    } else if (op == 4) {
        static const DWORD kCb[3] = { sizeof(ICONINFOEXW), sizeof(ICONINFOEXW) - 4, 0 };
        HICON h = (b % 3) == 0 ? S2.shared_icon : (b % 3) == 1 ? (HICON)S2.shared_cur : cur;
        ICONINFOEXW ix;
        if (!h) { snprintf(v, vn, "infoex:%d:none", s); return; }
        memset(&ix, 0, sizeof(ix));
        ix.cbSize = kCb[c % 3];
        SetLastError(0);
        BOOL r = p_GetIconInfoExW(h, &ix);
        DWORD e = GetLastError();
        char mod[40], res[40];
        const WCHAR *base = wcsrchr(ix.szModName, L'\\');
        WCHAR low[MAX_PATH];
        size_t i = 0;
        for (const WCHAR *p = base ? base + 1 : ix.szModName; *p && i + 1 < MAX_PATH; p++) low[i++] = (WCHAR)(*p >= L'A' && *p <= L'Z' ? *p + 32 : *p);
        low[i] = 0;
        w2a(low, MAX_PATH, mod, sizeof(mod));
        w2a(ix.szResName, MAX_PATH, res, sizeof(res));
        if (r) { if (ix.hbmColor) p_DeleteObject(ix.hbmColor); if (ix.hbmMask) p_DeleteObject(ix.hbmMask); }
        snprintf(v, vn, "infoex:%d,k%lu,cb%lu:%s:i%d,hs%lu,%lu,id%u,mod'%s',res'%s',c%d,m%d", s, H(b % 3), H(ix.cbSize), okerr(r, e, inf, sizeof(inf)),
                 ix.fIcon, H(ix.xHotspot), H(ix.yHotspot), ix.wResID, mod, res, ix.hbmColor != NULL, ix.hbmMask != NULL);
    } else if (op == 5) {
        if (!cur) { snprintf(v, vn, "destroy:%d:none", s); return; }
        int as_cur = (b & 1) != 0;
        SetLastError(0);
        BOOL r = as_cur ? p_DestroyCursor(cur) : p_DestroyIcon(cur);
        DWORD e = GetLastError();
        BOOL r2 = FALSE;
        DWORD e2 = 0;
        if (r) {
            S2.ic[s] = NULL;
            SetLastError(0);
            r2 = p_DestroyIcon(cur); /* stale handle, immediately after */
            e2 = GetLastError();
        }
        char x2[24];
        snprintf(v, vn, "destroy:%d,%s,iscur%d:%s:again%s:active%d", s, as_cur ? "cursor" : "icon", S2.ic_cur[s], okerr(r, e, inf, sizeof(inf)),
                 r ? okerr(r2, e2, x2, sizeof(x2)) : "-", p_GetCursor() == cur);
    } else if (op == 6) {
        HCURSOR want = (b % 3) == 0 ? (HCURSOR)cur : (b % 3) == 1 ? S2.shared_cur : NULL;
        SetLastError(0);
        HCURSOR prev = p_SetCursor(want);
        DWORD e = GetLastError();
        char pc = !prev ? 'N' : prev == S2.shared_cur ? 'A' : prev == (HCURSOR)cur ? 'S' : 'o';
        int now = p_GetCursor() == want;
        BOOL r = FALSE;
        DWORD e2 = 0;
        int dk = (c & 1) && want == (HCURSOR)cur && cur;
        if (dk) {
            /* destroy the active cursor */
            SetLastError(0);
            r = p_DestroyCursor(cur);
            e2 = GetLastError();
            if (r) S2.ic[s] = NULL;
        }
        char x2[24];
        snprintf(v, vn, "setcursor:%d,w%lu:prev%c:e%lu:now%d:destroy%s:still%d", s, H(b % 3), pc, H(e), now,
                 dk ? okerr(r, e2, x2, sizeof(x2)) : "-", dk ? p_GetCursor() == (HCURSOR)cur : -1);
    } else if (op == 7) {
        static const ULONG_PTR kBad[3] = { 0x7FF0BEEF, 0x3FFE0002, 0xFFFF }; /* never a live user handle */
        HCURSOR keep = p_GetCursor();
        SetLastError(0);
        HCURSOR prev = p_SetCursor((HCURSOR)kBad[b % 3]);
        DWORD e = GetLastError();
        int same = p_GetCursor() == keep;
        SetLastError(0);
        BOOL rd = p_DestroyIcon(NULL);
        DWORD ed = GetLastError();
        SetLastError(0);
        BOOL rc = p_DestroyCursor((HCURSOR)kBad[b % 3]);
        DWORD ec = GetLastError();
        char x2[24];
        snprintf(v, vn, "badcursor:%lu:prev%d:e%lu:unchanged%d:dinull%s:dcbad%s", H(b % 3), prev != NULL, H(e), same,
                 okerr(rd, ed, inf, sizeof(inf)), okerr(rc, ec, x2, sizeof(x2)));
    } else if (op == 8 || op == 9) {
        static const UINT kFl[7] = { DI_NORMAL, DI_MASK, DI_IMAGE, DI_COMPAT | DI_NORMAL, DI_NOMIRROR | DI_NORMAL, 0, DI_DEFAULTSIZE | DI_NORMAL };
        static const UINT kDss[6] = { DSS_NORMAL, DSS_UNION, DSS_DISABLED, DSS_MONO, DSS_RIGHT, DSS_DISABLED | DSS_RIGHT };
        HICON h = (b % 5) == 0 ? S2.shared_icon : (b % 5) == 1 ? (HICON)S2.shared_cur : cur;
        int x = (int)(c % 40) - 8, y = (int)((c >> 6) % 40) - 8, cx = (int)(d % 3) * 16, cy = (int)((d >> 2) % 3) * 16;
        if (d & 0x100) p_PatBlt(S2.dc, 0, 0, 48, 48, WHITENESS);
        SetLastError(0);
        BOOL r;
        UINT fl;
        if (op == 8) {
            fl = kFl[(d >> 4) % 7];
            r = p_DrawIconEx(S2.dc, x, y, h, cx, cy, 0, (d & 0x200) ? S2.br : NULL, fl);
        } else {
            fl = kDss[(d >> 4) % 6];
            r = p_DrawStateW(S2.dc, S2.br, NULL, (LPARAM)h, 0, x, y, cx, cy, DST_ICON | fl);
        }
        DWORD e = GetLastError();
        snprintf(v, vn, "%s:k%lu,%d,%d,%dx%d,f%X:%s:%08lX", op == 8 ? "drawiconex" : "drawstate", H(b % 5), x, y, cx, cy, fl,
                 okerr(r, e, inf, sizeof(inf)), H(ci_canvas()));
    } else if (op == 10) {
        static const UINT kDss[4] = { DSS_NORMAL, DSS_DISABLED, DSS_MONO, DSS_UNION };
        int i = (int)(b & 1);
        if (!S2.bm[i]) { snprintf(v, vn, "drawbmp:%d:none", i); return; }
        if (d & 0x100) p_PatBlt(S2.dc, 0, 0, 48, 48, BLACKNESS);
        SetLastError(0);
        BOOL r = p_DrawStateW(S2.dc, S2.br, NULL, (LPARAM)S2.bm[i], 0, (int)(c % 30), (int)((c >> 5) % 30), (int)(d % 3) * 8,
                              (int)((d >> 2) % 3) * 8, DST_BITMAP | kDss[(d >> 4) % 4]);
        DWORD e = GetLastError();
        snprintf(v, vn, "drawbmp:%d,f%X:%s:%08lX", i, kDss[(d >> 4) % 4], okerr(r, e, inf, sizeof(inf)), H(ci_canvas()));
    } else if (op == 11) {
        static BYTE mono[2 * 16];
        static DWORD col[16 * 16];
        int i = (int)(b & 1);
        for (int k = 0; k < 32; k++) mono[k] = (BYTE)(k & 2 ? 0xCC : 0x33) ^ (BYTE)c;
        for (int k = 0; k < 256; k++) col[k] = (DWORD)(k * 0x010203u + c);
        if (S2.bm[i]) p_DeleteObject(S2.bm[i]);
        S2.bm[i] = (c & 1) ? p_CreateBitmap(16, 16, 1, 1, mono) : p_CreateBitmap(16, 16, 1, 32, col);
        char bs[24];
        uint32_t hh = ci_bmp_hash(S2.dc, S2.bm[i], bs, sizeof(bs));
        snprintf(v, vn, "mkbmp:%d,%s:%d:%s:%08lX", i, (c & 1) ? "mono" : "rgb", S2.bm[i] != NULL, bs, H(hh));
    } else if (op == 12) {
        /* cursor hotspots survive CopyImage */
        DWORD e = 0;
        HICON h = ci_indirect(0, 32, 32, 1, 1, b % 32, c % 32, &e);
        if (!h) { snprintf(v, vn, "hotspot:0/%lu", H(e)); return; }
        HICON cp = (HICON)p_CopyImage(h, IMAGE_CURSOR, (d & 1) ? 16 : 0, (d & 1) ? 16 : 0, 0);
        char i2[120] = "-";
        ci_info(h, inf, sizeof(inf));
        if (cp) ci_info(cp, i2, sizeof(i2));
        snprintf(v, vn, "hotspot:%lu,%lu:%.60s:copy%d:%.70s", H(b % 32), H(c % 32), inf, cp != NULL, i2);
        if (cp) p_DestroyCursor(cp);
        p_DestroyCursor(h);
    } else if (op == 13) {
        p_PatBlt(S2.dc, 0, 0, 48, 48, (b & 1) ? WHITENESS : BLACKNESS);
        snprintf(v, vn, "clear:%lu:%08lX", H(b & 1), H(ci_canvas()));
    } else if (op == 14) {
        /* shared resources: destroying them is a no-op that still reports success or failure */
        SetLastError(0);
        BOOL r1 = (b & 1) ? p_DestroyCursor(S2.shared_cur) : p_DestroyIcon(S2.shared_icon);
        DWORD e1 = GetLastError();
        char x2[120];
        ci_info((b & 1) ? (HICON)S2.shared_cur : S2.shared_icon, x2, sizeof(x2));
        snprintf(v, vn, "shared:%s:%s:after:%.80s", (b & 1) ? "cursor" : "icon", okerr(r1, e1, inf, sizeof(inf)), x2);
    } else {
        if (!cur) { snprintf(v, vn, "fromres-copy:%d:none", s); return; }
        SetLastError(0);
        HICON h = (HICON)p_CopyImage(cur, S2.ic_cur[s] ? IMAGE_CURSOR : IMAGE_ICON, 0, 0, LR_COPYFROMRESOURCE | (b & 1 ? LR_DEFAULTSIZE : 0));
        DWORD e = GetLastError();
        int same = h == cur;
        if (h) ci_info(h, inf, sizeof(inf));
        if (h && !same) p_DestroyIcon(h);
        snprintf(v, vn, "fromres-copy:%d,ds%lu:%d/%lu:same%d:%s", s, H(b & 1), h != NULL, H(h ? 0 : e), same, h ? inf : "-");
    }
}

static void fuzz_u32_cur_ico(void)
{
    const uint64_t seed = 0x8602C0C1C0AE0001ULL;
    HMODULE mu = LoadLibraryA("user32.dll"), mg = LoadLibraryA("gdi32.dll");
    LOAD(mu, CreateIconIndirect); LOAD(mu, CreateIconFromResourceEx); LOAD(mu, CopyImage); LOAD(mu, GetIconInfo);
    LOAD(mu, GetIconInfoExW); LOAD(mu, DestroyIcon); LOAD(mu, DestroyCursor); LOAD(mu, SetCursor); LOAD(mu, GetCursor);
    LOAD(mu, DrawIconEx); LOAD(mu, DrawStateW); LOAD(mu, LoadIconW); LOAD(mu, LoadCursorW);
    LOAD(mg, CreateBitmap); LOAD(mg, CreateDIBSection); LOAD(mg, CreateCompatibleDC); LOAD(mg, SelectObject);
    LOAD(mg, DeleteObject); LOAD(mg, DeleteDC); LOAD(mg, GetDIBits); LOAD(mg, GdiFlush); LOAD(mg, CreateSolidBrush);
    LOAD(mg, GetObjectW); LOAD(mg, PatBlt);
    int ok = p_CreateIconIndirect && p_CreateIconFromResourceEx && p_CopyImage && p_GetIconInfo && p_GetIconInfoExW &&
             p_DestroyIcon && p_DestroyCursor && p_SetCursor && p_GetCursor && p_DrawIconEx && p_DrawStateW && p_LoadIconW &&
             p_LoadCursorW && p_CreateBitmap && p_CreateDIBSection && p_CreateCompatibleDC && p_SelectObject && p_DeleteObject &&
             p_DeleteDC && p_GetDIBits && p_GdiFlush && p_CreateSolidBrush && p_GetObjectW && p_PatBlt;
    memset(&S2, 0, sizeof(S2));
    HCURSOR start = NULL;
    if (ok) {
        BITMAPINFO bi;
        void *pv = NULL;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 48;
        bi.bmiHeader.biHeight = -48;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        S2.dc = p_CreateCompatibleDC(NULL);
        S2.dib = p_CreateDIBSection(S2.dc, &bi, DIB_RGB_COLORS, &pv, NULL, 0);
        S2.px = (DWORD *)pv;
        if (S2.dc && S2.dib) S2.old = (HBITMAP)p_SelectObject(S2.dc, S2.dib);
        S2.br = p_CreateSolidBrush(RGB(30, 160, 90));
        S2.shared_icon = p_LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
        S2.shared_cur = p_LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        ok = S2.dc && S2.dib && S2.px && S2.br && S2.shared_icon && S2.shared_cur;
        if (ok) p_PatBlt(S2.dc, 0, 0, 48, 48, WHITENESS);
        start = p_GetCursor();
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.u32_cur_ico.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        ci_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (p_SetCursor) p_SetCursor(start);
    for (int i = 0; i < 4; i++) if (S2.ic[i]) p_DestroyIcon(S2.ic[i]);
    for (int i = 0; i < 2; i++) if (S2.bm[i]) p_DeleteObject(S2.bm[i]);
    if (S2.old) p_SelectObject(S2.dc, S2.old);
    if (S2.dib) p_DeleteObject(S2.dib);
    if (S2.br) p_DeleteObject(S2.br);
    if (S2.dc) p_DeleteDC(S2.dc);
}

/* =========================================================================
 * DOMAIN 3: kernel32 named/anonymous pipes, temp path, disk free space and directory names (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_GetNamedPipeHandleStateW)(HANDLE, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
static DWORD (WINAPI *p_GetTempPath2W)(DWORD, LPWSTR);

static const WCHAR *const kDirNames[24] = {
    L"a<b", L"a>b", L"a|b", L"a\"b", L"a?b", L"a*b", L"a:s", L"d1::$DATA", L"d2::$INDEX_ALLOCATION", L"d3:s:$DATA",
    L"trail.", L"trail ", L"CON", L"aux.txt", L"nul", L"COM1", L" lead", L"#255", L"#256", L"ok_dir", L"nested\\child",
    L"ok_dir\\..\\ok2", L".", L"d4::$INDEX_ALLOCATION:x" };

static struct {
    WCHAR dir[MAX_PATH + 40], root[8];
    int dir_ok, npipe;
    HANDLE srv, cli, ar, aw, ev, ev2, disk;
    DWORD anon_size;
    WCHAR tmp0[1024], temp0[1024];
    int has_tmp, has_temp;
    WCHAR prof[MAX_PATH + 2], windir[MAX_PATH + 2];
    BYTE buf[2048];
} S3;

static void h_close(HANDLE *h)
{
    if (*h && *h != INVALID_HANDLE_VALUE) CloseHandle(*h);
    *h = NULL;
}

/* Overlapped pipe I/O. Only this thread feeds the pipes, so pending I/O can never finish later: cancel it at once. */
static void pio(int wr, HANDLE h, void *buf, DWORD n, char *o, size_t on)
{
    OVERLAPPED ov;
    DWORD done = 0;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = S3.ev;
    ResetEvent(S3.ev);
    BOOL r = wr ? WriteFile(h, buf, n, NULL, &ov) : ReadFile(h, buf, n, NULL, &ov);
    DWORD e = r ? 0 : GetLastError();
    int pend = !r && e == ERROR_IO_PENDING;
    if (pend) CancelIoEx(h, &ov);
    if (r || pend || e == ERROR_MORE_DATA) {
        r = GetOverlappedResult(h, &ov, &done, TRUE);
        e = r ? 0 : GetLastError();
    }
    snprintf(o, on, "%s%d/%lu,n%lu", pend ? "P" : "", r, H(e), H(done));
}

static void pipe_name(WCHAR *o, int n)
{
    _snwprintf(o, 64, L"\\\\.\\pipe\\sw86_%lu_%d", (unsigned long)GetCurrentProcessId(), n);
    o[63] = 0;
}

static HANDLE io_pick(uint32_t k)
{
    k %= 5;
    return k == 0 ? S3.srv : k == 1 ? S3.cli : k == 2 ? S3.ar : k == 3 ? S3.aw : S3.disk;
}

static void temp_class(const WCHAR *s, DWORD n, char *o, size_t on)
{
    WCHAR pre[MAX_PATH + 4];
    _snwprintf(pre, MAX_PATH + 4, L"%ls\\", S3.prof);
    pre[MAX_PATH + 3] = 0;
    if (S3.prof[0] && !_wcsicmp(s, pre)) { snprintf(o, on, "=profile"); return; }
    _snwprintf(pre, MAX_PATH + 4, L"%ls\\", S3.windir);
    pre[MAX_PATH + 3] = 0;
    if (!_wcsicmp(s, pre)) { snprintf(o, on, "=windir"); return; }
    if (n < 40 && (!_wcsnicmp(s, L"C:\\sw86", 7) || !_wcsnicmp(s, L"D:\\sw86", 7) || !_wcsnicmp(s, L"C:\\x", 4))) w2a(s, n, o, on);
    else snprintf(o, on, "other");
}

static void ls_dir(char *o, size_t on)
{
    WCHAR pat[MAX_PATH + 48];
    WIN32_FIND_DATAW fd;
    _snwprintf(pat, MAX_PATH + 48, L"%ls\\*", S3.dir);
    pat[MAX_PATH + 47] = 0;
    HANDLE f = FindFirstFileW(pat, &fd);
    int n = 0;
    uint32_t h = 2166136261u;
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
            n++;
            h = fnv_acc(fnv_acc(h, fd.cFileName, wcslen(fd.cFileName) * 2), &fd.dwFileAttributes, 4);
        } while (FindNextFileW(f, &fd));
        FindClose(f);
    }
    snprintf(o, on, "ls%d,%08lX", n, H(h));
}

static void dir_name(WCHAR *o, size_t on, uint32_t k, int raw)
{
    WCHAR nm[300];
    const WCHAR *src = kDirNames[k % 24];
    if (src[0] == L'#') {
        int len = src[2] == L'5' && src[3] == L'5' ? 255 : 256;
        for (int i = 0; i < len; i++) nm[i] = L'x';
        nm[len] = 0;
    } else {
        wcscpy(nm, src);
    }
    _snwprintf(o, on, L"%ls%ls\\%ls", raw ? L"\\\\?\\" : L"", S3.dir, nm);
    o[on - 1] = 0;
}

static void io_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char r1[40], r2[40];
    if (op == 0) {
        static const DWORD kOpen[4] = { PIPE_ACCESS_DUPLEX, PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, 0 };
        static const DWORD kType[4] = { PIPE_TYPE_BYTE | PIPE_READMODE_BYTE, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
                                        PIPE_TYPE_MESSAGE | PIPE_READMODE_BYTE, PIPE_TYPE_BYTE | PIPE_READMODE_MESSAGE };
        static const DWORD kInst[5] = { 1, 2, PIPE_UNLIMITED_INSTANCES, 0, 256 };
        static const DWORD kBuf[3] = { 4096, 0, 65536 };
        WCHAR nm[64];
        DWORD om = kOpen[a % 4], pm = kType[b % 4] | ((c & 1) ? PIPE_NOWAIT : 0) | ((c & 2) ? PIPE_REJECT_REMOTE_CLIENTS : 0);
        DWORD inst = kInst[(c >> 2) % 5], bo = kBuf[d % 3], bi = kBuf[(d >> 2) % 3];
        h_close(&S3.cli);
        h_close(&S3.srv);
        pipe_name(nm, ++S3.npipe);
        HANDLE h = CreateNamedPipeW(nm, om | FILE_FLAG_OVERLAPPED, pm, inst, bo, bi, 50, NULL);
        DWORD e = GetLastError();
        DWORD fl = 0xDEAD, os = 0xDEAD, is = 0xDEAD, mi = 0xDEAD;
        if (h != INVALID_HANDLE_VALUE) { S3.srv = h; GetNamedPipeInfo(h, &fl, &os, &is, &mi); }
        snprintf(v, vn, "server:o%lX,m%lX,i%lu,b%lu/%lu:%s:info%lX,%lu,%lu,%lu", H(om), H(pm), H(inst), H(bo), H(bi),
                 okerr(h != INVALID_HANDLE_VALUE, e, r1, sizeof(r1)), H(fl), H(os), H(is), H(mi));
    } else if (op == 1) {
        static const DWORD kAcc[3] = { GENERIC_READ | GENERIC_WRITE, GENERIC_READ, GENERIC_WRITE };
        WCHAR nm[64];
        int other = (b & 7) == 0; /* a name nobody serves */
        pipe_name(nm, other ? 99999 : S3.npipe);
        h_close(&S3.cli);
        HANDLE h = CreateFileW(nm, kAcc[a % 3] | ((b & 8) ? FILE_WRITE_ATTRIBUTES : 0), 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        DWORD e = GetLastError();
        BOOL sm = FALSE;
        DWORD es = 0;
        if (h != INVALID_HANDLE_VALUE) {
            S3.cli = h;
            if (c & 1) {
                DWORD mode = PIPE_READMODE_MESSAGE;
                sm = SetNamedPipeHandleState(h, &mode, NULL, NULL);
                es = GetLastError();
            }
        }
        snprintf(v, vn, "client:acc%lu,wa%lu,other%d:%s:msgmode%s", H(a % 3), H((b >> 3) & 1), other,
                 okerr(h != INVALID_HANDLE_VALUE, e, r1, sizeof(r1)), (c & 1) && h != INVALID_HANDLE_VALUE ? okerr(sm, es, r2, sizeof(r2)) : "-");
    } else if (op == 2) {
        OVERLAPPED ov;
        DWORD done = 0;
        int disk = (b & 7) == 0;
        HANDLE h = disk ? S3.disk : S3.srv;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = S3.ev;
        ResetEvent(S3.ev);
        BOOL r = disk ? ConnectNamedPipe(h, NULL) : ConnectNamedPipe(h, &ov);
        DWORD e = r ? 0 : GetLastError();
        int pend = !r && e == ERROR_IO_PENDING && !disk;
        if (pend) {
            CancelIoEx(h, &ov);
            BOOL g = GetOverlappedResult(h, &ov, &done, TRUE);
            snprintf(r2, sizeof(r2), "%d/%lu", g, H(g ? 0 : GetLastError()));
        }
        snprintf(v, vn, "connect:%s:%s:%s", disk ? "disk" : S3.srv ? "srv" : "none", okerr(r, e, r1, sizeof(r1)), pend ? r2 : "-");
    } else if (op == 3) {
        static const DWORD kN[5] = { 0, 1, 5, 100, 600 };
        HANDLE h = (a & 1) ? S3.cli : S3.srv;
        DWORD n = kN[b % 5];
        for (DWORD i = 0; i < n; i++) S3.buf[i] = (BYTE)(c + i * 3);
        pio(1, h, S3.buf, n, r1, sizeof(r1));
        snprintf(v, vn, "write:%s,%lu:%s", (a & 1) ? "cli" : "srv", H(n), r1);
    } else if (op == 4) {
        static const DWORD kN[5] = { 0, 1, 4, 64, 1024 };
        HANDLE h = (a & 1) ? S3.cli : S3.srv;
        DWORD n = kN[b % 5];
        memset(S3.buf, 0, sizeof(S3.buf));
        pio(0, h, S3.buf, n, r1, sizeof(r1));
        snprintf(v, vn, "read:%s,%lu:%s:%08lX", (a & 1) ? "cli" : "srv", H(n), r1, H(afnv(S3.buf, n)));
    } else if (op == 5) {
        static const DWORD kN[3] = { 0, 4, 64 };
        HANDLE h = io_pick(a);
        DWORD n = kN[b % 3], rd = 0xDEAD, av = 0xDEAD, left = 0xDEAD;
        memset(S3.buf, 0, 64);
        SetLastError(0);
        BOOL r = PeekNamedPipe(h, n ? S3.buf : NULL, n, (c & 1) ? &rd : NULL, &av, (c & 2) ? &left : NULL);
        DWORD e = GetLastError();
        snprintf(v, vn, "peek:%lu,%lu:%s:rd%lX,av%lX,left%lX:%08lX", H(a % 5), H(n), okerr(r, e, r1, sizeof(r1)), H(r && (c & 1) ? rd : 0),
                 H(r ? av : 0), H(r && (c & 2) ? left : 0), H(r ? afnv(S3.buf, n) : 0));
    } else if (op == 6) {
        static const DWORD kMode[5] = { PIPE_READMODE_MESSAGE, PIPE_READMODE_BYTE, PIPE_NOWAIT, PIPE_READMODE_MESSAGE | PIPE_NOWAIT, 4 };
        HANDLE h = io_pick(a);
        DWORD mode = kMode[b % 5], coll = 16, to = 100;
        SetLastError(0);
        BOOL r = SetNamedPipeHandleState(h, (c & 4) ? NULL : &mode, (c & 1) ? &coll : NULL, (c & 2) ? &to : NULL);
        DWORD e = GetLastError();
        snprintf(v, vn, "setstate:%lu,m%lX,c%lu:%s", H(a % 5), H((c & 4) ? 0xFFFF : mode), H(c & 7), okerr(r, e, r1, sizeof(r1)));
        if (r && (mode & PIPE_NOWAIT) && !(c & 4) && (h == S3.srv || h == S3.cli)) {
            DWORD back = mode & ~(DWORD)PIPE_NOWAIT;
            SetNamedPipeHandleState(h, &back, NULL, NULL); /* NOWAIT on an overlapped handle only for this step */
        }
    } else if (op == 7) {
        HANDLE h = io_pick(a);
        DWORD st = 0xDEAD, ci = 0xDEAD, mc = 0xDEAD, ct = 0xDEAD;
        SetLastError(0);
        BOOL r = p_GetNamedPipeHandleStateW ? p_GetNamedPipeHandleStateW(h, &st, &ci, (b & 1) ? &mc : NULL, (b & 2) ? &ct : NULL, NULL, 0) : FALSE;
        DWORD e = GetLastError();
        DWORD fl = 0xDEAD, os = 0xDEAD, is = 0xDEAD, mi = 0xDEAD;
        SetLastError(0);
        BOOL ri = GetNamedPipeInfo(h, &fl, &os, &is, &mi);
        DWORD ei = GetLastError();
        snprintf(v, vn, "state:%lu,%lu:%s:st%lX,inst%lu,mc%lX,ct%lX:info%s:%lX,%lu,%lu,%lu", H(a % 5), H(b & 3), okerr(r, e, r1, sizeof(r1)),
                 H(r ? st : 0), H(r ? ci : 0), H(r && (b & 1) ? mc : 0), H(r && (b & 2) ? ct : 0), okerr(ri, ei, r2, sizeof(r2)),
                 H(ri ? fl : 0), H(ri ? os : 0), H(ri ? is : 0), H(ri ? mi : 0));
    } else if (op == 8) {
        static const DWORD kIn[4] = { 4, 0, 100, 1 };
        static const DWORD kOut[3] = { 64, 2, 0 };
        int disk = (a & 7) == 0;
        HANDLE h = disk ? S3.disk : S3.cli;
        BYTE in[128], out[64];
        DWORD ni = kIn[b % 4], no = kOut[c % 3], done = 0;
        OVERLAPPED ov;
        for (DWORD i = 0; i < ni; i++) in[i] = (BYTE)(0x40 + i);
        memset(out, 0, sizeof(out));
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = S3.ev2;
        ResetEvent(S3.ev2);
        SetLastError(0);
        BOOL r = disk ? TransactNamedPipe(h, in, ni, out, no, &done, NULL) : TransactNamedPipe(h, in, ni, out, no, NULL, &ov);
        DWORD e = r ? 0 : GetLastError();
        char sr[40] = "-", sw[40] = "-";
        int pend = !disk && !r && e == ERROR_IO_PENDING;
        if (pend) {
            /* the server answers the request: read it, reply, then collect the transaction */
            BYTE rep[16] = { 'r', 'e', 'p', 'l', 'y', '-', 's', 'w', '8', '6', 0, 1, 2, 3, 4, 5 };
            pio(0, S3.srv, S3.buf, sizeof(S3.buf), sr, sizeof(sr));
            pio(1, S3.srv, rep, (DWORD)(d % 17), sw, sizeof(sw));
            if (WaitForSingleObject(S3.ev2, 500) != WAIT_OBJECT_0) CancelIoEx(h, &ov);
            r = GetOverlappedResult(h, &ov, &done, TRUE);
            e = r ? 0 : GetLastError();
        } else if (!disk && (r || e == ERROR_MORE_DATA)) {
            r = GetOverlappedResult(h, &ov, &done, TRUE);
            e = r ? 0 : GetLastError();
        }
        snprintf(v, vn, "transact:%s,in%lu,out%lu:%s%s:n%lu,%08lX:srv%s,%s", disk ? "disk" : S3.cli ? "cli" : "none", H(ni), H(no),
                 pend ? "P" : "", okerr(r, e, r1, sizeof(r1)), H(done), H(afnv(out, done <= no ? done : 0)), sr, sw);
    } else if (op == 9) {
        uint32_t k = b % 3;
        BOOL r = TRUE;
        DWORD e = 0;
        if (k == 0) { SetLastError(0); r = DisconnectNamedPipe((a & 7) ? S3.srv : S3.disk); e = GetLastError(); }
        else if (k == 1) h_close(&S3.cli);
        else h_close(&S3.srv);
        snprintf(v, vn, "drop:%s:%s", k == 0 ? ((a & 7) ? "disconnect" : "disconnect-disk") : k == 1 ? "close-cli" : "close-srv",
                 okerr(r, e, r1, sizeof(r1)));
    } else if (op == 10) {
        static const DWORD kSz[3] = { 0, 4096, 65536 };
        static const DWORD kN[4] = { 0, 1, 100, 512 };
        uint32_t k = b % 7;
        DWORD av = 0, n = kN[c % 4], io = 0xDEAD;
        BOOL r = TRUE;
        DWORD e = 0;
        if (k == 0) {
            h_close(&S3.ar);
            h_close(&S3.aw);
            S3.anon_size = kSz[c % 3];
            r = CreatePipe(&S3.ar, &S3.aw, NULL, S3.anon_size);
            e = GetLastError();
            if (!r) S3.ar = S3.aw = NULL;
            snprintf(v, vn, "anon:new,%lu:%s", H(S3.anon_size), okerr(r, e, r1, sizeof(r1)));
            return;
        }
        if (k == 1) {
            /* never near the quota: a blocking write on a full anonymous pipe would hang */
            if (S3.ar && PeekNamedPipe(S3.ar, NULL, 0, NULL, &av, NULL) && av + n > 2048) { snprintf(v, vn, "anon:write:skipfull"); return; }
            memset(S3.buf, (int)(0x30 + c % 10), n);
            SetLastError(0);
            r = S3.aw ? WriteFile(S3.aw, S3.buf, n, &io, NULL) : FALSE;
            e = GetLastError();
            snprintf(v, vn, "anon:write,%lu,r%d:%s:%lX", H(n), S3.ar != NULL, okerr(r, e, r1, sizeof(r1)), H(r ? io : 0));
        } else if (k == 2) {
            BOOL pk = S3.ar ? PeekNamedPipe(S3.ar, NULL, 0, NULL, &av, NULL) : FALSE;
            /* with the writer open, read only what is already there: a blocking read would hang */
            if (S3.aw && (!pk || av == 0)) { snprintf(v, vn, "anon:read:empty%d", pk != 0); return; }
            DWORD want = n ? n : 1;
            memset(S3.buf, 0, 600);
            SetLastError(0);
            r = S3.ar ? ReadFile(S3.ar, S3.buf, (c & 0x10) ? 0 : want, &io, NULL) : FALSE;
            e = GetLastError();
            snprintf(v, vn, "anon:read,%lu,w%d:%s:%lX,%08lX", H((c & 0x10) ? 0 : want), S3.aw != NULL, okerr(r, e, r1, sizeof(r1)),
                     H(r ? io : 0), H(r ? afnv(S3.buf, io <= 600 ? io : 0) : 0));
        } else if (k == 3) {
            DWORD rd = 0, left = 0, fl = 0, os = 0, is = 0, mi = 0;
            SetLastError(0);
            r = S3.ar ? PeekNamedPipe(S3.ar, S3.buf, 8, &rd, &av, &left) : FALSE;
            e = GetLastError();
            BOOL ri = GetNamedPipeInfo((c & 1) ? S3.aw : S3.ar, &fl, &os, &is, &mi);
            DWORD ei = GetLastError();
            snprintf(v, vn, "anon:peek:%s:rd%lu,av%lu,left%lu:info%c%s:%lX,%lu,%lu,%lu", okerr(r, e, r1, sizeof(r1)), H(r ? rd : 0), H(r ? av : 0),
                     H(r ? left : 0), (c & 1) ? 'w' : 'r', okerr(ri, ei, r2, sizeof(r2)), H(ri ? fl : 0), H(ri ? os : 0), H(ri ? is : 0), H(ri ? mi : 0));
        } else if (k == 4) {
            h_close(&S3.aw);
            snprintf(v, vn, "anon:close-w");
        } else if (k == 5) {
            h_close(&S3.ar);
            snprintf(v, vn, "anon:close-r");
        } else {
            /* writes after the reader is gone, zero-byte writes */
            SetLastError(0);
            r = S3.aw ? WriteFile(S3.aw, S3.buf, (c & 1) ? 0 : 3, &io, NULL) : FALSE;
            e = GetLastError();
            snprintf(v, vn, "anon:write%lu,r%d:%s", H((c & 1) ? 0 : 3), S3.ar != NULL, okerr(r, e, r1, sizeof(r1)));
            if (r && !((c & 1)) && !S3.ar) snprintf(v + strlen(v), vn - strlen(v), ":odd");
        }
    } else if (op == 11) {
        static const WCHAR *const kTmp[5] = { NULL, L"", L"C:\\sw86tmp", L"C:\\sw86tmp\\", L"C:\\sw86\\..\\x" };
        static const WCHAR *const kTemp[3] = { NULL, L"", L"D:\\sw86temp" };
        WCHAR full[MAX_PATH + 2], small[MAX_PATH + 2];
        int ti = (int)(a % 5), te = (int)(b % 3), two = (c & 8) && p_GetTempPath2W;
        SetEnvironmentVariableW(L"TMP", kTmp[ti]);
        SetEnvironmentVariableW(L"TEMP", kTemp[te]);
        DWORD (WINAPI *gtp)(DWORD, LPWSTR) = two ? p_GetTempPath2W : GetTempPathW;
        memset(full, 0, sizeof(full));
        DWORD fn = gtp(MAX_PATH + 1, full);
        char cls[48];
        temp_class(full, fn, cls, sizeof(cls));
        static const DWORD kLen[3] = { 0, 5, 0xFFFF };
        DWORD ln = kLen[c % 3];
        if (ln == 0xFFFF) ln = fn; /* exactly one short of the terminator */
        memset(small, 0, sizeof(small));
        SetLastError(0);
        DWORD sn = gtp(ln, ln ? small : NULL);
        snprintf(v, vn, "temppath%s:tmp%d,temp%d:%s:len%ld:buf%lu:%ld:e%lu", two ? "2" : "", ti, te, cls, (long)fn - (long)wcslen(full),
                 H(c % 3), (long)sn - (long)fn, H(GetLastError()));
    } else if (op == 12) {
        WCHAR root[MAX_PATH + 48];
        uint32_t k = a % 8;
        if (k == 0) wcscpy(root, S3.root);
        else if (k == 1) _snwprintf(root, MAX_PATH + 48, L"%ls\\", S3.dir);
        else if (k == 2) wcscpy(root, S3.dir);
        else if (k == 3) wcscpy(root, L"C:\\sw86_no_such_dir\\");
        else if (k == 4) _snwprintf(root, MAX_PATH + 48, L"%ls\\f.txt\\", S3.dir);
        else if (k == 5) wcscpy(root, L"Q:\\");
        else if (k == 6) _snwprintf(root, MAX_PATH + 48, L"\\\\?\\%ls", S3.root);
        else { root[0] = S3.root[0]; root[1] = L':'; root[2] = 0; }
        root[MAX_PATH + 47] = 0;
        DWORD spc = 0, bps = 0, fc = 0, tc = 0;
        ULARGE_INTEGER x1, x2, x3;
        SetLastError(0);
        BOOL r = GetDiskFreeSpaceW(root, &spc, &bps, &fc, &tc);
        DWORD e = GetLastError();
        SetLastError(0);
        BOOL rx = GetDiskFreeSpaceExW(root, &x1, &x2, &x3);
        DWORD ex = GetLastError();
        snprintf(v, vn, "diskfree:%lu:%s:spc%lu,bps%lu:ex%s", H(k), okerr(r, e, r1, sizeof(r1)), H(r ? spc : 0), H(r ? bps : 0),
                 okerr(rx, ex, r2, sizeof(r2)));
    } else if (op == 13 || op == 14) {
        WCHAR p[MAX_PATH + 360];
        int raw = (b & 1) != 0;
        dir_name(p, MAX_PATH + 360, a, raw);
        SetLastError(0);
        BOOL r = op == 13 ? CreateDirectoryW(p, NULL) : RemoveDirectoryW(p);
        DWORD e = GetLastError();
        DWORD at = GetFileAttributesW(p), ea = GetLastError();
        char ls[32];
        ls_dir(ls, sizeof(ls));
        snprintf(v, vn, "%s:%lu,raw%d:%s:attr%lX/%lu:%s", op == 13 ? "mkdir" : "rmdir", H(a % 24), raw, okerr(r, e, r1, sizeof(r1)), H(at),
                 H(at == INVALID_FILE_ATTRIBUTES ? ea : 0), ls);
    } else {
        /* op 15: pipe APIs on a disk file handle */
        DWORD fl = 0, rd = 0, av = 0, st = 0;
        SetLastError(0);
        BOOL r1b = PeekNamedPipe(S3.disk, NULL, 0, &rd, &av, NULL);
        DWORD e1 = GetLastError();
        SetLastError(0);
        BOOL r2b = GetNamedPipeInfo(S3.disk, &fl, NULL, NULL, NULL);
        DWORD e2 = GetLastError();
        DWORD mode = PIPE_READMODE_BYTE;
        SetLastError(0);
        BOOL r3b = SetNamedPipeHandleState(S3.disk, &mode, NULL, NULL);
        DWORD e3 = GetLastError();
        SetLastError(0);
        BOOL r4b = p_GetNamedPipeHandleStateW ? p_GetNamedPipeHandleStateW(S3.disk, &st, NULL, NULL, NULL, NULL, 0) : FALSE;
        DWORD e4 = GetLastError();
        char x3[24], x4[24];
        snprintf(v, vn, "diskpipe:peek%s:info%s:set%s:get%s", okerr(r1b, e1, r1, sizeof(r1)), okerr(r2b, e2, r2, sizeof(r2)),
                 okerr(r3b, e3, x3, sizeof(x3)), okerr(r4b, e4, x4, sizeof(x4)));
    }
}

static void env_restore(void)
{
    SetEnvironmentVariableW(L"TMP", S3.has_tmp ? S3.tmp0 : NULL);
    SetEnvironmentVariableW(L"TEMP", S3.has_temp ? S3.temp0 : NULL);
}

static void fuzz_k32_proc_io(void)
{
    const uint64_t seed = 0x8603B19E0D1A0001ULL;
    HMODULE mk = GetModuleHandleW(L"kernel32.dll");
    WCHAR tmp[MAX_PATH + 1], p[MAX_PATH + 64];
    LOAD(mk, GetNamedPipeHandleStateW);
    LOAD(mk, GetTempPath2W);
    memset(&S3, 0, sizeof(S3));
    DWORD n = GetEnvironmentVariableW(L"TMP", S3.tmp0, 1024);
    S3.has_tmp = n > 0 && n < 1024;
    n = GetEnvironmentVariableW(L"TEMP", S3.temp0, 1024);
    S3.has_temp = n > 0 && n < 1024;
    n = GetEnvironmentVariableW(L"USERPROFILE", S3.prof, MAX_PATH);
    if (!n || n >= MAX_PATH) S3.prof[0] = 0;
    n = GetWindowsDirectoryW(S3.windir, MAX_PATH);
    if (!n || n >= MAX_PATH) S3.windir[0] = 0;
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    if (tn && tn < MAX_PATH - 40 && tmp[1] == L':') {
        _snwprintf(S3.dir, MAX_PATH + 40, L"%lssw86io_%lu", tmp, (unsigned long)GetCurrentProcessId());
        S3.dir[MAX_PATH + 39] = 0;
        S3.root[0] = tmp[0];
        S3.root[1] = L':';
        S3.root[2] = L'\\';
        S3.dir_ok = CreateDirectoryW(S3.dir, NULL);
    }
    S3.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    S3.ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (S3.dir_ok) {
        _snwprintf(p, MAX_PATH + 64, L"%ls\\f.txt", S3.dir);
        p[MAX_PATH + 63] = 0;
        S3.disk = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
        if (S3.disk == INVALID_HANDLE_VALUE) S3.disk = NULL;
    }
    int ok = S3.dir_ok && S3.ev && S3.ev2 && S3.disk;

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.k32_proc_io.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        io_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    env_restore();
    h_close(&S3.cli);
    h_close(&S3.srv);
    h_close(&S3.ar);
    h_close(&S3.aw);
    h_close(&S3.disk);
    h_close(&S3.ev);
    h_close(&S3.ev2);
    if (S3.dir_ok) {
        /* one level only: every entry the pack created, by \\?\ name (trailing dots, device names) */
        for (int pass = 0; pass < 3; pass++) {
            WCHAR pat[MAX_PATH + 48];
            WIN32_FIND_DATAW fd;
            _snwprintf(pat, MAX_PATH + 48, L"%ls\\*", S3.dir);
            pat[MAX_PATH + 47] = 0;
            HANDLE f = FindFirstFileW(pat, &fd);
            if (f == INVALID_HANDLE_VALUE) break;
            do {
                if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
                WCHAR q[MAX_PATH * 2];
                _snwprintf(q, MAX_PATH * 2, L"\\\\?\\%ls\\%ls", S3.dir, fd.cFileName);
                q[MAX_PATH * 2 - 1] = 0;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(q);
                else DeleteFileW(q);
            } while (FindNextFileW(f, &fd));
            FindClose(f);
        }
        RemoveDirectoryW(S3.dir);
    }
}

/* =========================================================================
 * DOMAIN 4: Winsock2 UDP/TCP edge cases on loopback only (200 steps)
 * ========================================================================= */
typedef struct { short family; USHORT port; ULONG flow; BYTE addr[16]; ULONG scope; } SW_SIN6;

static int (WINAPI *p_WSAStartup)(WORD, LPWSADATA);
static int (WINAPI *p_WSACleanup)(void);
static SOCKET (WINAPI *p_socket)(int, int, int);
static SOCKET (WINAPI *p_WSASocketW)(int, int, int, void *, GROUP, DWORD);
static int (WINAPI *p_closesocket)(SOCKET);
static int (WINAPI *p_bind)(SOCKET, const struct sockaddr *, int);
static int (WINAPI *p_connect)(SOCKET, const struct sockaddr *, int);
static int (WINAPI *p_getsockname)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_getpeername)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
static int (WINAPI *p_recvfrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
static int (WINAPI *p_send)(SOCKET, const char *, int, int);
static int (WINAPI *p_recv)(SOCKET, char *, int, int);
static int (WINAPI *p_WSASendTo)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr *, int, LPWSAOVERLAPPED,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int (WINAPI *p_WSARecvFrom)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, struct sockaddr *, LPINT, LPWSAOVERLAPPED,
                                   LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static BOOL (WINAPI *p_WSAGetOverlappedResult)(SOCKET, LPWSAOVERLAPPED, LPDWORD, BOOL, LPDWORD);
static int (WINAPI *p_WSAIoctl)(SOCKET, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPWSAOVERLAPPED,
                                LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int (WINAPI *p_ioctlsocket)(SOCKET, long, u_long *);
static int (WINAPI *p_getsockopt)(SOCKET, int, int, char *, int *);
static int (WINAPI *p_setsockopt)(SOCKET, int, int, const char *, int);
static int (WINAPI *p_select)(int, fd_set *, fd_set *, fd_set *, const struct timeval *);
static int (WINAPI *p_listen)(SOCKET, int);
static SOCKET (WINAPI *p_accept)(SOCKET, struct sockaddr *, int *);
static int (WINAPI *p_shutdown)(SOCKET, int);
static int (WINAPI *p_WSAGetLastError)(void);

#define SW_LOOP4 0x0100007Fu /* 127.0.0.1 in network byte order (little-endian host) */
#define SW_SIO_UDP_CONNRESET 0x9800000Cu
#define SW_FIONBIO 0x8004667Eu
#define SW_FIONREAD 0x4004667Fu

static struct {
    SOCKET u4a, u4b, u6, uo, tl, tc, ts;
    u_long tcp_pending; /* bytes sent on tc not yet received on ts */
    USHORT closed_port; /* network order */
    HANDLE ev;
    char big[70000], rb[70000];
} S4;

static USHORT sw_htons(USHORT p) { return (USHORT)((p >> 8) | (p << 8)); }
static int wsa_e(int rc) { return rc == SOCKET_ERROR ? p_WSAGetLastError() : 0; }

static void sin4(struct sockaddr_in *sa, ULONG addr, USHORT port_net)
{
    memset(sa, 0, sizeof(*sa));
    sa->sin_family = AF_INET;
    sa->sin_port = port_net;
    sa->sin_addr.s_addr = addr;
}

static USHORT port_of(SOCKET s)
{
    BYTE ss[128];
    int len = sizeof(ss);
    USHORT p = 0;
    memset(ss, 0, sizeof(ss));
    if (s != INVALID_SOCKET && p_getsockname(s, (struct sockaddr *)ss, &len) == 0) memcpy(&p, ss + 2, 2);
    return p;
}

static int sel_read(SOCKET s, long ms)
{
    fd_set fs;
    struct timeval tv;
    if (s == INVALID_SOCKET) return -1;
    fs.fd_count = 1;
    fs.fd_array[0] = s;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return p_select(0, &fs, NULL, NULL, &tv);
}

static SOCKET udp4_bound(DWORD flags)
{
    struct sockaddr_in sa;
    SOCKET s = flags ? p_WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, flags) : p_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return s;
    sin4(&sa, SW_LOOP4, 0);
    if (p_bind(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) { p_closesocket(s); return INVALID_SOCKET; }
    return s;
}

static void sk_close(SOCKET *s)
{
    if (*s != INVALID_SOCKET) p_closesocket(*s);
    *s = INVALID_SOCKET;
}

static char from_class(const BYTE *sa)
{
    USHORT p;
    memcpy(&p, sa + 2, 2);
    return p == port_of(S4.u4a) ? 'a' : p == port_of(S4.u4b) ? 'b' : p == port_of(S4.uo) ? 'o' : p == port_of(S4.u6) ? '6' : '?';
}

/* Drain a UDP socket (first datagram may take up to ms to arrive, later ones 15 ms); count + size hash. */
static void udp_drain(SOCKET s, long ms, char *o, size_t on)
{
    int n = 0;
    uint32_t h = 2166136261u;
    while (n < 16 && sel_read(s, n ? 15 : ms) > 0) {
        BYTE from[128];
        int fl = sizeof(from);
        int rc = p_recvfrom(s, S4.rb, sizeof(S4.rb), 0, (struct sockaddr *)from, &fl);
        int e = wsa_e(rc);
        h = fnv_acc(fnv_acc(h, &rc, 4), &e, 4);
        n++;
    }
    snprintf(o, on, "drain%d,%08lX", n, H(h));
}

/* Loopback delivery is asynchronous: poll FIONREAD (up to ~200 ms) until want bytes are queued. */
static void fionread_wait(SOCKET s, u_long want)
{
    u_long av = 0;
    DWORD t0 = GetTickCount();
    while (p_ioctlsocket(s, (long)SW_FIONREAD, &av) == 0 && av < want && GetTickCount() - t0 < 200) Sleep(1);
}

static void ws_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char x1[48];
    if (op == 0) {
        struct sockaddr_in sa;
        int k = (int)(a % 7), len = sizeof(sa);
        if (k == 0) sin4(&sa, 0, sw_htons(9));
        else if (k == 1 || k == 6) sin4(&sa, SW_LOOP4, port_of(S4.u4b));
        else if (k == 2) sin4(&sa, SW_LOOP4, S4.closed_port);
        else if (k == 3) { memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_UNSPEC; }
        else if (k == 4) sin4(&sa, 0x0200007Fu /* 127.0.0.2: loopback only, never broadcast */, sw_htons(9));
        else sin4(&sa, SW_LOOP4, 0);
        if (k == 6) len = 8;
        int rc = p_connect(S4.u4a, (struct sockaddr *)&sa, len), e = wsa_e(rc);
        BYTE pa[128];
        int pl = sizeof(pa);
        int rp = p_getpeername(S4.u4a, (struct sockaddr *)pa, &pl), ep = wsa_e(rp);
        snprintf(v, vn, "udpconnect4:%d:%d/%d:peer%d/%d,%c", k, rc, e, rp, ep, rp == 0 ? from_class(pa) : '-');
    } else if (op == 1) {
        if (S4.u6 == INVALID_SOCKET) { snprintf(v, vn, "udpconnect6:nov6"); return; }
        SW_SIN6 s6;
        struct sockaddr_in s4;
        int k = (int)(a % 5), rc;
        memset(&s6, 0, sizeof(s6));
        s6.family = AF_INET6;
        if (k == 0) s6.port = sw_htons(9);
        else if (k == 1) { s6.port = port_of(S4.u6); s6.addr[15] = 1; }
        else if (k == 2) s6.family = AF_UNSPEC;
        else if (k == 3) { s6.port = port_of(S4.u4b); s6.addr[10] = s6.addr[11] = 0xFF; s6.addr[12] = 127; s6.addr[15] = 1; }
        if (k == 4) { sin4(&s4, SW_LOOP4, port_of(S4.u4b)); rc = p_connect(S4.u6, (struct sockaddr *)&s4, sizeof(s4)); }
        else rc = p_connect(S4.u6, (struct sockaddr *)&s6, sizeof(s6));
        int e = wsa_e(rc);
        BYTE pa[128];
        int pl = sizeof(pa);
        int rp = p_getpeername(S4.u6, (struct sockaddr *)pa, &pl), ep = wsa_e(rp);
        snprintf(v, vn, "udpconnect6:%d:%d/%d:peer%d/%d,fam%u", k, rc, e, rp, ep, rp == 0 ? (unsigned)pa[0] : 0u);
    } else if (op == 2) {
        static const int kN[6] = { 0, 1, 1472, 65507, 65508, 70000 };
        struct sockaddr_in sa;
        int k = (int)(a % 4), n = kN[b % 6];
        if (k == 0) sin4(&sa, SW_LOOP4, port_of(S4.u4b));
        else if (k == 1) sin4(&sa, SW_LOOP4, port_of(S4.u4a));
        else sin4(&sa, SW_LOOP4, S4.closed_port);
        int rc = p_sendto(S4.u4a, S4.big, n, 0, k == 3 ? NULL : (struct sockaddr *)&sa, k == 3 ? 0 : (int)sizeof(sa)), e = wsa_e(rc);
        snprintf(v, vn, "sendto:%d,%d:%d/%d", k, n, rc, e);
    } else if (op == 3) {
        static const int kN[3] = { 0, 16, 70000 };
        SOCKET s = (a & 1) ? S4.u4a : S4.u4b;
        int n = kN[b % 3];
        if (sel_read(s, 200) <= 0) { snprintf(v, vn, "recvfrom:%c:empty", (a & 1) ? 'a' : 'b'); return; }
        BYTE from[128];
        int fl = sizeof(from);
        memset(from, 0, sizeof(from));
        int rc = p_recvfrom(s, S4.rb, n, 0, (struct sockaddr *)from, &fl), e = wsa_e(rc);
        snprintf(v, vn, "recvfrom:%c,%d:%d/%d:from%c:%08lX", (a & 1) ? 'a' : 'b', n, rc, e, rc >= 0 || e == WSAEMSGSIZE ? from_class(from) : '-',
                 H(rc > 0 ? afnv(S4.rb, (size_t)rc) : 0));
    } else if (op == 4) {
        static const DWORD kN[4] = { 65507, 65508, 70000, 100 };
        struct sockaddr_in sa;
        WSABUF wb;
        WSAOVERLAPPED ov;
        DWORD sent = 0xDEAD, fl = 0;
        sin4(&sa, SW_LOOP4, port_of(S4.u4b));
        wb.len = kN[b % 4];
        wb.buf = S4.big;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = S4.ev;
        ResetEvent(S4.ev);
        int ovl = (c & 3) != 0;
        udp_drain(S4.u4b, 20, x1, sizeof(x1)); /* stale datagrams from earlier steps would skew the drain below */
        int rc = p_WSASendTo(S4.uo, &wb, 1, &sent, 0, (struct sockaddr *)&sa, sizeof(sa), ovl ? &ov : NULL, NULL), e = wsa_e(rc);
        char res[48] = "-";
        if (ovl && (rc == 0 || e == WSA_IO_PENDING)) {
            if (WaitForSingleObject(S4.ev, 1000) != WAIT_OBJECT_0) CancelIoEx((HANDLE)S4.uo, &ov);
            BOOL g = p_WSAGetOverlappedResult(S4.uo, &ov, &sent, TRUE, &fl);
            snprintf(res, sizeof(res), "%d/%d,n%lu", g, g ? 0 : p_WSAGetLastError(), H(g ? sent : 0));
        }
        udp_drain(S4.u4b, 150, x1, sizeof(x1));
        if (ovl && e == WSA_IO_PENDING) rc = e = 0; /* inline vs pending AFD completion is timing, not behaviour */
        snprintf(v, vn, "wsasendto:%lu,ov%d:%d/%d:%s:%s", H(wb.len), ovl, rc, e, res, x1);
    } else if (op == 5 || op == 6) {
        static const int kOpt[12][2] = { { SOL_SOCKET, SO_TYPE }, { SOL_SOCKET, SO_ERROR }, { SOL_SOCKET, SO_MAX_MSG_SIZE },
                                         { IPPROTO_IP, 4 /* IP_TTL */ }, { IPPROTO_IPV6, 27 /* IPV6_V6ONLY */ },
                                         { SOL_SOCKET, SO_RCVBUF }, { SOL_SOCKET, SO_BROADCAST },
                                         { IPPROTO_IPV6, 4 /* IPV6_UNICAST_HOPS */ }, { SOL_SOCKET, SO_REUSEADDR },
                                         { SOL_SOCKET, (int)(~SO_REUSEADDR) /* SO_EXCLUSIVEADDRUSE */ }, { IPPROTO_TCP, 1 /* TCP_NODELAY */ },
                                         { 0x1234, 1 } };
        static const int kVal[6] = { 0, 1, 255, 256, 512, -1 };
        SOCKET ss[4];
        ss[0] = S4.u4a;
        ss[1] = S4.u6;
        ss[2] = S4.tc;
        ss[3] = S4.tl;
        int si = (int)(a % 4), oi = (int)(b % 12);
        SOCKET s = ss[si];
        int lvl = kOpt[oi][0], opt = kOpt[oi][1];
        if (s == INVALID_SOCKET) { snprintf(v, vn, "sockopt:s%d:none", si); return; }
        int src = 0, se = 0;
        if (op == 6) {
            int val = kVal[c % 6];
            src = p_setsockopt(s, lvl, opt, (const char *)&val, (d & 1) ? 1 : 4);
            se = wsa_e(src);
        }
        static const int kLen[3] = { 4, 1, 8 };
        int val2[2] = { 0x5A5A5A5A, 0x5A5A5A5A }, len = kLen[d % 3];
        int rc = p_getsockopt(s, lvl, opt, (char *)val2, &len), e = wsa_e(rc);
        /* SO_RCVBUF defaults and SO_ERROR are value-stable; the rest are flags/limits */
        if (op == 6) snprintf(x1, sizeof(x1), "set%d,%d,l%d:%d/%d:", kVal[c % 6], (d & 1) ? 1 : 4, (int)(d % 3), src, se);
        else x1[0] = 0;
        snprintf(v, vn, "sockopt:s%d,o%d:%sget%d/%d:v%X,l%d", si, oi, x1, rc, e, rc == 0 ? (unsigned)val2[0] : 0u, rc == 0 ? len : -1);
    } else if (op == 7) {
        static const DWORD kCode[4] = { SW_FIONBIO, SW_FIONREAD, SW_SIO_UDP_CONNRESET, 0x12345678 };
        SOCKET ss[4];
        ss[0] = S4.u4b;
        ss[1] = S4.u4a;
        ss[2] = S4.tc;
        ss[3] = S4.u6;
        int si = (int)(a % 4);
        DWORD code = kCode[b % 4], ret = 0xDEAD;
        u_long in = (u_long)(c & 1), out = 0xDEAD;
        SOCKET s = ss[si];
        if (s == INVALID_SOCKET) { snprintf(v, vn, "ioctl:s%d:none", si); return; }
        DWORD inl = (d & 1) ? 1 : 4, outl = (d & 2) ? 0 : 4;
        int fionread = code == SW_FIONREAD;
        int rc = p_WSAIoctl(s, code, fionread ? NULL : &in, fionread ? 0 : inl, fionread ? &out : NULL, fionread ? outl : 0, &ret, NULL, NULL);
        int e = wsa_e(rc);
        snprintf(v, vn, "ioctl:s%d,%08lX,in%lu,l%lu/%lu:%d/%d:ret%lX:out%lX", si, H(code), H(in), H(inl), H(outl), rc, e,
                 H(rc == 0 ? ret : 0), H(rc == 0 && fionread ? out : 0));
        if (code == SW_FIONBIO && rc == 0 && in) { u_long z = 0; p_ioctlsocket(s, (long)SW_FIONBIO, &z); } /* back to blocking */
    } else if (op == 8) {
        static const int kN[4] = { 0, 1, 100, 1400 };
        SOCKET t = udp4_bound(0);
        if (t == INVALID_SOCKET) { snprintf(v, vn, "fionread:nosock"); return; }
        struct sockaddr_in sa;
        int n = kN[b % 4], cnt = 1 + (int)(c % 3);
        sin4(&sa, SW_LOOP4, port_of(t));
        for (int i = 0; i < cnt; i++) p_sendto(t, S4.big, n, 0, (struct sockaddr *)&sa, sizeof(sa));
        fionread_wait(t, (u_long)(cnt * n));
        int sel = sel_read(t, 500);
        u_long avail = 0xDEAD;
        int rc = p_ioctlsocket(t, (long)SW_FIONREAD, &avail), e = wsa_e(rc);
        int r1 = sel > 0 ? p_recv(t, S4.rb, sizeof(S4.rb), 0) : -2; /* never a blocking recv on an empty socket */
        snprintf(v, vn, "fionread:%d,x%d:sel%d:%d/%d:%lu:recv%d", n, cnt, sel, rc, e, H(avail), r1);
        p_closesocket(t);
    } else if (op == 9) {
        static const int kBacklog[3] = { 1, 0, SOMAXCONN };
        struct sockaddr_in sa;
        sk_close(&S4.ts);
        sk_close(&S4.tc);
        sk_close(&S4.tl);
        S4.tcp_pending = 0;
        S4.tl = p_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        S4.tc = p_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (S4.tl == INVALID_SOCKET || S4.tc == INVALID_SOCKET) { snprintf(v, vn, "tcp:nosock"); return; }
        sin4(&sa, SW_LOOP4, 0);
        int rb = p_bind(S4.tl, (struct sockaddr *)&sa, sizeof(sa));
        int rl = p_listen(S4.tl, kBacklog[b % 3]), el = wsa_e(rl);
        sin4(&sa, SW_LOOP4, port_of(S4.tl));
        int rc = rl == 0 ? p_connect(S4.tc, (struct sockaddr *)&sa, sizeof(sa)) : SOCKET_ERROR, ec = rl == 0 ? wsa_e(rc) : -1;
        int sel = rc == 0 ? sel_read(S4.tl, 1000) : 0;
        if (sel > 0) S4.ts = p_accept(S4.tl, NULL, NULL);
        snprintf(v, vn, "tcp:bl%d:bind%d:listen%d/%d:connect%d/%d:accept%d", kBacklog[b % 3], rb, rl, el, rc, ec, S4.ts != INVALID_SOCKET);
    } else if (op == 10) {
        if (S4.tc == INVALID_SOCKET || S4.ts == INVALID_SOCKET) { snprintf(v, vn, "tcpop:notcp"); return; }
        uint32_t k = b % 7;
        struct sockaddr_in sa;
        int rc = 0, e = 0;
        if (k == 0) {
            static const int kN[3] = { 0, 1, 1000 };
            rc = p_send(S4.tc, S4.big, kN[c % 3], 0);
            e = wsa_e(rc);
            if (rc > 0) S4.tcp_pending += (u_long)rc;
            snprintf(v, vn, "tcpop:send%d:%d/%d", kN[c % 3], rc, e);
        } else if (k == 1 || k == 3) {
            if (k == 3) { rc = p_shutdown(S4.tc, SD_SEND); e = wsa_e(rc); }
            fionread_wait(S4.ts, S4.tcp_pending);
            int sel = sel_read(S4.ts, 200);
            int rr = sel > 0 ? p_recv(S4.ts, S4.rb, 4096, 0) : -2, er = rr == SOCKET_ERROR ? p_WSAGetLastError() : 0;
            if (rr > 0) S4.tcp_pending -= (u_long)rr < S4.tcp_pending ? (u_long)rr : S4.tcp_pending;
            snprintf(v, vn, "tcpop:%s%d/%d:sel%d:recv%d/%d:%08lX", k == 3 ? "shut" : "recv", rc, e, sel, rr, er,
                     H(rr > 0 ? afnv(S4.rb, (size_t)rr) : 0));
        } else if (k == 2) {
            u_long av = 0xDEAD;
            fionread_wait(S4.ts, S4.tcp_pending);
            rc = p_ioctlsocket(S4.ts, (long)SW_FIONREAD, &av);
            e = wsa_e(rc);
            snprintf(v, vn, "tcpop:fionread:%d/%d:%lu", rc, e, H(av));
        } else if (k == 4 || k == 5) {
            if (k == 4) sin4(&sa, SW_LOOP4, port_of(S4.tl));
            else { memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_UNSPEC; }
            rc = p_connect(S4.tc, (struct sockaddr *)&sa, sizeof(sa));
            e = wsa_e(rc);
            snprintf(v, vn, "tcpop:%s:%d/%d", k == 4 ? "reconnect" : "unspec", rc, e);
        } else {
            int se = 0x5A, sl = sizeof(se);
            BYTE pa[128];
            int pl = sizeof(pa);
            int r1 = p_getsockopt(S4.tc, SOL_SOCKET, SO_ERROR, (char *)&se, &sl);
            int r2 = p_getpeername(S4.ts, (struct sockaddr *)pa, &pl);
            USHORT pp = 0;
            memcpy(&pp, pa + 2, 2);
            snprintf(v, vn, "tcpop:err%d,%d:peer%d,match%d", r1, se, r2, r2 == 0 && pp == port_of(S4.tc));
        }
    } else if (op == 11) {
        SOCKET s = (a & 1) ? S4.u4a : S4.u4b;
        int n = (b & 1) ? 0 : 8;
        int rc = p_send(s, S4.big, n, 0), e = wsa_e(rc);
        snprintf(v, vn, "udpsend:%c,%d:%d/%d", (a & 1) ? 'a' : 'b', n, rc, e);
    } else if (op == 12) {
        struct sockaddr_in sa;
        int k = (int)(a % 6), len = sizeof(sa);
        SOCKET t = p_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (t == INVALID_SOCKET) { snprintf(v, vn, "bind:nosock"); return; }
        if (k == 0) sin4(&sa, SW_LOOP4, port_of(S4.u4a));
        else if (k == 1) sin4(&sa, SW_LOOP4, 0);
        else if (k == 2) sin4(&sa, 0x010200C0u /* 192.0.2.1 */, 0);
        else if (k == 3) { sin4(&sa, SW_LOOP4, 0); p_bind(t, (struct sockaddr *)&sa, sizeof(sa)); }
        else if (k == 4) { sin4(&sa, SW_LOOP4, 0); len = 8; }
        else { sin4(&sa, SW_LOOP4, 0); sa.sin_family = AF_INET6; }
        int rc = p_bind(t, (struct sockaddr *)&sa, len), e = wsa_e(rc);
        snprintf(v, vn, "bind:%d:%d/%d:bound%d", k, rc, e, port_of(t) != 0);
        p_closesocket(t);
    } else if (op == 13) {
        /* ICMP port unreachable on loopback: reported as WSAECONNRESET unless SIO_UDP_CONNRESET is off */
        struct sockaddr_in sa;
        udp_drain(S4.u4b, 20, x1, sizeof(x1));
        sin4(&sa, SW_LOOP4, S4.closed_port);
        int rs = p_sendto(S4.u4b, S4.big, 4, 0, (struct sockaddr *)&sa, sizeof(sa)), es = wsa_e(rs);
        int sel = sel_read(S4.u4b, 300);
        int rr = 0, er = 0;
        if (sel > 0) {
            BYTE from[128];
            int fl = sizeof(from);
            rr = p_recvfrom(S4.u4b, S4.rb, sizeof(S4.rb), 0, (struct sockaddr *)from, &fl);
            er = wsa_e(rr);
        }
        int se = 0x5A, sl = sizeof(se);
        p_getsockopt(S4.u4b, SOL_SOCKET, SO_ERROR, (char *)&se, &sl);
        snprintf(v, vn, "icmp:send%d/%d:sel%d:recv%d/%d:soerr%d", rs, es, sel, rr, er, se);
    } else if (op == 14) {
        WSABUF wb;
        WSAOVERLAPPED ov;
        DWORD got = 0xDEAD, fl = 0;
        BYTE from[128];
        int froml = sizeof(from);
        wb.len = (b & 2) ? 8 : 2048;
        wb.buf = S4.rb;
        memset(&ov, 0, sizeof(ov));
        memset(from, 0, sizeof(from));
        ov.hEvent = S4.ev;
        ResetEvent(S4.ev);
        int rc = p_WSARecvFrom(S4.uo, &wb, 1, &got, &fl, (struct sockaddr *)from, &froml, &ov, NULL), e = wsa_e(rc);
        int feed = (c & 1) != 0;
        if (rc == SOCKET_ERROR && e == WSA_IO_PENDING) {
            if (feed) {
                SOCKET t = udp4_bound(0);
                struct sockaddr_in sa;
                sin4(&sa, SW_LOOP4, port_of(S4.uo));
                if (t != INVALID_SOCKET) { p_sendto(t, S4.big, 32, 0, (struct sockaddr *)&sa, sizeof(sa)); p_closesocket(t); }
            }
            if (!feed || WaitForSingleObject(S4.ev, 1000) != WAIT_OBJECT_0) CancelIoEx((HANDLE)S4.uo, &ov);
        }
        int started = rc == 0 || e == WSA_IO_PENDING; /* never collect an overlapped that was not queued */
        BOOL g = started ? p_WSAGetOverlappedResult(S4.uo, &ov, &got, TRUE, &fl) : FALSE;
        int ge = started ? (g ? 0 : p_WSAGetLastError()) : -1;
        snprintf(v, vn, "wsarecvfrom:len%lu,feed%d:%d/%d:%d/%d:n%lu,fl%lX", H(wb.len), feed, rc, e, g, ge, H(g ? got : 0), H(g ? fl : 0));
    } else {
        int k = (int)(a % 2);
        sk_close(k ? &S4.u4b : &S4.u4a);
        if (k) S4.u4b = udp4_bound(0);
        else S4.u4a = udp4_bound(0);
        snprintf(v, vn, "udpreset:%c:%d", k ? 'b' : 'a', (k ? S4.u4b : S4.u4a) != INVALID_SOCKET);
    }
}

static void fuzz_ws2_udp_ov(void)
{
    const uint64_t seed = 0x8604A5C0C0E70001ULL;
    HMODULE mw = LoadLibraryA("ws2_32.dll");
    LOAD(mw, WSAStartup); LOAD(mw, WSACleanup); LOAD(mw, socket); LOAD(mw, WSASocketW); LOAD(mw, closesocket); LOAD(mw, bind);
    LOAD(mw, connect); LOAD(mw, getsockname); LOAD(mw, getpeername); LOAD(mw, sendto); LOAD(mw, recvfrom); LOAD(mw, send);
    LOAD(mw, recv); LOAD(mw, WSASendTo); LOAD(mw, WSARecvFrom); LOAD(mw, WSAGetOverlappedResult); LOAD(mw, WSAIoctl);
    LOAD(mw, ioctlsocket); LOAD(mw, getsockopt); LOAD(mw, setsockopt); LOAD(mw, select); LOAD(mw, listen); LOAD(mw, accept);
    LOAD(mw, shutdown); LOAD(mw, WSAGetLastError);
    int ok = p_WSAStartup && p_WSACleanup && p_socket && p_WSASocketW && p_closesocket && p_bind && p_connect && p_getsockname &&
             p_getpeername && p_sendto && p_recvfrom && p_send && p_recv && p_WSASendTo && p_WSARecvFrom && p_WSAGetOverlappedResult &&
             p_WSAIoctl && p_ioctlsocket && p_getsockopt && p_setsockopt && p_select && p_listen && p_accept && p_shutdown &&
             p_WSAGetLastError;
    WSADATA wd;
    int started = 0;
    S4.u4a = S4.u4b = S4.u6 = S4.uo = S4.tl = S4.tc = S4.ts = INVALID_SOCKET;
    S4.ev = NULL;
    for (size_t i = 0; i < sizeof(S4.big); i++) S4.big[i] = (char)(i * 7 + 3);
    if (ok) {
        started = p_WSAStartup(MAKEWORD(2, 2), &wd) == 0;
        ok = started;
    }
    if (ok) {
        SOCKET t = udp4_bound(0);
        S4.closed_port = port_of(t); /* free again right away: nothing listens there */
        if (t != INVALID_SOCKET) p_closesocket(t);
        S4.u4a = udp4_bound(0);
        S4.u4b = udp4_bound(0);
        S4.uo = udp4_bound(WSA_FLAG_OVERLAPPED);
        S4.u6 = p_socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        if (S4.u6 != INVALID_SOCKET) {
            SW_SIN6 s6;
            memset(&s6, 0, sizeof(s6));
            s6.family = AF_INET6;
            s6.addr[15] = 1;
            if (p_bind(S4.u6, (struct sockaddr *)&s6, sizeof(s6)) != 0) sk_close(&S4.u6);
        }
        S4.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ok = S4.u4a != INVALID_SOCKET && S4.u4b != INVALID_SOCKET && S4.uo != INVALID_SOCKET && S4.ev && S4.closed_port;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.ws2_udp_ov.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        ws_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (started) {
        SOCKET *all[7] = { &S4.u4a, &S4.u4b, &S4.u6, &S4.uo, &S4.tl, &S4.tc, &S4.ts };
        for (int i = 0; i < 7; i++) sk_close(all[i]);
        p_WSACleanup();
    }
    if (S4.ev) CloseHandle(S4.ev);
}

/* =========================================================================
 * DOMAIN 5: GDI lines, polygons, ellipses and arcs on a 64x64 32bpp DIB section (CRC32 per step) (200 steps)
 * ========================================================================= */
static HPEN (WINAPI *p_CreatePen)(int, int, COLORREF);
static HBRUSH (WINAPI *p_CreateHatchBrush)(int, COLORREF);
static HGDIOBJ (WINAPI *p_GetStockObject)(int);
static int (WINAPI *p_SetROP2)(HDC, int);
static int (WINAPI *p_SetPolyFillMode)(HDC, int);
static int (WINAPI *p_SetArcDirection)(HDC, int);
static int (WINAPI *p_SetGraphicsMode)(HDC, int);
static BOOL (WINAPI *p_SetWorldTransform)(HDC, const XFORM *);
static BOOL (WINAPI *p_GetWorldTransform)(HDC, XFORM *);
static BOOL (WINAPI *p_ModifyWorldTransform)(HDC, const XFORM *, DWORD);
static BOOL (WINAPI *p_Rectangle)(HDC, int, int, int, int);
static BOOL (WINAPI *p_RoundRect)(HDC, int, int, int, int, int, int);
static BOOL (WINAPI *p_Ellipse)(HDC, int, int, int, int);
static BOOL (WINAPI *p_Arc)(HDC, int, int, int, int, int, int, int, int);
static BOOL (WINAPI *p_Chord)(HDC, int, int, int, int, int, int, int, int);
static BOOL (WINAPI *p_Pie)(HDC, int, int, int, int, int, int, int, int);
static BOOL (WINAPI *p_Polygon)(HDC, const POINT *, int);
static BOOL (WINAPI *p_PolyPolygon)(HDC, const POINT *, const INT *, int);
static BOOL (WINAPI *p_Polyline)(HDC, const POINT *, int);
static BOOL (WINAPI *p_PolyBezier)(HDC, const POINT *, DWORD);
static COLORREF (WINAPI *p_SetPixel)(HDC, int, int, COLORREF);
static COLORREF (WINAPI *p_GetPixel)(HDC, int, int);

static struct {
    HDC dc;
    HBITMAP dib, old;
    BYTE *px;
} S5;
static uint32_t g_crc[256];

static uint32_t crc32b(const BYTE *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    if (!g_crc[1])
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t x = i;
            for (int k = 0; k < 8; k++) x = (x & 1) ? 0xEDB88320u ^ (x >> 1) : x >> 1;
            g_crc[i] = x;
        }
    while (n--) c = g_crc[(c ^ *p++) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

static uint32_t gp_crc(void)
{
    p_GdiFlush();
    return crc32b(S5.px, 64 * 64 * 4);
}

static const COLORREF kGpCol[6] = { RGB(255, 0, 0), RGB(0, 128, 255), RGB(0, 0, 0), RGB(255, 255, 255), RGB(18, 200, 77),
                                    RGB(128, 128, 128) };

/* Random point in [-8, 72): clipping on every side is part of the test. */
static void gp_pts(POINT *p, int n, uint32_t seed)
{
    uint64_t s = seed * 0x9E3779B97F4A7C15ULL + 1;
    for (int i = 0; i < n; i++) {
        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
        uint64_t r = s * 0x2545F4914F6CDD1DULL;
        p[i].x = (LONG)(r % 80) - 8;
        p[i].y = (LONG)((r >> 20) % 80) - 8;
    }
}

static void gp_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char r1[24];
    if (op == 0) {
        int m = (int)(a % 18);
        SetLastError(0);
        int prev = p_SetROP2(S5.dc, m);
        snprintf(v, vn, "rop2:%d:prev%d:e%lu", m, prev, H(prev ? 0 : GetLastError()));
    } else if (op == 1) {
        int m = (int)(a % 4);
        SetLastError(0);
        int prev = p_SetPolyFillMode(S5.dc, m);
        snprintf(v, vn, "fillmode:%d:prev%d:e%lu", m, prev, H(prev ? 0 : GetLastError()));
    } else if (op == 2) {
        int m = (int)(a % 4);
        SetLastError(0);
        int prev = p_SetArcDirection(S5.dc, m);
        snprintf(v, vn, "arcdir:%d:prev%d:e%lu", m, prev, H(prev ? 0 : GetLastError()));
    } else if (op == 3) {
        static const int kGm[4] = { GM_ADVANCED, GM_COMPATIBLE, 0, 3 };
        static const XFORM kXf[7] = { { 1, 0, 0, 1, 0, 0 }, { 2, 0, 0, 0.5f, 0, 0 }, { 0.866025f, 0.5f, -0.5f, 0.866025f, 20, -8 },
                                      { 1, 0, 0.5f, 1, 0, 0 }, { 0, 0, 0, 0, 0, 0 }, { -1, 0, 0, 1, 63, 0 }, { 1, 0, 0, 1, 10, 5 } };
        int gm = kGm[a % 4], xi = (int)(b % 7);
        SetLastError(0);
        int prev = (c & 1) ? p_SetGraphicsMode(S5.dc, gm) : -1;
        DWORD eg = GetLastError();
        SetLastError(0);
        BOOL r = p_SetWorldTransform(S5.dc, &kXf[xi]);
        DWORD e = GetLastError();
        XFORM g;
        memset(&g, 0, sizeof(g));
        BOOL rg = p_GetWorldTransform(S5.dc, &g);
        snprintf(v, vn, "xform:gm%d,%d:prev%d/%lu:set%s:get%d:%ld,%ld,%ld,%ld,%ld,%ld", gm, xi, prev, H(prev ? 0 : eg), okerr(r, e, r1, sizeof(r1)),
                 rg, (long)(g.eM11 * 1000), (long)(g.eM12 * 1000), (long)(g.eM21 * 1000), (long)(g.eM22 * 1000), (long)(g.eDx * 1000),
                 (long)(g.eDy * 1000));
    } else if (op >= 4 && op <= 13) {
        static const int kStyle[5] = { PS_SOLID, PS_DASH, PS_NULL, PS_INSIDEFRAME, PS_DOT };
        static const int kWidth[3] = { 0, 1, 3 };
        static const char *const kName[10] = { "rect", "roundrect", "ellipse", "arc", "chord", "pie", "polygon", "polypolygon",
                                               "polyline", "polybezier" };
        int st = kStyle[b % 5], w = kWidth[(b >> 3) % 3], bk = (int)((b >> 5) % 4);
        HPEN pen = p_CreatePen(st, w, kGpCol[(b >> 7) % 6]);
        HBRUSH br = bk == 0 ? p_CreateSolidBrush(kGpCol[(b >> 10) % 6]) : bk == 1 ? p_CreateHatchBrush((b >> 10) & 1 ? HS_CROSS : HS_DIAGCROSS,
                    kGpCol[(b >> 11) % 6]) : (HBRUSH)p_GetStockObject(bk == 2 ? NULL_BRUSH : WHITE_BRUSH);
        HGDIOBJ op_pen = p_SelectObject(S5.dc, pen), op_br = p_SelectObject(S5.dc, br);
        POINT pt[12];
        gp_pts(pt, 12, c ^ (d << 16));
        BOOL r = FALSE;
        int extra = 0;
        SetLastError(0);
        if (op == 4) r = p_Rectangle(S5.dc, pt[0].x, pt[0].y, pt[1].x, pt[1].y);
        else if (op == 5) r = p_RoundRect(S5.dc, pt[0].x, pt[0].y, pt[1].x, pt[1].y, (int)(d % 30), (int)((d >> 5) % 30));
        else if (op == 6) r = p_Ellipse(S5.dc, pt[0].x, pt[0].y, pt[1].x, pt[1].y);
        else if (op == 7) r = p_Arc(S5.dc, pt[0].x, pt[0].y, pt[1].x, pt[1].y, pt[2].x, pt[2].y, pt[3].x, pt[3].y);
        else if (op == 8) r = p_Chord(S5.dc, pt[0].x, pt[0].y, pt[1].x, pt[1].y, pt[2].x, pt[2].y, pt[3].x, pt[3].y);
        else if (op == 9) r = p_Pie(S5.dc, pt[0].x, pt[0].y, pt[1].x, pt[1].y, pt[2].x, pt[2].y, pt[3].x, pt[3].y);
        else if (op == 10) { static const int kN[6] = { 0, 1, 2, 3, 5, 12 }; extra = kN[d % 6]; r = p_Polygon(S5.dc, pt, extra); }
        else if (op == 11) {
            static const INT kCnt[5][3] = { { 4, 4, 0 }, { 5, 3, 0 }, { 3, 0, 3 }, { 1, 4, 0 }, { 6, 6, 0 } };
            static const int kPolys[6] = { 2, 2, 3, 2, 2, 0 };
            int ci = (int)(d % 5);
            extra = kPolys[(d >> 3) % 6];
            if (ci == 4 && extra > 2) extra = 2;
            r = p_PolyPolygon(S5.dc, pt, kCnt[ci], extra);
            extra = extra * 10 + ci;
        } else if (op == 12) { static const int kN[5] = { 0, 1, 2, 6, 12 }; extra = kN[d % 5]; r = p_Polyline(S5.dc, pt, extra); }
        else { static const DWORD kN[6] = { 1, 4, 7, 10, 5, 3 }; extra = (int)kN[d % 6]; r = p_PolyBezier(S5.dc, pt, kN[d % 6]); }
        DWORD e = GetLastError();
        p_SelectObject(S5.dc, op_pen);
        p_SelectObject(S5.dc, op_br);
        if (pen) p_DeleteObject(pen);
        if (bk < 2 && br) p_DeleteObject(br);
        snprintf(v, vn, "%s:ps%d,w%d,b%d,x%d:%s:%08lX", kName[op - 4], st, w, bk, extra, okerr(r, r ? 0 : e, r1, sizeof(r1)), H(gp_crc()));
    } else if (op == 14) {
        int x = (int)(a % 72) - 4, y = (int)(b % 72) - 4;
        COLORREF col = kGpCol[c % 6];
        COLORREF r = p_SetPixel(S5.dc, x, y, col), g = p_GetPixel(S5.dc, x, y);
        snprintf(v, vn, "setpixel:%d,%d,%06lX:%08lX:get%08lX:%08lX", x, y, H(col), H(r), H(g), H(gp_crc()));
    } else {
        static const XFORM kId = { 1, 0, 0, 1, 0, 0 };
        BOOL pb = p_PatBlt(S5.dc, 0, 0, 64, 64, (a & 1) ? WHITENESS : BLACKNESS);
        SetLastError(0);
        BOOL mw = p_ModifyWorldTransform(S5.dc, &kId, (b & 1) ? MWT_IDENTITY : 4 /* invalid mode */);
        DWORD e = GetLastError();
        int gm = (c & 1) ? p_SetGraphicsMode(S5.dc, GM_COMPATIBLE) : -1;
        snprintf(v, vn, "reset:%lu:%d:mwt%lu:%s:gm%d:%08lX", H(a & 1), pb, H(b & 1), okerr(mw, e, r1, sizeof(r1)), gm, H(gp_crc()));
    }
}

static void fuzz_gdi_poly_el(void)
{
    const uint64_t seed = 0x8605D1B5C1C30001ULL;
    HMODULE mg = LoadLibraryA("gdi32.dll");
    LOAD(mg, CreatePen); LOAD(mg, CreateHatchBrush); LOAD(mg, GetStockObject); LOAD(mg, SetROP2); LOAD(mg, SetPolyFillMode);
    LOAD(mg, SetArcDirection); LOAD(mg, SetGraphicsMode); LOAD(mg, SetWorldTransform); LOAD(mg, GetWorldTransform);
    LOAD(mg, ModifyWorldTransform); LOAD(mg, Rectangle); LOAD(mg, RoundRect); LOAD(mg, Ellipse); LOAD(mg, Arc); LOAD(mg, Chord);
    LOAD(mg, Pie); LOAD(mg, Polygon); LOAD(mg, PolyPolygon); LOAD(mg, Polyline); LOAD(mg, PolyBezier); LOAD(mg, SetPixel);
    LOAD(mg, GetPixel);
    /* shared with domain 2 */
    LOAD(mg, CreateDIBSection); LOAD(mg, CreateCompatibleDC); LOAD(mg, SelectObject); LOAD(mg, DeleteObject); LOAD(mg, DeleteDC);
    LOAD(mg, GdiFlush); LOAD(mg, CreateSolidBrush); LOAD(mg, PatBlt);
    int ok = p_CreatePen && p_CreateHatchBrush && p_GetStockObject && p_SetROP2 && p_SetPolyFillMode && p_SetArcDirection &&
             p_SetGraphicsMode && p_SetWorldTransform && p_GetWorldTransform && p_ModifyWorldTransform && p_Rectangle && p_RoundRect &&
             p_Ellipse && p_Arc && p_Chord && p_Pie && p_Polygon && p_PolyPolygon && p_Polyline && p_PolyBezier && p_SetPixel &&
             p_GetPixel && p_CreateDIBSection && p_CreateCompatibleDC && p_SelectObject && p_DeleteObject && p_DeleteDC && p_GdiFlush &&
             p_CreateSolidBrush && p_PatBlt;
    memset(&S5, 0, sizeof(S5));
    if (ok) {
        BITMAPINFO bi;
        void *pv = NULL;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = 64;
        bi.bmiHeader.biHeight = -64;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        S5.dc = p_CreateCompatibleDC(NULL);
        S5.dib = p_CreateDIBSection(S5.dc, &bi, DIB_RGB_COLORS, &pv, NULL, 0);
        S5.px = (BYTE *)pv;
        if (S5.dc && S5.dib) S5.old = (HBITMAP)p_SelectObject(S5.dc, S5.dib);
        ok = S5.dc && S5.dib && S5.px;
        if (ok) p_PatBlt(S5.dc, 0, 0, 64, 64, WHITENESS);
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.gdi_poly_el.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        gp_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S5.old) p_SelectObject(S5.dc, S5.old);
    if (S5.dib) p_DeleteObject(S5.dib);
    if (S5.dc) p_DeleteDC(S5.dc);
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
    printf("# sweep86_oracle: 5 stateful NTDLL-Token-Security/User32-Cursor-Icon/Kernel32-Pipe-TempPath-Dir/"
           "WS2-UDP-TCP-Loopback/GDI-Poly-Ellipse-Raster fuzzers x 200 steps = 1000 transitions\n");
    fuzz_nt_sec_tok();
    fuzz_u32_cur_ico();
    fuzz_k32_proc_io();
    fuzz_ws2_udp_ov();
    fuzz_gdi_poly_el();
    fflush(stdout);
    return 0;
}
