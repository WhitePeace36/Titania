/* The security functions read every length, count and control bit in the program's memory once.
 *
 * A second thread flips one value (the size of an ACL, the number of ACEs or of a SID's parts) while the main thread
 * calls a function. The bug: the value was checked, then read again, so that a SID of 1028 bytes went into a 68-byte
 * buffer, an ACL of 4 KB into a block made for 28 bytes, and ACEs behind the end of an ACL were used.
 *
 * Every call may give the result of either state, or an error: nothing is recorded about Windows here. What is checked
 * holds for both states: no damage (outputs end at a guard page), what is written agrees with its own sizes, and the
 * second ACE, which lies behind the end of the ACL, never counts. A call that saw no flip passes too, so that no check
 * depends on the timing; a runtime with the bug can pass a part by luck.
 *
 *   test_sec_read_twice_1440.exe [part [milliseconds]]   one part alone; "list" names them */
#define _WIN32_WINNT 0x0A00
#define SECURITY_WIN32
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <ntsecapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; if (g_fails <= 40) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } } while (0)

/* ------------------------------------------------------------------ the second thread */
static volatile WORD *g_at;      /* the value that changes */
static WORD g_a, g_b;            /* its two states; the first one is left behind */
static volatile LONG g_stop;
static HANDLE g_thread;
static DWORD WINAPI flipper(void *arg)
{
    (void)arg;
    for (unsigned n = 0; !g_stop; n++) {
        *g_at = g_b;
        for (unsigned i = n & 7; i; i--) YieldProcessor();
        *g_at = g_a;
        for (unsigned i = (n >> 3) & 7; i; i--) YieldProcessor();
    }
    *g_at = g_a;
    return 0;
}
static void start(void *at, WORD a, WORD b)
{
    g_at = (volatile WORD *)at; g_a = a; g_b = b; g_stop = 0;
    g_thread = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
}
static void stop(void)
{
    g_stop = 1;
    WaitForSingleObject(g_thread, INFINITE);
    CloseHandle(g_thread);
}
static DWORD g_ms = 30;
static ULONGLONG g_end;
static int g_calls, g_ok;
static void begin(void) { g_end = GetTickCount64() + g_ms; g_calls = g_ok = 0; }
static BOOL more(void) { return !(g_calls++ & 7) ? GetTickCount64() < g_end : TRUE; }

/* ------------------------------------------------------------------ data */
/* a block of n bytes that ends where its page ends; the next page cannot be touched */
static BYTE *tail(size_t n)
{
    size_t whole = (n + 0xFFF) & ~(size_t)0xFFF;
    BYTE *p = (BYTE *)VirtualAlloc(NULL, whole + 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    VirtualProtect(p + whole, 0x1000, PAGE_NOACCESS, &old);
    return p + whole - n;
}
#define SID_BYTES(n) (8 + 4 * (DWORD)(n))
/* S-1-5-21-..., with room for 255 parts whatever count says */
static BYTE *new_sid(BYTE count)
{
    BYTE *s = (BYTE *)calloc(1, SID_BYTES(255));
    s[0] = 1; s[1] = count; s[7] = 5;
    for (DWORD i = 0; i < 255; i++) { DWORD v = i ? 1000 + i : 21; memcpy(s + 8 + 4 * i, &v, 4); }
    return s;
}
static void put_ace(BYTE *a, BYTE type, BYTE flags, WORD size, DWORD mask, const void *sid, DWORD sidlen)
{
    memset(a, 0, size);
    a[0] = type; a[1] = flags; memcpy(a + 2, &size, 2); memcpy(a + 4, &mask, 4); memcpy(a + 8, sid, sidlen);
}
static const BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1 };
static const BYTE admins[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0 };
/* one ACE that lets everyone read the descriptor; behind the end of the ACL a second one that allows everything */
static ACL *trap_acl(void)
{
    BYTE *a = (BYTE *)calloc(1, 4096);
    ACL *acl = (ACL *)a;
    acl->AclRevision = 2; acl->AclSize = 28; acl->AceCount = 1;
    put_ace(a + 8, 0, 0, 20, READ_CONTROL, everyone, 12);
    put_ace(a + 28, 0, 0, 20, 0x1F01FF, everyone, 12);
    return acl;
}
static BOOL sprung(const ACL *acl)   /* the second ACE of trap_acl is in it */
{
    const BYTE *p = (const BYTE *)(acl + 1);
    for (WORD i = 0; i < acl->AceCount; i++, p += ((const ACE_HEADER *)p)->AceSize) if (*(const DWORD *)(p + 4) == 0x1F01FF) return TRUE;
    return FALSE;
}
static SECURITY_DESCRIPTOR new_sd(void *owner, ACL *dacl)
{
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    sd.Owner = owner; sd.Group = owner;
    if (dacl) { sd.Dacl = dacl; sd.Control |= SE_DACL_PRESENT; }
    return sd;
}
static FARPROC nt(const char *n) { return GetProcAddress(GetModuleHandleA("ntdll"), n); }
static FARPROC adv(const char *n) { return GetProcAddress(LoadLibraryA("advapi32"), n); }
static GENERIC_MAPPING g_map = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };

/* ------------------------------------------------------------------ descriptors: the size of the ACL changes */
#define ACL_A 28
#define ACL_B 4096
static ACL *sized_acl(void)      /* one ACE, then ACL_B bytes of 5A */
{
    ACL *acl = trap_acl();
    acl = (ACL *)realloc(acl, ACL_B + 64);
    memset((BYTE *)acl + ACL_A, 0x5A, ACL_B + 64 - ACL_A);
    return acl;
}
/* self-relative descriptor in a block filled with CC (Win11 order SACL -> DACL -> Owner -> Group):
 * every part agrees with its own sizes and nothing past the end of the descriptor is touched */
static WORD rel_dacl_size(const BYTE *rel, size_t room)
{
    const SECURITY_DESCRIPTOR_RELATIVE *r = (const SECURITY_DESCRIPTOR_RELATIVE *)rel;
    if (!r->Dacl || r->Dacl < sizeof *r || r->Dacl + sizeof(ACL) > room) return 0;
    return ((const ACL *)(rel + r->Dacl))->AclSize;
}
static BOOL agrees(const BYTE *rel, size_t room)
{
    const SECURITY_DESCRIPTOR_RELATIVE *r = (const SECURITY_DESCRIPTOR_RELATIVE *)rel;
    const WORD size = rel_dacl_size(rel, room);
    if ((size != ACL_A && size != ACL_B) || r->Dacl + size > room) return FALSE;
    if (!r->Owner || r->Owner < sizeof *r || r->Owner + sizeof admins > room) return FALSE;
    if (!r->Group || r->Group < sizeof *r || r->Group + sizeof admins > room) return FALSE;
    if (memcmp(rel + r->Owner, admins, sizeof admins) || memcmp(rel + r->Group, admins, sizeof admins)) return FALSE;
    for (size_t i = r->Dacl + ACL_A; i < r->Dacl + size; i++) if (rel[i] != 0x5A) return FALSE;
    size_t end = r->Dacl + size;
    if (r->Owner + sizeof admins > end) end = r->Owner + sizeof admins;
    if (r->Group + sizeof admins > end) end = r->Group + sizeof admins;
    if (end != sizeof *r + size + 2 * sizeof admins) return FALSE;
    for (size_t i = end; i < room; i++) if (rel[i] != 0xCC) return FALSE;
    return TRUE;
}
static void relative(NTSTATUS (WINAPI *fn)(void *, void *, ULONG *), const char *name)
{
    ACL *acl = sized_acl();
    SECURITY_DESCRIPTOR sd = new_sd((void *)admins, acl);
    const size_t room = 20 + 16 + 16 + ACL_B + 64;
    BYTE *out = tail(room), *small = tail(20 + 16 + 16 + ACL_A);
    start(&acl->AclSize, ACL_A, ACL_B);
    for (begin(); more(); ) {
        ULONG len = (ULONG)room;
        memset(out, 0xCC, room);
        NTSTATUS st = fn(&sd, out, &len);
        if (!st) { g_ok++; CHECK(agrees(out, room), "%s: ACL size %u does not fit what was written", name, rel_dacl_size(out, room)); }
        len = 20 + 16 + 16 + ACL_A;   /* enough for one state only */
        st = fn(&sd, small, &len);
        if (!st) CHECK(rel_dacl_size(small, 20 + 16 + 16 + ACL_A) == ACL_A, "%s: ACL size %u in a block for %u", name, rel_dacl_size(small, 20 + 16 + 16 + ACL_A), ACL_A);
        if (g_fails) break;
    }
    stop();
}
static void part_rtl_abs2rel(void) { relative((void *)nt("RtlAbsoluteToSelfRelativeSD"), "RtlAbsoluteToSelfRelativeSD"); }
static void part_rtl_makeself(void) { relative((void *)nt("RtlMakeSelfRelativeSD"), "RtlMakeSelfRelativeSD"); }
static NTSTATUS WINAPI makeself(void *a, void *r, ULONG *l) { return MakeSelfRelativeSD(a, r, l) ? 0 : (NTSTATUS)GetLastError(); }
static void part_makeself(void) { relative(makeself, "MakeSelfRelativeSD"); }
static void part_rtl_copysd(void)
{
    NTSTATUS (WINAPI *fn)(const void *, void *) = (void *)nt("RtlCopySecurityDescriptor");
    if (!fn) return;
    ACL *acl = sized_acl();
    SECURITY_DESCRIPTOR sd = new_sd((void *)admins, acl);
    BYTE *in = (BYTE *)calloc(1, 8192);
    const size_t room = 20 + 16 + 16 + ACL_B + 64;
    BYTE *out = tail(room);
    DWORD l = 8192;
    acl->AclSize = ACL_B;
    CHECK(MakeSelfRelativeSD(&sd, in, &l), "MakeSelfRelativeSD %lu", GetLastError());
    ACL *d = (ACL *)(in + ((SECURITY_DESCRIPTOR_RELATIVE *)in)->Dacl);
    d->AclSize = ACL_A;
    start(&d->AclSize, ACL_A, ACL_B);
    for (begin(); more(); ) {
        memset(out, 0xCC, room);
        if (!fn(in, out)) { g_ok++; CHECK(agrees(out, room), "RtlCopySecurityDescriptor: ACL size %u does not fit what was written", rel_dacl_size(out, room)); }
        if (g_fails) break;
    }
    stop();
}
static void part_makeabs(void)
{
    ACL *acl = sized_acl();
    SECURITY_DESCRIPTOR sd = new_sd((void *)admins, acl);
    BYTE *in = (BYTE *)calloc(1, 8192);
    DWORD l = 8192;
    acl->AclSize = ACL_B;
    CHECK(MakeSelfRelativeSD(&sd, in, &l), "MakeSelfRelativeSD %lu", GetLastError());
    ACL *d = (ACL *)(in + ((SECURITY_DESCRIPTOR_RELATIVE *)in)->Dacl);
    d->AclSize = ACL_A;
    NTSTATUS (WINAPI *rtl)(void *, void *, ULONG *, ACL *, ULONG *, ACL *, ULONG *, void *, ULONG *, void *, ULONG *) = (void *)nt("RtlSelfRelativeToAbsoluteSD");
    ACL *dacl = (ACL *)tail(ACL_A);
    start(&d->AclSize, ACL_A, ACL_B);
    for (begin(); more(); ) {
        SECURITY_DESCRIPTOR abs;
        BYTE own[64], grp[64];
        DWORD la = sizeof abs, ld = ACL_A, ls = 0, lo = sizeof own, lg = sizeof grp;
        BOOL ok = (g_calls & 1) ? MakeAbsoluteSD(in, &abs, &la, dacl, &ld, NULL, &ls, own, &lo, grp, &lg)
                                : !rtl(in, &abs, &la, dacl, &ld, NULL, &ls, own, &lo, grp, &lg);
        if (ok) { g_ok++; CHECK(dacl->AclSize == ACL_A, "MakeAbsoluteSD: ACL size %u in a block for %u", dacl->AclSize, ACL_A); }
        if (g_fails) break;
    }
    stop();
}

/* ------------------------------------------------------------------ SIDs: the number of parts changes */
/* 255 is no valid count: a function that checks it and copies what it checked never copies more than 1 part */
static void part_setentries(void)
{
    /* 16 entries, the changing SID last: the block for their SIDs (16 * 68 bytes) is so large that glibc looks at what
     * lies behind it when it is freed, and an overflow ends the process there */
    BYTE *sid = new_sid(1);
    EXPLICIT_ACCESSW ea[16];
    memset(ea, 0, sizeof ea);
    for (int i = 0; i < 16; i++) {
        ea[i].grfAccessPermissions = GENERIC_READ; ea[i].grfAccessMode = GRANT_ACCESS;
        ea[i].Trustee.TrusteeForm = TRUSTEE_IS_SID; ea[i].Trustee.ptstrName = (WCHAR *)(i < 15 ? (void *)everyone : (void *)sid);
    }
    start(sid, 0x0101, 0xFF01);
    for (begin(); more(); ) {
        ACL *acl = NULL;
        DWORD e = SetEntriesInAclW(16, ea, NULL, &acl);
        if (!e) {
            g_ok++;
            const BYTE *p = (const BYTE *)(acl + 1);
            CHECK(IsValidAcl(acl), "SetEntriesInAclW gives an invalid ACL");
            for (WORD i = 0; i < acl->AceCount && !g_fails; i++, p += ((const ACE_HEADER *)p)->AceSize)
                CHECK(p[9] == 1 && ((const ACE_HEADER *)p)->AceSize == 20, "SetEntriesInAclW: a SID of %u parts in an ACE of %u bytes", p[9], ((const ACE_HEADER *)p)->AceSize);
            LocalFree(acl);
        }
        if (g_fails) break;
    }
    stop();
}
static void part_sidstring(void)
{
    BYTE *sid = new_sid(1);
    start(sid, 0x0101, 0xFF01);
    for (begin(); more(); ) {
        WCHAR *s = NULL;
        if (ConvertSidToStringSidW(sid, &s)) { g_ok++; CHECK(!lstrcmpW(s, L"S-1-5-21"), "ConvertSidToStringSidW: %.40ls", s); LocalFree(s); }
        if (g_fails) break;
    }
    stop();
}
static void part_copysid(void)
{
    BYTE *sid = new_sid(1), *dst = tail(SID_BYTES(1));
    NTSTATUS (WINAPI *rtl)(ULONG, void *, const void *) = (void *)nt("RtlCopySid");
    start(sid, 0x0101, 0x0F01);
    for (begin(); more(); ) {
        if ((g_calls & 1) ? CopySid(SID_BYTES(1), dst, sid) : !rtl(SID_BYTES(1), dst, sid)) { g_ok++; CHECK(dst[1] == 1, "CopySid: %u parts in a block for one", dst[1]); }
        if (g_fails) break;
    }
    stop();
}
static void part_membership(void)
{
    BYTE *sid = new_sid(1);
    start(sid, 0x0101, 0xFF01);
    for (begin(); more(); ) {
        BOOL is = 5;
        if (CheckTokenMembership(NULL, sid, &is)) { g_ok++; CHECK(is == FALSE, "CheckTokenMembership says %d", is); }
        if (g_fails) break;
    }
    stop();
}
static void part_restricted(void)
{
    BYTE *sid = new_sid(1);
    HANDLE tok, out;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &tok), "OpenProcessToken %lu", GetLastError());
    SID_AND_ATTRIBUTES r = { sid, 0 };
    start(sid, 0x0101, 0xFF01);
    for (begin(); more(); ) {
        if (CreateRestrictedToken(tok, 0, 0, NULL, 0, NULL, 1, &r, &out)) {
            DWORD_PTR buf[128];
            DWORD l;
            g_ok++;
            if (GetTokenInformation(out, TokenRestrictedSids, buf, sizeof buf, &l)) {
                TOKEN_GROUPS *g = (TOKEN_GROUPS *)buf;
                for (DWORD i = 0; i < g->GroupCount; i++) CHECK(*GetSidSubAuthorityCount(g->Groups[i].Sid) <= 1, "a restricting SID of %u parts", *GetSidSubAuthorityCount(g->Groups[i].Sid));
            }
            CloseHandle(out);
        }
        if (g_fails) break;
    }
    stop();
    CloseHandle(tok);
}
static void part_lsa(void)
{
    BYTE *sid = new_sid(1);
    LSA_OBJECT_ATTRIBUTES oa;
    LSA_HANDLE pol;
    memset(&oa, 0, sizeof oa);
    CHECK(!LsaOpenPolicy(NULL, &oa, POLICY_LOOKUP_NAMES, &pol), "LsaOpenPolicy");
    void *sids[1] = { sid };
    start(sid, 0x0101, 0xFF01);
    for (begin(); more(); ) {
        LSA_REFERENCED_DOMAIN_LIST *dom = NULL;
        LSA_TRANSLATED_NAME *names = NULL;
        LsaLookupSids(pol, 1, sids, &dom, &names);
        if (names) { g_ok++; CHECK(names[0].Name.Length <= 2 * 8, "LsaLookupSids: a name of %u bytes", names[0].Name.Length); LsaFreeMemory(names); }
        if (dom) LsaFreeMemory(dom);
        if (g_fails) break;
    }
    stop();
    LsaClose(pol);
}
static void part_efskey(void)
{
    DWORD (WINAPI *fn)(void *) = (void *)adv("SetUserFileEncryptionKey");
    if (!fn) return;
    BYTE *sid = new_sid(1), data[16] = { 1 };
    struct { DWORD enc, n; void *p; } blob = { 1, sizeof data, data };
    struct { DWORD total; void *sid; void *blob; } cert = { sizeof cert, sid, &blob };
    start(sid, 0x0101, 0xFF01);
    for (begin(); more(); ) if (!fn(&cert)) g_ok++;
    stop();
}
static void part_addaces(void)
{
    BYTE *sid = new_sid(1);
    WCHAR cond[] = L"(@User.x == 1)";
    BOOL (WINAPI *add)(ACL *, DWORD, DWORD, UCHAR, DWORD, void *, WCHAR *, DWORD *) = (void *)adv("AddConditionalAce");
    BYTE big[512];
    DWORD len = 0;
    CHECK(InitializeAcl((ACL *)big, sizeof big, ACL_REVISION) && add((ACL *)big, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, 1, sid, cond, &len), "AddConditionalAce %lu", GetLastError());
    const WORD ace = ((ACE_HEADER *)(big + 8))->AceSize, obj = 12 + SID_BYTES(1);
    ACL *acl = (ACL *)tail(8 + ace), *oacl = (ACL *)tail(8 + obj);
    start(sid, 0x0101, 0x0F01);
    for (begin(); more(); ) {
        InitializeAcl(acl, 8 + ace, ACL_REVISION);
        if (add(acl, ACL_REVISION, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, 1, sid, cond, &len)) {
            const BYTE *p = (const BYTE *)(acl + 1);
            g_ok++;
            CHECK(p[9] == 1 && !memcmp(p, big + 8, ace), "AddConditionalAce: a SID of %u parts in %u bytes", p[9], ace);
        }
        InitializeAcl(oacl, 8 + obj, ACL_REVISION_DS);
        if (AddAccessAllowedObjectAce(oacl, ACL_REVISION_DS, 0, 1, NULL, NULL, sid)) {
            const BYTE *p = (const BYTE *)(oacl + 1);
            CHECK(p[13] == 1, "AddAccessAllowedObjectAce: a SID of %u parts in %u bytes", p[13], obj);
        }
        if (g_fails) break;
    }
    stop();
}

/* ------------------------------------------------------------------ ACLs: the SID inside an ACE changes */
/* ACEs that have room for 15 parts; the first one's SID has 1 or 15 */
static ACL *wide_acl(WORD aces, BYTE flags)
{
    BYTE *sid = new_sid(1);
    const WORD size = 8 + SID_BYTES(15);
    ACL *acl = (ACL *)calloc(1, 8 + (size_t)aces * size);
    acl->AclRevision = 2; acl->AclSize = 8 + aces * size; acl->AceCount = aces;
    for (WORD i = 0; i < aces; i++) put_ace((BYTE *)(acl + 1) + (size_t)i * size, 0, flags, size, READ_CONTROL, sid, SID_BYTES(15));
    free(sid);
    return acl;
}
/* the SIDs of a list lie one behind the other in one block: none may reach into the next one */
static BOOL apart(const BYTE *a, const BYTE *b) { return a + SID_BYTES(a[1]) <= b; }
static void part_getentries(void)
{
    ACL *acl = wide_acl(2, 0);
    start((BYTE *)(acl + 1) + 8, 0x0101, 0x0F01);
    for (begin(); more(); ) {
        ULONG n = 0;
        EXPLICIT_ACCESSW *ea = NULL;
        if (!GetExplicitEntriesFromAclW(acl, &n, &ea) && n == 2) {
            g_ok++;
            CHECK(apart((BYTE *)ea[0].Trustee.ptstrName, (BYTE *)ea[1].Trustee.ptstrName), "GetExplicitEntriesFromAclW: a SID reaches into the next one");
        }
        if (ea) LocalFree(ea);
        if (g_fails) break;
    }
    stop();
}
static void part_toaccess(void)
{
    typedef struct { TRUSTEE_W t; ULONG flags; DWORD access, prov, inh; WCHAR *prop; } entry;
    typedef struct { ULONG n; entry *e; } elist;
    typedef struct { WCHAR *prop; elist *l; ULONG flags; } pentry;
    typedef struct { ULONG n; pentry *p; } alist;
    DWORD (WINAPI *fn)(HANDLE, int, void *, alist **, alist **, WCHAR **, WCHAR **) = (void *)adv("ConvertSecurityDescriptorToAccessW");
    if (!fn) return;
    ACL *acl = wide_acl(2, 0);
    SECURITY_DESCRIPTOR sd = new_sd((void *)admins, acl);
    start((BYTE *)(acl + 1) + 8, 0x0101, 0x0F01);
    for (begin(); more(); ) {
        alist *l = NULL;
        if (!fn(NULL, SE_FILE_OBJECT, &sd, &l, NULL, NULL, NULL) && l && l->p->l->n == 2) {
            const entry *e = l->p->l->e;
            g_ok++;
            CHECK(apart((BYTE *)e[0].t.ptstrName, (BYTE *)e[1].t.ptstrName), "ConvertSecurityDescriptorToAccessW: a SID reaches into the next one");
        }
        if (l) LocalFree(l);
        if (g_fails) break;
    }
    stop();
}
/* the parent's ACEs for the creator get the SID of the child's owner, which changes */
static void part_inherit(void)
{
    static const BYTE creator[12] = { 1, 1, 0, 0, 0, 0, 0, 3 };
    BYTE *owner = new_sid(1);
    ACL *pacl = (ACL *)calloc(1, 8 + 8 * 20);
    pacl->AclRevision = 2; pacl->AclSize = 8 + 8 * 20; pacl->AceCount = 8;
    for (int i = 0; i < 8; i++) put_ace((BYTE *)(pacl + 1) + 20 * i, 0, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, 20, GENERIC_READ, creator, 12);
    SECURITY_DESCRIPTOR parent = new_sd((void *)admins, pacl), cur = new_sd(owner, trap_acl());
    BOOL (WINAPI *fn)(void *, void *, void **, GUID *, BOOLEAN, GENERIC_MAPPING *) = (void *)adv("ConvertToAutoInheritPrivateObjectSecurity");
    start(owner, 0x0101, 0x0F01);
    for (begin(); more(); ) {
        void *out = NULL;
        if (fn(&parent, &cur, &out, NULL, FALSE, &g_map)) { g_ok++; CHECK(IsValidSecurityDescriptor(out), "ConvertToAutoInheritPrivateObjectSecurity gives an invalid descriptor"); }
        if (out) DestroyPrivateObjectSecurity(&out);
        if (g_fails) break;
    }
    stop();
}

/* ------------------------------------------------------------------ ACLs: the number of ACEs changes */
static void part_access(void)
{
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd((void *)admins, acl);
    HANDLE tok, imp;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &tok) && DuplicateToken(tok, SecurityImpersonation, &imp), "token %lu", GetLastError());
    BYTE ps[128];
    DWORD pl = sizeof ps, got = 0;
    BOOL may = 5;
    CHECK(AccessCheck(&sd, imp, FILE_WRITE_DATA, &g_map, (PRIVILEGE_SET *)ps, &pl, &got, &may) && !may, "one ACE: may %d, error %lu", may, GetLastError());
    acl->AceCount = 2;   /* more than its size holds */
    may = 0; pl = sizeof ps;
    CHECK(!AccessCheck(&sd, imp, FILE_WRITE_DATA, &g_map, (PRIVILEGE_SET *)ps, &pl, &got, &may) && !may, "two ACEs in the space of one: may %d", may);
    CHECK(!IsValidAcl(acl), "an ACL with more ACEs than its size holds is valid");
    acl->AceCount = 1;
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        pl = sizeof ps; got = 0; may = 0;
        if (AccessCheck(&sd, imp, FILE_WRITE_DATA, &g_map, (PRIVILEGE_SET *)ps, &pl, &got, &may)) g_ok++;
        CHECK(!may, "AccessCheck grants %lx from an ACE behind the end of the ACL", got);
        if (g_fails) break;
    }
    stop();
    CloseHandle(imp); CloseHandle(tok);
}
static BOOL has_trap(HANDLE h)   /* everyone may do everything: only the ACE behind the end says so */
{
    BYTE buf[1024];
    DWORD l;
    BOOL has, def;
    ACL *d = NULL;
    if (!GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &l) || !GetSecurityDescriptorDacl(buf, &has, &d, &def) || !has || !d) return FALSE;
    const BYTE *p = (const BYTE *)(d + 1);
    for (WORD i = 0; i < d->AceCount; i++, p += ((const ACE_HEADER *)p)->AceSize) if (!memcmp(p + 8, everyone, 12) && *(const DWORD *)(p + 4) != READ_CONTROL) return TRUE;
    return FALSE;
}
/* exactly the descriptor of the first state: the second one is refused, so that nothing else may be stored */
static BOOL has_first(HANDLE h)
{
    BYTE buf[1024];
    DWORD l;
    BOOL has, def;
    ACL *d = NULL;
    return GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, sizeof buf, &l) && GetSecurityDescriptorDacl(buf, &has, &d, &def) && has && d &&
           d->AceCount == 1 && !memcmp((BYTE *)(d + 1) + 8, everyone, 12) && *(DWORD *)((BYTE *)(d + 1) + 4) == READ_CONTROL;
}
static void part_event(void)
{
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        HANDLE h = CreateEventW(&sa, TRUE, FALSE, NULL);
        if (h) {
            g_ok++;
            CHECK(!has_trap(h), "CreateEventW keeps an ACE from behind the end of the ACL");
            CHECK(has_first(h), "CreateEventW makes an event without the descriptor it was given");
            CloseHandle(h);
        }
        if (g_fails) break;
    }
    stop();
}
static void part_setsec(void)
{
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, L"Local\\tt_sec_rt_ev");
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        if ((g_calls & 1) ? SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, &sd)
                          : !SetSecurityInfo(h, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, acl, NULL)) { g_ok++; CHECK(!has_trap(h), "a set DACL has an ACE from behind the end of the ACL"); }
        if (g_fails) break;
    }
    stop();
    CloseHandle(h);
}
static void part_private(void)
{
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    NTSTATUS (WINAPI *rtl)(DWORD, void *, void **, ULONG, GENERIC_MAPPING *, HANDLE) = (void *)nt("RtlSetSecurityObjectEx");
    HANDLE tok;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &tok), "OpenProcessToken %lu", GetLastError());
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        void *obj = NULL;
        BOOL has, def;
        ACL *d = NULL;
        if (!CreatePrivateObjectSecurityEx(NULL, &sd, &obj, NULL, FALSE, SEF_AVOID_PRIVILEGE_CHECK | SEF_AVOID_OWNER_CHECK, tok, &g_map)) continue;
        g_ok++;
        CHECK(!GetSecurityDescriptorDacl(obj, &has, &d, &def) || !has || !d || !sprung(d), "CreatePrivateObjectSecurityEx takes an ACE from behind the end of the ACL");
        if ((g_calls & 1) ? SetPrivateObjectSecurity(DACL_SECURITY_INFORMATION, &sd, &obj, &g_map, tok) : !rtl(DACL_SECURITY_INFORMATION, &sd, &obj, 0, &g_map, tok))
            CHECK(!GetSecurityDescriptorDacl(obj, &has, &d, &def) || !has || !d || !sprung(d), "SetPrivateObjectSecurity takes an ACE from behind the end of the ACL");
        DestroyPrivateObjectSecurity(&obj);
        if (g_fails) break;
    }
    stop();
    CloseHandle(tok);
}
static void part_sddl(void)
{
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        WCHAR *s = NULL;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW(&sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, NULL)) {
            g_ok++;
            CHECK(!lstrcmpW(s, L"D:(A;;RC;;;WD)"), "ConvertSecurityDescriptorToStringSecurityDescriptorW: %ls", s);
            LocalFree(s);
        }
        if (g_fails) break;
    }
    stop();
}
static void part_oldacl(void)
{
    ACL *acl = trap_acl();
    EXPLICIT_ACCESSW ea;
    memset(&ea, 0, sizeof ea);
    ea.grfAccessPermissions = SYNCHRONIZE; ea.grfAccessMode = GRANT_ACCESS; ea.Trustee.TrusteeForm = TRUSTEE_IS_SID; ea.Trustee.ptstrName = (WCHAR *)admins;
    TRUSTEE_W all;
    BuildTrusteeWithSidW(&all, (void *)everyone);
    ACL *out = NULL;
    acl->AceCount = 2;   /* more than its size holds */
    CHECK(SetEntriesInAclW(1, &ea, acl, &out) == ERROR_INVALID_PARAMETER && !out, "SetEntriesInAclW takes an ACL with too many ACEs");
    acl->AceCount = 1;
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        ACCESS_MASK m = 0;
        out = NULL;
        if (!SetEntriesInAclW(1, &ea, acl, &out)) { g_ok++; CHECK(out->AceCount == 2 && !sprung(out), "SetEntriesInAclW keeps %u ACEs", out->AceCount); LocalFree(out); }
        if (!GetEffectiveRightsFromAclW(acl, &all, &m)) CHECK(m == READ_CONTROL, "GetEffectiveRightsFromAclW gives %lx", m);
        if (g_fails) break;
    }
    stop();
}

/* ------------------------------------------------------------------ what a new object gets */
/* the DACL of an object, NULL when it has none (an all-access one) or none can be read */
static ACL *dacl_of(HANDLE h, BYTE *buf, DWORD size)
{
    DWORD l;
    BOOL has = FALSE, def;
    ACL *d = NULL;
    return GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, buf, size, &l) && GetSecurityDescriptorDacl(buf, &has, &d, &def) && has ? d : NULL;
}
static BOOL one_ace(HANDLE h, const void *sid, DWORD sidlen)   /* its DACL is one ACE, for this SID */
{
    BYTE buf[1024];
    const ACL *d = dacl_of(h, buf, sizeof buf);
    return d && d->AceCount == 1 && !memcmp((const BYTE *)(d + 1) + 8, sid, sidlen);
}
/* one thread: the descriptor an earlier call checked, but did not use, is not the one of the next object at that address */
static void part_leftover(void)
{
    BYTE tu[256];
    DWORD l;
    HANDLE tok, r = NULL, w = NULL;
    WCHAR self[MAX_PATH];
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) && GetTokenInformation(tok, TokenUser, tu, sizeof tu, &l), "TokenUser %lu", GetLastError());
    void *me = ((TOKEN_USER *)tu)->User.Sid;
    BYTE a[256] = { 2 };
    ACL *mine = (ACL *)a;
    mine->AclSize = (WORD)(16 + GetLengthSid(me)); mine->AceCount = 1;
    put_ace(a + 8, 0, 0, (WORD)(8 + GetLengthSid(me)), GENERIC_ALL, me, GetLengthSid(me));
    SECURITY_DESCRIPTOR sd = new_sd(NULL, NULL);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    sd.Control |= SE_DACL_PRESENT;   /* a NULL DACL: everyone may do everything */
    GetModuleFileNameW(NULL, self, MAX_PATH);
    HANDLE f = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "CreateFileW %lu", GetLastError());
    sd.Dacl = mine;
    CHECK(CreatePipe(&r, &w, &sa, 0), "CreatePipe %lu", GetLastError());
    CHECK(one_ace(r, me, GetLengthSid(me)), "the read end of a pipe has the descriptor of an earlier call");
    CHECK(one_ace(w, me, GetLengthSid(me)), "the write end of a pipe has the descriptor of an earlier call");
    CloseHandle(r); CloseHandle(w); CloseHandle(f);

    /* the same with an event that existed already */
    sd.Dacl = NULL;
    HANDLE e = CreateEventW(NULL, TRUE, FALSE, L"sec_read_twice_leftover"), e2 = CreateEventW(&sa, TRUE, FALSE, L"sec_read_twice_leftover");
    CHECK(e && e2 && GetLastError() == ERROR_ALREADY_EXISTS, "a second CreateEventW %lu", GetLastError());
    sd.Dacl = mine;
    HANDLE m = CreateMutexW(&sa, FALSE, NULL);
    CHECK(one_ace(m, me, GetLengthSid(me)), "a mutex has the descriptor of an earlier call");
    CloseHandle(m); CloseHandle(e2); CloseHandle(e); CloseHandle(tok);
}
/* both ends of a pipe: the first state's DACL. (Both are made from one descriptor.) */
static void part_pipe(void)
{
    ACL *acl = trap_acl();
    put_ace((BYTE *)(acl + 1), 0, 0, 20, FILE_ALL_ACCESS, everyone, 12);
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        HANDLE r, w;
        if (CreatePipe(&r, &w, &sa, 0)) {
            g_ok++;
            CHECK(one_ace(r, everyone, 12), "CreatePipe makes a read end without the descriptor it was given");
            CHECK(one_ace(w, everyone, 12), "CreatePipe makes a write end without the descriptor it was given");
            CloseHandle(r); CloseHandle(w);
        }
        if (g_fails) break;
    }
    stop();
}
/* a descriptor of 860 bytes: 40 ACEs, or 41 where only 40 fit */
static void part_bigevent(void)
{
    BYTE *a = (BYTE *)calloc(1, 4096), buf[2048];
    ACL *acl = (ACL *)a;
    acl->AclRevision = 2; acl->AclSize = 8 + 40 * 20; acl->AceCount = 40;
    for (int i = 0; i < 41; i++) put_ace(a + 8 + 20 * i, 0, 0, 20, i < 40 ? READ_CONTROL : 0x1F01FF, everyone, 12);
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    start(&acl->AceCount, 40, 41);
    for (begin(); more(); ) {
        HANDLE h = CreateEventW(&sa, TRUE, FALSE, NULL);
        if (h) {
            const ACL *d = dacl_of(h, buf, sizeof buf);
            g_ok++;
            CHECK(d && d->AceCount == 40 && !sprung(d), "CreateEventW makes an event with %d ACEs instead of the 40 it was given", d ? d->AceCount : -1);
            CloseHandle(h);
        }
        if (g_fails) break;
    }
    stop();
}
/* one descriptor for the process and its thread */
static void part_process(void)
{
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    WCHAR self[MAX_PATH], cmd[] = L"child list";
    GetModuleFileNameW(NULL, self, MAX_PATH);
    start(&acl->AceCount, 1, 2);
    g_end = GetTickCount64() + 12 * g_ms;
    do {
        STARTUPINFOW si = { sizeof si };
        PROCESS_INFORMATION pi;
        g_calls++;
        if (!CreateProcessW(self, cmd, &sa, &sa, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) continue;
        g_ok++;
        CHECK(has_first(pi.hProcess), "CreateProcessW makes a process without the descriptor it was given");
        CHECK(has_first(pi.hThread), "CreateProcessW makes a thread without the descriptor it was given");
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    } while (!g_fails && GetTickCount64() < g_end);
    stop();
}
/* a new directory: what its DACL says and what it lets the program do are one state; a DACL that cannot be read any more
 * refuses the call, it is no access violation after the directory was made */
static void part_directory(void)
{
    WCHAR dir[MAX_PATH], in[MAX_PATH + 8];
    BYTE buf[1024];
    DWORD l, old;
    ACL *acl = (ACL *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);   /* its address ends in 0000 */
    acl->AclRevision = 2; acl->AclSize = 28; acl->AceCount = 1;
    put_ace((BYTE *)(acl + 1), 0, 0, 20, FILE_GENERIC_READ | DELETE, everyone, 12);
    VirtualProtect((BYTE *)acl + 0x1000, 0x1000, PAGE_NOACCESS, &old);
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    GetTempPathW(MAX_PATH - 32, dir);
    wsprintfW(dir + wcslen(dir), L"sec_read_twice_%lu", GetCurrentProcessId());
    wsprintfW(in, L"%s\\x", dir);
    WORD *mask = (WORD *)((BYTE *)(acl + 1) + 4);
    start(mask, *mask, *mask | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY);
    for (begin(); more(); ) {
        if (!CreateDirectoryW(dir, &sa)) continue;
        g_ok++;
        BOOL has = FALSE, def;
        ACL *d = NULL;
        CHECK(GetFileSecurityW(dir, DACL_SECURITY_INFORMATION, buf, sizeof buf, &l) && GetSecurityDescriptorDacl(buf, &has, &d, &def) && has && d && d->AceCount == 1, "a new directory has %d ACEs", d ? d->AceCount : -1);
        const BOOL may = d && (*(DWORD *)((BYTE *)(d + 1) + 4) & FILE_ADD_FILE);
        HANDLE f = CreateFileW(in, GENERIC_WRITE | DELETE, 7, NULL, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        CHECK((f != INVALID_HANDLE_VALUE) == may, "a new directory whose DACL %s new files %s one", may ? "allows" : "forbids", may ? "refuses" : "takes");
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        CHECK(RemoveDirectoryW(dir), "RemoveDirectoryW %lu", GetLastError());
        if (g_fails) break;
    }
    stop();
    start(&sd.Dacl, 0, 0x1000);
    for (begin(); more(); ) {
        SetLastError(0);
        const BOOL ok = CreateDirectoryW(dir, &sa);
        const DWORD e = GetLastError();
        CHECK(ok || e == ERROR_NOACCESS, "CreateDirectoryW %lu", e);
        g_ok += ok;
        CHECK(RemoveDirectoryW(dir) == ok, "CreateDirectoryW gave %d, the directory is another matter", ok);
        if (g_fails) break;
    }
    stop();
}
/* SHCreateDirectoryEx and RegSaveKey: a DACL that cannot be read any more refuses the call. (Bug: checked, then read again,
 * what was made had an empty one, and nobody could open it.) */
static void part_later(void)
{
    WCHAR tmp[MAX_PATH], at[MAX_PATH];
    BYTE buf[1024];
    DWORD l, old;
    HKEY k;
    int (WINAPI *mk)(HWND, const WCHAR *, const SECURITY_ATTRIBUTES *) = (void *)GetProcAddress(LoadLibraryW(L"shell32.dll"), "SHCreateDirectoryExW");
    ACL *acl = (ACL *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);   /* its address ends in 0000 */
    acl->AclRevision = 2; acl->AclSize = 28; acl->AceCount = 1;
    put_ace((BYTE *)(acl + 1), 0, 0, 20, FILE_GENERIC_READ | DELETE, everyone, 12);
    VirtualProtect((BYTE *)acl + 0x1000, 0x1000, PAGE_NOACCESS, &old);
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    GetTempPathW(MAX_PATH - 32, tmp);
    GetLongPathNameW(tmp, tmp, MAX_PATH - 32);
    wsprintfW(at, L"%s\\sec_read_later_%lu", tmp, GetCurrentProcessId());
    HANDLE tok = NULL;
    TOKEN_PRIVILEGES tp = { 1, { { { 0, 0 }, SE_PRIVILEGE_ENABLED } } };
    LookupPrivilegeValueA(NULL, "SeBackupPrivilege", &tp.Privileges[0].Luid);
    OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok);
    AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(tok);
    CHECK(mk && !RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\sec_read_later", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL), "a key to save");
    if (g_fails) return;
    for (int save = 0; save < 2; save++) {
        start(&sd.Dacl, 0, 0x1000);
        for (begin(); more(); ) {
            const LONG e = save ? RegSaveKeyW(k, at, &sa) : mk(NULL, at, &sa);
            BOOL has = FALSE, def;
            ACL *d = NULL;
            CHECK(!e || e == ERROR_NOACCESS, "%s: %ld", save ? "RegSaveKeyW" : "SHCreateDirectoryExW", e);
            if (!e) {
                g_ok++;
                CHECK(GetFileSecurityW(at, DACL_SECURITY_INFORMATION, buf, sizeof buf, &l) && GetSecurityDescriptorDacl(buf, &has, &d, &def) && has && d && d->AceCount == 1,
                      "%s: %d ACEs, not 1", save ? "RegSaveKeyW" : "SHCreateDirectoryExW", d ? d->AceCount : -1);
            }
            CHECK((save ? DeleteFileW(at) : RemoveDirectoryW(at)) == !e, "%s gave %ld, what it made is another matter", save ? "RegSaveKeyW" : "SHCreateDirectoryExW", e);
            if (g_fails) break;
        }
        stop();
    }
    RegCloseKey(k);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\sec_read_later");
}
/* a named object's descriptor lies in memory that every process sharing the object can write (Titania): a damaged one
 * must not allow what the good one refused */
static void part_damaged(void)
{
    static const BYTE mark[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 0x5D, 0x41, 0x4D, 0x67 };   /* the SID to look for */
    BYTE a[64] = { 2 };
    ACL *acl = (ACL *)a;
    acl->AclSize = 32; acl->AceCount = 1;
    put_ace(a + 8, 0, 0, 24, EVENT_ALL_ACCESS, mark, 16);
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    HANDLE maps = CreateFileW(L"Z:\\proc\\self\\maps", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (maps == INVALID_HANDLE_VALUE) return;   /* real Windows: no such memory */
    HANDLE e = CreateEventW(&sa, TRUE, FALSE, L"sec_read_twice_damaged");
    CHECK(e && !OpenEventW(EVENT_MODIFY_STATE, FALSE, L"sec_read_twice_damaged") && GetLastError() == ERROR_ACCESS_DENIED, "the good descriptor: %lu", GetLastError());
    char *t = (char *)calloc(1, 1 << 20);
    DWORD n = 0, got = 0, hits = 0;
    while (n < (1 << 20) - 1 && ReadFile(maps, t + n, (1 << 20) - 1 - n, &got, NULL) && got) n += got;
    CloseHandle(maps);
    for (char *line = strtok(t, "\n"); line; line = strtok(NULL, "\n")) {
        char *end;
        if (!strstr(line, " rw-s ")) continue;
        BYTE *from = (BYTE *)(ULONG_PTR)_strtoui64(line, &end, 16), *to = (BYTE *)(ULONG_PTR)_strtoui64(end + 1, NULL, 16);
        for (BYTE *p = from; p + 32 <= to; p += 4) if (!memcmp(p + 16, mark, 16) && ((ACL *)p)->AceCount == 1) { ((ACL *)p)->AceCount = 0x7FFF; hits++; }
    }
    CHECK(hits == 1, "the descriptor of the event was found %lu times", hits);
    HANDLE o = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"sec_read_twice_damaged");
    CHECK(!o && GetLastError() == ERROR_ACCESS_DENIED, "a damaged descriptor allows everything (%lu)", GetLastError());
    if (o) CloseHandle(o);
    CloseHandle(e);
    free(t);
}
/* a desktop, the SAM server */
static void part_userobj(void)
{
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    SECURITY_ATTRIBUTES sa = { sizeof sa, &sd, FALSE };
    HWINSTA ws = CreateWindowStationW(NULL, 0, GENERIC_ALL, NULL);
    CHECK(ws != NULL, "CreateWindowStationW %lu", GetLastError());
    start(&acl->AceCount, 1, 2);
    for (begin(); more(); ) {
        SECURITY_INFORMATION what = DACL_SECURITY_INFORMATION;
        BYTE buf[1024];
        DWORD l;
        BOOL has = FALSE, def;
        ACL *d = NULL;
        if (SetUserObjectSecurity(ws, &what, &sd)) {
            g_ok++;
            CHECK(GetUserObjectSecurity(ws, &what, buf, sizeof buf, &l) && IsValidSecurityDescriptor(buf), "a window station keeps an invalid descriptor");
            CHECK(GetSecurityDescriptorDacl(buf, &has, &d, &def) && has && d && d->AceCount == 1, "a window station keeps %d ACEs", d ? d->AceCount : -1);
        }
        HDESK desk = CreateDesktopW(L"sec_read_twice", NULL, NULL, 0, GENERIC_ALL, &sa);
        if (desk) {
            what = DACL_SECURITY_INFORMATION; d = NULL; has = FALSE;
            CHECK(GetUserObjectSecurity(desk, &what, buf, sizeof buf, &l) && GetSecurityDescriptorDacl(buf, &has, &d, &def) && has && d && d->AceCount == 1, "a new desktop has %d ACEs", d ? d->AceCount : -1);
            CloseDesktop(desk);
        }
        if (g_fails) break;
    }
    stop();
    if (ws) CloseWindowStation(ws);

    /* the owner changes to a group this token may not give */
    BYTE owner[16];
    memcpy(owner, admins, 16);
    sd = new_sd(owner, NULL);
    start(owner + 12, 0x220, 0x221);
    for (begin(); more(); ) {
        SECURITY_INFORMATION what = OWNER_SECURITY_INFORMATION;
        BYTE buf[1024];
        DWORD l;
        BOOL def;
        void *o = NULL;
        HDESK desk = CreateDesktopW(L"sec_read_twice", NULL, NULL, 0, GENERIC_ALL, &sa);
        if (desk) {
            g_ok++;
            CHECK(GetUserObjectSecurity(desk, &what, buf, sizeof buf, &l) && GetSecurityDescriptorOwner(buf, &o, &def) && o && EqualSid(o, (void *)admins), "a new desktop belongs to a group that was refused");
            CloseDesktop(desk);
        }
        if (g_fails) break;
    }
    stop();
}
static void part_sam(void)
{
    HMODULE m = LoadLibraryA("samlib");
    NTSTATUS (WINAPI *conn)(void *, HANDLE *, DWORD, void *) = (void *)GetProcAddress(m, "SamConnect");
    NTSTATUS (WINAPI *set)(HANDLE, DWORD, void *) = (void *)GetProcAddress(m, "SamSetSecurityObject");
    NTSTATUS (WINAPI *get)(HANDLE, DWORD, void **) = (void *)GetProcAddress(m, "SamQuerySecurityObject");
    NTSTATUS (WINAPI *freem)(void *) = (void *)GetProcAddress(m, "SamFreeMemory");
    NTSTATUS (WINAPI *cl)(HANDLE) = (void *)GetProcAddress(m, "SamCloseHandle");
    HANDLE h = NULL;
    CHECK(conn && set && get && freem && cl && !conn(NULL, &h, 0x000F003F, NULL), "SamConnect");
    if (!h) return;
    BYTE rel[256];
    DWORD l = sizeof rel;
    ACL *acl = trap_acl();
    SECURITY_DESCRIPTOR sd = new_sd(NULL, acl);
    CHECK(MakeSelfRelativeSD(&sd, rel, &l), "MakeSelfRelativeSD %lu", GetLastError());
    l = GetSecurityDescriptorLength(rel);
    memcpy(rel + l, (BYTE *)acl + 28, 20);   /* the second ACE behind it, as in acl */
    void *old = NULL;
    CHECK(!get(h, DACL_SECURITY_INFORMATION, &old), "SamQuerySecurityObject");
    start(&((ACL *)(rel + l - 28))->AceCount, 1, 2);
    for (begin(); more(); ) {
        void *p = NULL;
        if (!set(h, DACL_SECURITY_INFORMATION, rel)) {
            BOOL has = FALSE, def;
            ACL *d = NULL;
            g_ok++;
            CHECK(!get(h, DACL_SECURITY_INFORMATION, &p) && GetSecurityDescriptorDacl(p, &has, &d, &def) && has && d && d->AceCount == 1, "the SAM server keeps %d ACEs", d ? d->AceCount : -1);
            if (p) freem(p);
        }
        if (g_fails) break;
    }
    stop();
    if (old) { set(h, DACL_SECURITY_INFORMATION, old); freem(old); }
    cl(h);
}
/* the SID in the new ACE has as many parts as the ACE has room for */
static void part_policyace(void)
{
    NTSTATUS (WINAPI *add)(ACL *, ULONG, ULONG, DWORD, void *) = (void *)nt("RtlAddScopedPolicyIDAce");
    BYTE *sid = new_sid(1), *a = (BYTE *)calloc(1, 1024);
    sid[7] = 17; /* SECURITY_SCOPED_POLICY_ID_AUTHORITY (S-1-17-*) required by Win11 RtlAddScopedPolicyIDAce */
    ACL *acl = (ACL *)a;
    CHECK(add != NULL, "RtlAddScopedPolicyIDAce");
    if (!add) return;
    start(sid, 0x0101, 0x0F01);
    for (begin(); more(); ) {
        memset(a, 0, 1024);
        InitializeAcl(acl, 1024, ACL_REVISION_DS);
        if (!add(acl, ACL_REVISION_DS, 0, 0, sid)) {
            g_ok++;
            CHECK(((ACE_HEADER *)(a + 8))->AceSize == 8 + SID_BYTES(a[17]), "RtlAddScopedPolicyIDAce: %u parts in an ACE of %u bytes", a[17], ((ACE_HEADER *)(a + 8))->AceSize);
        }
        if (g_fails) break;
    }
    stop();
}

/* ------------------------------------------------------------------ outputs that overlap the input (one thread) */
static void part_overlap(void)
{
    ACL *acl = trap_acl();
    BYTE want[256], buf[256], *sid = new_sid(5);
    DWORD l = sizeof want, l2 = sizeof buf;
    ULONG len = sizeof want;
    memset(want, 0, sizeof want); memset(buf, 0, sizeof buf);

    SECURITY_DESCRIPTOR sd = new_sd((void *)admins, acl);
    CHECK(MakeSelfRelativeSD(&sd, want, &l), "MakeSelfRelativeSD %lu", GetLastError());
    memcpy(buf + 24, acl, 28);   /* the output covers its own DACL */
    sd.Dacl = (ACL *)(buf + 24);
    l2 = l;
    CHECK(MakeSelfRelativeSD(&sd, buf, &l2) && !memcmp(buf, want, l), "MakeSelfRelativeSD over its own DACL");
    NTSTATUS (WINAPI *rtl)(void *, void *, ULONG *) = (void *)nt("RtlAbsoluteToSelfRelativeSD");
    memset(want, 0, sizeof want); memset(buf, 0, sizeof buf);
    sd.Dacl = acl;
    CHECK(!rtl(&sd, want, &len), "RtlAbsoluteToSelfRelativeSD");
    memcpy(buf, &sd, sizeof sd);
    CHECK(!rtl(buf, buf, &len) && !memcmp(buf, want, l), "RtlAbsoluteToSelfRelativeSD over its input");

    memset(buf, 0, sizeof buf);
    memcpy(buf, sid, SID_BYTES(5));
    CHECK(CopySid(64, buf + 4, buf) && !memcmp(buf + 4, sid, SID_BYTES(5)), "CopySid into its own input");

    /* the SID lies where the new ACE goes, at its place in it: it was cleared before it was copied */
    ACL *o = (ACL *)buf;
    memset(buf, 0, sizeof buf);
    InitializeAcl(o, 200, ACL_REVISION_DS);
    memcpy(buf + 8 + 12, sid, SID_BYTES(5));
    CHECK(AddAccessAllowedObjectAce(o, ACL_REVISION_DS, 0, 1, NULL, NULL, buf + 8 + 12) && !memcmp(buf + 8 + 12, sid, SID_BYTES(5)), "AddAccessAllowedObjectAce loses a SID in the free part of the ACL");
}

static const struct { const char *name; void (*fn)(void); } parts[] = {
    { "overlap", part_overlap },
    { "rtl_abs2rel", part_rtl_abs2rel }, { "rtl_makeself", part_rtl_makeself }, { "makeself", part_makeself }, { "rtl_copysd", part_rtl_copysd }, { "makeabs", part_makeabs },
    { "setentries", part_setentries }, { "sidstring", part_sidstring }, { "copysid", part_copysid }, { "membership", part_membership }, { "restricted", part_restricted },
    { "lsa", part_lsa }, { "efskey", part_efskey }, { "addaces", part_addaces },
    { "getentries", part_getentries }, { "toaccess", part_toaccess }, { "inherit", part_inherit },
    { "access", part_access }, { "event", part_event }, { "setsec", part_setsec }, { "private", part_private }, { "sddl", part_sddl }, { "oldacl", part_oldacl },
    { "leftover", part_leftover }, { "pipe", part_pipe }, { "bigevent", part_bigevent }, { "process", part_process }, { "directory", part_directory }, { "damaged", part_damaged },
    { "userobj", part_userobj }, { "sam", part_sam }, { "policyace", part_policyace }, { "later", part_later },
};
int main(int argc, char **argv)
{
    int ran = 0;
    if (argc > 2) g_ms = (DWORD)atoi(argv[2]);
    for (size_t i = 0; i < sizeof parts / sizeof parts[0]; i++) {
        if (argc > 1 && !strcmp(argv[1], "list")) { printf("%s\n", parts[i].name); continue; }
        if (argc > 1 && strcmp(argv[1], parts[i].name)) continue;
        const int before = g_fails;
        g_fails = 0; g_calls = g_ok = 0;
        parts[i].fn();
        printf("%-12s %7d calls, %7d results, %d failures\n", parts[i].name, g_calls, g_ok, g_fails);
        fflush(stdout);
        g_fails += before;
        ran++;
    }
    if (argc > 1 && !strcmp(argv[1], "list")) return 0;
    if (g_fails || !ran) { printf("TEST_SEC_READ_TWICE_1440 FAILED (%d failures)\n", g_fails); return 1; }
    printf("TEST_SEC_READ_TWICE_1440 OK\n");
    return 0;
}
