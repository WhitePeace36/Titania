/*
 * sweep164_oracle.c - suite "q1440sec": security descriptors that cannot be set, are invalid or cannot be read, given to functions that
 * create or change objects; AccessCheck calls with them; AddAce with a list inside the same ACL; length of SDDL text.
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <aclapi.h>
#include <sddl.h>
#pragma comment(lib, "advapi32.lib")

static BYTE everyone[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }, admins[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0 }, system_[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 },
    foreign[28] = { 1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0 };
static BYTE me[80];
static WCHAR g_regkey[60];
static BYTE *g_na;               /* a readable page, then one without access */
static int priv(const WCHAR *name, int on)
{
    HANDLE t; TOKEN_PRIVILEGES p; BOOL ok; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &t); p.PrivilegeCount = 1; p.Privileges[0].Attributes = on ? SE_PRIVILEGE_ENABLED : 0; LookupPrivilegeValueW(NULL, name, &p.Privileges[0].Luid); ok = AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL) && !GetLastError(); CloseHandle(t); return ok;
}
static void setup(void)
{
    HANDLE t; BYTE b[200]; DWORD n; OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t); GetTokenInformation(t, TokenUser, b, sizeof b, &n); CopySid(sizeof me, me, ((TOKEN_USER *)b)->User.Sid); CloseHandle(t);
    guarded(4096, 8192, &g_na); priv(L"SeSecurityPrivilege", 0); priv(L"SeRestorePrivilege", 0); priv(L"SeTakeOwnershipPrivilege", 0);
}
enum { S_NONE, S_VALID, S_ADMINS, S_SYSTEM, S_FOREIGN, S_FOREIGN_PRIV, S_FOREIGN_GROUP, S_SACL, S_SACL_PRIV, S_SACL_EMPTY, S_SACL_NULL, S_COUNT, S_ACLSIZE4, S_ACLREV9, S_ACLSIZE_BIG, S_ACE_SIZE0, S_ACE_BADSID, S_EMPTY, S_NULLDACL, S_NODACL, S_REV2, S_REV0, S_OWNER_REV, S_OWNER_NA, S_GROUP_NA, S_DACL_NA, S_SACL_NA, S_SD_NA, S_SD_HALF, S_ACL_HALF_ACE, S_ACL_HALF_HEADER, S_OWNER_HALF, S_NOTPRESENT_NA, S_NOTPRESENT_BAD, S_SELFREL, S_SELFREL_ODD, NSD };
static const char *const sdn[] = { "no_descriptor", "valid", "owner_Administrators", "owner_SYSTEM", "owner_foreign", "owner_foreign.SeRestorePrivilege_on", "group_foreign", "SACL", "SACL.SeSecurityPrivilege_on", "SACL_empty", "SACL_NULL", "DACL_AceCount_2_with_1_ACE", "DACL_AclSize_4", "DACL_revision_9", "DACL_AclSize_larger_than_its_ACEs", "DACL_AceSize_0", "DACL_ACE_with_bad_SID", "DACL_empty", "DACL_NULL", "no_DACL", "descriptor_revision_2", "descriptor_revision_0", "owner_SID_revision_0", "owner_unreadable", "group_unreadable", "DACL_unreadable", "SACL_unreadable", "descriptor_unreadable", "descriptor_half_unreadable", "DACL_second_ACE_unreadable", "DACL_header_half_unreadable", "owner_half_unreadable", "DACL_unreadable_but_not_PRESENT", "DACL_bad_but_not_PRESENT", "self_relative", "self_relative_odd_offsets" };
static SECURITY_DESCRIPTOR *make(int k)
{
    static BYTE ab[4][600]; static SECURITY_DESCRIPTOR sd; static BYTE sr[1000]; static int n; ACL *a, *s; SECURITY_DESCRIPTOR *d = &sd; n = (n + 1) & 1; a = (ACL *)ab[n]; s = (ACL *)ab[n + 2];
    if (k == S_NONE) return NULL;
    InitializeSecurityDescriptor(d, 1); memset(a, 0, 600); memset(s, 0, 600); InitializeAcl(a, 300, 2); AddAccessAllowedAce(a, 2, GENERIC_ALL, everyone); a->AclSize = (WORD)(8 + ((ACE_HEADER *)(a + 1))->AceSize);
    d->Control |= SE_DACL_PRESENT; d->Dacl = a; d->Owner = me; d->Group = me;
    if (k >= S_SACL && k <= S_SACL_NULL) { InitializeAcl(s, 100, 2); if (k <= S_SACL_PRIV) AddAuditAccessAce(s, 2, GENERIC_ALL, everyone, TRUE, TRUE); d->Control |= SE_SACL_PRESENT; d->Sacl = k == S_SACL_NULL ? NULL : s; }
    switch (k) {
    case S_ADMINS: d->Owner = admins; break; case S_SYSTEM: d->Owner = system_; break; case S_FOREIGN: case S_FOREIGN_PRIV: d->Owner = foreign; break; case S_FOREIGN_GROUP: d->Group = foreign; break;
    case S_COUNT: a->AceCount = 2; break; case S_ACLSIZE4: a->AclSize = 4; break; case S_ACLREV9: a->AclRevision = 9; break; case S_ACLSIZE_BIG: a->AclSize = 400; break; case S_ACE_SIZE0: ((ACE_HEADER *)(a + 1))->AceSize = 0; break; case S_ACE_BADSID: ((BYTE *)(a + 1))[8] = 9; break;
    case S_EMPTY: a->AceCount = 0; break; case S_NULLDACL: d->Dacl = NULL; break; case S_NODACL: d->Dacl = NULL; d->Control = 0; break; case S_REV2: d->Revision = 2; break; case S_REV0: d->Revision = 0; break;
    case S_OWNER_REV: { static BYTE x[12]; memcpy(x, everyone, 12); x[0] = 0; d->Owner = x; break; }
    case S_OWNER_NA: d->Owner = g_na + 16; break; case S_GROUP_NA: d->Group = g_na + 16; break; case S_DACL_NA: d->Dacl = (ACL *)(g_na + 16); break; case S_SACL_NA: d->Control |= SE_SACL_PRESENT; d->Sacl = (ACL *)(g_na + 16); break;
    case S_SD_NA: return (SECURITY_DESCRIPTOR *)(g_na + 16); case S_SD_HALF: d = (SECURITY_DESCRIPTOR *)(g_na - 8); memcpy(d, &sd, 8); break;
    case S_ACL_HALF_ACE: { ACL *h = (ACL *)(g_na - a->AclSize); AddAccessAllowedAce(a, 2, 0, everyone); memcpy(h, a, a->AclSize); h->AclSize = (WORD)(h->AclSize * 2 - 8); h->AceCount = 2; d->Dacl = h; break; }
    case S_ACL_HALF_HEADER: { ACL *h = (ACL *)(g_na - 4); memcpy(h, a, 4); d->Dacl = h; break; }
    case S_OWNER_HALF: memcpy(g_na - 8, me, 8); d->Owner = g_na - 8; break;
    case S_NOTPRESENT_NA: d->Control = 0; d->Dacl = (ACL *)(g_na + 16); break; case S_NOTPRESENT_BAD: d->Control = 0; a->AclRevision = 9; a->AceCount = 5; break;
    case S_SELFREL: case S_SELFREL_ODD: { DWORD l = 900; BYTE *q = sr + 1; if (k == S_SELFREL) q = sr + (16 - ((ULONG_PTR)sr & 15)); memset(sr, 0, sizeof sr); { BYTE t[1000]; memset(t, 0, sizeof t); MakeSelfRelativeSD(d, t, &l); if (k == S_SELFREL_ODD) { SECURITY_DESCRIPTOR_RELATIVE *r = (void *)t; memmove(t + r->Dacl + 1, t + r->Dacl, l - r->Dacl); if (r->Owner > r->Dacl) r->Owner++; if (r->Group > r->Dacl) r->Group++; r->Dacl++; q = sr + (16 - ((ULONG_PTR)sr & 15)); } memcpy(q, t, l + 1); } return (SECURITY_DESCRIPTOR *)q; }
    }
    return d;
}
static const char *const fnn[] = { "CreatePipe", "CreateEventW", "CreateFileW.CREATE_ALWAYS", "CreateDirectoryW", "CreateNamedPipeW", "CreateFileMappingW", "RegCreateKeyExW", "CreateThread", "SetKernelObjectSecurity.event", "SetFileSecurityW", "RegSetKeySecurity", "SetPrivateObjectSecurity", "MakeSelfRelativeSD", "RtlMakeSelfRelativeSD", "IsValidSecurityDescriptor", "RtlValidSecurityDescriptor", "GetSecurityDescriptorLength", "CreatePrivateObjectSecurity", "NtCreateEvent" };
enum { F_PIPE, F_EVENT, F_FILE, F_DIR, F_NPIPE, F_MAP, F_REG, F_THREAD, F_SETK, F_SETF, F_SETR, F_SETP, F_MAKE, F_RTLMAKE, F_VALID, F_RTLVALID, F_LEN, F_CREATEP, F_NTEVENT, NFN };
static DWORD WINAPI nothing(void *p) { (void)p; return 0; }
static int only_f = -1, only_k = -1;       /* a part of the table, for later suites */
static void grp_create(int half)
{
    int f, k; setup();
    for (f = 0; f < NFN; f++) for (k = 0; k < NSD; k++) {
        SECURITY_ATTRIBUTES sa; HANDLE h = SENT, h2 = SENT; WCHAR p[MAX_PATH], nm[40]; DWORD info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION; GENERIC_MAPPING gm = { 1, 2, 4, 7 }; HANDLE tok = NULL; char note[120] = "-"; static BYTE out[4000]; DWORD len = sizeof out; SECURITY_DESCRIPTOR *d; PSECURITY_DESCRIPTOR pd = NULL; int hx = 0;
        if ((half < 2 && (f >= F_SETK) != half) || (only_f >= 0 && f != only_f) || (only_k >= 0 && k != only_k)) continue;
        if (k == S_NONE && f >= F_SETK && f != F_NTEVENT && f != F_CREATEP) continue;
        if (!CASE("%s.%s", fnn[f], sdn[k])) continue;
        _snwprintf(g_regkey, 60, L"Software\\q1440sec_%lu_%d_%d", GetTickCount(), f, k);     /* a key with an empty DACL stays behind */
        d = make(k); if (k == S_SACL_PRIV) priv(L"SeSecurityPrivilege", 1); if (k == S_FOREIGN_PRIV) priv(L"SeRestorePrivilege", 1); if ((k >= S_SACL && k <= S_SACL_NULL) || k == S_SACL_NA) info |= SACL_SECURITY_INFORMATION;
        sa.nLength = sizeof sa; sa.lpSecurityDescriptor = d; sa.bInheritHandle = FALSE; _snwprintf(nm, 40, L"s%d_%d", f, k); path_in(p, nm);
        switch (f) {
        case F_PIPE: CALL(CreatePipe(&h, &h2, &sa, 0)); snprintf(note, sizeof note, "read_handle=%s write_handle=%s", h == SENT ? "untouched" : !h ? "NULL" : h == INVALID_HANDLE_VALUE ? "-1" : "set", h2 == SENT ? "untouched" : !h2 ? "NULL" : h2 == INVALID_HANDLE_VALUE ? "-1" : "set"); if (!g_exc && g_ret) { CloseHandle(h); CloseHandle(h2); } break;
        case F_EVENT: PCALL(h = CreateEventW(&sa, TRUE, FALSE, NULL)); goto handle;
        case F_FILE: PCALL(h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, &sa, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL)); snprintf(note, sizeof note, "file_exists=%d", GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES); goto handle;
        case F_DIR: CALL(CreateDirectoryW(p, &sa)); snprintf(note, sizeof note, "exists=%d", GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES); RemoveDirectoryW(p); break;
        case F_NPIPE: _snwprintf(p, MAX_PATH, L"\\\\.\\pipe\\q1440_%lu_%d", GetCurrentProcessId(), k); PCALL(h = CreateNamedPipeW(p, PIPE_ACCESS_DUPLEX, 0, 1, 100, 100, 0, &sa)); goto handle;
        case F_MAP: PCALL(h = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL)); goto handle;
        case F_REG: { HKEY q = (HKEY)SENT; DWORD disp = 77; CALL(RegCreateKeyExW(HKEY_CURRENT_USER, g_regkey, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, &sa, &q, &disp)); snprintf(note, sizeof note, "key=%s disposition=%lu", q == (HKEY)SENT ? "untouched" : q ? "set" : "NULL", disp); if (!g_exc && !g_ret) { RegDeleteKeyW(HKEY_CURRENT_USER, g_regkey); RegCloseKey(q); } break; }
        case F_THREAD: PCALL(h = CreateThread(&sa, 0, nothing, NULL, 0, NULL)); if (!g_exc && h) WaitForSingleObject(h, 1000); goto handle;
        handle: g_ret = g_exc ? 0 : h == INVALID_HANDLE_VALUE ? -1 : h != NULL; if (!g_exc && h && h != INVALID_HANDLE_VALUE) { DWORD l = 0; GetKernelObjectSecurity(h, info, NULL, 0, &l); CloseHandle(h); } break;
        case F_SETK: h = CreateEventW(NULL, TRUE, FALSE, NULL); CALL(SetKernelObjectSecurity(h, info, d)); CloseHandle(h); break;
        case F_SETF: h = CreateFileW(p, GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); CALL(SetFileSecurityW(p, info, d)); CloseHandle(h); break;
        case F_SETR: { HKEY q; RegCreateKeyExW(HKEY_CURRENT_USER, g_regkey, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &q, NULL); CALL(RegSetKeySecurity(q, info, d)); RegDeleteKeyW(HKEY_CURRENT_USER, g_regkey); RegCloseKey(q); break; }
        case F_SETP: OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok); CreatePrivateObjectSecurity(NULL, NULL, &pd, FALSE, tok, &gm); CALL(SetPrivateObjectSecurity(info, d, &pd, &gm, tok)); break;
        case F_CREATEP: OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tok); CALL(CreatePrivateObjectSecurity(NULL, d, &pd, FALSE, tok, &gm)); snprintf(note, sizeof note, "result=%d", pd != NULL); break;
        case F_MAKE: CALL(MakeSelfRelativeSD(d, out, &len)); snprintf(note, sizeof note, "length=%lu", len - ((k == S_NONE) ? 0 : (g_ret ? GetLengthSid(me) * 2 : 0))); break;
        case F_RTLMAKE: { PF(NTS, (NTAPI *q))(void *, void *, ULONG *) = GET(g_nt, "RtlMakeSelfRelativeSD"); memset(out, 0, 100); CALL(q(d, out, &len)); hx = 1; snprintf(note, sizeof note, "control=%04x dacl_offset=%s length_without_SIDs=%ld", *(WORD *)(out + 2), *(DWORD *)(out + 16) ? "set" : "0", g_ret ? -1L : (long)(len - GetLengthSid(me) * 2)); break; }
        case F_VALID: CALL(IsValidSecurityDescriptor(d)); break;
        case F_RTLVALID: { PF(BOOLEAN, (NTAPI *q))(void *) = GET(g_nt, "RtlValidSecurityDescriptor"); CALL(q(d)); break; }
        case F_LEN: CALL(GetSecurityDescriptorLength(d)); if (!g_exc && k != S_SD_NA && k != S_SD_HALF && k != S_SELFREL && k != S_SELFREL_ODD) { snprintf(note, sizeof note, "without the caller's SID as owner and group"); if (d->Owner == me) g_ret -= GetLengthSid(me); if (d->Group == me) g_ret -= GetLengthSid(me); } break;
        case F_NTEVENT: { PF(NTS, (NTAPI *q))(HANDLE *, DWORD, OAttr *, int, BOOLEAN) = GET(g_nt, "NtCreateEvent"); OAttr oa; memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.Sd = d; CALL(q(&h, EVENT_ALL_ACCESS, &oa, 0, FALSE)); hx = 1; snprintf(note, sizeof note, "handle=%s", h == SENT ? "untouched" : h ? "set" : "NULL"); if (!g_exc && !g_ret) CloseHandle(h); break; }
        }
        if (hx) ROWST("%s", note); else ROW("%s", note);
        if (k == S_SACL_PRIV) priv(L"SeSecurityPrivilege", 0);
        if (k == S_FOREIGN_PRIV) priv(L"SeRestorePrivilege", 0);
        if (tok) CloseHandle(tok);
        if (pd) DestroyPrivateObjectSecurity(&pd);
    }
}
static void grp_check(int arg)
{
    static const char *const tn[] = { "no_impersonation", "impersonating", "identification", "SeAuditPrivilege_not_held" }; int f, t, k; GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS }; (void)arg; setup(); INFO("privilege", "SeAuditPrivilege_can_be_enabled=%d", priv(L"SeAuditPrivilege", 1));
    for (f = 0; f < 3; f++) for (t = 0; t < 3; t++) for (k = 0; k < NSD; k++) {
        DWORD g = 0x5A5A5A5A, pl = 1000; BOOL st = 0x5A, gc = 0x5A; HANDLE p, h = NULL; BYTE ps[1000]; SECURITY_DESCRIPTOR *d; if (!CASE("%s.%s.%s", f == 0 ? "AccessCheckAndAuditAlarmW" : f == 1 ? "AccessCheck" : "AccessCheckAndAuditAlarmA", tn[t], sdn[k])) continue;
        d = make(k); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p); DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, t == 2 ? SecurityIdentification : SecurityImpersonation, TokenImpersonation, &h); if (t) SetThreadToken(NULL, h);
        if (f == 1) CALL(AccessCheck(d, t ? h : p, FILE_READ_DATA, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st)); else if (f == 0) CALL(AccessCheckAndAuditAlarmW(L"q1440", NULL, (WCHAR *)L"File", (WCHAR *)L"x", d, FILE_READ_DATA, &gm, FALSE, &g, &st, &gc)); else CALL(AccessCheckAndAuditAlarmA("q1440", NULL, (char *)"File", (char *)"x", d, FILE_READ_DATA, &gm, FALSE, &g, &st, &gc));
        SetThreadToken(NULL, NULL); ROW("GrantedAccess=%s%lx AccessStatus=%s%d generate_on_close=%s", g == 0x5A5A5A5A ? "untouched " : "", g == 0x5A5A5A5A ? 0 : g, st == 0x5A ? "untouched " : "", st == 0x5A ? 0 : st, gc == 0x5A ? "untouched" : gc ? "1" : "0"); CloseHandle(h); CloseHandle(p);
    }
}
static void show(ACL *a, char *o)
{
    int i, m; BYTE *p = (BYTE *)(a + 1); m = sprintf(o, "rev=%d size=%d count=%d:", a->AclRevision, a->AclSize, a->AceCount); for (i = 0; i < a->AceCount && i < 12 && p + 8 <= (BYTE *)a + a->AclSize; i++) { ACE_HEADER *h = (void *)p; m += sprintf(o + m, " {t%d s%d m%lx sub%lu}", h->AceType, h->AceSize, *(DWORD *)(p + 4), h->AceType < 4 && h->AceSize >= 16 ? *(DWORD *)(p + h->AceSize - 4) : 0); if (!h->AceSize) break; p += h->AceSize; }
}
static void grp_acl(int arg)
{
    static const DWORD ix[] = { 0, 1, 2, MAXDWORD }; int i, k, v; char o[900], o0[900]; BYTE b[600]; ACL *a = (ACL *)b; (void)arg; setup();
#define FRESH(sz) do { BYTE s1[12]; memset(b, 0, sizeof b); InitializeAcl(a, sz, 2); memcpy(s1, everyone, 12); for (v = 1; v < 4; v++) { s1[8] = (BYTE)v; AddAccessAllowedAce(a, 2, (DWORD)v, s1); } } while (0)
    for (k = 0; k < 4; k++) for (i = 0; i < 4; i++) {
        BYTE *f1; DWORD n = k == 0 ? 20 : k == 1 ? 20 : k == 2 ? 60 : 40; if (!CASE("AddAce.list_in_the_same_ACL.%s.index_%ld", k == 0 ? "first_ACE" : k == 1 ? "last_ACE" : k == 2 ? "all_three" : "last_two", (long)ix[i])) continue;
        FRESH(300); f1 = (BYTE *)(a + 1) + (k == 1 ? 40 : k == 3 ? 20 : 0); show(a, o0); CALL(AddAce(a, 2, ix[i], f1, n)); show(a, o); ROW("before %s; after %s", o0, o);
    }
    if (CASE("AddAce.list_in_the_free_space")) { FRESH(300); memcpy((BYTE *)(a + 1) + 100, a + 1, 20); CALL(AddAce(a, 2, 0, (BYTE *)(a + 1) + 100, 20)); show(a, o); ROW("%s", o); }
    if (CASE("AddAce.list_where_the_new_ACE_goes")) { FRESH(300); memcpy((BYTE *)(a + 1) + 60, (BYTE *)(a + 1) + 20, 20); CALL(AddAce(a, 2, MAXDWORD, (BYTE *)(a + 1) + 60, 20)); show(a, o); ROW("%s", o); }
    if (CASE("AddAce.list_unreadable")) { FRESH(300); CALL(AddAce(a, 2, 0, g_na + 16, 20)); show(a, o); ROW("%s", o); }
    if (CASE("AddAce.list_second_ACE_unreadable")) { FRESH(300); memcpy(g_na - 20, a + 1, 20); CALL(AddAce(a, 2, 0, g_na - 20, 40)); show(a, o); ROW("%s", o); }
    if (CASE("AddAccessAllowedObjectAce.SID_in_the_free_space")) { GUID g = { 1, 2, 3, { 4 } }; BYTE *s = (BYTE *)(a + 1) + 60 + 12; FRESH(300); a->AclRevision = 4; memcpy(s, everyone, 12); CALL(AddAccessAllowedObjectAce(a, 4, 0, 5, &g, &g, s)); show(a, o); { BYTE *n = (BYTE *)(a + 1) + 60; int q; o[0] = 0; for (q = 0; q < 60; q++) sprintf(o + strlen(o), "%02x", n[q]); } ROW("the new ACE: %s", o); }
    if (CASE("AddAccessAllowedAce.SID_in_the_free_space")) { BYTE *s = (BYTE *)(a + 1) + 60 + 4; FRESH(300); memcpy(s, admins, 16); CALL(AddAccessAllowedAce(a, 2, 5, s)); o[0] = 0; for (i = 0; i < 32; i++) sprintf(o + strlen(o), "%02x", ((BYTE *)(a + 1))[60 + i]); ROW("the new ACE: %s", o); }
    if (CASE("AddAccessAllowedAce.SID_unreadable")) { FRESH(300); CALL(AddAccessAllowedAce(a, 2, 5, g_na + 16)); show(a, o); ROW("%s", o); }
    if (CASE("AddAccessAllowedAce.SID_half_unreadable")) { FRESH(300); memcpy(g_na - 8, admins, 8); CALL(AddAccessAllowedAce(a, 2, 5, g_na - 8)); show(a, o); ROW("%s", o); }
    for (i = 0; i < 4; i++) { static const char *const n[] = { "good", "SID_unreadable", "SID_half_unreadable", "condition_unreadable" }; DWORD l = 0; if (!CASE("AddConditionalAce.%s", n[i])) continue; FRESH(300); memcpy(g_na - 8, admins, 8); CALL(AddConditionalAce(a, 2, 0, ACCESS_ALLOWED_CALLBACK_ACE_TYPE, 5, i == 1 ? (PSID)(g_na + 16) : i == 2 ? (PSID)(g_na - 8) : (PSID)everyone, i == 3 ? (PWCHAR)(g_na + 16) : (PWCHAR)L"(Member_of {BA})", &l)); show(a, o); ROW("length=%lu %s", l, o); }
}
static void grp_sddl(int arg)
{
    static const WCHAR *const s[] = { L"D:", L"D:(A;;GA;;;WD)", L"D:(A;;GA;;;WD)(A;;GA;;;BA)", L"D:(A;;GA;;;WD)(A;;GA;;;BA)(A;;GA;;;SY)", L"D:(A;;0x1;;;WD)", L"D:(A;;0x12;;;WD)(A;;0x123;;;BA)", L"D:(A;;0x100;;;WD)", L"D:(A;;0x120089;;;WD)", L"D:(A;;FA;;;WD)", L"D:P(A;;GA;;;WD)", L"D:PAI(A;OICI;GA;;;WD)", L"O:BA", L"O:BAG:SY", L"O:BAG:SYD:(A;;GA;;;WD)", L"S:(AU;SAFA;GA;;;WD)", L"D:(OA;;CC;00000001-0002-0003-0400-000000000000;;WD)", L"D:(A;;0x1;;;S-1-5-21-1-2-3-1001)", L"D:(D;;CCDCLC;;;WD)", L"D:NO_ACCESS_CONTROL", L"" }; int i; (void)arg;
    for (i = 0; i < (int)(sizeof s / sizeof *s); i++) { PSECURITY_DESCRIPTOR d = NULL; char *a = NULL; WCHAR *w = NULL; ULONG la = 0, lw = 0; if (!CASE("text_length.%02d_[%ls]", i, s[i])) continue; if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(s[i], 1, &d, NULL)) { SKIPROW("not_accepted"); continue; } CALL(ConvertSecurityDescriptorToStringSecurityDescriptorA(d, 1, 15, &a, &la)); ConvertSecurityDescriptorToStringSecurityDescriptorW(d, 1, 15, &w, &lw); ROW("A: length=%lu strlen=%d; W: length=%lu wcslen=%d text=[%ls]", la, a ? (int)strlen(a) : -1, lw, w ? (int)wcslen(w) : -1, w ? w : L""); LocalFree(a); LocalFree(w); LocalFree(d); }
}
static const Group groups[] = { { "create", grp_create, 0, 0, 25000 }, { "change", grp_create, 1, 0, 25000 }, { "check", grp_check, 0, 0, 20000 }, { "acl", grp_acl, 0, 0, 6000 }, { "sddl", grp_sddl, 0, 0, 3000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sec"); }
