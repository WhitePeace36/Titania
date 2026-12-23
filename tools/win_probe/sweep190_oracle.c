/*
 * sweep190_oracle.c - suite "q1440sec3": question 207.
 *   exists   an existing object opened by a Create* call whose descriptor has a SACL, a foreign owner or is broken
 *   ntmore   NtCreateDebugObject, NtCreateEventPair, NtDuplicateToken, NtCreateUserProcess and others with those descriptors
 *   labels   a SACL with a mandatory label only, given to every function of sweep182
 *   sacls    AccessCheckByType and its relatives with a bad SACL
 *   kept     the descriptor of a key that RegCreateKeyExW made with those SACLs
 *   console  the descriptor of a console handle, set with a SACL that holds a label only
 * Descriptors from sweep164_oracle.c, creation from sweep182_oracle.c. Frame and output: see q1440.h.
 */
#define Q_PART
#include "sweep182_oracle.c"

enum { K_NONE, K_VALID, K_SACL, K_EMPTY, K_NULL, K_FOREIGN, K_REV2, K_ACE0, K_NA, K_LOW, K_MEDIUM, K_HIGH, K_SYSTEM, K_LABEL_AUDIT, NK };
static const char *const kn[NK] = { "no_descriptor", "valid", "SACL", "SACL_empty", "SACL_NULL", "owner_foreign", "descriptor_revision_2", "DACL_AceSize_0", "descriptor_unreadable", "label_low", "label_medium", "label_high", "label_system", "label_low_and_audit" };
static SECURITY_DESCRIPTOR *sd_of(int k)
{
    static const int from[] = { S_NONE, S_VALID, S_SACL, S_SACL_EMPTY, S_SACL_NULL, S_FOREIGN, S_REV2, S_ACE_SIZE0, S_SD_NA }; static const DWORD rid[] = { 0x1000, 0x2000, 0x3000, 0x4000, 0x1000 }; BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 16 }; SECURITY_DESCRIPTOR *d;
    if (k < K_LOW) return make(from[k]);
    d = make(S_SACL_EMPTY); memcpy(sid + 8, &rid[k - K_LOW], 4); AddMandatoryAce(d->Sacl, 2, 0, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, sid); if (k == K_LABEL_AUDIT) AddAuditAccessAce(d->Sacl, 2, GENERIC_ALL, everyone, TRUE, TRUE); return d;
}
/* SDDL text of an object without the digits that name this machine */
static const char *sddl(HANDLE h, int key, DWORD info)
{
    static char t[4][500]; static int n; static BYTE b[4000]; char *a = NULL, *o = t[n = (n + 1) & 3], *p, *q; DWORD l = sizeof b, e = 0;
    if (key) e = (DWORD)RegGetKeySecurity((HKEY)h, info, b, &l); else if (!GetKernelObjectSecurity(h, info, b, l, &l)) e = GetLastError();
    if (e) { sprintf(o, "(error %lu)", e); return o; }
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorA(b, 1, info, &a, NULL)) return "(no text)";
    for (p = a, q = o; *p && q - o < 480;) if (!strncmp(p, "S-1-5-21-", 9)) { const char *z = p; while (*z == '-' || *z == 'S' || (*z >= '0' && *z <= '9')) z++; while (z[-1] != '-') z--; memcpy(q, "S-1-5-21-*-", 11); q += 11; p = (char *)z; } else *q++ = *p++;
    *q = 0; LocalFree(a); return *o ? o : "(empty)";
}

/* ==== existing objects ==== */
enum { E_EVENT, E_MUTEX, E_SEM, E_TIMER, E_MAP, E_JOB, E_OPEN, E_OPEN_ALWAYS, E_CREATE_ALWAYS, E_CREATE_NEW, E_TRUNCATE, E_MISSING, E_NUL, E_DIR, E_KEY, E_PIPE, E_NEVENT, E_NSECTION, E_NFILE, E_NFILE_IF, E_NDIR, E_NDIR_IF, E_NKEY, NE };
static const char *const en[NE] = { "CreateEventW", "CreateMutexW", "CreateSemaphoreW", "CreateWaitableTimerW", "CreateFileMappingW", "CreateJobObjectW", "CreateFileW.OPEN_EXISTING", "CreateFileW.OPEN_ALWAYS", "CreateFileW.CREATE_ALWAYS", "CreateFileW.CREATE_NEW", "CreateFileW.TRUNCATE_EXISTING", "CreateFileW.OPEN_EXISTING.missing_file", "CreateFileW.NUL", "CreateDirectoryW", "RegCreateKeyExW", "CreateNamedPipeW.second_instance", "NtCreateEvent.OPENIF", "NtCreateSection.OPENIF", "NtCreateFile.OPEN", "NtCreateFile.OPEN_IF", "NtCreateFile.directory.OPEN", "NtCreateFile.directory.OPEN_IF", "NtCreateKey" };
static HANDLE again(int f, SECURITY_DESCRIPTOR *d, WCHAR *nm, int call, char *note)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, d, FALSE }; WCHAR p[MAX_PATH], q[MAX_PATH + 40]; HANDLE x = NULL; OAttr oa; UStr2 u; Iosb io; LARGE_INTEGER sz; path_in(p, nm); strcpy(note, "-"); memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.Sd = d; memset(&io, 0x55, sizeof io); sz.QuadPart = 4096;
#define DO(e) do { if (call) PCALL(x = (HANDLE)(e)); else x = (HANDLE)(e); if (x == INVALID_HANDLE_VALUE) x = NULL; if (call) g_ret = x != NULL; } while (0)
    switch (f) {
    case E_EVENT: DO(CreateEventW(&sa, TRUE, FALSE, nm)); break; case E_MUTEX: DO(CreateMutexW(&sa, FALSE, nm)); break; case E_SEM: DO(CreateSemaphoreW(&sa, 0, 1, nm)); break; case E_TIMER: DO(CreateWaitableTimerW(&sa, TRUE, nm)); break;
    case E_MAP: DO(CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, nm)); break; case E_JOB: DO(CreateJobObjectW(&sa, nm)); break;
    case E_OPEN: case E_OPEN_ALWAYS: case E_CREATE_ALWAYS: case E_CREATE_NEW: case E_TRUNCATE: case E_MISSING: { static const DWORD dp[] = { OPEN_EXISTING, OPEN_ALWAYS, CREATE_ALWAYS, CREATE_NEW, TRUNCATE_EXISTING, OPEN_EXISTING }; if (!call) { if (f != E_MISSING) x = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); break; } DO(CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, &sa, dp[f - E_OPEN], 0, NULL)); break; }
    case E_NUL: DO(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, 3, &sa, OPEN_EXISTING, 0, NULL)); break; case E_DIR: if (call) CALL(CreateDirectoryW(p, &sa)); else CreateDirectoryW(p, NULL); break;
    case E_KEY: { HKEY k = NULL; DWORD disp = 77; LONG r; _snwprintf(q, 100, L"Software\\%ls", nm); if (call) { CALL(RegCreateKeyExW(HKEY_CURRENT_USER, q, 0, NULL, 0, KEY_ALL_ACCESS, &sa, &k, &disp)); sprintf(note, "disposition=%lu key=%s", disp, k ? "yes" : "no"); if (k) RegCloseKey(k); } else { r = RegCreateKeyExW(HKEY_CURRENT_USER, q, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); if (!r) RegCloseKey(k); } break; }
    case E_PIPE: _snwprintf(q, 100, L"\\\\.\\pipe\\%ls", nm); DO(CreateNamedPipeW(q, PIPE_ACCESS_DUPLEX, 0, 5, 100, 100, 0, &sa)); break;
    case E_NEVENT: case E_NSECTION: { DWORD sess = 0; ProcessIdToSessionId(GetCurrentProcessId(), &sess); if (sess) _snwprintf(q, 200, L"\\Sessions\\%lu\\BaseNamedObjects\\%ls", sess, nm); else _snwprintf(q, 200, L"\\BaseNamedObjects\\%ls", nm); nt_name(&u, q); oa.ObjectName = (void *)&u; oa.Attributes = 0xC0;
        if (f == E_NEVENT) CALL(NT(LONG, "NtCreateEvent", HANDLE *, DWORD, OAttr *, int, BOOLEAN)(&x, EVENT_ALL_ACCESS, &oa, 0, FALSE)); else CALL(NT(LONG, "NtCreateSection", HANDLE *, DWORD, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE)(&x, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL)); break; }
    case E_NFILE: case E_NFILE_IF: case E_NDIR: case E_NDIR_IF: { int dir = f >= E_NDIR; if (!call) { if (dir) CreateDirectoryW(p, NULL); else x = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); break; } _snwprintf(q, MAX_PATH + 8, L"\\??\\%ls", p); nt_name(&u, q); oa.ObjectName = (void *)&u; oa.Attributes = 0x40;
        CALL(NT(LONG, "NtCreateFile", HANDLE *, DWORD, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG)(&x, FILE_READ_DATA | SYNCHRONIZE, &oa, &io, NULL, 0, 7, f == E_NFILE || f == E_NDIR ? 1 : 3, dir ? 0x21 : 0x60, NULL, 0)); break; }
    case E_NKEY: { HKEY sw; DWORD disp = 77; RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ALL_ACCESS, &sw); nt_name(&u, nm); oa.RootDirectory = (HANDLE)sw; oa.ObjectName = (void *)&u; oa.Attributes = 0x40; CALL(NT(LONG, "NtCreateKey", HANDLE *, DWORD, OAttr *, ULONG, UStr2 *, ULONG, ULONG *)(&x, KEY_ALL_ACCESS, &oa, 0, NULL, 0, &disp)); sprintf(note, "disposition=%lu", disp); RegCloseKey(sw); break; }
    }
    return x;
}
static void grp_exists(int arg)
{
    int f, k; (void)arg; setup();
    for (f = 0; f < NE; f++) for (k = 0; k <= K_LOW; k++) {
        WCHAR nm[60], q[100], p[MAX_PATH]; char note[120]; HANDLE a, b; if (!CASE("%s.%s", en[f], kn[k])) continue; _snwprintf(nm, 60, L"q1440x_%lu_%d", GetCurrentProcessId(), f * 20 + k);
        a = again(f, NULL, nm, 0, note); b = again(f, sd_of(k), nm, 1, note); if (f >= E_NEVENT) ROWST("%s", note); else ROW("%s", note);
        if (b) CloseHandle(b); if (a) CloseHandle(a); path_in(p, nm); if (f >= E_OPEN && f != E_KEY) { DeleteFileW(p); RemoveDirectoryW(p); } if (f == E_KEY || f == E_NKEY) { _snwprintf(q, 100, L"Software\\%ls", nm); RegDeleteKeyW(HKEY_CURRENT_USER, q); }
    }
}

/* ==== more Nt functions ==== */
static LONG user_process(OAttr *po, OAttr *to, HANDLE *p, HANDLE *t)
{
    static WCHAR im[] = L"\\??\\C:\\Windows\\System32\\cmd.exe", dos[] = L"C:\\Windows\\System32\\cmd.exe", cl[] = L"cmd.exe /c exit"; UStr2 ui, ud, uc; void *pp = NULL; ULONG_PTR ci[24]; struct { SIZE_T total; ULONG_PTR attr; SIZE_T size; void *value; SIZE_T *ret; } al; LONG r;
    nt_name(&ui, im); nt_name(&ud, dos); nt_name(&uc, cl); r = NT(LONG, "RtlCreateProcessParametersEx", void **, UStr2 *, UStr2 *, UStr2 *, UStr2 *, void *, UStr2 *, UStr2 *, UStr2 *, UStr2 *, ULONG)(&pp, &ud, NULL, NULL, &uc, NULL, NULL, NULL, NULL, NULL, 1); if (r) return r;
    memset(ci, 0, sizeof ci); ci[0] = sizeof(void *) == 8 ? 0x58 : 0x48; al.total = sizeof al; al.attr = 0x20005; al.size = ui.Length; al.value = im; al.ret = NULL;
    return NT(LONG, "NtCreateUserProcess", HANDLE *, HANDLE *, DWORD, DWORD, OAttr *, OAttr *, ULONG, ULONG, void *, void *, void *)(p, t, MAXIMUM_ALLOWED, MAXIMUM_ALLOWED, po, to, 0, 1, pp, ci, &al);
}
static void grp_ntmore(int arg)
{
    static const char *const fn[] = { "NtCreateDebugObject", "NtCreateEventPair", "NtDuplicateToken.primary", "NtDuplicateToken.impersonation", "NtCreateUserProcess.process", "NtCreateUserProcess.thread", "NtCreateThreadEx", "NtCreateProcessEx", "NtCreateNamedPipeFile" }; int f, k, pv; (void)arg; setup();
    for (pv = 0; pv < 2; pv++) for (f = 0; f < 9; f++) for (k = 0; k < NK; k++) {
        OAttr oa, none; SECURITY_DESCRIPTOR *d; HANDLE x = NULL, y = NULL, tk = NULL; if (pv && (k < K_SACL || k > K_NULL)) continue; if (!CASE("%s.%s.%s", fn[f], pv ? "SeSecurityPrivilege_on" : "without_the_privilege", kn[k])) continue;
        priv(L"SeSecurityPrivilege", pv); d = sd_of(k); memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; none = oa; oa.Sd = d; OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &tk);
        switch (f) {
        case 0: CALL(NT(LONG, "NtCreateDebugObject", HANDLE *, DWORD, OAttr *, ULONG)(&x, 0x1F000F, &oa, 0)); break; case 1: CALL(NT(LONG, "NtCreateEventPair", HANDLE *, DWORD, OAttr *)(&x, 0x1F0000, &oa)); break;
        case 2: case 3: CALL(NT(LONG, "NtDuplicateToken", HANDLE, DWORD, OAttr *, BOOLEAN, int, HANDLE *)(tk, TOKEN_ALL_ACCESS, &oa, FALSE, f == 2 ? 1 : 2, &x)); break;
        case 4: CALL(user_process(&oa, &none, &x, &y)); break; case 5: CALL(user_process(&none, &oa, &x, &y)); break;
        case 6: CALL(NT(LONG, "NtCreateThreadEx", HANDLE *, DWORD, OAttr *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *)(&x, THREAD_ALL_ACCESS, &oa, GetCurrentProcess(), (void *)nothing, NULL, 0, 0, 0, 0, NULL)); break;
        case 7: CALL(NT(LONG, "NtCreateProcessEx", HANDLE *, DWORD, OAttr *, HANDLE, ULONG, HANDLE, HANDLE, HANDLE, ULONG)(&x, PROCESS_ALL_ACCESS, &oa, GetCurrentProcess(), 0, NULL, NULL, NULL, 0)); break;
        case 8: { WCHAR n[100]; UStr2 u; Iosb io; LARGE_INTEGER to; to.QuadPart = -500000; _snwprintf(n, 100, L"\\Device\\NamedPipe\\q1440n_%lu_%d", GetCurrentProcessId(), k + 50 * pv); nt_name(&u, n); oa.ObjectName = (void *)&u; oa.Attributes = 0x40; CALL(NT(LONG, "NtCreateNamedPipeFile", HANDLE *, DWORD, OAttr *, Iosb *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *)(&x, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, 3, 2, 0x20, 0, 0, 0, 1, 100, 100, &to)); break; }
        }
        ROWST("handle=%s", x ? "yes" : "no"); if ((f == 4 || f == 5 || f == 7) && x) TerminateProcess(x, 0); if (x) CloseHandle(x); if (y) CloseHandle(y); CloseHandle(tk); priv(L"SeSecurityPrivilege", 0);
    }
}
static void grp_labels(int arg)
{
    int f, k; (void)arg; setup();
    for (f = 0; f < NC; f++) for (k = K_LOW; k < NK; k++) { HANDLE h; int nt; char note[120]; if (!CASE("%s.%s", cn[f], kn[k])) continue; create(f, sd_of(k), 900 + f * 10 + k, &nt, &h, note); { LONGLONG r = g_ret; DWORD e = g_err, x = g_exc; const char *l = h ? sddl(h, f == N_KEY, LABEL_SECURITY_INFORMATION) : "-"; g_ret = r; g_err = e; g_exc = x; if (nt) ROWST("%s; label=%s", note, l); else ROW("%s; label=%s", note, l); } if (h) CloseHandle(h); }
}

/* ==== a bad SACL in AccessCheckByType ==== */
static void grp_sacls(int arg)
{
    static const char *const fn[] = { "AccessCheck", "AccessCheckByType", "AccessCheckByTypeResultList", "NtAccessCheck", "IsValidSecurityDescriptor", "IsValidAcl", "SetKernelObjectSecurity.SACL" }, *const sn[] = { "absent", "NULL", "AclSize_8", "AclSize_0", "AclSize_4", "AclSize_7", "AclSize_9", "AclSize_64", "AclSize_64.AceCount_5", "AclSize_0.AceCount_1", "revision_0", "revision_9", "one_audit_ACE", "AceSize_0", "AceSize_128", "unreadable" };
    static const struct { int size, count, rev, ace; } q[] = { { 0, 0, 0, 0 }, { 0, 0, 0, 0 }, { 8, 0, 2, 0 }, { 0, 0, 2, 0 }, { 4, 0, 2, 0 }, { 7, 0, 2, 0 }, { 9, 0, 2, 0 }, { 64, 0, 2, 0 }, { 64, 5, 2, 0 }, { 0, 1, 2, 20 }, { 8, 0, 0, 0 }, { 8, 0, 9, 0 }, { 28, 1, 2, 20 }, { 28, 1, 2, 0 }, { 28, 1, 2, 128 }, { 0, 0, 0, 0 } };
    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS }; HANDLE p, h; int f, i, rel; (void)arg; setup(); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p); DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &h);
    for (rel = 0; rel < 2; rel++) for (f = 0; f < 7; f++) for (i = 0; i < 16; i++) {
        static ULONGLONG s8[40], r8[80]; ACL *s = (ACL *)s8; BYTE *r = (BYTE *)r8; SECURITY_DESCRIPTOR *d; DWORD g[2] = { 0x5A5A5A5A, 0x5A5A5A5A }, pl = 1000, st[2] = { 0x5A, 0x5A }, mask = 1; BYTE ps[1000]; GUID gu = { 1, 2, 3, { 4 } }; OBJECT_TYPE_LIST ot = { 0, 0, &gu };
        if ((rel && (i == 15 || f == 5)) || (f == 5 && i < 2)) continue; if (!CASE("%s.%s.SACL_%s", fn[f], rel ? "self_relative" : "absolute", sn[i])) continue;
        memset(s8, 0, sizeof s8); s->AclRevision = (BYTE)q[i].rev; s->AclSize = (WORD)q[i].size; s->AceCount = (WORD)q[i].count; if (i >= 9 && i != 10 && i != 11) { BYTE *a = (BYTE *)(s + 1); a[0] = 2; a[1] = 0xC0; *(WORD *)(a + 2) = (WORD)q[i].ace; memcpy(a + 4, &mask, 4); memcpy(a + 8, everyone, 12); }
        d = make(S_VALID); if (i) { d->Control |= SE_SACL_PRESENT; d->Sacl = i == 1 ? NULL : i == 15 ? (ACL *)(g_na + 16) : s; }
        if (rel) { SECURITY_DESCRIPTOR_RELATIVE *x = (void *)r; memset(r8, 0, sizeof r8); x->Revision = 1; x->Control = d->Control | SE_SELF_RELATIVE; x->Owner = x->Group = 20; memcpy(r + 20, me, GetLengthSid(me)); x->Dacl = 120; memcpy(r + 120, d->Dacl, d->Dacl->AclSize); if (i > 1) { x->Sacl = 200; memcpy(r + 200, s8, sizeof s8); } d = (SECURITY_DESCRIPTOR *)r; }
        switch (f) {
        case 0: CALL(AccessCheck(d, h, FILE_READ_DATA, &gm, (PRIVILEGE_SET *)ps, &pl, g, (BOOL *)st)); break; case 1: CALL(AccessCheckByType(d, NULL, h, FILE_READ_DATA, &ot, 1, &gm, (PRIVILEGE_SET *)ps, &pl, g, (BOOL *)st)); break; case 2: CALL(AccessCheckByTypeResultList(d, NULL, h, FILE_READ_DATA, &ot, 1, &gm, (PRIVILEGE_SET *)ps, &pl, g, st)); break;
        case 3: CALL(NT(LONG, "NtAccessCheck", void *, HANDLE, DWORD, void *, void *, DWORD *, DWORD *, DWORD *)(d, h, FILE_READ_DATA, &gm, ps, &pl, g, st)); break; case 4: CALL(IsValidSecurityDescriptor(d)); break; case 5: CALL(IsValidAcl(i == 15 ? (ACL *)(g_na + 16) : s)); break;
        case 6: { SECURITY_ATTRIBUTES sa = { sizeof sa, make(S_VALID), FALSE }; HANDLE e = CreateEventW(&sa, TRUE, FALSE, NULL), e2 = NULL; SECURITY_DESCRIPTOR *dd = d; if (!rel) { ACL *k = i == 1 ? NULL : i == 15 ? (ACL *)(g_na + 16) : s; dd = make(S_VALID); if (i) { dd->Control |= SE_SACL_PRESENT; dd->Sacl = k; } } priv(L"SeSecurityPrivilege", 1); DuplicateHandle(GetCurrentProcess(), e, GetCurrentProcess(), &e2, EVENT_ALL_ACCESS | ACCESS_SYSTEM_SECURITY, FALSE, 0); CALL(SetKernelObjectSecurity(e2, SACL_SECURITY_INFORMATION, dd)); { LONGLONG r2 = g_ret; DWORD er = g_err, x = g_exc; const char *t = sddl(e2, 0, SACL_SECURITY_INFORMATION); g_ret = r2; g_err = er; g_exc = x; ROW("handle=%d SACL afterwards=%s", e2 != NULL, t); } if (e2) CloseHandle(e2); CloseHandle(e); priv(L"SeSecurityPrivilege", 0); continue; }
        }
        if (f == 3) ROWST("GrantedAccess=%lX AccessStatus=%lX", g[0], st[0]); else if (f < 3) ROW("GrantedAccess=%lX AccessStatus=%lX", g[0], st[0]); else ROW("-");
    }
    CloseHandle(h); CloseHandle(p);
}

/* ==== the descriptor that a key keeps ==== */
static void grp_kept(int arg)
{
    int pv, k, deep; (void)arg; setup();
    for (pv = 0; pv < 2; pv++) for (deep = 0; deep < 2; deep++) for (k = 0; k < NK; k++) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; WCHAR top[60], full[80]; HKEY h = (HKEY)1, z = NULL; DWORD disp = 77, inf = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION; LONG r; const char *a = "-", *b = "-", *c = "-"; char hh[8];
        if (!CASE("RegCreateKeyExW.%s.%s.%s", deep ? "with_a_new_parent" : "one_key", pv ? "SeSecurityPrivilege_on" : "without_the_privilege", kn[k])) continue; _snwprintf(top, 60, L"Software\\q1440k_%lu_%d", GetCurrentProcessId(), pv * 100 + deep * 50 + k); _snwprintf(full, 80, deep ? L"%ls\\b" : L"%ls", top);
        priv(L"SeSecurityPrivilege", pv); sa.lpSecurityDescriptor = sd_of(k); CALL(RegCreateKeyExW(HKEY_CURRENT_USER, full, 0, NULL, 0, KEY_ALL_ACCESS, &sa, &h, &disp)); strcpy(hh, h == (HKEY)1 ? "kept" : h ? "yes" : "NULL"); { LONGLONG g = g_ret; DWORD x = g_exc; priv(L"SeSecurityPrivilege", 1);
        r = RegOpenKeyExW(HKEY_CURRENT_USER, full, 0, READ_CONTROL | KEY_READ | ACCESS_SYSTEM_SECURITY, &z); if (!r) { a = sddl((HANDLE)z, 1, inf); b = sddl((HANDLE)z, 1, SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION); RegCloseKey(z); }
        if (deep && !RegOpenKeyExW(HKEY_CURRENT_USER, top, 0, READ_CONTROL | KEY_READ, &z)) { c = sddl((HANDLE)z, 1, inf); RegCloseKey(z); }
        g_ret = g; g_exc = x; } ROW("key=%s disposition=%lu; afterwards open=%ld %s SACL=%s; parent=%s", hh, disp, r, a, b, c); priv(L"SeSecurityPrivilege", 0); if (h && h != (HKEY)1) RegCloseKey(h); RegDeleteKeyW(HKEY_CURRENT_USER, full); if (deep) RegDeleteKeyW(HKEY_CURRENT_USER, top);
    }
}

/* ==== console ==== */
static void grp_console(int arg)
{
    static const char *const hn[] = { "CONOUT$", "CONIN$", "a_new_screen_buffer" }, *const fn[] = { "SetKernelObjectSecurity.LABEL", "SetKernelObjectSecurity.SACL", "SetKernelObjectSecurity.DACL", "NtSetSecurityObject.LABEL", "CreateFileW" }; int w, f, k; BOOL own = AllocConsole(); (void)arg; setup();
    for (w = 0; w < 3; w++) for (f = 0; f < 5; f++) for (k = K_VALID; k < NK; k++) {
        HANDLE h, x = NULL; SECURITY_DESCRIPTOR *d; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; const char *t; LONGLONG r; DWORD e, c; if ((f == 4 && w == 2) || k == K_FOREIGN) continue; if (!CASE("%s.%s.%s", fn[f], hn[w], kn[k])) continue;
        h = w == 2 ? CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, NULL, CONSOLE_TEXTMODE_BUFFER, NULL) : CreateFileW(w ? L"CONIN$" : L"CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_console"); continue; } d = sd_of(k);
        if (f < 3) CALL(SetKernelObjectSecurity(h, f == 0 ? LABEL_SECURITY_INFORMATION : f == 1 ? SACL_SECURITY_INFORMATION : DACL_SECURITY_INFORMATION, d)); else if (f == 3) CALL(NT(LONG, "NtSetSecurityObject", HANDLE, DWORD, void *)(h, LABEL_SECURITY_INFORMATION, d)); else { sa.lpSecurityDescriptor = d; PCALL(x = CreateFileW(w ? L"CONIN$" : L"CONOUT$", GENERIC_READ | GENERIC_WRITE, 3, &sa, OPEN_EXISTING, 0, NULL)); g_ret = x != INVALID_HANDLE_VALUE; if (x != INVALID_HANDLE_VALUE) CloseHandle(x); }
        r = g_ret; e = g_err; c = g_exc; t = sddl(h, 0, LABEL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION); g_ret = r; g_err = e; g_exc = c; if (f == 3) ROWST("afterwards=%s", t); else ROW("afterwards=%s", t); CloseHandle(h);
    }
    if (own) FreeConsole();
}
#ifndef Q_PART190
static const Group groups[] = { { "exists", grp_exists, 0, 0, 20000 }, { "ntmore", grp_ntmore, 0, 0, 20000 }, { "labels", grp_labels, 0, 0, 20000 }, { "sacls", grp_sacls, 0, 0, 10000 }, { "kept", grp_kept, 0, 0, 10000 }, { "console", grp_console, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)main_164; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sec3"); }
#endif
