/*
 * sweep182_oracle.c - suite "q1440sec2": questions 187, 195, 196.
 *   ace      AccessCheck and its relatives with a DACL whose ACE ends or begins past the end of the ACL, or has an odd size
 *   maximum  MAXIMUM_ALLOWED and generic rights in the ACE
 *   sacl     a SACL, an empty one and a NULL one, with and without SeSecurityPrivilege, given to functions that create objects
 *   shut     a new object whose DACL excludes its creator: handle or not, and is it there afterwards
 *   uthread  RtlCreateUserThread: error codes
 *   volume   \\?\Volume{GUID} with a restricted token and with HKEY_LOCAL_MACHINE redirected
 * Descriptor helpers from sweep164_oracle.c. Frame and output: see q1440.h.
 */
#define main main_164
#define groups groups_164
#include "sweep164_oracle.c"
#undef main
#undef groups
#pragma comment(lib, "user32.lib")

/* ==== 187 ==== */
typedef struct { const char *n; int acl, count, s1, s2; DWORD m1; } Shape;       /* AclSize, AceCount, AceSize of the first and second ACE, mask of the first */
#define FULL FILE_ALL_ACCESS
static const Shape sh[] = {
    { "valid", 28, 1, 20, 0, FULL }, { "AclSize_with_room", 200, 1, 20, 0, FULL },
    { "AceSize_128_past_the_end.AclSize_28", 28, 1, 128, 0, FULL }, { "AceSize_128_past_the_end.AclSize_32", 32, 1, 128, 0, FULL }, { "AceSize_128_past_the_end.AclSize_64", 64, 1, 128, 0, FULL }, { "AceSize_128_past_the_end.AclSize_132", 132, 1, 128, 0, FULL }, { "AceSize_128_fits_exactly.AclSize_136", 136, 1, 128, 0, FULL }, { "AceSize_24_past_the_end.AclSize_28", 28, 1, 24, 0, FULL }, { "AceSize_21_past_the_end.AclSize_28", 28, 1, 21, 0, FULL }, { "AceSize_FFFC.AclSize_28", 28, 1, 0xFFFC, 0, FULL }, { "AceSize_FFFF.AclSize_28", 28, 1, 0xFFFF, 0, FULL },
    { "AceSize_128_past_the_end.grants_nothing", 28, 1, 128, 0, 0 },
    { "AceSize_21_not_a_multiple.AclSize_64", 64, 1, 21, 0, FULL }, { "AceSize_22_not_a_multiple.AclSize_64", 64, 1, 22, 0, FULL }, { "AceSize_23_not_a_multiple.AclSize_64", 64, 1, 23, 0, FULL }, { "AceSize_24_larger_than_the_SID.AclSize_64", 64, 1, 24, 0, FULL },
    { "AceSize_0", 28, 1, 0, 0, FULL }, { "AceSize_1", 28, 1, 1, 0, FULL }, { "AceSize_4", 28, 1, 4, 0, FULL }, { "AceSize_8", 28, 1, 8, 0, FULL }, { "AceSize_12", 28, 1, 12, 0, FULL }, { "AceSize_16_cuts_the_SID", 28, 1, 16, 0, FULL }, { "AceSize_19", 28, 1, 19, 0, FULL },
    { "header_past_the_end.AclSize_8", 8, 1, 20, 0, FULL }, { "header_past_the_end.AclSize_9", 9, 1, 20, 0, FULL }, { "header_half_past_the_end.AclSize_10", 10, 1, 20, 0, FULL }, { "header_fits.AclSize_12", 12, 1, 20, 0, FULL }, { "AclSize_27", 27, 1, 20, 0, FULL }, { "AclSize_29", 29, 1, 20, 0, FULL }, { "AclSize_30", 30, 1, 20, 0, FULL }, { "AclSize_7", 7, 1, 20, 0, FULL }, { "AclSize_0", 0, 1, 20, 0, FULL }, { "AclSize_0.no_ACE", 0, 0, 20, 0, FULL }, { "AclSize_4.no_ACE", 4, 0, 20, 0, FULL },
    { "second_header_past_the_end.first_grants", 28, 2, 20, 20, FULL }, { "second_header_past_the_end.first_grants_nothing", 28, 2, 20, 20, 0 }, { "second_128_past_the_end.first_grants", 48, 2, 20, 128, FULL }, { "second_128_past_the_end.first_grants_nothing", 48, 2, 20, 128, 0 }, { "second_AceSize_0.first_grants", 48, 2, 20, 0, FULL }, { "second_AceSize_0.first_grants_nothing", 48, 2, 20, 0, 0 }, { "second_AceSize_22.first_grants", 64, 2, 20, 22, FULL }, { "second_AceSize_22.first_grants_nothing", 64, 2, 20, 22, 0 }, { "first_AceSize_21.second_after_it", 64, 2, 21, 20, 0 }, { "first_AceSize_22.second_after_it", 64, 2, 22, 20, 0 } };
#define NSH ((int)(sizeof sh / sizeof *sh))
static ACL *shape(const Shape *s, BYTE *b, int type)
{
    ACL *a = (ACL *)b; int i, at = 8; memset(b, 0, 700); a->AclRevision = 2; a->AclSize = (WORD)s->acl; a->AceCount = (WORD)s->count;
    for (i = 0; i < 2; i++) { BYTE *p = b + at; DWORD m = i ? FULL : s->m1; p[0] = (BYTE)type; *(WORD *)(p + 2) = (WORD)(i ? s->s2 : s->s1); memcpy(p + 4, &m, 4); memcpy(p + 8, everyone, 12); if (i || s->count < 2 || s->s1 > 400) break; at += s->s1 ? s->s1 : 20; } return a;
}
static void grp_ace(int arg)
{
    static const char *const fn[] = { "AccessCheck", "AccessCheck.MAXIMUM_ALLOWED", "AccessCheck.self_relative", "AccessCheck.deny_ACE", "AccessCheckByType", "NtAccessCheck", "IsValidAcl", "IsValidSecurityDescriptor", "GetAce", "SetKernelObjectSecurity", "CreateEventW", "GetAclInformation", "AddAccessAllowedAce" }; int f, i; GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS }; HANDLE p, h; (void)arg; setup(); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p); DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &h);
    for (f = 0; f < 13; f++) for (i = 0; i < NSH; i++) {
        static ULONGLONG b8[88], r8[113]; BYTE *b = (BYTE *)b8, *r = (BYTE *)r8; SECURITY_DESCRIPTOR sd, *d = &sd; ACL *a; DWORD g = 0x5A5A5A5A, pl = 1000, want = f == 1 ? MAXIMUM_ALLOWED : FILE_READ_DATA; BOOL st = 0x5A; BYTE ps[1000]; if (!CASE("%s.%s", fn[f], sh[i].n)) continue;
        a = shape(&sh[i], b, f == 3 ? 1 : 0); InitializeSecurityDescriptor(d, 1); d->Owner = me; d->Group = me; d->Control |= SE_DACL_PRESENT; d->Dacl = a;
        if (f == 2) { SECURITY_DESCRIPTOR_RELATIVE *q = (void *)r; memset(r, 0, 900); q->Revision = 1; q->Control = SE_SELF_RELATIVE | SE_DACL_PRESENT; q->Owner = 20; q->Group = 20; memcpy(r + 20, me, GetLengthSid(me)); q->Dacl = 120; memcpy(r + 120, b, 700); d = (SECURITY_DESCRIPTOR *)r; }
        if (f < 4) { CALL(AccessCheck(d, h, want, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st)); ROW("GrantedAccess=%s%lx AccessStatus=%s%d", g == 0x5A5A5A5A ? "untouched " : "", g == 0x5A5A5A5A ? 0 : g, st == 0x5A ? "untouched " : "", st == 0x5A ? 0 : st); }
        else if (f == 4) { CALL(AccessCheckByType(d, NULL, h, want, NULL, 0, &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st)); ROW("GrantedAccess=%s%lx AccessStatus=%s%d", g == 0x5A5A5A5A ? "untouched " : "", g == 0x5A5A5A5A ? 0 : g, st == 0x5A ? "untouched " : "", st == 0x5A ? 0 : st); }
        else if (f == 5) { LONG s2 = 0x5A; PF(LONG, (NTAPI *q))(void *, HANDLE, DWORD, void *, void *, DWORD *, DWORD *, LONG *) = GET(g_nt, "NtAccessCheck"); CALL(q(d, h, want, &gm, ps, &pl, &g, &s2)); ROWST("GrantedAccess=%s%lx AccessStatus=%08lx", g == 0x5A5A5A5A ? "untouched " : "", g == 0x5A5A5A5A ? 0 : g, s2); }
        else if (f == 6) { CALL(IsValidAcl(a)); ROW("-"); } else if (f == 7) { CALL(IsValidSecurityDescriptor(d)); ROW("-"); } else if (f == 8) { void *e = NULL; int k; CALL(GetAce(a, sh[i].count > 1 ? 1 : 0, &e)); k = e ? (int)((BYTE *)e - b) : -1; ROW("ACE at %d", k); }
        else if (f == 9) { HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL); CALL(SetKernelObjectSecurity(e, DACL_SECURITY_INFORMATION, d)); ROW("-"); CloseHandle(e); } else if (f == 10) { SECURITY_ATTRIBUTES sa = { sizeof sa, d, FALSE }; HANDLE e = NULL; PCALL(e = CreateEventW(&sa, TRUE, FALSE, NULL)); g_ret = e != NULL; ROW("-"); if (e) CloseHandle(e); }
        else if (f == 11) { ACL_SIZE_INFORMATION z = { 77, 77, 77 }; CALL(GetAclInformation(a, &z, sizeof z, AclSizeInformation)); ROW("count=%lu in_use=%lu free=%lu", z.AceCount, z.AclBytesInUse, z.AclBytesFree); } else { a->AclSize = a->AclSize == 200 || a->AclSize == 64 ? a->AclSize : a->AclSize; CALL(AddAccessAllowedAce(a, 2, 1, everyone)); ROW("count=%d", a->AceCount); }
    }
    CloseHandle(h); CloseHandle(p);
}
static void grp_max(int arg)
{
    static const DWORD m[] = { GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL, GENERIC_READ | 1, 0x120089, 0x1F01FF, 0x01000001, 0x02000001, 0x0C000001, 0xFFFFFFFF, 1 }, w[] = { MAXIMUM_ALLOWED, MAXIMUM_ALLOWED | READ_CONTROL, MAXIMUM_ALLOWED | GENERIC_READ, 1, FILE_GENERIC_READ, GENERIC_READ, 0, ACCESS_SYSTEM_SECURITY, MAXIMUM_ALLOWED | ACCESS_SYSTEM_SECURITY };
    int i, j, o; GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS }; HANDLE p, h; (void)arg; setup(); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p); DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &h);
    for (o = 0; o < 2; o++) for (i = 0; i < 12; i++) for (j = 0; j < 9; j++) { static BYTE b[700]; Shape s = { "", 28, 1, 20, 0, 0 }; SECURITY_DESCRIPTOR d; DWORD g = 0x5A5A5A5A, pl = 1000; BOOL st = 0x5A; BYTE ps[1000]; if (!CASE("owner_%s.mask_%lX.asked_%lX", o ? "me" : "another", m[i], w[j])) continue; s.m1 = m[i]; InitializeSecurityDescriptor(&d, 1); d.Owner = o ? me : foreign; d.Group = me; d.Control |= SE_DACL_PRESENT; d.Dacl = shape(&s, b, 0); CALL(AccessCheck(&d, h, w[j], &gm, (PRIVILEGE_SET *)ps, &pl, &g, &st)); ROW("GrantedAccess=%lx AccessStatus=%d", g, st == 0x5A ? -1 : st); }
    /* the handle of a new or opened object */
    for (i = 0; i < 12; i++) { static BYTE b[700]; Shape s = { "", 28, 1, 20, 0, 0 }; SECURITY_DESCRIPTOR d; SECURITY_ATTRIBUTES sa = { sizeof sa, &d, FALSE }; HANDLE e, e2; WCHAR n[60]; struct { DWORD at, ac, r[12]; } q; PF(LONG, (NTAPI *qo))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryObject"); if (!CASE("OpenEventW.MAXIMUM_ALLOWED.mask_%lX", m[i])) continue; s.m1 = m[i]; InitializeSecurityDescriptor(&d, 1); d.Owner = me; d.Group = me; d.Control |= SE_DACL_PRESENT; d.Dacl = shape(&s, b, 0); _snwprintf(n, 60, L"q1440mx_%lu_%d", GetCurrentProcessId(), i); e = CreateEventW(&sa, TRUE, FALSE, n); PCALL(e2 = OpenEventW(MAXIMUM_ALLOWED, FALSE, n)); g_ret = e2 != NULL; memset(&q, 0, sizeof q); if (e2) qo(e2, 0, &q, 56, NULL); ROW("created=%d granted=%lX", e != NULL, q.ac); if (e2) CloseHandle(e2); if (e) CloseHandle(e); }
    CloseHandle(h); CloseHandle(p);
}

/* ==== 196a ==== */
typedef UStr UStr2;
static void nt_name(UStr2 *u, WCHAR *s) { u->Buffer = s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = (USHORT)(u->Length + 2); }
enum { C_MUTEX, C_MUTEX_N, C_SEM, C_TIMER, C_EVENT, C_JOB, C_JOB_N, C_MAP, C_MAP_N, C_THREAD, C_PROCESS, C_TOKEN, C_DESKTOP, C_WINSTA, C_REG, C_FILE, C_DIR, C_PIPE, C_SLOT, C_CONSOLE, C_NS, N_FILE, N_DIR, N_SECTION, N_EVENT, N_MUTANT, N_SEM, N_TIMER, N_JOB, N_IOCP, N_KEYED, N_DIROBJ, N_SYMLINK, N_KEY, N_THREAD, NC };
static const char *const cn[] = { "CreateMutexW", "CreateMutexW.named", "CreateSemaphoreW", "CreateWaitableTimerW", "CreateEventW", "CreateJobObjectW", "CreateJobObjectW.named", "CreateFileMappingW", "CreateFileMappingW.named", "CreateThread", "CreateProcessW", "DuplicateTokenEx", "CreateDesktopW", "CreateWindowStationW", "RegCreateKeyExW", "CreateFileW", "CreateDirectoryW", "CreateNamedPipeW", "CreateMailslotW", "CreateConsoleScreenBuffer", "CreatePrivateNamespaceW", "NtCreateFile", "NtCreateFile.directory", "NtCreateSection", "NtCreateEvent", "NtCreateMutant", "NtCreateSemaphore", "NtCreateTimer", "NtCreateJobObject", "NtCreateIoCompletion", "NtCreateKeyedEvent", "NtCreateDirectoryObject", "NtCreateSymbolicLinkObject", "NtCreateKey", "RtlCreateUserThread" };
#define NT(ret, name, ...) ((ret(NTAPI *)(__VA_ARGS__))(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name))

/* one creation; the result is in g_ret, g_err (Win32) or g_ret as a status; *nt tells which; *h is the object */
static void create(int f, SECURITY_DESCRIPTOR *d, int id, int *nt, HANDLE *h, char *note)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, d, FALSE }; WCHAR nm[80], p[MAX_PATH], full[MAX_PATH + 8]; OAttr oa; UStr2 u; Iosb io; HANDLE x = NULL; LARGE_INTEGER sz; static int uniq; sz.QuadPart = 4096; _snwprintf(nm, 80, L"q1440s_%lu_%d_%d", GetTickCount(), id, uniq++); path_in(p, nm); _snwprintf(full, MAX_PATH + 8, L"\\??\\%ls", p); strcpy(note, "-"); *nt = f >= N_FILE;
    memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.Sd = d; memset(&io, 0, sizeof io);
    switch (f) {
    case C_MUTEX: PCALL(x = CreateMutexW(&sa, FALSE, NULL)); break; case C_MUTEX_N: PCALL(x = CreateMutexW(&sa, FALSE, nm)); break; case C_SEM: PCALL(x = CreateSemaphoreW(&sa, 0, 1, NULL)); break; case C_TIMER: PCALL(x = CreateWaitableTimerW(&sa, TRUE, NULL)); break; case C_EVENT: PCALL(x = CreateEventW(&sa, TRUE, FALSE, NULL)); break;
    case C_JOB: PCALL(x = CreateJobObjectW(&sa, NULL)); break; case C_JOB_N: PCALL(x = CreateJobObjectW(&sa, nm)); break; case C_MAP: PCALL(x = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL)); break; case C_MAP_N: PCALL(x = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, nm)); break;
    case C_THREAD: PCALL(x = CreateThread(&sa, 0, nothing, NULL, 0, NULL)); break;
    case C_PROCESS: { STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[] = L"cmd.exe /c exit"; memset(&si, 0, sizeof si); si.cb = sizeof si; memset(&pi, 0, sizeof pi); CALL(CreateProcessW(NULL, c, &sa, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)); if (pi.hProcess) { WaitForSingleObject(pi.hProcess, 3000); CloseHandle(pi.hThread); x = pi.hProcess; } break; }
    case C_TOKEN: { HANDLE t; OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); CALL(DuplicateTokenEx(t, TOKEN_ALL_ACCESS, &sa, SecurityImpersonation, TokenPrimary, &x)); CloseHandle(t); break; }
    case C_DESKTOP: { HDESK k; PCALL(k = CreateDesktopW(nm, NULL, NULL, 0, GENERIC_ALL, &sa)); g_ret = k != NULL; if (k) CloseDesktop(k); break; } case C_WINSTA: { HWINSTA k; PCALL(k = CreateWindowStationW(NULL, 0, WINSTA_ALL_ACCESS, &sa)); g_ret = k != NULL; if (k) CloseWindowStation(k); break; }
    case C_REG: { HKEY q = NULL; DWORD disp = 77; WCHAR k[100]; _snwprintf(k, 100, L"Software\\%ls", nm); CALL(RegCreateKeyExW(HKEY_CURRENT_USER, k, 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, &sa, &q, &disp)); sprintf(note, "disposition=%lu", disp); { HKEY z; LONG r = RegOpenKeyExW(HKEY_CURRENT_USER, k, 0, KEY_READ, &z); sprintf(note + strlen(note), " afterwards open=%ld", r); if (!r) RegCloseKey(z); } if (q) { RegDeleteKeyW(HKEY_CURRENT_USER, k); RegCloseKey(q); } break; }
    case C_FILE: PCALL(x = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_NEW, 0, NULL)); if (x == INVALID_HANDLE_VALUE) x = NULL; break; case C_DIR: CALL(CreateDirectoryW(p, &sa)); break; case C_PIPE: { WCHAR q[100]; _snwprintf(q, 100, L"\\\\.\\pipe\\%ls", nm); PCALL(x = CreateNamedPipeW(q, PIPE_ACCESS_DUPLEX, 0, 1, 100, 100, 0, &sa)); if (x == INVALID_HANDLE_VALUE) x = NULL; break; } case C_SLOT: { WCHAR q[100]; _snwprintf(q, 100, L"\\\\.\\mailslot\\%ls", nm); PCALL(x = CreateMailslotW(q, 0, 0, &sa)); if (x == INVALID_HANDLE_VALUE) x = NULL; break; }
    case C_CONSOLE: { BOOL own = AllocConsole(); PCALL(x = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, 3, &sa, CONSOLE_TEXTMODE_BUFFER, NULL)); if (x == INVALID_HANDLE_VALUE) x = NULL; if (x) CloseHandle(x); g_ret = x != NULL; x = NULL; if (own) FreeConsole(); break; }
    case C_NS: { HANDLE b = CreateBoundaryDescriptorW(L"q1440b", 0); AddSIDToBoundaryDescriptor(&b, (PSID)everyone); PCALL(x = CreatePrivateNamespaceW(&sa, b, nm)); g_ret = x != NULL; if (x) ClosePrivateNamespace(x, PRIVATE_NAMESPACE_FLAG_DESTROY); x = NULL; DeleteBoundaryDescriptor(b); break; }
    case N_FILE: case N_DIR: nt_name(&u, full); oa.ObjectName = (void *)&u; oa.Attributes = 0x40; CALL(NT(LONG, "NtCreateFile", HANDLE *, DWORD, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG)(&x, FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE, &oa, &io, NULL, 0, 7, 2 /* CREATE */, f == N_DIR ? 0x21 : 0x60, NULL, 0)); break;
    case N_SECTION: CALL(NT(LONG, "NtCreateSection", HANDLE *, DWORD, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE)(&x, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL)); break; case N_EVENT: CALL(NT(LONG, "NtCreateEvent", HANDLE *, DWORD, OAttr *, int, BOOLEAN)(&x, EVENT_ALL_ACCESS, &oa, 0, FALSE)); break; case N_MUTANT: CALL(NT(LONG, "NtCreateMutant", HANDLE *, DWORD, OAttr *, BOOLEAN)(&x, MUTANT_ALL_ACCESS, &oa, FALSE)); break;
    case N_SEM: CALL(NT(LONG, "NtCreateSemaphore", HANDLE *, DWORD, OAttr *, LONG, LONG)(&x, SEMAPHORE_ALL_ACCESS, &oa, 0, 1)); break; case N_TIMER: CALL(NT(LONG, "NtCreateTimer", HANDLE *, DWORD, OAttr *, int)(&x, TIMER_ALL_ACCESS, &oa, 0)); break; case N_JOB: CALL(NT(LONG, "NtCreateJobObject", HANDLE *, DWORD, OAttr *)(&x, JOB_OBJECT_ALL_ACCESS, &oa)); break; case N_IOCP: CALL(NT(LONG, "NtCreateIoCompletion", HANDLE *, DWORD, OAttr *, ULONG)(&x, 0x1F0003, &oa, 1)); break; case N_KEYED: CALL(NT(LONG, "NtCreateKeyedEvent", HANDLE *, DWORD, OAttr *, ULONG)(&x, 0x1F0003, &oa, 0)); break;
    case N_DIROBJ: CALL(NT(LONG, "NtCreateDirectoryObject", HANDLE *, DWORD, OAttr *)(&x, 0xF000F, &oa)); break; case N_SYMLINK: { WCHAR t[] = L"\\Device"; UStr2 v; nt_name(&v, t); CALL(NT(LONG, "NtCreateSymbolicLinkObject", HANDLE *, DWORD, OAttr *, UStr2 *)(&x, 0xF0001, &oa, &v)); break; }
    case N_KEY: { HKEY sw; DWORD disp = 77; RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_ALL_ACCESS, &sw); nt_name(&u, nm); oa.RootDirectory = (HANDLE)sw; oa.ObjectName = (void *)&u; oa.Attributes = 0x40; CALL(NT(LONG, "NtCreateKey", HANDLE *, DWORD, OAttr *, ULONG, UStr2 *, ULONG, ULONG *)(&x, KEY_ALL_ACCESS, &oa, 0, NULL, 1, &disp)); sprintf(note, "disposition=%lu", disp); if (x) NT(LONG, "NtDeleteKey", HANDLE)(x); RegCloseKey(sw); break; }
    case N_THREAD: CALL(NT(LONG, "RtlCreateUserThread", HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *)(GetCurrentProcess(), d, FALSE, 0, 0, 0, (void *)nothing, NULL, &x, NULL)); break;
    }
    *h = x; if (!*nt && f != C_PROCESS && f != C_TOKEN && f != C_DIR && f != C_REG && !g_exc && f != C_DESKTOP && f != C_WINSTA && f != C_CONSOLE && f != C_NS) g_ret = x != NULL;
    if (f == C_FILE || f == C_DIR || f == N_FILE || f == N_DIR) sprintf(note, "exists afterwards=%d", GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES);
}
static void grp_sacl(int arg)
{
    static const char *const kn[] = { "no_SACL", "SACL", "SACL_empty", "SACL_NULL", "SACL_empty.descriptor_has_nothing_else", "SACL_NULL.descriptor_has_nothing_else", "SACL_unreadable" }; int f, k, pv; (void)arg; setup();
    for (pv = 0; pv < 2; pv++) for (f = 0; f < NC; f++) for (k = 0; k < 7; k++) {
        static const int from[] = { S_VALID, S_SACL, S_SACL_EMPTY, S_SACL_NULL, S_SACL_EMPTY, S_SACL_NULL, S_SACL_NA }; SECURITY_DESCRIPTOR *d; HANDLE h; int nt; char note[120]; if (k == 6 && pv) continue; if (!CASE("%s.%s.%s", cn[f], pv ? "SeSecurityPrivilege_on" : "without_the_privilege", kn[k])) continue;
        priv(L"SeSecurityPrivilege", pv); d = make(from[k]); if (k == 4 || k == 5) { d->Owner = d->Group = NULL; d->Dacl = NULL; d->Control &= (WORD)~SE_DACL_PRESENT; } create(f, d, f * 10 + k, &nt, &h, note); if (nt) ROWST("%s", note); else ROW("%s", note); if (h) CloseHandle(h); priv(L"SeSecurityPrivilege", 0);
    }
}

/* ==== 196b ==== */
static void grp_shut(int arg)
{
    static const int fs[] = { N_DIR, N_FILE, C_DIR, C_FILE, C_REG, C_MUTEX_N, C_JOB_N, C_MAP_N, C_PIPE, C_EVENT, C_THREAD, N_EVENT, N_SECTION, N_KEY }; static const char *const kn[] = { "DACL_empty", "DACL_only_for_another", "DACL_denies_everyone", "DACL_read_only_for_me", "DACL_empty.owner_not_me" }; int i, k; (void)arg; setup();
    for (i = 0; i < 14; i++) for (k = 0; k < 5; k++) {
        static BYTE b[300]; ACL *a = (ACL *)b; SECURITY_DESCRIPTOR d; HANDLE h; int nt; char note[120], o[60]; struct { DWORD at, ac, r[12]; } q; if (!CASE("%s.%s", cn[fs[i]], kn[k])) continue;
        InitializeAcl(a, 200, 2); if (k == 1) AddAccessAllowedAce(a, 2, GENERIC_ALL, foreign); if (k == 2) AddAccessDeniedAce(a, 2, GENERIC_ALL, everyone); if (k == 3) AddAccessAllowedAce(a, 2, GENERIC_READ, everyone); InitializeSecurityDescriptor(&d, 1); d.Control |= SE_DACL_PRESENT; d.Dacl = a; d.Group = me; d.Owner = k == 4 ? admins : me;
        create(fs[i], &d, 700 + i * 10 + k, &nt, &h, note); { LONGLONG r = g_ret; DWORD e = g_err; memset(&q, 0, sizeof q); if (h) NT(LONG, "NtQueryObject", HANDLE, int, void *, ULONG, ULONG *)(h, 0, &q, 56, NULL); g_ret = r; g_err = e; } if (h) sprintf(o, "granted=%lX", q.ac); else strcpy(o, "no handle"); if (nt) ROWST("%s; %s", o, note); else ROW("%s; %s", o, note); if (h) CloseHandle(h);
    }
    {   /* let the frame remove its folder: give the owner's rights back */ WCHAR p[MAX_PATH], q[MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE s = FindFirstFileW(path_in(p, L"q1440s_*"), &fd); if (s != INVALID_HANDLE_VALUE) { do { SetNamedSecurityInfoW(path_in(q, fd.cFileName), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL); if (!DeleteFileW(q)) RemoveDirectoryW(q); } while (FindNextFileW(s, &fd)); FindClose(s); } }
}

/* ==== RtlCreateUserThread ==== */
static void grp_uthread(int arg)
{
    static const char *const kn[] = { "plain", "descriptor_revision_2", "descriptor_unreadable", "DACL_revision_9", "DACL_AceSize_0", "DACL_unreadable", "owner_foreign", "SACL", "DACL_empty", "process_NULL", "process_1234", "process_is_an_event", "process_without_CREATE_THREAD", "ZeroBits_1", "ZeroBits_20", "ZeroBits_21", "ZeroBits_22", "ZeroBits_32", "ZeroBits_7FFFFFFF", "ZeroBits_80000000", "reserve_1", "reserve_huge", "commit_larger_than_reserve", "commit_huge", "start_NULL", "start_NULL.suspended", "handle_NULL", "handle_unreadable", "client_id_unreadable", "handle_and_client_id_NULL" }; static const int sdk[] = { -1, S_REV2, S_SD_NA, S_ACLREV9, S_ACE_SIZE0, S_DACL_NA, S_FOREIGN, S_SACL, S_EMPTY }; int k; (void)arg; setup();
    for (k = 0; k < 30; k++) {
        HANDLE p = GetCurrentProcess(), h = NULL, ev = NULL, *ph = &h; ULONG_PTR id[2] = { 0, 0 }; void *pid = id; ULONG zb = 0; SIZE_T rs = 0, cm = 0; void *st = (void *)nothing; BOOLEAN susp = k != 24; struct { DWORD at, ac, r[12]; } q; if (!CASE("%s", kn[k])) continue;
        if (k == 9) p = NULL; if (k == 10) p = (HANDLE)0x1234; if (k == 11) p = ev = CreateEventW(NULL, 1, 0, NULL); if (k == 12) p = ev = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId()); if (k == 13) zb = 1; if (k == 14) zb = 20; if (k == 15) zb = 21; if (k == 16) zb = 22; if (k == 17) zb = 32; if (k == 18) zb = 0x7FFFFFFF; if (k == 19) zb = 0x80000000u; if (k == 20) rs = 1; if (k == 21) rs = (SIZE_T)-1 / 2 & ~(SIZE_T)0xFFFF; if (k == 22) { rs = 0x10000; cm = 0x200000; } if (k == 23) cm = (SIZE_T)-1 / 2 & ~(SIZE_T)0xFFFF; if (k == 24 || k == 25) st = NULL; if (k == 26 || k == 29) ph = NULL; if (k == 27) ph = (HANDLE *)0x10; if (k == 28) pid = (void *)0x10; if (k == 29) pid = NULL;
        CALL(NT(LONG, "RtlCreateUserThread", HANDLE, void *, BOOLEAN, ULONG, SIZE_T, SIZE_T, void *, void *, HANDLE *, void *)(p, k > 0 && k < 9 ? make(sdk[k]) : NULL, susp, zb, rs, cm, st, NULL, ph, pid)); memset(&q, 0, sizeof q); { LONGLONG r = g_ret; DWORD x = g_exc; if (h) NT(LONG, "NtQueryObject", HANDLE, int, void *, ULONG, ULONG *)(h, 0, &q, 56, NULL); g_ret = r; g_exc = x; } ROWST("handle=%d granted=%lX process id written=%d", h != NULL, q.ac, id[0] == GetCurrentProcessId()); if (h) { TerminateThread(h, 0); CloseHandle(h); } if (ev) CloseHandle(ev); NEXT_PROCESS();
    }
}

/* ==== 195 ==== */
static void grp_volume(int arg)
{
    static const char *const cx[] = { "plain", "restricted.Administrators_disabled", "restricted.SID_Everyone_only", "restricted.SID_RESTRICTED", "write_restricted", "low_integrity", "anonymous", "HKLM_redirected_to_an_empty_key", "HKLM_redirected.and_restricted" }, *const fn[] = { "QueryDosDeviceW.volume", "QueryDosDeviceW.C", "QueryDosDeviceW.all", "CreateFileW.volume_root", "CreateFileW.volume_device", "CreateFileW.file_on_the_volume", "GetFileAttributesW.volume_root", "GetVolumeInformationW.volume_root", "GetVolumeInformationW.C", "GetDriveTypeW.volume_root", "FindFirstVolumeW", "GetVolumeNameForVolumeMountPointW.C", "GetVolumePathNamesForVolumeNameW", "NtOpenFile.volume_root", "RegOpenKeyExW.MountedDevices" }; int c, f; WCHAR vol[80] = L"", win[MAX_PATH]; (void)arg; setup(); GetVolumeNameForVolumeMountPointW(L"C:\\", vol, 80); INFO("setup", "C: has a volume name=%d", vol[0] != 0); GetWindowsDirectoryW(win, MAX_PATH);
    for (c = 0; c < 9; c++) for (f = 0; f < 15; f++) {
        HANDLE p, r = NULL, i = NULL; SID_AND_ATTRIBUTES dis = { admins, 0 }, only = { everyone, 0 }; static BYTE rs[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0 }, low[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x10, 0, 0 }; SID_AND_ATTRIBUTES re = { rs, 0 }; static WCHAR b[32768]; WCHAR v[300]; char o[200] = ""; HKEY k = NULL, k2 = NULL; int sf = 0; if (!CASE("%s.%s", cx[c], fn[f])) continue;
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p); if (c == 1 || c == 8) CreateRestrictedToken(p, DISABLE_MAX_PRIVILEGE, 1, &dis, 0, NULL, 0, NULL, &r); if (c == 2) CreateRestrictedToken(p, 0, 0, NULL, 0, NULL, 1, &only, &r); if (c == 3) CreateRestrictedToken(p, 0, 0, NULL, 0, NULL, 1, &re, &r); if (c == 4) CreateRestrictedToken(p, WRITE_RESTRICTED, 0, NULL, 0, NULL, 1, &re, &r); if (c == 5) DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &r); if (c == 5) { TOKEN_MANDATORY_LABEL l; l.Label.Sid = low; l.Label.Attributes = 0x20; SetTokenInformation(r, TokenIntegrityLevel, &l, sizeof l + 12); }
        if (r) { DuplicateTokenEx(r, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &i); sf = !SetThreadToken(NULL, i); } if (c == 6) sf = !ImpersonateAnonymousToken(GetCurrentThread()); if (c >= 7) { if (c == 8) SetThreadToken(NULL, NULL); RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440empty", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &k, NULL); sf |= RegOverridePredefKey(HKEY_LOCAL_MACHINE, k) != 0; if (c == 8) sf |= !SetThreadToken(NULL, i); }
        wcscpy(v, vol + 4); if (v[0] && v[wcslen(v) - 1] == L'\\') v[wcslen(v) - 1] = 0; b[0] = 0;
        switch (f) {
        case 0: CALL(QueryDosDeviceW(v, b, 32768)); g_ret = g_ret != 0; break; case 1: CALL(QueryDosDeviceW(L"C:", b, 32768)); g_ret = g_ret != 0; break; case 2: { WCHAR *q; int n = 0, vs = 0; CALL(QueryDosDeviceW(NULL, b, 32768)); if (g_ret) for (q = b; *q; q += wcslen(q) + 1) { n++; vs += !_wcsicmp(q, v); } g_ret = g_ret != 0; sprintf(o, "names>10=%d ours=%d", n > 10, vs); break; }
        case 3: case 4: case 5: { HANDLE h; _snwprintf(b, 400, L"%ls%ls", vol, f == 5 ? win + 3 : L""); if (f == 4 && b[0]) b[wcslen(b) - 1] = 0; PCALL(h = CreateFileW(b, f == 4 ? 0 : FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL)); g_ret = h != INVALID_HANDLE_VALUE; if (g_ret) CloseHandle(h); b[0] = 0; break; }
        case 6: CALL(GetFileAttributesW(vol)); break; case 7: case 8: { DWORD sn = 0, m, ff; WCHAR l[100], fs[100] = L""; CALL(GetVolumeInformationW(f == 7 ? vol : L"C:\\", l, 100, &sn, &m, &ff, fs, 100)); sprintf(o, "serial=%d file system=%.20ls", sn != 0, fs); break; } case 9: CALL(GetDriveTypeW(vol)); break; case 10: { HANDLE h; PCALL(h = FindFirstVolumeW(b, 100)); g_ret = h != INVALID_HANDLE_VALUE; if (g_ret) FindVolumeClose(h); sprintf(o, "a name=%d", b[0] != 0); b[0] = 0; break; }
        case 11: { WCHAR w[80] = L""; CALL(GetVolumeNameForVolumeMountPointW(L"C:\\", w, 80)); sprintf(o, "same=%d", !wcscmp(w, vol)); break; } case 12: { DWORD n = 0; CALL(GetVolumePathNamesForVolumeNameW(vol, b, 1000, &n)); sprintf(o, "first=%.10ls", b); b[0] = 0; break; }
        case 13: { WCHAR s[100]; UStr2 u; OAttr oa; Iosb io; HANDLE h = NULL; _snwprintf(s, 100, L"\\??\\%ls", vol + 4); nt_name(&u, s); memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = (void *)&u; oa.Attributes = 0x40; CALL(NT(LONG, "NtOpenFile", HANDLE *, DWORD, OAttr *, Iosb *, ULONG, ULONG)(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, 7, 0x21)); if (h) CloseHandle(h); break; } default: CALL(RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\MountedDevices", 0, KEY_READ, &k2)); if (k2) RegCloseKey(k2); }
        SetThreadToken(NULL, NULL); if (c >= 7) { RegOverridePredefKey(HKEY_LOCAL_MACHINE, NULL); RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440empty"); } if (b[0] && f < 2) sprintf(o, "%.23ls", b); if (f == 13) ROWST("setup failed=%d", sf); else ROW("setup failed=%d %s", sf, o); if (i) CloseHandle(i); if (r) CloseHandle(r); CloseHandle(p);
    }
}
#ifndef Q_PART     /* sweep190_oracle.c has groups of its own */
static const Group groups[] = { { "ace", grp_ace, 0, 0, 20000 }, { "maximum", grp_max, 0, 0, 10000 }, { "sacl", grp_sacl, 0, 0, 25000 }, { "shut", grp_shut, 0, 0, 10000 }, { "uthread", grp_uthread, 0, 0, 15000 }, { "volume", grp_volume, 0, 0, 15000 } };
int main(int argc, char **argv) { (void)main_164; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sec2"); }
#endif
