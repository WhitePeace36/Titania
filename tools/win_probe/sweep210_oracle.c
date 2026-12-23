/*
 * sweep210_oracle.c - suite "q1440sec4": questions SD-212, SD-213 and SEC-31 (rest of 216).
 *   exists2  a name that is taken, given to calls with a descriptor that has an audit list, a NULL one, an empty one or a foreign owner:
 *            calls that never open an existing object, and the targets that sweep190 `exists` leaves out
 *   folders  SHCreateDirectoryExW with a descriptor: which of the new folders gets it
 * Descriptors and helpers from sweep190_oracle.c. Frame and output: see q1440.h.
 */
#define Q_PART190
#include "sweep190_oracle.c"
#include <shlobj.h>
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")

enum { F_PRIVNS, F_MAILSLOT, F_DESKTOP, F_WINSTA, F_NEVENT, F_NMUTANT, F_NSEM, F_NTIMER, F_NSECTION, F_NDIR, F_NLINK, F_NKEYED, F_NPORT, F_NEVENT_IF, F_NDIR_IF, F_NLINK_IF, F_NKEYED_IF, F_NPORT_IF, F_FILEID, F_PIPE_CLIENT, F_PIPE_MISSING, F_PIPE_BUSY, F_SLOT_CLIENT, F_SLOT_MISSING, F_DISK, F_VOLUME, F_DEVICE_MISSING, NF };
static const char *const f2n[NF] = { "CreatePrivateNamespaceW", "CreateMailslotW", "CreateDesktopW", "CreateWindowStationW", "NtCreateEvent.no_OPENIF", "NtCreateMutant.no_OPENIF", "NtCreateSemaphore.no_OPENIF", "NtCreateTimer.no_OPENIF", "NtCreateSection.no_OPENIF", "NtCreateDirectoryObject.no_OPENIF", "NtCreateSymbolicLinkObject.no_OPENIF", "NtCreateKeyedEvent.no_OPENIF", "NtCreateIoCompletion.no_OPENIF", "NtCreateEvent.OPENIF", "NtCreateDirectoryObject.OPENIF", "NtCreateSymbolicLinkObject.OPENIF", "NtCreateKeyedEvent.OPENIF", "NtCreateIoCompletion.OPENIF",
    "OpenFileById", "CreateFileW.pipe", "CreateFileW.missing_pipe", "CreateFileW.busy_pipe", "CreateFileW.mailslot", "CreateFileW.missing_mailslot", "CreateFileW.PhysicalDrive0", "CreateFileW.volume_C", "CreateFileW.missing_device" };
static HANDLE keep[3];
static HANDLE bound(void) { static HANDLE b; if (!b) { b = CreateBoundaryDescriptorW(L"q1440bd", 0); AddSIDToBoundaryDescriptor(&b, everyone); } return b; }
static HANDLE once(int f, SECURITY_DESCRIPTOR *d, WCHAR *nm, int call)
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, d, FALSE }; WCHAR p[MAX_PATH], q[MAX_PATH + 40]; HANDLE x = NULL; OAttr oa; UStr2 u, v; LARGE_INTEGER sz; DWORD sess = 0; WCHAR to[] = L"\\Device"; path_in(p, nm); memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.Sd = d; sz.QuadPart = 4096;
    ProcessIdToSessionId(GetCurrentProcessId(), &sess); if (sess) _snwprintf(q, 200, L"\\Sessions\\%lu\\BaseNamedObjects\\%ls", sess, nm); else _snwprintf(q, 200, L"\\BaseNamedObjects\\%ls", nm); nt_name(&u, q); oa.ObjectName = (void *)&u; oa.Attributes = f >= F_NEVENT_IF && f <= F_NPORT_IF ? 0xC0 : 0x40;
    switch (f) {
    case F_PRIVNS: DO(CreatePrivateNamespaceW(&sa, bound(), nm)); break;
    case F_MAILSLOT: _snwprintf(q, 100, L"\\\\.\\mailslot\\%ls", nm); DO(CreateMailslotW(q, 0, 0, &sa)); break;
    case F_DESKTOP: if (call) PCALL(x = (HANDLE)CreateDesktopW(nm, NULL, NULL, 0, GENERIC_ALL, &sa)); else x = (HANDLE)CreateDesktopW(nm, NULL, NULL, 0, GENERIC_ALL, NULL); if (call) g_ret = x != NULL; break;
    case F_WINSTA: if (call) PCALL(x = (HANDLE)CreateWindowStationW(nm, 0, GENERIC_ALL, &sa)); else x = (HANDLE)CreateWindowStationW(nm, 0, GENERIC_ALL, NULL); if (call) g_ret = x != NULL; break;
    case F_NEVENT: case F_NEVENT_IF: CALL(NT(LONG, "NtCreateEvent", HANDLE *, DWORD, OAttr *, int, BOOLEAN)(&x, EVENT_ALL_ACCESS, &oa, 0, FALSE)); break;
    case F_NMUTANT: CALL(NT(LONG, "NtCreateMutant", HANDLE *, DWORD, OAttr *, BOOLEAN)(&x, MUTEX_ALL_ACCESS, &oa, FALSE)); break;
    case F_NSEM: CALL(NT(LONG, "NtCreateSemaphore", HANDLE *, DWORD, OAttr *, LONG, LONG)(&x, SEMAPHORE_ALL_ACCESS, &oa, 0, 1)); break;
    case F_NTIMER: CALL(NT(LONG, "NtCreateTimer", HANDLE *, DWORD, OAttr *, int)(&x, TIMER_ALL_ACCESS, &oa, 0)); break;
    case F_NSECTION: CALL(NT(LONG, "NtCreateSection", HANDLE *, DWORD, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE)(&x, SECTION_ALL_ACCESS, &oa, &sz, PAGE_READWRITE, SEC_COMMIT, NULL)); break;
    case F_NDIR: case F_NDIR_IF: CALL(NT(LONG, "NtCreateDirectoryObject", HANDLE *, DWORD, OAttr *)(&x, 0xF000F, &oa)); break;
    case F_NLINK: case F_NLINK_IF: nt_name(&v, to); CALL(NT(LONG, "NtCreateSymbolicLinkObject", HANDLE *, DWORD, OAttr *, UStr2 *)(&x, 0xF0001, &oa, &v)); break;
    case F_NKEYED: case F_NKEYED_IF: CALL(NT(LONG, "NtCreateKeyedEvent", HANDLE *, DWORD, OAttr *, ULONG)(&x, 0xF0003, &oa, 0)); break;
    case F_NPORT: case F_NPORT_IF: CALL(NT(LONG, "NtCreateIoCompletion", HANDLE *, DWORD, OAttr *, ULONG)(&x, 0x1F0003, &oa, 0)); break;
    case F_FILEID: { BY_HANDLE_FILE_INFORMATION bi; FILE_ID_DESCRIPTOR id; if (!call) { x = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); break; } GetFileInformationByHandle(keep[0], &bi); memset(&id, 0, sizeof id); id.dwSize = sizeof id; id.Type = FileIdType; id.FileId.HighPart = (LONG)bi.nFileIndexHigh; id.FileId.LowPart = bi.nFileIndexLow; DO(OpenFileById(keep[0], &id, GENERIC_READ, 7, &sa, 0)); break; }
    case F_PIPE_CLIENT: case F_PIPE_BUSY: case F_PIPE_MISSING: _snwprintf(q, 100, L"\\\\.\\pipe\\%ls", nm); if (!call) { if (f != F_PIPE_MISSING) x = CreateNamedPipeW(q, PIPE_ACCESS_DUPLEX, 0, 1, 100, 100, 0, NULL); if (f == F_PIPE_BUSY) keep[1] = CreateFileW(q, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); break; } DO(CreateFileW(q, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL)); break;
    case F_SLOT_CLIENT: case F_SLOT_MISSING: _snwprintf(q, 100, L"\\\\.\\mailslot\\%ls", nm); if (!call) { if (f == F_SLOT_CLIENT) x = CreateMailslotW(q, 0, 0, NULL); break; } DO(CreateFileW(q, GENERIC_WRITE, 3, &sa, OPEN_EXISTING, 0, NULL)); break;
    default: if (call) DO(CreateFileW(f == F_DISK ? L"\\\\.\\PhysicalDrive0" : f == F_VOLUME ? L"\\\\.\\C:" : L"\\\\.\\q1440none", GENERIC_READ, 7, &sa, OPEN_EXISTING, 0, NULL)); break;
    }
    return x;
}
static void drop(int f, HANDLE h) { if (!h || h == INVALID_HANDLE_VALUE) return; if (f == F_PRIVNS) ClosePrivateNamespace(h, 0); else if (f == F_DESKTOP) CloseDesktop((HDESK)h); else if (f == F_WINSTA) CloseWindowStation((HWINSTA)h); else CloseHandle(h); }
static void grp_exists2(int arg)
{
    static const int kinds[] = { K_NONE, K_VALID, K_SACL, K_EMPTY, K_NULL, K_FOREIGN }; int f, k, fresh; (void)arg; setup();
    for (fresh = 0; fresh < 2; fresh++) for (f = 0; f < NF; f++) for (k = 0; k < 6; k++) {
        WCHAR nm[60], p[MAX_PATH]; HANDLE b; if (fresh && (f >= F_NEVENT_IF)) continue; if (!CASE("%s.%s.%s", f2n[f], fresh ? "a_new_name" : "the_name_is_taken", kn[kinds[k]])) continue;
        _snwprintf(nm, 60, L"q1440y_%lu_%d", GetCurrentProcessId(), (fresh * NF + f) * 20 + k); keep[0] = keep[1] = NULL; if (!fresh) keep[0] = once(f, NULL, nm, 0); if (!fresh && !keep[0] && f != F_PIPE_MISSING && f != F_SLOT_MISSING && f < F_DISK) { SKIPROW("the_first_one_was_not_made"); continue; }
        b = once(f, sd_of(kinds[k]), nm, 1); if (f >= F_NEVENT && f <= F_NPORT_IF) ROWST("%s", b ? "a_handle" : "no_handle"); else ROW("%s", b ? "a_handle" : "no_handle");
        drop(f, b);
        if (keep[1]) CloseHandle(keep[1]); drop(f == F_PRIVNS ? F_PRIVNS : f, keep[0]); path_in(p, nm); DeleteFileW(p);
    }
}
static void grp_folders(int arg)
{
    static const int kinds[] = { K_NONE, K_VALID, K_SACL, K_EMPTY, K_NULL, K_FOREIGN }; int i, k; (void)arg; setup(); CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (k = 0; k < 6; k++) if (CASE("SHCreateDirectoryExW.three_levels.%s", kn[kinds[k]])) {
        WCHAR a[MAX_PATH], p[MAX_PATH]; char o[1800] = ""; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; static const WCHAR *const lv[] = { L"", L"\\two", L"\\two\\three" }; _snwprintf(p, 60, L"fold%d", k); path_in(a, p); _snwprintf(p, MAX_PATH, L"%ls\\two\\three", a); sa.lpSecurityDescriptor = sd_of(kinds[k]);
        CALL(SHCreateDirectoryExW(NULL, p, &sa)); for (i = 0; i < 3; i++) { HANDLE h; LONGLONG r = g_ret; DWORD e = g_err, x = g_exc; _snwprintf(p, MAX_PATH, L"%ls%ls", a, lv[i]); h = CreateFileW(p, READ_CONTROL, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); sprintf(o + strlen(o), "level_%d=%.400s ", i + 1, h == INVALID_HANDLE_VALUE ? "missing" : sddl(h, 0, DACL_SECURITY_INFORMATION)); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); g_ret = r; g_err = e; g_exc = x; }
        ROW("%s", o); for (i = 2; i >= 0; i--) { _snwprintf(p, MAX_PATH, L"%ls%ls", a, lv[i]); RemoveDirectoryW(p); }
    }
}
static const Group groups[] = { { "exists2", grp_exists2, 0, 0, 30000 }, { "folders", grp_folders, 0, 0, 8000 } };
int main(int argc, char **argv) { (void)main_164; (void)grp_exists; (void)grp_ntmore; (void)grp_labels; (void)grp_sacls; (void)grp_kept; (void)grp_console; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sec4"); }
