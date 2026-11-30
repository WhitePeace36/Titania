/* ntdll system calls as libuv/Chromium/CRTs use them, checked against the Win32 view of the same objects. */
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SD, *SQOS; } OA;
typedef struct { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
#define NT(name, ...) typedef NTSTATUS (WINAPI *name##_t)(__VA_ARGS__); static name##_t name
NT(NtCreateFile, HANDLE *, ACCESS_MASK, OA *, IOSB *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
NT(NtWriteFile, HANDLE, HANDLE, void *, void *, IOSB *, const void *, ULONG, LARGE_INTEGER *, ULONG *);
NT(NtQueryInformationFile, HANDLE, IOSB *, void *, ULONG, int);
NT(NtSetInformationFile, HANDLE, IOSB *, void *, ULONG, int);
NT(NtQueryVolumeInformationFile, HANDLE, IOSB *, void *, ULONG, int);
NT(NtQueryDirectoryFile, HANDLE, HANDLE, void *, void *, IOSB *, void *, ULONG, int, BOOLEAN, USTR *, BOOLEAN);
NT(NtClose, HANDLE);
NT(NtQuerySystemInformation, int, void *, ULONG, ULONG *);
NT(NtQueryInformationProcess, HANDLE, int, void *, ULONG, ULONG *);
NT(NtQueryInformationThread, HANDLE, int, void *, ULONG, ULONG *);
NT(NtSetInformationThread, HANDLE, int, void *, ULONG);
NT(NtOpenKey, HANDLE *, ACCESS_MASK, OA *);
NT(NtQueryValueKey, HANDLE, USTR *, int, void *, ULONG, ULONG *);
NT(NtEnumerateValueKey, HANDLE, ULONG, int, void *, ULONG, ULONG *);
NT(NtEnumerateKey, HANDLE, ULONG, int, void *, ULONG, ULONG *);
NT(RtlFormatCurrentUserKeyPath, USTR *);
NT(NtCreateEvent, HANDLE *, ACCESS_MASK, OA *, int, BOOLEAN);
NT(NtSetEvent, HANDLE, LONG *);
NT(NtWaitForSingleObject, HANDLE, BOOLEAN, LARGE_INTEGER *);
NT(NtAllocateVirtualMemory, HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
NT(NtFreeVirtualMemory, HANDLE, void **, SIZE_T *, ULONG);
NT(NtQueryObject, HANDLE, int, void *, ULONG, ULONG *);
NT(NtRenameKey, HANDLE, USTR *);
NT(NtNotifyChangeKey, HANDLE, HANDLE, void *, void *, IOSB *, ULONG, BOOLEAN, void *, ULONG, BOOLEAN);
NT(NtQueryMultipleValueKey, HANDLE, void *, ULONG, void *, ULONG *, ULONG *);
NT(NtOpenKeyTransacted, HANDLE *, ACCESS_MASK, OA *, HANDLE);
NT(NtCreateKeyTransacted, HANDLE *, ACCESS_MASK, OA *, ULONG, USTR *, ULONG, HANDLE, ULONG *);
NT(NtSaveKey, HANDLE, HANDLE);
NT(NtRestoreKey, HANDLE, HANDLE, ULONG);
NT(NtLoadKey, OA *, OA *);
NT(NtUnloadKey, OA *);
typedef BOOLEAN (WINAPI *dos2nt_t)(const WCHAR *, USTR *, WCHAR **, void *); static dos2nt_t RtlDosPathNameToNtPathName_U;
typedef void (WINAPI *freeus_t)(USTR *); static freeus_t RtlFreeUnicodeString;

static void us(USTR *u, const WCHAR *s) { u->Buffer = (WCHAR *)s; u->Length = (USHORT)(wcslen(s) * 2); u->MaximumLength = u->Length + 2; }
static void nt_path(WCHAR *out, const WCHAR *name) { WCHAR cwd[MAX_PATH]; GetCurrentDirectoryW(MAX_PATH, cwd); swprintf(out, 600, L"\\??\\%ls\\%ls", cwd, name); }

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
#define LOAD(n) n = (n##_t)GetProcAddress(nt, #n); if (!n) { printf("missing %s\n", #n); fails++; }
    LOAD(NtCreateFile) LOAD(NtWriteFile) LOAD(NtQueryInformationFile) LOAD(NtSetInformationFile) LOAD(NtQueryVolumeInformationFile)
    LOAD(NtQueryDirectoryFile) LOAD(NtClose) LOAD(NtQuerySystemInformation) LOAD(NtQueryInformationProcess) LOAD(NtQueryInformationThread)
    LOAD(NtSetInformationThread) LOAD(NtOpenKey) LOAD(NtQueryValueKey) LOAD(NtEnumerateValueKey) LOAD(NtEnumerateKey)
    LOAD(RtlFormatCurrentUserKeyPath) LOAD(NtCreateEvent) LOAD(NtSetEvent) LOAD(NtWaitForSingleObject) LOAD(NtAllocateVirtualMemory)
    LOAD(NtFreeVirtualMemory) LOAD(NtQueryObject)
    LOAD(NtRenameKey) LOAD(NtNotifyChangeKey) LOAD(NtQueryMultipleValueKey) LOAD(NtOpenKeyTransacted) LOAD(NtCreateKeyTransacted)
    LOAD(NtSaveKey) LOAD(NtRestoreKey) LOAD(NtLoadKey) LOAD(NtUnloadKey)
    RtlDosPathNameToNtPathName_U = (dos2nt_t)GetProcAddress(nt, "RtlDosPathNameToNtPathName_U");
    RtlFreeUnicodeString = (freeus_t)GetProcAddress(nt, "RtlFreeUnicodeString");
    if (fails) { printf("NTDLL FAIL\n"); return 1; }

    /* ---- files ---- */
    WCHAR path[600]; USTR name; OA oa = { sizeof oa, NULL, &name, 0x40 /* OBJ_CASE_INSENSITIVE */ }; IOSB io; HANDLE f;
    CreateDirectoryW(L"ntdir", NULL);
    nt_path(path, L"ntdir\\nt_test.txt"); us(&name, path);
    CHECK(NtCreateFile(&f, GENERIC_READ | GENERIC_WRITE | DELETE, &oa, &io, NULL, 0x80, FILE_SHARE_READ, 2 /* FILE_CREATE */, 0x40 | 0x20, NULL, 0) == 0 && io.Information == 2);
    CHECK(NtWriteFile(f, NULL, NULL, NULL, &io, "hello nt", 8, NULL, NULL) == 0 && io.Information == 8);
    struct { LARGE_INTEGER Alloc, Eof; ULONG Links; BOOLEAN Delete, Dir; } std_info;
    CHECK(NtQueryInformationFile(f, &io, &std_info, sizeof std_info, 5) == 0 && std_info.Eof.QuadPart == 8 && !std_info.Dir);
    struct { ULONG Len; WCHAR Name[260]; } ni;
    CHECK(NtQueryInformationFile(f, &io, &ni, sizeof ni, 9) == 0 && ni.Len >= 22 && !wcsncmp(ni.Name + ni.Len / 2 - 11, L"nt_test.txt", 11));
    struct { ULONG Type, Characteristics; } dev;
    CHECK(NtQueryVolumeInformationFile(f, &io, &dev, sizeof dev, 4) == 0 && dev.Type == 7 /* FILE_DEVICE_DISK */);
    CHECK(NtQueryInformationFile(f, &io, &std_info, 4, 5) == (NTSTATUS)0xC0000004);   /* STATUS_INFO_LENGTH_MISMATCH */
    /* rename with FileRenameInformation, then delete through FileDispositionInformation */
    struct { union { BOOLEAN Replace; ULONG Flags; } r; HANDLE Root; ULONG Len; WCHAR Name[300]; } ren = { 0 };   /* FILE_RENAME_INFORMATION */
    WCHAR np[600]; nt_path(np, L"ntdir\\renamed.txt"); wcscpy(ren.Name, np); ren.Len = (ULONG)wcslen(np) * 2;
    CHECK(NtSetInformationFile(f, &io, &ren, sizeof ren, 10) == 0);
    CHECK(GetFileAttributesW(L"ntdir\\renamed.txt") != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(L"ntdir\\nt_test.txt") == INVALID_FILE_ATTRIBUTES);
    CloseHandle(CreateFileW(L"ntdir\\second.dat", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    /* directory listing with a mask */
    HANDLE d; nt_path(path, L"ntdir"); us(&name, path);
    CHECK(NtCreateFile(&d, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &io, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1 /* FILE_OPEN */, 0x1 | 0x20, NULL, 0) == 0);
    BYTE buf[4096]; USTR mask; us(&mask, L"*.txt"); int txt = 0, total = 0;
    if (NtQueryDirectoryFile(d, NULL, NULL, NULL, &io, buf, sizeof buf, 1 /* FileDirectoryInformation */, FALSE, &mask, TRUE) == 0) {
        for (BYTE *e = buf;; ) {
            ULONG next = *(ULONG *)e, nl = *(ULONG *)(e + 60); WCHAR *n = (WCHAR *)(e + 64);
            total++; if (nl == 22 && !wcsncmp(n, L"renamed.txt", 11)) txt++;
            if (!next) break; e += next;
        }
    }
    CHECK(txt == 1 && total == 1);
    CHECK(NtQueryDirectoryFile(d, NULL, NULL, NULL, &io, buf, sizeof buf, 1, FALSE, NULL, FALSE) == (NTSTATUS)0x80000006);   /* STATUS_NO_MORE_FILES */
    NtClose(d);
    BOOLEAN del = TRUE;
    CHECK(NtSetInformationFile(f, &io, &del, 1, 13) == 0);
    CHECK(NtClose(f) == 0 && GetFileAttributesW(L"ntdir\\renamed.txt") == INVALID_FILE_ATTRIBUTES);
    DeleteFileW(L"ntdir\\second.dat"); RemoveDirectoryW(L"ntdir");
    nt_path(path, L"ntdir\\missing\\x.txt"); us(&name, path);
    CHECK(NtCreateFile(&f, GENERIC_READ, &oa, &io, NULL, 0, 0, 1, 0, NULL, 0) == (NTSTATUS)0xC000003A);   /* OBJECT_PATH_NOT_FOUND */

    /* ---- system, process, thread ---- */
    BYTE sbi[64]; SYSTEM_INFO si; GetSystemInfo(&si);
    /* SYSTEM_BASIC_INFORMATION: 7 ULONGs, 3 ULONG_PTRs, then NumberOfProcessors (64 bytes on x64, 44 on x86) */
    const int nproc_off = sizeof(void *) == 8 ? 56 : 40;
    ULONG got = 0;
    CHECK(NtQuerySystemInformation(0, sbi, sizeof sbi, &got) == 0 && got == (sizeof(void *) == 8 ? 64 : 44));
    CHECK(sbi[nproc_off] == (BYTE)si.dwNumberOfProcessors && *(ULONG *)(sbi + 8) == 4096);
    CHECK(*(ULONG_PTR *)(sbi + 28 + (sizeof(void *) == 8 ? 4 : 0) + sizeof(void *)) == (ULONG_PTR)si.lpMaximumApplicationAddress);
    ULONG need = 0;
    CHECK(NtQuerySystemInformation(8, NULL, 0, &need) == (NTSTATUS)0xC0000004 && need == 48 * si.dwNumberOfProcessors);
    struct { NTSTATUS Exit; void *Peb; ULONG_PTR Affinity; LONG Prio; ULONG_PTR Pid, Parent; } pbi;
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.Pid == GetCurrentProcessId() &&
          pbi.Peb == ((void **)NtCurrentTeb())[12]);   /* TEB.ProcessEnvironmentBlock: 0x60 / 0x30 */
    ULONG_PTR port = 1;
    CHECK(NtQueryInformationProcess(GetCurrentProcess(), 7, &port, sizeof port, NULL) == 0 && port == 0);
    struct { NTSTATUS Exit; void *Teb; ULONG_PTR Pid, Tid; ULONG_PTR Affinity; LONG Prio, Base; } tbi;
    CHECK(NtQueryInformationThread(GetCurrentThread(), 0, &tbi, sizeof tbi, NULL) == 0 && tbi.Tid == GetCurrentThreadId() && tbi.Teb == (void *)NtCurrentTeb());
    CHECK(NtSetInformationThread(GetCurrentThread(), 17 /* ThreadHideFromDebugger */, NULL, 0) == 0);

    /* ---- registry through \Registry\User\<sid> ---- */
    HKEY hk, h2; DWORD val = 0x12345678;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0);
    CHECK(RegSetValueExW(hk, L"Answer", 0, REG_DWORD, (BYTE *)&val, 4) == 0);
    RegCloseKey(hk);
    USTR cu = { 0 };
    CHECK(RtlFormatCurrentUserKeyPath(&cu) == 0 && cu.Buffer && !wcsncmp(cu.Buffer, L"\\REGISTRY\\USER\\S-1-5-21-", 23));
    WCHAR kp[512]; swprintf(kp, 512, L"%.*ls\\Software\\TitaniaNtTest", cu.Length / 2, cu.Buffer);
    USTR kn; us(&kn, kp); OA koa = { sizeof koa, NULL, &kn, 0x40 }; HANDLE nk = NULL;
    CHECK(NtOpenKey(&nk, KEY_READ, &koa) == 0 && nk);
    USTR vn; us(&vn, L"Answer"); BYTE vb[64]; ULONG rl = 0;
    CHECK(NtQueryValueKey(nk, &vn, 2 /* KeyValuePartialInformation */, vb, sizeof vb, &rl) == 0 && rl == 16 &&
          *(ULONG *)(vb + 4) == REG_DWORD && *(ULONG *)(vb + 8) == 4 && *(DWORD *)(vb + 12) == 0x12345678);
    CHECK(NtQueryValueKey(nk, &vn, 2, vb, 8, &rl) == (NTSTATUS)0xC0000023 && rl == 16);   /* header does not fit: BUFFER_TOO_SMALL */
    CHECK(NtQueryValueKey(nk, &vn, 2, vb, 13, &rl) == (NTSTATUS)0x80000005);            /* data does not fit: BUFFER_OVERFLOW */
    CHECK(NtEnumerateValueKey(nk, 0, 0 /* KeyValueBasicInformation */, vb, sizeof vb, &rl) == 0 && *(ULONG *)(vb + 8) == 12 && !wcsncmp((WCHAR *)(vb + 12), L"Answer", 6));
    CHECK(NtEnumerateValueKey(nk, 1, 0, vb, sizeof vb, &rl) == (NTSTATUS)0x8000001A);  /* STATUS_NO_MORE_ENTRIES */
    us(&vn, L"Nope");
    CHECK(NtQueryValueKey(nk, &vn, 2, vb, sizeof vb, &rl) == (NTSTATUS)0xC0000034);
    NtClose(nk);
    /* the Nt key calls that were missing: rename, notify, multiple values, transacted opens, save/restore
     * through file handles, load/unload of hive files */
    if (NtRenameKey && NtNotifyChangeKey && NtQueryMultipleValueKey && NtOpenKeyTransacted && NtCreateKeyTransacted && NtSaveKey && NtRestoreKey && NtLoadKey && NtUnloadKey) {
        USTR sub; us(&sub, L"Sub"); HANDLE sk = NULL; ULONG disp = 0;
        CHECK(NtOpenKeyTransacted(&nk, KEY_ALL_ACCESS, &koa, NULL) == 0 && nk);
        OA soa = { sizeof soa, nk, &sub, 0x40 };
        CHECK(NtCreateKeyTransacted(&sk, KEY_ALL_ACCESS, &soa, 0, NULL, 0, NULL, &disp) == 0 && disp == REG_CREATED_NEW_KEY);
        USTR to; us(&to, L"Renamed");
        CHECK(NtRenameKey(sk, &to) == 0);
        CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest\\Renamed", 0, KEY_READ, &hk) == 0); RegCloseKey(hk);
        CHECK(NtRenameKey(sk, NULL) == (NTSTATUS)0xC000000D);
        NtClose(sk);
        /* NtNotifyChangeKey: asynchronous, STATUS_PENDING, then the event */
        HANDLE nev = CreateEventW(NULL, TRUE, FALSE, NULL); IOSB nio;
        CHECK(NtNotifyChangeKey(nk, nev, NULL, NULL, &nio, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE) == 0x103);
        DWORD two = 2; RegSetValueExW(nk, L"Second", 0, REG_DWORD, (BYTE *)&two, 4);
        CHECK(WaitForSingleObject(nev, 2000) == WAIT_OBJECT_0);
        CHECK(NtNotifyChangeKey(nk, NULL, NULL, NULL, &nio, REG_NOTIFY_CHANGE_LAST_SET, FALSE, NULL, 0, TRUE) == (NTSTATUS)0xC000000D);
        CloseHandle(nev);
        /* NtQueryMultipleValueKey */
        struct { USTR *name; ULONG len, off, type; } ent[2]; USTR n1, n2; us(&n1, L"Answer"); us(&n2, L"Second");
        ent[0].name = &n1; ent[1].name = &n2;
        BYTE mv[16]; ULONG ml = sizeof mv, mr = 0;
        CHECK(NtQueryMultipleValueKey(nk, ent, 2, mv, &ml, &mr) == 0 && mr == 8 && ent[1].off == 4 && ent[1].type == REG_DWORD &&
              *(DWORD *)mv == 0x12345678 && *(DWORD *)(mv + 4) == 2);
        ml = 4;
        CHECK(NtQueryMultipleValueKey(nk, ent, 2, mv, &ml, &mr) == (NTSTATUS)0xC0000023 && mr == 8);
        /* NtSaveKey / NtRestoreKey through a file handle */
        WCHAR tmpd[MAX_PATH], hf[MAX_PATH]; GetTempPathW(MAX_PATH, tmpd); GetTempFileNameW(tmpd, L"hiv", 0, hf);
        HANDLE f = CreateFileW(hf, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(NtSaveKey(nk, f) == 0 && GetFileSize(f, NULL) > 20);
        CHECK(NtSaveKey(nk, (HANDLE)0x1234) == (NTSTATUS)0xC0000008);
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest2", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0);
        CHECK(NtRestoreKey(hk, f, 0) == 0);
        DWORD got = 0, gl = 4;
        CHECK(RegGetValueW(hk, NULL, L"Second", RRF_RT_REG_DWORD, NULL, &got, &gl) == 0 && got == 2);
        CHECK(RegOpenKeyExW(hk, L"Renamed", 0, KEY_READ, &h2) == 0); RegCloseKey(h2);
        RegCloseKey(hk);
        CloseHandle(f);
        /* NtLoadKey / NtUnloadKey: \Registry\Machine\<name> from a file */
        WCHAR np[MAX_PATH + 8]; swprintf(np, MAX_PATH + 8, L"\\??\\%ls", hf);
        USTR hn, fnu; us(&hn, L"\\Registry\\Machine\\TitaniaNtHive"); us(&fnu, np);
        OA hoa = { sizeof hoa, NULL, &hn, 0x40 }, foa = { sizeof foa, NULL, &fnu, 0x40 };
        CHECK(NtLoadKey(&hoa, &foa) == 0);
        got = 0; gl = 4;
        CHECK(RegGetValueW(HKEY_LOCAL_MACHINE, L"TitaniaNtHive", L"Second", RRF_RT_REG_DWORD, NULL, &got, &gl) == 0 && got == 2);
        CHECK(NtLoadKey(&hoa, &foa) == (NTSTATUS)0xC0000035);   /* STATUS_OBJECT_NAME_COLLISION */
        CHECK(NtUnloadKey(&hoa) == 0 && NtUnloadKey(&hoa) == (NTSTATUS)0xC0000034);
        USTR dn; us(&dn, L"\\Registry\\User\\.Default"); OA doa = { sizeof doa, NULL, &dn, 0x40 };
        CHECK(NtUnloadKey(&doa) == (NTSTATUS)0xC0000022);   /* STATUS_ACCESS_DENIED */
        DeleteFileW(hf);
        NtClose(nk);
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest2"); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest2");
        RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest");
    }
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaNtTest");
    RtlFreeUnicodeString(&cu);

    /* ---- waits, memory, objects, paths ---- */
    HANDLE ev; LARGE_INTEGER t = { .QuadPart = -10 * 10000 };
    CHECK(NtCreateEvent(&ev, EVENT_ALL_ACCESS, NULL, 0, FALSE) == 0);
    CHECK(NtWaitForSingleObject(ev, FALSE, &t) == 0x102);   /* STATUS_TIMEOUT */
    CHECK(NtSetEvent(ev, NULL) == 0 && NtWaitForSingleObject(ev, FALSE, &t) == 0);
    BYTE oti[256];
    CHECK(NtQueryObject(ev, 2 /* ObjectTypeInformation */, oti, sizeof oti, NULL) == 0 && !wcsncmp(((USTR *)oti)->Buffer, L"Event", 5));
    NtClose(ev);
    /* bug: looking up the GetCurrentThread() pseudo handle as another object type (a file here) took a
     * reference on the thread object and returned NULL without dropping it: every such failing call
     * leaked a reference (ObjectBasicInformation.PointerCount grew), so the thread object was never freed */
    {
        HANDLE th = NULL; ULONG obi0[14], obi1[14];
        CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &th, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(NtQueryObject(th, 0, obi0, sizeof obi0, NULL) == 0);
        for (int i = 0; i < 50; i++) {
            SetLastError(0);
            CHECK(GetFileType(GetCurrentThread()) == FILE_TYPE_UNKNOWN && GetLastError() == ERROR_INVALID_HANDLE);
        }
        CHECK(NtQueryObject(th, 0, obi1, sizeof obi1, NULL) == 0 && obi1[3] == obi0[3]);
        CloseHandle(th);
    }
    /* granted access of file handles: what they were opened for (ObjectBasicInformation.GrantedAccess) */
    {
        WCHAR tmp[MAX_PATH], fn[MAX_PATH]; GetTempPathW(MAX_PATH, tmp); GetTempFileNameW(tmp, L"acc", 0, fn);
        HANDLE rw = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CloseHandle(rw);
        HANDLE ro = CreateFileW(fn, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);   /* shares writing with rw */
        rw = CreateFileW(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        ULONG obi[14];
        CHECK(ro != INVALID_HANDLE_VALUE && NtQueryObject(ro, 0, obi, sizeof obi, NULL) == 0 && !(obi[1] & (FILE_WRITE_DATA | FILE_APPEND_DATA)) && (obi[1] & FILE_READ_DATA));
        CHECK(rw != INVALID_HANDLE_VALUE && NtQueryObject(rw, 0, obi, sizeof obi, NULL) == 0 && (obi[1] & FILE_WRITE_DATA));
        /* a read-only duplicate of a read-write handle is read-only (Chromium's IsReadOnlyFile) */
        HANDLE dro = NULL, dsame = NULL; DWORD w = 0;
        CHECK(DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &dro, FILE_GENERIC_READ, FALSE, 0));
        CHECK(NtQueryObject(dro, 0, obi, sizeof obi, NULL) == 0 && !(obi[1] & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC)) && (obi[1] & FILE_READ_DATA));
        CHECK(!WriteFile(dro, "x", 1, &w, NULL) && GetLastError() == ERROR_ACCESS_DENIED && w == 0);
        CHECK(DuplicateHandle(GetCurrentProcess(), rw, GetCurrentProcess(), &dsame, 0, FALSE, DUPLICATE_SAME_ACCESS));
        CHECK(WriteFile(dsame, "x", 1, &w, NULL) && w == 1);
        CloseHandle(dro); CloseHandle(dsame);
        CloseHandle(ro); CloseHandle(rw); DeleteFileW(fn);
    }
    void *mem = NULL; SIZE_T sz = 10000;
    CHECK(NtAllocateVirtualMemory(GetCurrentProcess(), &mem, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) == 0 && mem && sz == 12288);
    ((char *)mem)[sz - 1] = 1;
    sz = 0; CHECK(NtFreeVirtualMemory(GetCurrentProcess(), &mem, &sz, MEM_RELEASE) == 0);
    USTR ntp;
    CHECK(RtlDosPathNameToNtPathName_U(L"C:\\Windows\\x.dll", &ntp, NULL, NULL) && !wcsncmp(ntp.Buffer, L"\\??\\C:\\Windows\\x.dll", ntp.Length / 2));
    RtlFreeUnicodeString(&ntp);

    typedef ULONG (WINAPI *st2err_t)(NTSTATUS);
    st2err_t st2err = (st2err_t)GetProcAddress(nt, "RtlNtStatusToDosError");
    CHECK(st2err && st2err(0) == 0 && st2err((NTSTATUS)0xC0000022) == ERROR_ACCESS_DENIED && st2err((NTSTATUS)0xC0000034) == ERROR_FILE_NOT_FOUND &&
          st2err((NTSTATUS)0x80000005) == ERROR_MORE_DATA && st2err((NTSTATUS)0xC0070020) == ERROR_SHARING_VIOLATION &&
          st2err((NTSTATUS)0xC0DEC0DE) == ERROR_MR_MID_NOT_FOUND);

    /* ---- small Rtl/Ldr/Dbg helpers ---- */
    {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        typedef struct { USHORT Length, MaximumLength; char *Buffer; } ASTR;
        typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } WSTR;
        void (WINAPI *init)(ASTR *, const char *) = (void *)GetProcAddress(nt, "RtlInitString");
        void (WINAPI *setle)(DWORD) = (void *)GetProcAddress(nt, "RtlSetLastWin32Error");
        DWORD (WINAPI *getle)(void) = (void *)GetProcAddress(nt, "RtlGetLastWin32Error");
        LONG (WINAPI *lastst)(void) = (void *)GetProcAddress(nt, "RtlGetLastNtStatus");
        ULONG (WINAPI *st2dos)(LONG) = (void *)GetProcAddress(nt, "RtlNtStatusToDosError");
        LONG (WINAPI *u2mbsize)(ULONG *, const WCHAR *, ULONG) = (void *)GetProcAddress(nt, "RtlUnicodeToMultiByteSize");
        LONG (WINAPI *setenv_)(void **, WSTR *, WSTR *) = (void *)GetProcAddress(nt, "RtlSetEnvironmentVariable");
        LONG (WINAPI *fullname)(HMODULE, WSTR *) = (void *)GetProcAddress(nt, "LdrGetDllFullName");
        LONG (WINAPI *nocallouts)(HMODULE) = (void *)GetProcAddress(nt, "LdrDisableThreadCalloutsForDll");
        CHECK(init && setle && getle && lastst && st2dos && u2mbsize && setenv_ && fullname && nocallouts);
        if (init && setle && getle && lastst && st2dos && u2mbsize && setenv_ && fullname && nocallouts) {
            ASTR as;
            init(&as, "hello"); CHECK(as.Length == 5 && as.MaximumLength == 6 && !strcmp(as.Buffer, "hello"));
            init(&as, NULL); CHECK(as.Length == 0 && as.MaximumLength == 0 && as.Buffer == NULL);
            setle(1234); CHECK(GetLastError() == 1234 && getle() == 1234);
            CHECK(st2dos((LONG)0xC0000034) == ERROR_FILE_NOT_FOUND && lastst() == (LONG)0xC0000034);   /* recorded in the TEB */
            ULONG bytes = 0;
            CHECK(u2mbsize(&bytes, L"abc", 6) == 0 && bytes == 3);
            CHECK(u2mbsize(NULL, L"abc", 6) == (LONG)0xC000000D);
            WCHAR nb[] = L"TT_RTL_ENV", vb[] = L"value1";
            WSTR n = { 20, 22, nb }, v = { 12, 14, vb };
            CHECK(setenv_(NULL, &n, &v) == 0);
            char got[16] = "";
            CHECK(GetEnvironmentVariableA("TT_RTL_ENV", got, sizeof got) == 6 && !strcmp(got, "value1"));
            CHECK(setenv_(NULL, &n, NULL) == 0 && GetEnvironmentVariableA("TT_RTL_ENV", got, sizeof got) == 0);
            WSTR empty = { 0, 0, NULL };
            CHECK(setenv_(NULL, &empty, &v) == (LONG)0xC000000D);
            WCHAR pb[MAX_PATH]; WSTR path = { 0, sizeof pb, pb };
            CHECK(fullname(NULL, &path) == 0 && path.Length > 0 && wcsstr(pb, L"ntdll.exe") != NULL);
            WCHAR small[4]; WSTR sp = { 0, sizeof small, small };
            CHECK(fullname(NULL, &sp) == (LONG)0xC0000023);
            CHECK(nocallouts(GetModuleHandleA(NULL)) == 0 && nocallouts((HMODULE)0x7654) == (LONG)0xC0000135);
        }
    }

    if (!fails) printf("NTDLL OK\n");
    return fails;
}
