/* A thread that SuspendThread or TerminateThread stops in the middle of a cancel (CancelIoEx, CancelIPChangeNotify, a
 * database save, ...) holds up no other thread: on Windows this part runs in the kernel, where neither can stop it.
 * Bug (LOCK-1, LOCK-2): the count "requests are being completed", which every other cancel and close waits for, stayed
 * raised, for as long as the thread was suspended or, after TerminateThread, for the rest of the process.
 * No luck needed: the cancelling thread holds the list's lock nearly all of the time, and a stop that comes while a
 * thread holds a lock of the runtime takes effect as soon as it lets go of it, which is where the count is raised.
 *
 * usage: test_cancel_stop_1440.exe CASE...    comm needs tests/serial_loop.py (COM7), hid tests/fake_hid.py and xusb
 *        tests/fake_xusb.py; `imm` is LOCK-4: the input method's lock and the window list's, taken in both orders;
 *        after `hooks` the program has detours on ntdll functions (needs TITANIA_TEST_HOOKS=1) */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <objbase.h>
#include <ctxtcall.h>
#include <mmsystem.h>
#include <hidsdi.h>
#include <imm.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s line %d: ", cur, __LINE__); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); fflush(stdout); } } while (0)

/* A step that takes longer than LIMIT ms is the hang; the main thread itself may be in it, so a thread of its own ends the
 * process. */
#define LIMIT 4000
static const char *cur = "start", *volatile step = "start";
static volatile LONG step_no;
static void enter(const char *s) { step = s; InterlockedIncrement(&step_no); }
static DWORD WINAPI watchdog(void *p)
{
    LONG seen = -1;
    ULONGLONG since = 0;
    (void)p;
    while (step_no >= 0) {
        Sleep(50);
        LONG n = step_no;
        if (n != seen) { seen = n; since = GetTickCount64(); continue; }
        if (GetTickCount64() - since < LIMIT) continue;
        printf("FAIL %s: hang in: %s\n", cur, step);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 1);
    }
    return 0;
}

/* ---- the cases: arm() starts requests, cancel() ends them on the thread that gets stopped, other() is a call of another
 * thread that waits for completions under way */
#define K 256
static OVERLAPPED *ov, none;   /* ov: K, in pages of their own */
static BYTE bufs[K][64];
static HANDLE h1, h2;

static void cancel_h1(void) { CancelIoEx(h1, NULL); }
static void other_none(void)
{
    SetLastError(0);
    BOOL r = CancelIoEx(h1, &none);
    CHECK(!r && GetLastError() == ERROR_NOT_FOUND, "CancelIoEx of no request = %d", r);
}
static void arm_read(void)
{
    for (int i = 0; i < K; i++) {
        BOOL r = ReadFile(h1, bufs[i], sizeof bufs[i], NULL, &ov[i]);
        CHECK(!r && GetLastError() == ERROR_IO_PENDING, "ReadFile %d = %d", i, r);
    }
}

static WCHAR dirs[2][MAX_PATH];
static HANDLE open_dir(int i)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dirs[i], MAX_PATH, L"%lstt_cancel_stop_%lu_%d", tmp, GetCurrentProcessId(), i);
    CreateDirectoryW(dirs[i], NULL);
    return CreateFileW(dirs[i], FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
}
static int dir_setup(void)
{
    h1 = open_dir(0); h2 = open_dir(1);
    /* (a directory is watched from its first request on) */
    return h1 != INVALID_HANDLE_VALUE && ReadDirectoryChangesW(h2, bufs[0], sizeof bufs[0], FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov[0], NULL) && CancelIoEx(h2, NULL);
}
static void dir_arm(void)
{
    for (int i = 0; i < K; i++) {
        BOOL r = ReadDirectoryChangesW(h1, bufs[i], sizeof bufs[i], FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov[i], NULL);
        CHECK(r, "ReadDirectoryChangesW %d", i);
    }
}
static void dir_other(void)   /* another directory: the count is the process's */
{
    SetLastError(0);
    BOOL r = CancelIoEx(h2, NULL);
    CHECK(!r && GetLastError() == ERROR_NOT_FOUND, "CancelIoEx of no request = %d", r);
}
static void dir_done(void)
{
    enter("CloseHandle of a watched directory");
    CloseHandle(h1); CloseHandle(h2);
    RemoveDirectoryW(dirs[0]); RemoveDirectoryW(dirs[1]);
}
static void close_h1(void) { enter("CloseHandle"); CloseHandle(h1); }
static void close_both(void) { close_h1(); CloseHandle(h2); }

typedef NTSTATUS (WINAPI *ncmf_t)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG, ULONG, LARGE_INTEGER *);
static int slot_setup(void)
{
    ncmf_t f = (ncmf_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtCreateMailslotFile");
    WCHAR name[80];
    swprintf(name, 80, L"\\??\\MAILSLOT\\tt_cancel_stop_%lu", GetCurrentProcessId());
    UNICODE_STRING us = { (USHORT)(wcslen(name) * 2), sizeof name, name };
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK io;
    LARGE_INTEGER forever; forever.QuadPart = -1;
    return f(&h1, GENERIC_READ | SYNCHRONIZE, &oa, &io, 0, 0, 64, &forever) == 0;
}

static int pipe_setup(void)
{
    char name[80];
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_cancel_stop_%lu", GetCurrentProcessId());
    h1 = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
    h2 = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    return h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE;
}

/* the lists are searched under the lock: a long one makes that part long */
static int ip_setup(void)
{
    static OVERLAPPED many;
    HANDLE h;
    for (int i = 0; i < 50000; i++)
        if (NotifyAddrChange(&h, &many) != ERROR_IO_PENDING) return 0;
    return 1;
}
static void ip_arm(void)
{
    HANDLE h;
    DWORD e = NotifyRouteChange(&h, &ov[0]);
    CHECK(e == ERROR_IO_PENDING, "NotifyRouteChange = %lu", e);
}
static void ip_cancel(void) { CancelIPChangeNotify(&ov[0]); }
static void ip_other(void)
{
    BOOL r = CancelIPChangeNotify(&none);
    CHECK(!r, "CancelIPChangeNotify of no request = %d", r);
}

typedef struct { USHORT Length; ULONG Type; GUID Guid; } modid;
static const modid ipv4 = { sizeof(modid), 1, { 0xeb004a00, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } };
static DWORD (WINAPI *nsi_req)(DWORD, const modid *, DWORD, OVERLAPPED *, HANDLE *);
static DWORD (WINAPI *nsi_can)(OVERLAPPED *);
static int nsi_setup(void)
{
    OVERLAPPED *many = calloc(20000, sizeof *many);   /* (with 3000 a cancel took 0.7 us: whether a stop came in one was chance) */
    HMODULE m = LoadLibraryA("nsi.dll");
    HANDLE h;
    nsi_req = (void *)GetProcAddress(m, "NsiRequestChangeNotification");
    nsi_can = (void *)GetProcAddress(m, "NsiCancelChangeNotification");
    if (!nsi_req || !nsi_can) return 0;
    for (int i = 0; i < 20000; i++)
        if (nsi_req(0, &ipv4, 10, &many[i], &h) != ERROR_IO_PENDING) return 0;
    return 1;
}
static void nsi_arm(void)
{
    HANDLE h;
    DWORD e = nsi_req(0, &ipv4, 10, &ov[0], &h);
    CHECK(e == ERROR_IO_PENDING, "NsiRequestChangeNotification = %lu", e);
}
static void nsi_cancel(void) { nsi_can(&ov[0]); }
static void nsi_other(void)
{
    DWORD e = nsi_can(&none);
    CHECK(e == ERROR_NOT_FOUND, "NsiCancelChangeNotification of no request = %lu", e);
}

static int comm_setup(void)
{
    h1 = CreateFileA("\\\\.\\COM7", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    COMMTIMEOUTS t = { 0 };   /* a read ends with its last byte */
    return h1 != INVALID_HANDLE_VALUE && SetCommTimeouts(h1, &t);
}

static HANDLE open_interface(const GUID *g, DWORD index)
{
    HDEVINFO set = SetupDiGetClassDevsW(g, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA ifd = { sizeof ifd };
    union { SP_DEVICE_INTERFACE_DETAIL_DATA_W d; char b[1024]; } u;
    HANDLE h = INVALID_HANDLE_VALUE;
    u.d.cbSize = sizeof u.d;
    if (SetupDiEnumDeviceInterfaces(set, NULL, g, index, &ifd) && SetupDiGetDeviceInterfaceDetailW(set, &ifd, &u.d, sizeof u, NULL, NULL))
        h = CreateFileW(u.d.DevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    SetupDiDestroyDeviceInfoList(set);
    return h;
}
static int hid_setup(void)
{
    GUID g;
    HidD_GetHidGuid(&g);
    for (DWORD i = 0; i < 8; i++) {   /* the pad: the keyboard sends reports of its own */
        HIDD_ATTRIBUTES a = { sizeof a };
        h1 = open_interface(&g, i);
        if (h1 == INVALID_HANDLE_VALUE) continue;
        if (HidD_GetAttributes(h1, &a) && a.VendorID == 0x054c) return 1;
        CloseHandle(h1);
    }
    return 0;
}
static int xusb_setup(void)
{
    static const GUID g = { 0xEC87F1E3, 0xC13B, 0x4100, { 0xB5, 0xF7, 0x8B, 0x84, 0xD5, 0x42, 0x60, 0xCB } };
    for (ULONGLONG t = GetTickCount64(); (h1 = open_interface(&g, 0)) == INVALID_HANDLE_VALUE && GetTickCount64() - t < 3000; ) Sleep(20);
    return h1 != INVALID_HANDLE_VALUE;
}
static void xusb_arm(void)
{
    static BYTE in[4] = { 0x03, 0x01, 0, 1 };
    for (int i = 0; i < K; i++) {
        BOOL r = DeviceIoControl(h1, 0x8000E388 /* IOCTL_XUSB_WAIT_SYSTEM_EVENT */, in, 4, bufs[i], 24, NULL, &ov[i]);
        CHECK(!r && GetLastError() == ERROR_IO_PENDING, "DeviceIoControl %d = %d", i, r);
    }
}

/* esent: a transaction's end writes the database; closing it waits for that */
typedef struct { ULONG cbStruct, columnid, coltyp; USHORT wCountry, langid, cp, wCollate; ULONG cbMax, grbit; } coldef;
static LONG (WINAPI *jbegin)(ULONG_PTR), (WINAPI *jcommit)(ULONG_PTR, ULONG), (WINAPI *jprep)(ULONG_PTR, ULONG_PTR, ULONG);
static LONG (WINAPI *jset)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const void *);
static LONG (WINAPI *jupd)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
static LONG (WINAPI *jopen)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG), (WINAPI *jclose)(ULONG_PTR, ULONG, ULONG);
static LONG (WINAPI *jterm)(ULONG_PTR);
static ULONG_PTR jinst, jses, jses2, jtbl;
static ULONG jcol;
static WCHAR jdb[MAX_PATH + 16];
static int esent_setup(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    LONG (WINAPI *cinst)(ULONG_PTR *, const WCHAR *) = (void *)GetProcAddress(m, "JetCreateInstanceW");
    LONG (WINAPI *init)(ULONG_PTR *) = (void *)GetProcAddress(m, "JetInit");
    LONG (WINAPI *bses)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *) = (void *)GetProcAddress(m, "JetBeginSessionW");
    LONG (WINAPI *cdb)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG) = (void *)GetProcAddress(m, "JetCreateDatabaseW");
    LONG (WINAPI *ctbl)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *) = (void *)GetProcAddress(m, "JetCreateTableW");
    LONG (WINAPI *acol)(ULONG_PTR, ULONG_PTR, const WCHAR *, const coldef *, const void *, ULONG, ULONG *) = (void *)GetProcAddress(m, "JetAddColumnW");
    jbegin = (void *)GetProcAddress(m, "JetBeginTransaction"); jcommit = (void *)GetProcAddress(m, "JetCommitTransaction");
    jprep = (void *)GetProcAddress(m, "JetPrepareUpdate"); jset = (void *)GetProcAddress(m, "JetSetColumn"); jupd = (void *)GetProcAddress(m, "JetUpdate");
    jopen = (void *)GetProcAddress(m, "JetOpenDatabaseW"); jclose = (void *)GetProcAddress(m, "JetCloseDatabase"); jterm = (void *)GetProcAddress(m, "JetTerm");
    CloseHandle(open_dir(0));
    swprintf(jdb, MAX_PATH + 16, L"%ls\\t.edb", dirs[0]);
    coldef cd = { sizeof cd, 0, 4 /* Long */, 0, 0, 0, 0, 0, 0 };
    ULONG db;
    return cinst(&jinst, L"tt_cancel_stop") == 0 && init(&jinst) == 0 && bses(jinst, &jses, NULL, NULL) == 0 && bses(jinst, &jses2, NULL, NULL) == 0 &&
           cdb(jses, jdb, NULL, &db, 0) == 0 && ctbl(jses, db, L"T", 1, 80, &jtbl) == 0 && acol(jses, jtbl, L"Id", &cd, NULL, 0, &jcol) == 0;
}
static void esent_arm(void)
{
    DWORD id = 1;
    jbegin(jses);
    jprep(jses, jtbl, 3 /* JET_prepCancel: what a thread terminated in here left */);
    LONG e = jprep(jses, jtbl, 0 /* insert */);
    if (!e) e = jset(jses, jtbl, jcol, &id, sizeof id, 0, NULL);
    if (!e) e = jupd(jses, jtbl, NULL, 0, NULL);
    CHECK(e == 0, "JetUpdate = %ld", e);
}
static void esent_cancel(void) { jcommit(jses, 0); }
static void esent_other(void)
{
    ULONG id;
    LONG a = jopen(jses2, jdb, NULL, &id, 0), b = jclose(jses2, id, 0);
    CHECK(a == 0 && b == 0, "JetOpenDatabase = %ld, JetCloseDatabase = %ld", a, b);
}
static void esent_done(void)
{
    enter("JetTerm");
    CHECK(jterm(jinst) == 0, "JetTerm");
    DeleteFileW(jdb);
    RemoveDirectoryW(dirs[0]);
}

/* ---- the same with other calls that raise a flag for the length of something short */
static void nothing(void) { }
/* RegisterWaitForSingleObject: 63 waits to a waiter thread; the 64th starts one, and the others that need one wait for it */
static HANDLE never;
static VOID CALLBACK wait_cb(void *p, BOOLEAN t) { (void)p; (void)t; }
static int waits_setup(void) { return (never = CreateEventW(NULL, TRUE, FALSE, NULL)) != NULL; }
static void waits_start(void)
{
    HANDLE w;
    for (int i = 0; i < 63; i++) RegisterWaitForSingleObject(&w, never, wait_cb, NULL, INFINITE, WT_EXECUTEONLYONCE);
}
static void waits_other(void)
{
    HANDLE w[64];
    for (int i = 0; i < 64; i++) CHECK(RegisterWaitForSingleObject(&w[i], never, wait_cb, NULL, INFINITE, WT_EXECUTEONLYONCE), "RegisterWaitForSingleObject %d", i);
    for (int i = 0; i < 64; i++) UnregisterWait(w[i]);
}

/* a rescan of the devices */
static DEVINST root;
static int devs_setup(void) { return CM_Locate_DevNodeW(&root, NULL, 0) == CR_SUCCESS; }
static void devs_scan(void) { CM_Reenumerate_DevNode(root, 0); }
static void devs_other(void) { CHECK(CM_Reenumerate_DevNode(root, 0) == CR_SUCCESS, "CM_Reenumerate_DevNode"); }

/* waveOut and midiOut: closing waits for the calls that use the handle */
static HWAVEOUT volatile wave;
static HMIDIOUT volatile midi;
static int wave_open(void)
{
    static const WAVEFORMATEX f = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    HWAVEOUT w;
    if (waveOutOpen(&w, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL)) return 0;
    wave = w;
    return 1;
}
static void wave_use(void) { DWORD v; for (int i = 0; i < 200; i++) waveOutGetPlaybackRate(wave, &v); }
static void wave_other(void) { MMRESULT r = waveOutClose(wave); CHECK(!r, "waveOutClose = %u", r); CHECK(wave_open(), "waveOutOpen"); }
static void wave_done(void) { waveOutClose(wave); }
static int midi_open(void)
{
    HMIDIOUT m;
    if (midiOutOpen(&m, 0, 0, 0, CALLBACK_NULL)) return 0;
    midi = m;
    return 1;
}
static void midi_use(void) { for (int i = 0; i < 200; i++) midiOutShortMsg(midi, 0x7FB0); }
static void midi_other(void) { MMRESULT r = midiOutClose(midi); CHECK(!r, "midiOutClose = %u", r); CHECK(midi_open(), "midiOutOpen"); }
static void midi_done(void) { midiOutClose(midi); }

/* calls into a single-threaded apartment: its end waits until none is being posted */
static HRESULT WINAPI obj_qi(IUnknown *o, REFIID iid, void **out)
{
    *out = IsEqualIID(iid, &IID_IUnknown) ? o : NULL;
    return *out ? S_OK : E_NOINTERFACE;
}
static ULONG WINAPI obj_ref(IUnknown *o) { (void)o; return 2; }
static IUnknownVtbl obj_vtbl = { obj_qi, obj_ref, obj_ref };
static IUnknown obj = { &obj_vtbl }, *volatile proxy;
static IContextCallback *volatile context;
static IStream *stream;
static HANDLE sta, sta_ready;
static DWORD sta_id;
static DWORD WINAPI sta_thread(void *p)
{
    MSG m;
    (void)p;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    CoMarshalInterThreadInterfaceInStream(&IID_IUnknown, &obj, &stream);
    CoGetObjectContext(&IID_IContextCallback, (void **)&context);
    SetEvent(sta_ready);
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    CoUninitialize();
    return 0;
}
static int sta_start(void)
{
    IUnknown *u = NULL;
    sta = CreateThread(NULL, 0, sta_thread, NULL, 0, &sta_id);
    WaitForSingleObject(sta_ready, INFINITE);
    if (CoGetInterfaceAndReleaseStream(stream, &IID_IUnknown, (void **)&u) != S_OK || u == &obj || !context) return 0;
    proxy = u;
    return 1;
}
static void sta_end(void)
{
    PostThreadMessageW(sta_id, WM_QUIT, 0, 0);
    CHECK(WaitForSingleObject(sta, INFINITE) == WAIT_OBJECT_0, "the apartment's thread");
    CloseHandle(sta);
}
static int sta_setup(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    sta_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    return sta_start();
}
static HRESULT WINAPI in_sta(ComCallData *d) { (void)d; return S_OK; }
static void sta_call(void)
{
    static ComCallData d;
    static const GUID iid = { 0x000001da, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };   /* IContextCallback itself */
    for (int i = 0; i < 20; i++) IContextCallback_ContextCallback(context, in_sta, &d, &iid, 5, NULL);
}
static void proxy_call(void)
{
    static const GUID unknown = { 0x5a5a0002, 0x1111, 0x2222, { 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66 } };
    void *u;
    for (int i = 0; i < 20; i++) IUnknown_QueryInterface(proxy, &unknown, &u);
}
static void sta_other(void) { sta_end(); CHECK(sta_start(), "a new apartment"); }

/* waveIn and midiIn (TITANIA_TEST_AUDIO_MOCK_MIC=1, TITANIA_VIRTUAL_MIDI=1) */
static HWAVEIN volatile wavein;
static HMIDIIN volatile midiin;
static int wavein_open(void)
{
    static const WAVEFORMATEX f = { WAVE_FORMAT_PCM, 2, 48000, 192000, 4, 16, 0 };
    HWAVEIN w;
    if (waveInOpen(&w, WAVE_MAPPER, &f, 0, 0, CALLBACK_NULL)) return 0;
    wavein = w;
    return 1;
}
static void wavein_use(void) { UINT v; for (int i = 0; i < 200; i++) waveInGetID(wavein, &v); }
static void wavein_other(void) { MMRESULT r = waveInClose(wavein); CHECK(!r, "waveInClose = %u", r); CHECK(wavein_open(), "waveInOpen"); }
static void wavein_done(void) { waveInClose(wavein); }
static int midiin_open(void)
{
    HMIDIIN m;
    if (midiInOpen(&m, 0, 0, 0, CALLBACK_NULL)) return 0;
    midiin = m;
    return 1;
}
static void midiin_use(void) { UINT v; for (int i = 0; i < 200; i++) midiInGetID(midiin, &v); }
static void midiin_other(void) { MMRESULT r = midiInClose(midiin); CHECK(!r, "midiInClose = %u", r); CHECK(midiin_open(), "midiInOpen"); }
static void midiin_done(void) { midiInClose(midiin); }

/* ---- `hooks`: detours on the ntdll functions kernel32 calls. They are the program's code: none may run in a part of the
 * runtime in which the thread cannot be stopped. One on NtCreateThreadEx that raised an exception and caught it left the
 * thread's count of such parts at -1 for good, and the thread could then be stopped with a lock of the runtime. */
static LONGLONG (WINAPI *region)(int, DWORD);   /* (0, 0): in how many such parts the calling thread is */
static volatile LONG hook_calls, inside, leaked;
static BOOL hooks_on;
static LONG CALLBACK jump_out(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode == 0xE0001440) longjmp(*(jmp_buf *)e->ExceptionRecord->ExceptionInformation[0], 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void __cdecl hook(void)
{
    DWORD e = GetLastError();
    InterlockedIncrement(&hook_calls);
    if (region(0, 0)) InterlockedIncrement(&inside);
    SetLastError(e);
}
static void __cdecl thread_hook(void)
{
    jmp_buf jb;
    ULONG_PTR to = (ULONG_PTR)&jb;
    hook();
    if (!setjmp(jb)) RaiseException(0xE0001440, 0, 1, &to);
}
static BYTE *put_jmp(BYTE *at, const void *to)
{
#ifdef _WIN64
    at[0] = 0xFF; at[1] = 0x25; memset(at + 2, 0, 4); memcpy(at + 6, &to, 8);
    return at + 14;
#else
    int32_t rel = (int32_t)((uintptr_t)to - ((uintptr_t)at + 5));
    at[0] = 0xE9; memcpy(at + 1, &rel, 4);
    return at + 5;
#endif
}
static void install_hooks(void)
{
    static const char *const names[] = { "NtCreateThreadEx", "NtClose", "NtCreateFile", "NtReadFile", "NtWriteFile", "NtReadFileScatter", "NtWriteFileGather",
        "NtSetInformationFile", "NtQueryInformationFile", "NtQueryVolumeInformationFile", "NtQueryDirectoryFile", "NtFlushBuffersFile", "NtFsControlFile", "NtLockFile", "NtUnlockFile",
        "NtCancelIoFile", "NtCancelIoFileEx", "NtSetInformationProcess", "NtQueryInformationProcess", "NtSetInformationThread", "NtQueryInformationThread" };
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    BYTE *page = NULL;
    cur = "hooks";
    CHECK(region != NULL && region(0, 0) == 0, "TITANIA_TEST_HOOKS=1 is needed");
    if (!region) return;
#ifdef _WIN64
    static const BYTE enter_code[] = { 0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x48, 0x83, 0xEC, 0x28, 0x48, 0xB8 };   /* push rcx, rdx, r8, r9; sub rsp, 28h; mov rax, */
    static const BYTE leave_code[] = { 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59 };   /* call rax; add rsp, 28h; pop r9, r8, rdx, rcx */
    ULONG_PTR at = ((ULONG_PTR)nt + ((IMAGE_NT_HEADERS *)((BYTE *)nt + ((IMAGE_DOS_HEADER *)nt)->e_lfanew))->OptionalHeader.SizeOfImage + 0xFFFF) & ~(ULONG_PTR)0xFFFF;
    for (int i = 0; i < 4096 && !page; i++, at += 0x10000)   /* in reach of a 5-byte jump */
#else
    static const BYTE enter_code[] = { 0x60, 0xB8 }, leave_code[] = { 0xFF, 0xD0, 0x61 };   /* pushad; mov eax, | call eax; popad */
    void *at = NULL;
#endif
        page = VirtualAlloc((void *)at, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    AddVectoredExceptionHandler(1, jump_out);
    for (size_t i = 0; page && i < sizeof names / sizeof *names; i++, page += 128) {
        BYTE *f = (BYTE *)GetProcAddress(nt, names[i]), *t = page + 64;
        void *h = i ? (void *)hook : (void *)thread_hook;
        size_t n = f && f[0] == 0x4C && f[1] == 0x8B && f[2] == 0xD1 && f[3] == 0xB8 ? 8 : f && f[0] == 0xB8 ? 5 : 0;   /* [mov r10, rcx;] mov eax, number */
        DWORD old;
        CHECK(n && VirtualProtect(f, n, PAGE_EXECUTE_READWRITE, &old), "%s: %02x %02x %02x %02x", names[i], f ? f[0] : 0, f ? f[1] : 0, f ? f[2] : 0, f ? f[3] : 0);
        if (!n) continue;
        memcpy(t, enter_code, sizeof enter_code); t += sizeof enter_code;
        memcpy(t, &h, sizeof h); t += sizeof h;
        memcpy(t, leave_code, sizeof leave_code); t += sizeof leave_code;
        memcpy(t, f, n);
        put_jmp(t + n, f + n);
        int32_t rel = (int32_t)(page + 64 - (f + 5));
        f[0] = 0xE9; memcpy(f + 1, &rel, 4);
        VirtualProtect(f, n, old, &old);
    }
    CHECK(page != NULL, "VirtualAlloc");
    hooks_on = TRUE;
    CloseHandle(CreateThread(NULL, 0, watchdog, NULL, CREATE_SUSPENDED, NULL));
    CHECK(hook_calls >= 2 && !inside && region(0, 0) == 0, "%ld calls of the hooks", hook_calls);
}
static VOID CALLBACK io_cb(DWORD e, DWORD n, OVERLAPPED *o) { (void)e; (void)n; (void)o; }

static const struct kase { const char *name; int (*setup)(void); void (*arm)(void), (*cancel)(void), (*other)(void), (*done)(void); int kill_only; } cases[] = {
    { "dir", dir_setup, dir_arm, cancel_h1, dir_other, dir_done },
    { "slot", slot_setup, arm_read, cancel_h1, other_none, close_h1 },
    { "pipe", pipe_setup, arm_read, cancel_h1, other_none, close_both },
    { "ip", ip_setup, ip_arm, ip_cancel, ip_other, NULL },
    { "nsi", nsi_setup, nsi_arm, nsi_cancel, nsi_other, NULL },
    { "esent", esent_setup, esent_arm, esent_cancel, esent_other, esent_done },
    { "comm", comm_setup, arm_read, cancel_h1, other_none, close_h1 },
    { "hid", hid_setup, arm_read, cancel_h1, other_none, close_h1 },
    { "xusb", xusb_setup, xusb_arm, cancel_h1, other_none, close_h1 },
    { "waits", waits_setup, nothing, waits_start, waits_other, NULL },
    { "devs", devs_setup, nothing, devs_scan, devs_other, NULL },
    { "sta", sta_setup, nothing, sta_call, sta_other, sta_end },
    /* only terminated: a suspended one still holds up the close, until it runs again */
    { "proxy", sta_setup, nothing, proxy_call, sta_other, sta_end, 1 },
    { "wave", wave_open, nothing, wave_use, wave_other, wave_done, 1 },
    { "midi", midi_open, nothing, midi_use, midi_other, midi_done, 1 },
    { "wavein", wavein_open, nothing, wavein_use, wavein_other, wavein_done, 1 },
    { "midiin", midiin_open, nothing, midiin_use, midiin_other, midiin_done, 1 },
};

static const struct kase *volatile kase;
static volatile LONG in_cancel, loops, quit;
static DWORD WINAPI worker(void *p)
{
    (void)p;
    kase->cancel();   /* what a terminated one left */
    while (!quit) {
        kase->arm();
        in_cancel = 1;
        kase->cancel();
        in_cancel = 0;
        if (hooks_on && region(0, 0)) InterlockedIncrement(&leaked);
        loops++;
    }
    return 0;
}
static DWORD WINAPI ends(void *p) { return (DWORD)(ULONG_PTR)p; }

/* waits until the worker is in its next cancel */
static void in_next_cancel(void)
{
    LONG n = loops;
    while (loops == n) SwitchToThread();
    while (!in_cancel) YieldProcessor();
}
static void run(const struct kase *k)
{
    ULONGLONG t0 = GetTickCount64();
    int hit = 0, rounds = 0, ended = 0, ends_n = 0;
    cur = k->name;
    kase = k;
    enter("setup");
    if (!k->setup()) { CHECK(0, "setup"); return; }
    /* with hooks the completions go to the thread pool, which starts its threads for them */
    if (hooks_on && k->cancel == cancel_h1) CHECK(BindIoCompletionCallback(h1, io_cb, 0), "BindIoCompletionCallback");

    quit = 0;
    HANDLE w = k->kill_only ? NULL : CreateThread(NULL, 0, worker, NULL, 0, NULL);
    CHECK(w || k->kill_only, "CreateThread");
    for (; w && hit < 40 && rounds < 4000; rounds++) {
        CONTEXT c = { .ContextFlags = CONTEXT_CONTROL };
        enter("the worker cancels");
        in_next_cancel();
        enter("SuspendThread");
        CHECK(SuspendThread(w) == 0 && GetThreadContext(w, &c), "SuspendThread");
        hit += in_cancel;
        enter("another thread's call while the cancelling thread is suspended");
        k->other();
        enter("ResumeThread");
        CHECK(ResumeThread(w) == 1, "ResumeThread");
    }
    if (w) {
        CHECK(hit >= 40, "only %d of %d stops came in a cancel", hit, rounds);
        quit = 1;
        enter("the worker ends");
        CHECK(WaitForSingleObject(w, INFINITE) == WAIT_OBJECT_0, "worker");
        CloseHandle(w);
        quit = 0;
    }

    for (; ends_n < 20 || (ended < 10 && ends_n < 400); ends_n++) {
        in_cancel = 0;
        enter("the worker cancels");
        w = CreateThread(NULL, 0, worker, NULL, 0, NULL);
        CHECK(w != NULL, "CreateThread of round %d", ends_n);
        if (!w) return;   /* (failed; bug: it then waited for a worker that was not there, and the watchdog reported a hang) */
        in_next_cancel();
        enter("TerminateThread of the cancelling thread");
        CHECK(TerminateThread(w, 7), "TerminateThread");
        CHECK(WaitForSingleObject(w, INFINITE) == WAIT_OBJECT_0, "the terminated thread");
        CloseHandle(w);
        ended += in_cancel;
        enter("another thread's call after TerminateThread of the cancelling thread");
        k->other();
        enter("the end of another thread after TerminateThread of the cancelling thread");
        w = CreateThread(NULL, 0, ends, NULL, 0, NULL);
        CHECK(w != NULL, "CreateThread");
        DWORD ws = WaitForSingleObject(w, INFINITE);
        CHECK(ws == WAIT_OBJECT_0, "another thread %p: %lx", w, ws);
        CloseHandle(w);
    }
    CHECK(ended >= 10, "only %d of %d threads ended in a cancel", ended, ends_n);
    if (k->cancel == cancel_h1) {
        enter("a cancel of requests whose OVERLAPPED is gone");
        k->arm();
        VirtualFree(ov, K * sizeof *ov, MEM_DECOMMIT);
        k->cancel();
        CHECK(VirtualAlloc(ov, K * sizeof *ov, MEM_COMMIT, PAGE_READWRITE) == ov, "VirtualAlloc");
    }
    enter("the last cancel");
    k->cancel();
    CHECK(!inside && !leaked, "%ld of %ld calls of the program's hooks in a part that cannot be stopped, %ld wrong counts", inside, hook_calls, leaked);
    if (k->done) k->done();
    enter("done");
    printf("%s: suspended in a cancel %d of %d times, terminated in one %d of %d times, %lu ms\n", k->name, hit, rounds, ended, ends_n, (DWORD)(GetTickCount64() - t0));
    fflush(stdout);
}

/* ---- requests that end on their own thread while they are being started; with TITANIA_TEST_IO_PAUSE=0,0,100 that takes 100 ms */
static OVERLAPPED slow;
static HANDLE slow_h;
static DWORD WINAPI slow_write(void *p) { static BYTE b[4096]; (void)p; WriteFile(slow_h, b, sizeof b, NULL, &slow); return 0; }
static DWORD WINAPI slow_accept(void *p) { (void)p; ConnectNamedPipe(slow_h, &slow); Sleep(INFINITE); return 0; }
static DWORD WINAPI closer(void *p) { CloseHandle((HANDLE)p); return 0; }
static HANDLE server(int i)
{
    char name[80];
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_cancel_stop_%lu_%d", GetCurrentProcessId(), i);
    return CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, NULL);
}
/* a file closes while a request for it is on its way to io_uring, and the requesting thread is terminated: the quickest of
 * five cancels afterwards does not take the 100 ms that a cancel waits at most */
static void run_ring(void)
{
    WCHAR dir[MAX_PATH], name[MAX_PATH];
    cur = "ring";
    enter("setup");
    GetTempPathW(MAX_PATH, dir);
    GetTempFileNameW(dir, L"tcs", 0, name);
    for (int i = 0; i < 3; i++) {
        slow_h = CreateFileW(name, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED, NULL);
        enter("a request's thread is terminated while the file closes");
        HANDLE w = CreateThread(NULL, 0, slow_write, NULL, 0, NULL);
        Sleep(30);
        HANDLE c = CreateThread(NULL, 0, closer, slow_h, 0, NULL);
        Sleep(20);
        CHECK(TerminateThread(w, 7), "TerminateThread");
        CHECK(WaitForSingleObject(w, INFINITE) == WAIT_OBJECT_0 && WaitForSingleObject(c, INFINITE) == WAIT_OBJECT_0, "threads");
        CloseHandle(w); CloseHandle(c);
    }
    enter("cancels");
    DWORD best = INFINITE;
    HANDLE p = server(0);
    for (int i = 0; i < 5; i++) {
        OVERLAPPED o = { 0 };
        LARGE_INTEGER a, b, f;
        CHECK(!ConnectNamedPipe(p, &o) && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe");
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&a);
        CHECK(CancelIoEx(p, NULL) && o.Internal != STATUS_PENDING, "CancelIoEx, status %lx", (DWORD)o.Internal);
        QueryPerformanceCounter(&b);
        DWORD us = (DWORD)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart);
        if (us < best) best = us;
    }
    CloseHandle(p);
    DeleteFileW(name);
    CHECK(best < 50000, "every cancel takes at least %lu us", best);
    printf("ring: the quickest cancel takes %lu us\n", best);
}
/* a thread is stopped between listing its request and starting the thread that waits for it (TITANIA_IO_URING=0): the
 * request can be cancelled all the same */
static void run_accept(void)
{
    cur = "accept";
    for (int i = 0; i < 2; i++) {
        memset(&slow, 0, sizeof slow);
        slow_h = server(1 + i);
        enter("a request's thread is stopped");
        HANDLE w = CreateThread(NULL, 0, slow_accept, NULL, 0, NULL);
        while (*(volatile ULONG_PTR *)&slow.Internal != STATUS_PENDING) Sleep(1);   /* it is listed right after that, and pauses */
        Sleep(20);
        if (i) CHECK(TerminateThread(w, 7) && WaitForSingleObject(w, INFINITE) == WAIT_OBJECT_0, "TerminateThread");
        else CHECK(SuspendThread(w) == 0, "SuspendThread");
        if (!i) { Sleep(150); CHECK(CancelIoEx(slow_h, NULL), "CancelIoEx"); }
        for (int k = 0; k < 100 && slow.Internal == STATUS_PENDING; k++) Sleep(10);
        CHECK(slow.Internal == 0xC0000120, "%s: the request's status is %lx", i ? "terminated" : "suspended", (DWORD)slow.Internal);
        if (!i) { TerminateThread(w, 7); ResumeThread(w); }
        CloseHandle(w);
        enter("CloseHandle");
        CloseHandle(slow_h);
    }
    printf("accept: done\n");
}

/* a pipe end with a read under way goes to a child process, and the program has given back the read's OVERLAPPED: the
 * request moves over without a store into it (bug: STATUS_PENDING once more, an access violation in CreateProcess) */
static void run_share(void)
{
    char name[80], cmd[MAX_PATH + 16];
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi;
    BYTE buf[16];
    DWORD n, code = 0;
    cur = "share";
    enter("setup");
    snprintf(name, sizeof name, "\\\\.\\pipe\\tt_cancel_stop_share_%lu", GetCurrentProcessId());
    HANDLE p = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, &sa);
    HANDLE c = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(p != INVALID_HANDLE_VALUE && c != INVALID_HANDLE_VALUE, "a pipe");
    memset(ov, 0, sizeof *ov);
    CHECK(!ReadFile(p, buf, sizeof buf, NULL, ov) && GetLastError() == ERROR_IO_PENDING, "ReadFile");
    VirtualFree(ov, K * sizeof *ov, MEM_DECOMMIT);
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    strcat(cmd, " child");
    enter("CreateProcess");
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess");
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, INFINITE) == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &code) && code == 5, "the child ends with %lu", code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    enter("the read ends");
    CHECK(WriteFile(c, "x", 1, &n, NULL), "WriteFile");
    CloseHandle(p); CloseHandle(c);
    CHECK(VirtualAlloc(ov, K * sizeof *ov, MEM_COMMIT, PAGE_READWRITE) == ov, "VirtualAlloc");
    printf("share: done\n");
}

/* NotifyAddrChange starts its monitor with the first call of the process, so each stop needs a process of its own */
static volatile LONG going;
static DWORD WINAPI first_notify(void *p) { HANDLE h; (void)p; going = 1; NotifyAddrChange(&h, &ov[1]); return 0; }
static int run_first(DWORD us, BOOL kill)
{
    LARGE_INTEGER a, b, f;
    HANDLE h, w = CreateThread(NULL, 0, first_notify, NULL, 0, NULL);
    cur = "start";
    QueryPerformanceFrequency(&f);
    while (!going) YieldProcessor();
    QueryPerformanceCounter(&a);
    do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart < us);
    if (kill) TerminateThread(w, 7); else SuspendThread(w);
    enter(kill ? "NotifyAddrChange after TerminateThread of its first caller" : "NotifyAddrChange while its first caller is suspended");
    DWORD e = NotifyAddrChange(&h, &ov[0]);
    CHECK(e == ERROR_IO_PENDING, "NotifyAddrChange = %lu", e);
    if (!kill) ResumeThread(w);
    WaitForSingleObject(w, INFINITE);
    return fails != 0;
}
static void run_start(void)
{
    static const int us[] = { 3, 10, 25, 50, 100, 200 };
    char cmd[MAX_PATH + 32], *end;
    cur = "start";
    GetModuleFileNameA(NULL, cmd, MAX_PATH);
    end = cmd + strlen(cmd);
    for (int i = 0; i < 12; i++) {
        STARTUPINFOA si = { sizeof si };
        PROCESS_INFORMATION pi;
        DWORD code = 99;
        sprintf(end, " first %d %d", us[i / 2], i % 2);
        BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcess");
        if (!ok) return;
        do enter("a process that starts the monitor"); while (WaitForSingleObject(pi.hProcess, 1000) == WAIT_TIMEOUT);   /* (it has a watchdog) */
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "stopped %d us after the call: the process ends with %lu", us[i / 2], code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        if (code) return;
    }
    printf("start: done\n");
}

/* after `hooks`: calls that start a thread of the runtime with one of its locks held */
static void CALLBACK time_cb(UINT i, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { (void)i; (void)m; (void)u; (void)a; (void)b; }
static BOOL WINAPI ctrl_cb(DWORD t) { (void)t; return FALSE; }
static DWORD CALLBACK dev_cb(HCMNOTIFICATION n, void *c, CM_NOTIFY_ACTION a, PCM_NOTIFY_EVENT_DATA e, DWORD l) { (void)n; (void)c; (void)a; (void)e; (void)l; return 0; }
static void starts(const char *what, BOOL ok)
{
    CHECK(ok, "%s", what);
    CHECK(!inside && region(0, 0) == 0, "%s: %ld calls of the program's hooks in a part that cannot be stopped", what, inside);
    inside = 0;
}
static void run_starts(void)
{
    static const BYTE wav[44 + 8000] = "RIFF\x64\x1F\0\0WAVEfmt \x10\0\0\0\1\0\1\0\x40\x1F\0\0\x40\x1F\0\0\1\0\x08\0data\x40\x1F\0";
    char dir[MAX_PATH], file[MAX_PATH], cmd[2 * MAX_PATH];
    IStream *a = NULL, *b = NULL;
    DWORD n;
    cur = "starts";
    enter("starts");
    CHECK(hooks_on, "`hooks` comes first");
    if (!hooks_on) return;
    UINT id = timeSetEvent(1000, 0, time_cb, 0, TIME_ONESHOT);
    timeKillEvent(id);
    starts("timeSetEvent", id != 0);
    starts("SetConsoleCtrlHandler", SetConsoleCtrlHandler(ctrl_cb, TRUE));
    CM_NOTIFY_FILTER nf = { sizeof nf, CM_NOTIFY_FILTER_FLAG_ALL_INTERFACE_CLASSES, CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE };
    HCMNOTIFICATION note;
    region(22, 0);   /* the watcher's first start fails: the next registration starts it (bug: never again) */
    CHECK(CM_Register_Notification(&nf, NULL, dev_cb, &note) == CR_SUCCESS, "CM_Register_Notification, no thread");
    region(21, 1);   /* (used up by the next thread start) */
    starts("CM_Register_Notification", CM_Register_Notification(&nf, NULL, dev_cb, &note) == CR_SUCCESS);
    CHECK(!region(24, 0), "the device watcher is not started again");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HMODULE com = LoadLibraryA("combase.dll");   /* Windows.Gaming.Input starts its thread inside a pthread_once */
    HRESULT (WINAPI *make)(const WCHAR *, UINT32, HANDLE *) = (void *)GetProcAddress(com, "WindowsCreateString");
    HRESULT (WINAPI *get)(HANDLE, const GUID *, void **) = (void *)GetProcAddress(com, "RoGetActivationFactory");
    HANDLE name = NULL;
    IUnknown *pads = NULL;
    CHECK(make && make(L"Windows.Gaming.Input.Gamepad", 28, &name) == S_OK, "WindowsCreateString");
    starts("Windows.Gaming.Input", get && get(name, &IID_IUnknown, (void **)&pads) == S_OK && pads);
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &a) == S_OK && CreateStreamOnHGlobal(NULL, TRUE, &b) == S_OK, "CreateStreamOnHGlobal");
    starts("CoMarshalInterface", CoMarshalInterface(a, &IID_IStream, (IUnknown *)b, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL) == S_OK);
    IReferenceClock *clock = NULL;
    REFERENCE_TIME now = 0;
    DWORD_PTR advise = 0;
    HANDLE due = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&clock) == S_OK, "CLSID_SystemClock");
    if (clock) {
        IReferenceClock_GetTime(clock, &now);
        starts("IReferenceClock::AdviseTime", IReferenceClock_AdviseTime(clock, now, 10000, (HEVENT)due, &advise) == S_OK && !WaitForSingleObject(due, 10000));
        IReferenceClock_Release(clock);
    }
    CloseHandle(due);
    LONG (WINAPI *use)(const char *, UINT, const char *, void *) = (void *)GetProcAddress(LoadLibraryA("rpcrt4.dll"), "RpcServerUseProtseqEpA");
    snprintf(cmd, sizeof cmd, "tt_cancel_stop_%lu", GetCurrentProcessId());
    starts("RpcServerUseProtseqEp", use && use("ncalrpc", 10, cmd, NULL) == 0);
    GetTempPathA(MAX_PATH, dir);
    GetTempFileNameA(dir, "tcs", 0, file);
    HANDLE f = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(WriteFile(f, wav, sizeof wav, &n, NULL), "WriteFile");
    CloseHandle(f);
    snprintf(cmd, sizeof cmd, "open \"%s\" type waveaudio alias tcs", file);
    CHECK(!mciSendStringA(cmd, NULL, 0, NULL), "mci open");
    starts("mci play", !mciSendStringA("play tcs", NULL, 0, NULL));
    mciSendStringA("close tcs", NULL, 0, NULL);
    DeleteFileA(file);
    printf("starts: done\n");
}

/* a thread waits for the waiter thread that another one is starting (600 ms, TITANIA_TEST_HOOKS=1): SuspendThread does not
 * take long, and after TerminateThread its wait object can be closed */
static VOID CALLBACK tp_cb(TP_CALLBACK_INSTANCE *i, void *p, TP_WAIT *w, TP_WAIT_RESULT r) { (void)i; (void)p; (void)w; (void)r; }
static HANDLE go_a, go_b;
/* (126 waits: in the second round the waiter threads of the first have room for 63) */
static DWORD WINAPI starts_waiter(void *p) { (void)p; WaitForSingleObject(go_a, INFINITE); region(21, 600); going = 1; waits_start(); waits_start(); return 0; }
static DWORD WINAPI needs_waiter(void *p) { WaitForSingleObject(go_b, INFINITE); going = 2; SetThreadpoolWait(p, never, NULL); return 0; }
static void run_waiter(void)
{
    cur = "waiter";
    enter("setup");
    CHECK(region != NULL, "TITANIA_TEST_HOOKS=1 is needed");
    if (!region) return;
    waits_setup();
    go_a = CreateEventW(NULL, FALSE, FALSE, NULL); go_b = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int kill = 0; kill < 2; kill++) {
        TP_WAIT *tw = CreateThreadpoolWait(tp_cb, NULL, NULL);
        HANDLE a = CreateThread(NULL, 0, starts_waiter, NULL, 0, NULL), b = CreateThread(NULL, 0, needs_waiter, tw, 0, NULL);
        enter("the start of a waiter thread");
        SetEvent(go_a);
        while (going != 1) Sleep(1);
        while (region(24, 0)) Sleep(1);   /* (until it is inside that start: else the other thread makes it itself) */
        SetEvent(go_b);
        while (going != 2) Sleep(1);
        Sleep(50);
        if (kill) {
            enter("TerminateThread of a thread that waits for a waiter thread");
            CHECK(WaitForSingleObject(b, 0) == WAIT_TIMEOUT, "it does not wait");
            CHECK(TerminateThread(b, 7) && WaitForSingleObject(b, INFINITE) == WAIT_OBJECT_0, "TerminateThread");
        } else {
            enter("SuspendThread of a thread that waits for a waiter thread");
            CHECK(WaitForSingleObject(b, 0) == WAIT_TIMEOUT, "it does not wait");
            ULONGLONG t = GetTickCount64();
            CHECK(SuspendThread(b) == 0, "SuspendThread");
            t = GetTickCount64() - t;
            CHECK(t < 200, "SuspendThread takes %lu ms", (DWORD)t);
            ResumeThread(b);
            WaitForSingleObject(b, INFINITE);
        }
        WaitForSingleObject(a, INFINITE);
        CloseHandle(a); CloseHandle(b);
        enter("CloseThreadpoolWait");
        CloseThreadpoolWait(tw);
    }
    printf("waiter: done\n");
}

/* ---- LOCK-4: this program is the input method, so that the default input method window has a user interface window */
typedef struct { DWORD dwPrivateDataSize, fdwProperty, fdwConversionCaps, fdwSentenceCaps, fdwUICaps, fdwSCSCaps, fdwSelectCaps; } IMEINFO;
#ifdef __i386__
#define UNDERSCORE "_"
#else
#define UNDERSCORE
#endif
BOOL WINAPI tt_inquire(IMEINFO *, WCHAR *, DWORD) __asm__(UNDERSCORE "ImeInquire");   /* (undecorated on i386 too) */
__asm__(".section .drectve\n.ascii \" -export:ImeInquire\"\n.text");
BOOL WINAPI tt_inquire(IMEINFO *info, WCHAR *cls, DWORD flags)
{
    (void)flags;
    memset(info, 0, sizeof *info);
    info->fdwProperty = IME_PROP_UNICODE;
    wcscpy(cls, L"TtCancelStopUI");
    return TRUE;
}
#define WINDOWS 300
static HWND wins[WINDOWS + 2];
static HANDLE win_ready;
static HKL ime;
static volatile LONG ui_windows, hides;
static BOOL CALLBACK find_ui(HWND h, LPARAM l)
{
    WCHAR c[64] = L"";
    GetClassNameW(h, c, 64);
    if (!wcscmp(c, L"TtCancelStopUI")) (*(LONG *)l)++;
    return TRUE;
}
static DWORD WINAPI window_thread(void *p)
{
    MSG m;
    (void)p;
    for (int i = 0; i < WINDOWS + 2; i++)
        wins[i] = CreateWindowW(L"TtCancelStopTop", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE | (i < WINDOWS ? WS_MINIMIZE : 0), 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    ActivateKeyboardLayout(ime, 0);
    LONG n = 0;
    EnumThreadWindows(GetCurrentThreadId(), find_ui, (LPARAM)&n);
    ui_windows = n;
    HWND h = wins[WINDOWS];
    SetActiveWindow(h);
    SetFocus(h);
    SetEvent(win_ready);
    while (!quit) {   /* hiding the active window looks for the next one: every window is asked about */
        ShowWindow(h, SW_HIDE);
        ShowWindow(h, SW_SHOW);
        SetActiveWindow(h);
        SetFocus(h);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        hides++;
    }
    return 0;
}
static void run_imm(void)
{
    WCHAR path[MAX_PATH];
    ULONGLONG t0 = GetTickCount64();
    cur = "imm";
    enter("setup");
    WNDCLASSW top = { .lpfnWndProc = DefWindowProcW, .lpszClassName = L"TtCancelStopTop" };
    WNDCLASSW ui = { .style = CS_IME, .lpfnWndProc = DefWindowProcW, .cbWndExtra = 2 * sizeof(LONG_PTR), .lpszClassName = L"TtCancelStopUI", .hInstance = GetModuleHandleW(NULL) };
    RegisterClassW(&top); RegisterClassW(&ui);
    GetModuleFileNameW(NULL, path, MAX_PATH);
    ime = ImmInstallIMEW(path, L"tt_cancel_stop");
    CHECK(ime != NULL, "ImmInstallIME");
    win_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, window_thread, NULL, 0, NULL);
    WaitForSingleObject(win_ready, INFINITE);
    CHECK(ui_windows == 1, "%ld user interface windows", ui_windows);
    int n = 0, changed = 0;
    LONG h0 = hides;
    for (; n < 20000 && (GetTickCount64() - t0 < 1500 || hides - h0 < 20); n++) {   /* an input context for another thread's window */
        enter("the window list's lock and the input method's");
        ImmAssociateContext(wins[WINDOWS], NULL);
        changed += ImmAssociateContextEx(wins[WINDOWS], NULL, IACE_DEFAULT) != 0;
    }
    quit = 1;
    enter("the window thread ends");
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    CHECK(hides - h0 >= 20 && n >= 20, "%ld windows hidden, %d contexts", hides - h0, n);
    enter("done");
    printf("imm: %d contexts, %ld windows hidden, %lu ms\n", n, hides - h0, (DWORD)(GetTickCount64() - t0));
    fflush(stdout);
    (void)changed;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "child")) return 5;
    ov = VirtualAlloc(NULL, K * sizeof *ov, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    region = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CloseHandle(CreateThread(NULL, 0, watchdog, NULL, 0, NULL));
    if (argc == 4 && !strcmp(argv[1], "first")) return run_first(atoi(argv[2]), atoi(argv[3]));
    for (int i = 1; i < argc; i++) {
        int known = 0;
        if (!strcmp(argv[i], "hooks")) { install_hooks(); known = 1; }
        if (!strcmp(argv[i], "share")) { run_share(); known = 1; }
        if (!strcmp(argv[i], "start")) { run_start(); known = 1; }
        if (!strcmp(argv[i], "starts")) { run_starts(); known = 1; }
        if (!strcmp(argv[i], "waiter")) { run_waiter(); known = 1; }
        if (!strcmp(argv[i], "imm")) { run_imm(); known = 1; }
        if (!strcmp(argv[i], "ring")) { run_ring(); known = 1; }
        if (!strcmp(argv[i], "accept")) { run_accept(); known = 1; }
        for (size_t k = 0; k < sizeof cases / sizeof *cases; k++)
            if (!strcmp(argv[i], cases[k].name)) { run(&cases[k]); known = 1; }
        CHECK(known, "no case %s", argv[i]);
    }
    if (argc < 2) return 2;
    if (!fails) printf("TEST_CANCEL_STOP_1440 OK\n");
    return fails != 0;
}
