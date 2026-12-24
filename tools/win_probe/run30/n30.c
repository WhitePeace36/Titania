/* n30.c - one case per run.   seh EVENT SECOND FLAG   (x86, question 52: a handler in an image marked NO_SEH)     rtwq QUEUE HOW     cm HOW (question 36 f)     pool WAIT (question 36 g) */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <cfgmgr32.h>
#include <stdio.h>
static void out(const char *f, ...) { char b[300]; DWORD n; va_list v; va_start(v, f); n = (DWORD)vsnprintf(b, 300, f, v); va_end(v); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), b, n, &n, NULL); }
#ifdef __i386__
extern EXCEPTION_DISPOSITION __cdecl plain(void *, void *, void *, void *) __asm__("_plain");
__asm__(".text\n.globl _plain\n_plain:\n movl $1, %eax\n ret\n");
static EXCEPTION_DISPOSITION __cdecl good(EXCEPTION_RECORD *r, void *f, CONTEXT *c, void *d) { (void)f; (void)c; (void)d; if (!(r->ExceptionFlags & 6)) out(" good(%lX,%lX)", r->ExceptionCode, r->ExceptionFlags); return ExceptionContinueSearch; }
static LONG WINAPI filter(EXCEPTION_POINTERS *p) { out(" filter(%lX)", p->ExceptionRecord->ExceptionCode); TerminateProcess(GetCurrentProcess(), 5); return 1; }
static int seh(int event, int second, int flag)
{
    char me[MAX_PATH], f[MAX_PATH]; HANDLE h; DWORD n, pe; BYTE *m; void *hp; WORD fl; DWORD old; volatile DWORD rec[4]; ULONG d = 0; GetModuleFileNameA(NULL, me, MAX_PATH); snprintf(f, MAX_PATH, "%s_%d%d%d.exe", me, event, second, flag); CopyFileA(me, f, FALSE); h = CreateFileA(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); SetFilePointer(h, 0x3C, NULL, 0); ReadFile(h, &pe, 4, &n, NULL); SetFilePointer(h, pe + 94, NULL, 0); ReadFile(h, &fl, 2, &n, NULL); if (flag) fl |= 0x400; SetFilePointer(h, pe + 94, NULL, 0); WriteFile(h, &fl, 2, &n, NULL); CloseHandle(h);
    m = (BYTE *)LoadLibraryA(f); if (!m) { out(" LoadLibrary=%lu", GetLastError()); return 3; } hp = m + ((BYTE *)plain - (BYTE *)GetModuleHandleA(NULL)); { LONG (WINAPI *q)(HANDLE, ULONG, void *, ULONG, void *) = (void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryInformationProcess"); q(GetCurrentProcess(), 34, &d, 4, NULL); } out(" class34=%lX flags=%X;", d, fl); SetUnhandledExceptionFilter(filter);
    __asm__ volatile("movl %%fs:0, %0" : "=r"(old)); rec[0] = (DWORD)&rec[2]; rec[1] = second ? (DWORD)good : (DWORD)hp; rec[2] = old; rec[3] = second ? (DWORD)hp : (DWORD)good; __asm__ volatile("movl %0, %%fs:0" :: "r"(rec) : "memory");
    if (event == 0) RaiseException(0xE0001440, 0, 0, NULL); else if (event == 1) *(volatile int *)4 = 1; else __asm__ volatile("int3");
    __asm__ volatile("movl %0, %%fs:0" :: "r"(old) : "memory"); return 2;
}
#endif
typedef struct { void **v; int id, how; } Cb; static HANDLE done, step; typedef HRESULT (WINAPI *PutF)(DWORD, LONG, void *);
static HRESULT WINAPI qi(Cb *t, const GUID *g, void **o) { static const GUID u = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, a = { 0xa27003cf, 0x2354, 0x4f2a, { 0x8d, 0x6a, 0xab, 0x7c, 0xff, 0x15, 0x43, 0x7e } }; if (memcmp(g, &u, 16) && memcmp(g, &a, 16)) { *o = NULL; return 0x80004002; } *o = t; return 0; }
static ULONG WINAPI ref(Cb *t) { (void)t; return 2; } static HRESULT WINAPI par(Cb *t, DWORD *a, DWORD *b) { (void)t; (void)a; (void)b; return 0x80004001; }
static void leave(int how) { if (how == 1) ExitThread(1440); if (how == 2) TerminateThread(GetCurrentThread(), 1440); }
static HRESULT WINAPI inv(Cb *t, void *r) { (void)r; out(" item%d", t->id); if (t->id == 1) { WaitForSingleObject(step, 2000); leave(t->how); } if (t->id == 3) SetEvent(done); return 0; }
static void *vt[] = { qi, ref, ref, par, inv }; static int phow; static void WINAPI periodic(void *c) { static LONG n; LONG k = InterlockedIncrement(&n); (void)c; if (k < 4) out(" call%ld", k); if (k == 1) leave(phow); if (k == 3) SetEvent(done); }
static int rtwq(int q, int how)
{
    HMODULE m = LoadLibraryA("rtworkq.dll"); static Cb cb[4]; void *r[4]; DWORD id = 0, key = 0; int i; HRESULT h; HRESULT (WINAPI *mk)(void *, void *, void *, void **) = (void *)GetProcAddress(m, "RtwqCreateAsyncResult"), (WINAPI *al)(int, DWORD *) = (void *)GetProcAddress(m, "RtwqAllocateWorkQueue"), (WINAPI *se)(DWORD, DWORD *) = (void *)GetProcAddress(m, "RtwqAllocateSerialWorkQueue"), (WINAPI *pe)(void *, void *, DWORD *) = (void *)GetProcAddress(m, "RtwqAddPeriodicCallback"), (WINAPI *st)(void) = (void *)GetProcAddress(m, "RtwqStartup"); PutF put = (PutF)(void *)GetProcAddress(m, "RtwqPutWorkItem");
    if (!m || !st || !put) { out(" rtworkq.dll is not there"); return 4; } done = CreateEventA(NULL, TRUE, FALSE, NULL); step = CreateEventA(NULL, TRUE, FALSE, NULL); h = st(); if (h) out(" startup=%lX", h);
    if (q == 3) { phow = how; h = pe(periodic, NULL, &key); out(" add=%lX", h); } else { if (q == 2) h = se(1, &id); else h = al(q ? 2 : 0, &id); if (h) out(" queue=%lX", h); for (i = 1; i < 4; i++) { cb[i].v = vt; cb[i].id = i; cb[i].how = how; h = mk(NULL, &cb[i], NULL, &r[i]); if (h) out(" result=%lX", h); } put(id, 0, r[1]); Sleep(100); put(id, 0, r[2]); put(id, 0, r[3]); SetEvent(step); }
    out(" |%s", WaitForSingleObject(done, 1500) ? " the queue stands still" : " the queue goes on"); return 7;
}
typedef struct { ULONG cb; const WCHAR *id, *hw, *compat; const GUID *cont; ULONG caps; const WCHAR *desc, *loc; const void *sd; } SwInfo; static const GUID cls = { 0x14401440, 0x1440, 0x1440, { 1, 4, 4, 0, 1, 4, 4, 0 } }; static HRESULT (WINAPI *reg)(void *, const GUID *, const WCHAR *, ULONG, const void *, BOOL, WCHAR **); static HANDLE made; static int chow;
static void WINAPI created(void *h, HRESULT hr, void *c, const WCHAR *id) { WCHAR *p = NULL; (void)c; (void)id; out(" created=%lX", hr); if (!hr) out(" interface=%lX", reg(h, &cls, NULL, 0, NULL, TRUE, &p)); SetEvent(made); }
static DWORD WINAPI note(HCMNOTIFICATION h, void *c, CM_NOTIFY_ACTION a, PCM_NOTIFY_EVENT_DATA d, DWORD n) { static LONG k; LONG i = InterlockedIncrement(&k); (void)h; (void)c; (void)d; (void)n; out(" notification%ld(action %d)", i, a); if (i == 1) { SetEvent(done); leave(chow); } return 0; }
static int cm(int how)
{
    HMODULE m = LoadLibraryA("cfgmgr32.dll"); void *sw = NULL; HCMNOTIFICATION n = NULL; CM_NOTIFY_FILTER f; SwInfo i; HRESULT h; CONFIGRET (WINAPI *rn)(PCM_NOTIFY_FILTER, void *, PCM_NOTIFY_CALLBACK, HCMNOTIFICATION *) = (void *)GetProcAddress(m, "CM_Register_Notification"); HRESULT (WINAPI *cr)(const WCHAR *, const WCHAR *, const SwInfo *, ULONG, const void *, void *, void *, void **) = (void *)GetProcAddress(m, "SwDeviceCreate"); void (WINAPI *cl)(void *) = (void *)GetProcAddress(m, "SwDeviceClose"); reg = (void *)GetProcAddress(m, "SwDeviceInterfaceRegister");
    if (!rn || !cr || !reg) { out(" functions missing"); return 4; } chow = how; done = CreateEventA(NULL, TRUE, FALSE, NULL); made = CreateEventA(NULL, TRUE, FALSE, NULL); memset(&f, 0, sizeof f); f.cbSize = sizeof f; f.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE; f.u.DeviceInterface.ClassGuid = cls; out(" register=%lu", rn(&f, NULL, note, &n));
    memset(&i, 0, sizeof i); i.cb = sizeof i; i.id = L"q1440"; i.hw = L"Q1440Test\0"; i.caps = 1 | 2 | 8; i.desc = L"q1440 test"; h = cr(L"Q1440", L"HTREE\\ROOT\\0", &i, 0, NULL, created, NULL, &sw); out(" SwDeviceCreate=%lX", h); if (h) return 5; WaitForSingleObject(made, 3000); out(" |%s", WaitForSingleObject(done, 2000) ? " no notification" : ""); Sleep(200); if (cl) cl(sw); Sleep(300); out(" | lives"); return 7;
}
static LONG ran; static void CALLBACK hold(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; SetEvent(done); WaitForSingleObject(step, 3000); } static void CALLBACK count(PTP_CALLBACK_INSTANCE i, void *c) { (void)i; (void)c; InterlockedIncrement(&ran); }
static int pool(int w) { PTP_POOL p = CreateThreadpool(NULL); TP_CALLBACK_ENVIRON e; int i; done = CreateEventA(NULL, TRUE, FALSE, NULL); step = CreateEventA(NULL, TRUE, FALSE, NULL); InitializeThreadpoolEnvironment(&e); SetThreadpoolThreadMaximum(p, 1); SetThreadpoolCallbackPool(&e, p); if (w) { TrySubmitThreadpoolCallback(hold, NULL, &e); WaitForSingleObject(done, 2000); } for (i = 0; i < 5; i++) TrySubmitThreadpoolCallback(count, NULL, &e); CloseThreadpool(p); if (w) out(" while_busy=%ld", ran); SetEvent(step); Sleep(400); out(" ran=%ld", ran); return 7; }
int main(int c, char **v)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); if (c < 3) return 2;
#ifdef __i386__
    if (!strcmp(v[1], "seh") && c > 4) return seh(atoi(v[2]), atoi(v[3]), atoi(v[4]));
#endif
    if (!strcmp(v[1], "rtwq") && c > 3) return rtwq(atoi(v[2]), atoi(v[3])); if (!strcmp(v[1], "cm")) return cm(atoi(v[2])); if (!strcmp(v[1], "pool")) return pool(atoi(v[2])); return 2;
}
