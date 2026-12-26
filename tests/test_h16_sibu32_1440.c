/* Regression tests for Wave 1440 (h16-fix-sib-u32):
 * - SIB-H16CB2-11: SendMessageCallback{W,A} & SENT_REPLY tt_code_callable + AppCall
 * - SIB-H16CB2-13: DirectSoundEnumerate{W,A} / DirectSoundCaptureEnumerateW guest-staged args
 * - SIB-H16CB2-21: dbghelp, imagehlp, cabinet guest-staged callback args
 * - sib-scan-nw-perf: msvcrt/ucrtbase fabs, memicmp*, and leaf exports functional parity
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdarg.h>
#include <math.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int is_on_guest_stack(const void *p)
{
#ifdef _WIN64
    uintptr_t hi = (uintptr_t)__readgsqword(0x08);
    uintptr_t lo = (uintptr_t)__readgsqword(0x10);
#else
    uintptr_t hi = (uintptr_t)__readfsdword(0x04);
    uintptr_t lo = (uintptr_t)__readfsdword(0x08);
#endif
    uintptr_t a = (uintptr_t)p;
    return a >= lo && a < hi;
}

static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 1;
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x7FFF0000u) return 0;
#endif
    if (is_on_guest_stack(p)) return 1;
    if (HeapSize(GetProcessHeap(), 0, (LPVOID)p) != (SIZE_T)-1) return 1;
    return 0;
}

/* ---- 1. SIB-H16CB2-13: dsound DirectSoundEnumerate{W,A} ---- */
typedef BOOL (CALLBACK *DSENUMW)(LPGUID, LPCWSTR, LPCWSTR, LPVOID);
typedef BOOL (CALLBACK *DSENUMA)(LPGUID, LPCSTR, LPCSTR, LPVOID);
typedef HRESULT (WINAPI *pDirectSoundEnumerateW)(DSENUMW, LPVOID);
typedef HRESULT (WINAPI *pDirectSoundEnumerateA)(DSENUMA, LPVOID);
typedef HRESULT (WINAPI *pDirectSoundCaptureEnumerateW)(DSENUMW, LPVOID);

struct ds_state {
    int count;
    int bad_guid;
    int bad_desc;
    int bad_mod;
    int saw_primary;
};

static BOOL CALLBACK ds_enum_w_cb(LPGUID g, LPCWSTR desc, LPCWSTR mod, LPVOID ctx)
{
    struct ds_state *s = (struct ds_state *)ctx;
    s->count++;
    if (g && !is_guest_addr(g)) s->bad_guid++;
    if (!desc || !is_guest_addr(desc)) s->bad_desc++;
    if (mod && !is_guest_addr(mod)) s->bad_mod++;
    if (desc && (wcscmp(desc, L"Primary Sound Driver") == 0 ||
                 wcscmp(desc, L"Primary Sound Capture Driver") == 0))
        s->saw_primary++;
    return TRUE;
}

static BOOL CALLBACK ds_enum_a_cb(LPGUID g, LPCSTR desc, LPCSTR mod, LPVOID ctx)
{
    struct ds_state *s = (struct ds_state *)ctx;
    s->count++;
    if (g && !is_guest_addr(g)) s->bad_guid++;
    if (!desc || !is_guest_addr(desc)) s->bad_desc++;
    if (mod && !is_guest_addr(mod)) s->bad_mod++;
    if (desc && strcmp(desc, "Primary Sound Driver") == 0)
        s->saw_primary++;
    return TRUE;
}

static void test_dsound_enum(void)
{
    HMODULE hm = LoadLibraryA("dsound.dll");
    CHECK(hm != NULL, "LoadLibrary(dsound.dll) failed: %lu", GetLastError());
    if (!hm) return;
    pDirectSoundEnumerateW fnW = (pDirectSoundEnumerateW)GetProcAddress(hm, "DirectSoundEnumerateW");
    pDirectSoundEnumerateA fnA = (pDirectSoundEnumerateA)GetProcAddress(hm, "DirectSoundEnumerateA");
    pDirectSoundCaptureEnumerateW fnCW = (pDirectSoundCaptureEnumerateW)GetProcAddress(hm, "DirectSoundCaptureEnumerateW");
    CHECK(fnW && fnA && fnCW, "dsound enum exports missing");
    if (fnW) {
        struct ds_state s = {0};
        HRESULT hr = fnW(ds_enum_w_cb, &s);
        CHECK(hr == S_OK, "DirectSoundEnumerateW hr=0x%08lx", (unsigned long)hr);
        CHECK(s.count >= 1 && s.saw_primary == 1, "DSW count=%d primary=%d", s.count, s.saw_primary);
        CHECK(s.bad_guid == 0 && s.bad_desc == 0 && s.bad_mod == 0,
              "DSW non-guest ptrs: guid=%d desc=%d mod=%d", s.bad_guid, s.bad_desc, s.bad_mod);
    }
    if (fnCW) {
        struct ds_state s = {0};
        HRESULT hr = fnCW(ds_enum_w_cb, &s);
        CHECK(hr == S_OK, "DirectSoundCaptureEnumerateW hr=0x%08lx", (unsigned long)hr);
        CHECK(s.count == 0 || s.saw_primary == 1, "DSCW count=%d primary=%d", s.count, s.saw_primary);
        CHECK(s.bad_guid == 0 && s.bad_desc == 0 && s.bad_mod == 0,
              "DSCW non-guest ptrs: guid=%d desc=%d mod=%d", s.bad_guid, s.bad_desc, s.bad_mod);
    }
    if (fnA) {
        struct ds_state s = {0};
        HRESULT hr = fnA(ds_enum_a_cb, &s);
        CHECK(hr == S_OK, "DirectSoundEnumerateA hr=0x%08lx", (unsigned long)hr);
        CHECK(s.count >= 1 && s.saw_primary == 1, "DSA count=%d primary=%d", s.count, s.saw_primary);
        CHECK(s.bad_guid == 0 && s.bad_desc == 0 && s.bad_mod == 0,
              "DSA non-guest ptrs: guid=%d desc=%d mod=%d", s.bad_guid, s.bad_desc, s.bad_mod);
    }
    FreeLibrary(hm);
}

/* ---- 2. SIB-H16CB2-21: imagehlp ImageGetDigestStream & BindImageEx ---- */
typedef PVOID DIGEST_HANDLE_T;
typedef BOOL (WINAPI *DIGEST_FN_T)(DIGEST_HANDLE_T, PBYTE, DWORD);
typedef BOOL (WINAPI *pImageGetDigestStream)(HANDLE, DWORD, DIGEST_FN_T, DIGEST_HANDLE_T);
typedef BOOL (WINAPI *STATUS_FN_T)(DWORD, PCSTR, PCSTR, ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *pBindImageEx)(DWORD, PCSTR, PCSTR, PCSTR, STATUS_FN_T);

struct img_digest_state {
    int calls;
    int bad_ptr;
    size_t total;
};

static BOOL WINAPI digest_cb(DIGEST_HANDLE_T h, PBYTE data, DWORD len)
{
    struct img_digest_state *s = (struct img_digest_state *)h;
    s->calls++;
    s->total += len;
    if (!data || !is_guest_addr(data)) s->bad_ptr++;
    return TRUE;
}

struct bind_state {
    int calls;
    int saw_mod;
    int saw_proc;
    int bad_img;
    int bad_dll;
    int bad_sym;
};

static BOOL WINAPI bind_status_cb(DWORD reason, PCSTR img, PCSTR dll, ULONG_PTR va, ULONG_PTR param)
{
    (void)va;
    extern struct bind_state g_bind;
    g_bind.calls++;
    if (img && !is_guest_addr(img)) g_bind.bad_img++;
    if (dll && !is_guest_addr(dll)) g_bind.bad_dll++;
    if (reason == 5) g_bind.saw_mod++;
    if (reason == 6) {
        g_bind.saw_proc++;
        if (param && !is_guest_addr((const void *)param)) g_bind.bad_sym++;
    }
    return TRUE;
}
struct bind_state g_bind;

static void test_imagehlp(void)
{
    HMODULE hm = LoadLibraryA("imagehlp.dll");
    CHECK(hm != NULL, "LoadLibrary(imagehlp.dll) failed");
    if (!hm) return;
    pImageGetDigestStream fnDigest = (pImageGetDigestStream)GetProcAddress(hm, "ImageGetDigestStream");
    pBindImageEx fnBind = (pBindImageEx)GetProcAddress(hm, "BindImageEx");
    CHECK(fnDigest && fnBind, "imagehlp exports missing");

    char exe_path[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, exe_path, MAX_PATH);
    HANDLE hf = CreateFileA(exe_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(%s) failed", exe_path);
    if (hf != INVALID_HANDLE_VALUE && fnDigest) {
        struct img_digest_state ds1 = {0};
        BOOL ok1 = fnDigest(hf, 4 /* CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO */, digest_cb, &ds1);
        CHECK(ok1, "ImageGetDigestStream(4) failed: %lu", GetLastError());
        CHECK(ds1.calls >= 3 && ds1.total > 0, "digest(4) calls=%d total=%zu", ds1.calls, ds1.total);
        CHECK(ds1.bad_ptr == 0, "digest(4) non-guest ptrs=%d", ds1.bad_ptr);

        struct img_digest_state ds2 = {0};
        BOOL ok2 = fnDigest(hf, 0x04 | 0x01 /* NON_PE_INFO */, digest_cb, &ds2);
        CHECK(ok2, "ImageGetDigestStream(5) failed: %lu", GetLastError());
        CHECK(ds2.calls >= 1 && ds2.bad_ptr == 0, "digest(5) calls=%d bad=%d", ds2.calls, ds2.bad_ptr);
        CloseHandle(hf);
    }

    if (fnBind) {
        memset(&g_bind, 0, sizeof(g_bind));
        BOOL ok = fnBind(0x01 | 0x02 /* BIND_NO_BOUND_IMPORTS | BIND_NO_UPDATE */,
                         exe_path, NULL, NULL, bind_status_cb);
        CHECK(ok, "BindImageEx failed: %lu", GetLastError());
        CHECK(g_bind.saw_mod >= 1 && g_bind.saw_proc >= 1,
              "BindImageEx mod=%d proc=%d", g_bind.saw_mod, g_bind.saw_proc);
        CHECK(g_bind.bad_img == 0 && g_bind.bad_dll == 0 && g_bind.bad_sym == 0,
              "BindImageEx non-guest ptrs: img=%d dll=%d sym=%d",
              g_bind.bad_img, g_bind.bad_dll, g_bind.bad_sym);
    }
    FreeLibrary(hm);
}

/* ---- 3. SIB-H16CB2-21: cabinet.dll FCI + FDI ---- */
typedef struct {
    int erfOper, erfType;
    BOOL fError;
} ERF_T;

typedef struct {
    ULONG cb;
    ULONG cbFolderThresh;
    UINT cbReserveCFHeader;
    UINT cbReserveCFFolder;
    UINT cbReserveCFData;
    int iCab;
    int iDisk;
    int fFailOnIncompressible;
    USHORT setID;
    char szDisk[256];
    char szCab[256];
    char szCabPath[256];
} CCAB_T;

typedef struct {
    LONG cb;
    char *psz1;
    char *psz2;
    char *psz3;
    void *pv;
    INT_PTR hf;
    USHORT date, time, attribs, setID, iCabinet, iFolder;
    int fdie;
} FDINOTIF_T;

typedef void *(__cdecl *FCI_ALLOC)(ULONG);
typedef void (__cdecl *FCI_FREE)(void *);
typedef INT_PTR (__cdecl *FCI_OPEN)(char *, int, int, int *, void *);
typedef UINT (__cdecl *FCI_READ)(INT_PTR, void *, UINT, int *, void *);
typedef UINT (__cdecl *FCI_WRITE)(INT_PTR, void *, UINT, int *, void *);
typedef int (__cdecl *FCI_CLOSE)(INT_PTR, int *, void *);
typedef LONG (__cdecl *FCI_SEEK)(INT_PTR, LONG, int, int *, void *);
typedef int (__cdecl *FCI_DEL)(char *, int *, void *);
typedef BOOL (__cdecl *FCI_GETTEMP)(char *, int, void *);
typedef int (__cdecl *FCI_PLACED)(CCAB_T *, char *, LONG, BOOL, void *);
typedef LONG (__cdecl *FCI_STATUS)(UINT, ULONG, ULONG, void *);
typedef INT_PTR (__cdecl *FCI_OPENINFO)(char *, USHORT *, USHORT *, USHORT *, int *, void *);
typedef BOOL (__cdecl *FCI_NEXTCAB)(CCAB_T *, ULONG, void *);

typedef void *(__cdecl *pFCICreate)(ERF_T *, FCI_PLACED, FCI_ALLOC, FCI_FREE, FCI_OPEN, FCI_READ,
                                    FCI_WRITE, FCI_CLOSE, FCI_SEEK, FCI_DEL, FCI_GETTEMP, CCAB_T *, void *);
typedef BOOL (__cdecl *pFCIAddFile)(void *, char *, char *, BOOL, FCI_NEXTCAB, FCI_STATUS, FCI_OPENINFO, USHORT);
typedef BOOL (__cdecl *pFCIFlushCabinet)(void *, BOOL, FCI_NEXTCAB, FCI_STATUS);
typedef BOOL (__cdecl *pFCIDestroy)(void *);

typedef INT_PTR (__cdecl *FDI_OPEN)(char *, int, int);
typedef UINT (__cdecl *FDI_READ)(INT_PTR, void *, UINT);
typedef UINT (__cdecl *FDI_WRITE)(INT_PTR, void *, UINT);
typedef int (__cdecl *FDI_CLOSE)(INT_PTR);
typedef LONG (__cdecl *FDI_SEEK)(INT_PTR, LONG, int);
typedef INT_PTR (__cdecl *FDI_NOTIFY)(int, FDINOTIF_T *);
typedef void *(__cdecl *pFDICreate)(FCI_ALLOC, FCI_FREE, FDI_OPEN, FDI_READ, FDI_WRITE, FDI_CLOSE, FDI_SEEK, int, ERF_T *);
typedef BOOL (__cdecl *pFDICopy)(void *, char *, char *, int, FDI_NOTIFY, void *, void *);
typedef BOOL (__cdecl *pFDIDestroy)(void *);

struct mem_file {
    char name[128];
    unsigned char data[16384];
    size_t size;
    size_t pos;
    int in_use;
};

static struct mem_file g_cab_files[8];
static int g_cab_bad_ptr = 0;
static int g_cab_placed = 0;
static int g_cab_deleted = 0;
static int g_fdi_notifs = 0;
static unsigned char g_fdi_out[256];
static size_t g_fdi_out_len = 0;

static void *__cdecl cab_alloc(ULONG cb) { return HeapAlloc(GetProcessHeap(), 0, cb); }
static void __cdecl cab_free(void *p) { if (p) HeapFree(GetProcessHeap(), 0, p); }

static INT_PTR cab_find_or_open(const char *name, int create)
{
    int i;
    for (i = 0; i < 8; i++) {
        if (g_cab_files[i].in_use && strcmp(g_cab_files[i].name, name) == 0) {
            g_cab_files[i].pos = 0;
            if (create) g_cab_files[i].size = 0;
            return (INT_PTR)(i + 1);
        }
    }
    if (!create) return -1;
    for (i = 0; i < 8; i++) {
        if (!g_cab_files[i].in_use) {
            g_cab_files[i].in_use = 1;
            snprintf(g_cab_files[i].name, sizeof(g_cab_files[i].name), "%s", name);
            g_cab_files[i].size = 0;
            g_cab_files[i].pos = 0;
            return (INT_PTR)(i + 1);
        }
    }
    return -1;
}

static INT_PTR __cdecl fci_open(char *fn, int oflag, int pmode, int *err, void *pv)
{
    (void)pmode; (void)pv;
    if (!is_guest_addr(fn) || !is_guest_addr(err)) g_cab_bad_ptr++;
    *err = 0;
    return cab_find_or_open(fn, (oflag & 0x0100) != 0);
}
static UINT __cdecl fci_read(INT_PTR hf, void *buf, UINT cb, int *err, void *pv)
{
    (void)pv;
    if (!is_guest_addr(buf) || !is_guest_addr(err)) g_cab_bad_ptr++;
    *err = 0;
    if (hf < 1 || hf > 8) return (UINT)-1;
    struct mem_file *f = &g_cab_files[hf - 1];
    size_t avail = f->size > f->pos ? f->size - f->pos : 0;
    size_t n = cb < avail ? cb : avail;
    if (n) memcpy(buf, f->data + f->pos, n);
    f->pos += n;
    return (UINT)n;
}
static UINT __cdecl fci_write(INT_PTR hf, void *buf, UINT cb, int *err, void *pv)
{
    (void)pv;
    if (!is_guest_addr(buf) || !is_guest_addr(err)) g_cab_bad_ptr++;
    *err = 0;
    if (hf < 1 || hf > 8) return (UINT)-1;
    struct mem_file *f = &g_cab_files[hf - 1];
    if (f->pos + cb > sizeof(f->data)) return (UINT)-1;
    memcpy(f->data + f->pos, buf, cb);
    f->pos += cb;
    if (f->pos > f->size) f->size = f->pos;
    return cb;
}
static int __cdecl fci_close(INT_PTR hf, int *err, void *pv)
{
    (void)hf; (void)pv;
    if (!is_guest_addr(err)) g_cab_bad_ptr++;
    *err = 0;
    return 0;
}
static LONG __cdecl fci_seek(INT_PTR hf, LONG dist, int seektype, int *err, void *pv)
{
    (void)pv;
    if (!is_guest_addr(err)) g_cab_bad_ptr++;
    *err = 0;
    if (hf < 1 || hf > 8) return -1;
    struct mem_file *f = &g_cab_files[hf - 1];
    LONG npos = (seektype == 0) ? dist : (seektype == 1) ? (LONG)f->pos + dist : (LONG)f->size + dist;
    if (npos < 0) return -1;
    f->pos = (size_t)npos;
    return npos;
}
static int __cdecl fci_del(char *fn, int *err, void *pv)
{
    (void)pv;
    if (!is_guest_addr(fn) || !is_guest_addr(err)) g_cab_bad_ptr++;
    *err = 0;
    g_cab_deleted++;
    return 0;
}
static BOOL __cdecl fci_gettemp(char *fn, int cb, void *pv)
{
    (void)pv;
    if (!is_guest_addr(fn)) g_cab_bad_ptr++;
    snprintf(fn, (size_t)cb, "tmp_scratch.cab");
    return TRUE;
}
static int __cdecl fci_placed(CCAB_T *ccab, char *fn, LONG cb, BOOL cont, void *pv)
{
    (void)cb; (void)cont; (void)pv;
    if (!is_guest_addr(ccab) || !is_guest_addr(fn)) g_cab_bad_ptr++;
    g_cab_placed++;
    return 0;
}
static LONG __cdecl fci_status(UINT type, ULONG cb1, ULONG cb2, void *pv)
{
    (void)type; (void)cb1; (void)cb2; (void)pv;
    return 0;
}
static BOOL __cdecl fci_nextcab(CCAB_T *ccab, ULONG cb, void *pv)
{
    (void)cb; (void)pv;
    if (!is_guest_addr(ccab)) g_cab_bad_ptr++;
    return TRUE;
}
static INT_PTR __cdecl fci_openinfo(char *fn, USHORT *dt, USHORT *tm, USHORT *at, int *err, void *pv)
{
    (void)pv;
    if (!is_guest_addr(fn) || !is_guest_addr(dt) || !is_guest_addr(tm) ||
        !is_guest_addr(at) || !is_guest_addr(err))
        g_cab_bad_ptr++;
    *dt = 0; *tm = 0; *at = 0; *err = 0;
    return cab_find_or_open(fn, 0);
}

static INT_PTR __cdecl fdi_open(char *fn, int oflag, int pmode)
{
    (void)oflag; (void)pmode;
    if (!is_guest_addr(fn)) g_cab_bad_ptr++;
    return cab_find_or_open(fn, 0);
}
static UINT __cdecl fdi_read(INT_PTR hf, void *buf, UINT cb)
{
    int err = 0;
    if (!is_guest_addr(buf)) g_cab_bad_ptr++;
    return fci_read(hf, buf, cb, &err, NULL);
}
static UINT __cdecl fdi_write(INT_PTR hf, void *buf, UINT cb)
{
    (void)hf;
    if (!is_guest_addr(buf)) g_cab_bad_ptr++;
    if (g_fdi_out_len + cb <= sizeof(g_fdi_out)) {
        memcpy(g_fdi_out + g_fdi_out_len, buf, cb);
        g_fdi_out_len += cb;
    }
    return cb;
}
static int __cdecl fdi_close(INT_PTR hf) { (void)hf; return 0; }
static LONG __cdecl fdi_seek(INT_PTR hf, LONG dist, int seektype)
{
    int err = 0;
    return fci_seek(hf, dist, seektype, &err, NULL);
}
static INT_PTR __cdecl fdi_notify(int fdint, FDINOTIF_T *pfdin)
{
    g_fdi_notifs++;
    if (!is_guest_addr(pfdin)) g_cab_bad_ptr++;
    if (pfdin->psz1 && !is_guest_addr(pfdin->psz1)) g_cab_bad_ptr++;
    if (pfdin->psz2 && !is_guest_addr(pfdin->psz2)) g_cab_bad_ptr++;
    if (pfdin->psz3 && !is_guest_addr(pfdin->psz3)) g_cab_bad_ptr++;
    if (fdint == 2 /* fdintCOPY_FILE */) return 99;
    if (fdint == 3 /* fdintCLOSE_FILE_INFO */) return TRUE;
    return 0;
}

static void test_cabinet(void)
{
    HMODULE hm = LoadLibraryA("cabinet.dll");
    CHECK(hm != NULL, "LoadLibrary(cabinet.dll) failed");
    if (!hm) return;
    pFCICreate fnFCICreate = (pFCICreate)GetProcAddress(hm, "FCICreate");
    pFCIAddFile fnFCIAddFile = (pFCIAddFile)GetProcAddress(hm, "FCIAddFile");
    pFCIFlushCabinet fnFCIFlush = (pFCIFlushCabinet)GetProcAddress(hm, "FCIFlushCabinet");
    pFCIDestroy fnFCIDestroy = (pFCIDestroy)GetProcAddress(hm, "FCIDestroy");
    pFDICreate fnFDICreate = (pFDICreate)GetProcAddress(hm, "FDICreate");
    pFDICopy fnFDICopy = (pFDICopy)GetProcAddress(hm, "FDICopy");
    pFDIDestroy fnFDIDestroy = (pFDIDestroy)GetProcAddress(hm, "FDIDestroy");
    CHECK(fnFCICreate && fnFCIAddFile && fnFCIFlush && fnFCIDestroy && fnFDICreate && fnFDICopy && fnFDIDestroy,
          "cabinet exports missing");

    memset(g_cab_files, 0, sizeof(g_cab_files));
    g_cab_bad_ptr = 0; g_cab_placed = 0; g_cab_deleted = 0;
    g_fdi_notifs = 0; g_fdi_out_len = 0;

    /* Seed source file in memory */
    const char *payload = "Hello Cabinet Guest Staging 1440!";
    INT_PTR src_h = cab_find_or_open("src.txt", 1);
    memcpy(g_cab_files[src_h - 1].data, payload, strlen(payload));
    g_cab_files[src_h - 1].size = strlen(payload);

    ERF_T erf = {0};
    CCAB_T ccab;
    memset(&ccab, 0, sizeof(ccab));
    ccab.cb = 1000000;
    ccab.cbFolderThresh = 1000000;
    strcpy(ccab.szCabPath, "dir\\");
    strcpy(ccab.szCab, "out.cab");
    strcpy(ccab.szDisk, "Disk1");

    void *hfci = fnFCICreate(&erf, fci_placed, cab_alloc, cab_free, fci_open, fci_read,
                             fci_write, fci_close, fci_seek, fci_del, fci_gettemp, &ccab, NULL);
    CHECK(hfci != NULL, "FCICreate failed: oper=%d", erf.erfOper);
    if (hfci) {
        char src_name[] = "src.txt";
        char cab_name[] = "hello.txt";
        BOOL ok = fnFCIAddFile(hfci, src_name, cab_name, FALSE, fci_nextcab, fci_status, fci_openinfo, 0);
        CHECK(ok, "FCIAddFile failed: oper=%d", erf.erfOper);
        ok = fnFCIFlush(hfci, FALSE, fci_nextcab, fci_status);
        CHECK(ok, "FCIFlushCabinet failed: oper=%d", erf.erfOper);
        ok = fnFCIDestroy(hfci);
        CHECK(ok, "FCIDestroy failed");
    }
    CHECK(g_cab_placed == 1 && g_cab_deleted == 1, "FCI placed=%d deleted=%d", g_cab_placed, g_cab_deleted);

    ERF_T ferf = {0};
    void *hfdi = fnFDICreate(cab_alloc, cab_free, fdi_open, fdi_read, fdi_write, fdi_close, fdi_seek, -1, &ferf);
    CHECK(hfdi != NULL, "FDICreate failed");
    if (hfdi) {
        char cab[] = "out.cab";
        char dir[] = "dir\\";
        BOOL ok = fnFDICopy(hfdi, cab, dir, 0, fdi_notify, NULL, NULL);
        CHECK(ok, "FDICopy failed: oper=%d", ferf.erfOper);
        fnFDIDestroy(hfdi);
    }
    CHECK(g_fdi_notifs >= 3, "FDI notifs=%d", g_fdi_notifs);
    CHECK(g_fdi_out_len == strlen(payload) && memcmp(g_fdi_out, payload, g_fdi_out_len) == 0,
          "FDI extracted payload mismatch (len=%zu)", g_fdi_out_len);
    CHECK(g_cab_bad_ptr == 0, "cabinet non-guest callback ptrs=%d", g_cab_bad_ptr);
    FreeLibrary(hm);
}

/* ---- 4. SIB-H16CB2-21: dbghelp.dll callbacks ---- */
typedef BOOL (WINAPI *pSymInitialize)(HANDLE, PCSTR, BOOL);
typedef BOOL (WINAPI *pSymCleanup)(HANDLE);
typedef BOOL (WINAPI *pSymEnumerateModules64)(HANDLE, BOOL (WINAPI *)(PCSTR, DWORD64, PVOID), PVOID);
typedef BOOL (WINAPI *pSymEnumerateModulesW64)(HANDLE, BOOL (WINAPI *)(PCWSTR, DWORD64, PVOID), PVOID);
typedef BOOL (WINAPI *pEnumerateLoadedModules64)(HANDLE, BOOL (WINAPI *)(PCSTR, DWORD64, ULONG, PVOID), PVOID);
typedef BOOL (WINAPI *pEnumerateLoadedModulesW64)(HANDLE, BOOL (WINAPI *)(PCWSTR, DWORD64, ULONG, PVOID), PVOID);
typedef BOOL (WINAPI *pSymEnumerateSymbols64)(HANDLE, DWORD64, BOOL (WINAPI *)(PCSTR, DWORD64, ULONG, PVOID), PVOID);
typedef BOOL (WINAPI *pSymEnumerateSymbolsW64)(HANDLE, DWORD64, BOOL (WINAPI *)(PCWSTR, DWORD64, ULONG, PVOID), PVOID);
typedef BOOL (WINAPI *pEnumDirTree)(HANDLE, PCSTR, PCSTR, PSTR, BOOL (WINAPI *)(PCSTR, PVOID), PVOID);
typedef BOOL (WINAPI *pEnumDirTreeW)(HANDLE, PCWSTR, PCWSTR, PWSTR, BOOL (WINAPI *)(PCWSTR, PVOID), PVOID);
typedef BOOL (WINAPI *pSymFindFileInPath)(HANDLE, PCSTR, PCSTR, PVOID, DWORD, DWORD, DWORD, PSTR, BOOL (WINAPI *)(PCSTR, PVOID), PVOID);
typedef BOOL (WINAPI *pSymFindFileInPathW)(HANDLE, PCWSTR, PCWSTR, PVOID, DWORD, DWORD, DWORD, PWSTR, BOOL (WINAPI *)(PCWSTR, PVOID), PVOID);
typedef HANDLE (WINAPI *pFindDebugInfoFileEx)(PCSTR, PCSTR, PSTR, BOOL (WINAPI *)(HANDLE, PCSTR, PVOID), PVOID);
typedef void (WINAPI *pWinDbgExtensionDllInit)(void *, WORD, WORD);
typedef void (WINAPI *pWdbgCmd)(HANDLE, HANDLE, ULONG64, ULONG, PCSTR);
typedef BOOL (WINAPI *pMiniDumpWriteDump)(HANDLE, DWORD, HANDLE, ULONG, void *, void *, void *);

#pragma pack(push, 4)
struct md_cb_module {
    PWCHAR FullPath;
    ULONG64 BaseOfImage;
    ULONG SizeOfImage;
    ULONG CheckSum;
    ULONG TimeDateStamp;
    VS_FIXEDFILEINFO VersionInfo;
    PVOID CvRecord;
    ULONG SizeOfCvRecord;
    PVOID MiscRecord;
    ULONG SizeOfMiscRecord;
};
struct md_cb_input {
    ULONG ProcessId;
    HANDLE ProcessHandle;
    ULONG CallbackType;
    union {
        struct md_cb_module Module;
        unsigned char pad[1536];
    };
};
struct md_cb_info {
    BOOL (WINAPI *CallbackRoutine)(PVOID, struct md_cb_input *, PVOID);
    PVOID CallbackParam;
};
#pragma pack(pop)

struct md_cb_state {
    int mod_calls;
    int bad_fullpath;
    int bad_cv;
};

static BOOL WINAPI minidump_mod_cb(PVOID param, struct md_cb_input *in, PVOID out)
{
    struct md_cb_state *s = (struct md_cb_state *)param;
    (void)out;
    if (in && in->CallbackType == 0 /* ModuleCallback */) {
        s->mod_calls++;
        if (!in->Module.FullPath || !is_guest_addr(in->Module.FullPath)) s->bad_fullpath++;
        if (in->Module.CvRecord && !is_guest_addr(in->Module.CvRecord)) s->bad_cv++;
    }
    return TRUE;
}

struct wdbg_apis_hdr {
    ULONG nSize;
    void (__cdecl *lpOutputRoutine)(const char *, ...);
    ULONG64 (WINAPI *lpGetExpressionRoutine)(const char *);
};

struct dbg_cb_cnt {
    int calls;
    int bad;
};

static BOOL WINAPI dbg_mod64_a(PCSTR name, DWORD64 base, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    (void)base;
    c->calls++;
    if (!name || !is_guest_addr(name)) c->bad++;
    return c->calls < 4;
}
static BOOL WINAPI dbg_mod64_w(PCWSTR name, DWORD64 base, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    (void)base;
    c->calls++;
    if (!name || !is_guest_addr(name)) c->bad++;
    return c->calls < 4;
}
static BOOL WINAPI dbg_loaded64_a(PCSTR name, DWORD64 base, ULONG sz, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    (void)base; (void)sz;
    c->calls++;
    if (!name || !is_guest_addr(name)) c->bad++;
    return c->calls < 4;
}
static BOOL WINAPI dbg_loaded64_w(PCWSTR name, DWORD64 base, ULONG sz, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    (void)base; (void)sz;
    c->calls++;
    if (!name || !is_guest_addr(name)) c->bad++;
    return c->calls < 4;
}
static BOOL WINAPI dbg_sym64_a(PCSTR name, DWORD64 addr, ULONG sz, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    (void)addr; (void)sz;
    c->calls++;
    if (!name || !is_guest_addr(name)) c->bad++;
    return c->calls < 4;
}
static BOOL WINAPI dbg_sym64_w(PCWSTR name, DWORD64 addr, ULONG sz, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    (void)addr; (void)sz;
    c->calls++;
    if (!name || !is_guest_addr(name)) c->bad++;
    return c->calls < 4;
}
static BOOL WINAPI dbg_dir_a(PCSTR path, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    c->calls++;
    if (!path || !is_guest_addr(path)) c->bad++;
    return TRUE; /* stop/accept */
}
static BOOL WINAPI dbg_dir_w(PCWSTR path, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    c->calls++;
    if (!path || !is_guest_addr(path)) c->bad++;
    return TRUE;
}
static BOOL WINAPI dbg_ffip_a(PCSTR path, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    c->calls++;
    if (!path || !is_guest_addr(path)) c->bad++;
    return FALSE; /* accept & stop */
}
static BOOL WINAPI dbg_ffip_w(PCWSTR path, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    c->calls++;
    if (!path || !is_guest_addr(path)) c->bad++;
    return FALSE;
}
static BOOL WINAPI dbg_fdi_a(HANDLE hf, PCSTR path, PVOID ctx)
{
    struct dbg_cb_cnt *c = (struct dbg_cb_cnt *)ctx;
    (void)hf;
    c->calls++;
    if (!path || !is_guest_addr(path)) c->bad++;
    return TRUE;
}

static int g_wdbg_out_calls = 0, g_wdbg_out_bad = 0;
static int g_wdbg_eval_calls = 0, g_wdbg_eval_bad = 0;

static void __cdecl wdbg_out_cb(const char *fmt, ...)
{
    va_list ap;
    const char *arg = NULL;
    g_wdbg_out_calls++;
    if (!fmt || !is_guest_addr(fmt)) g_wdbg_out_bad++;
    va_start(ap, fmt);
    if (fmt && strcmp(fmt, "%s") == 0) {
        arg = va_arg(ap, const char *);
        if (!arg || !is_guest_addr(arg)) g_wdbg_out_bad++;
    }
    va_end(ap);
}

static ULONG64 WINAPI wdbg_eval_cb(const char *expr)
{
    g_wdbg_eval_calls++;
    if (!expr || !is_guest_addr(expr)) g_wdbg_eval_bad++;
    return 0;
}

static void test_dbghelp(void)
{
    HMODULE hm = LoadLibraryA("dbghelp.dll");
    CHECK(hm != NULL, "LoadLibrary(dbghelp.dll) failed");
    if (!hm) return;

    pSymInitialize fnInit = (pSymInitialize)GetProcAddress(hm, "SymInitialize");
    pSymCleanup fnClean = (pSymCleanup)GetProcAddress(hm, "SymCleanup");
    pSymEnumerateModules64 fnModA = (pSymEnumerateModules64)GetProcAddress(hm, "SymEnumerateModules64");
    pSymEnumerateModulesW64 fnModW = (pSymEnumerateModulesW64)GetProcAddress(hm, "SymEnumerateModulesW64");
    pEnumerateLoadedModules64 fnLoadA = (pEnumerateLoadedModules64)GetProcAddress(hm, "EnumerateLoadedModules64");
    pEnumerateLoadedModulesW64 fnLoadW = (pEnumerateLoadedModulesW64)GetProcAddress(hm, "EnumerateLoadedModulesW64");
    pSymEnumerateSymbols64 fnSymA = (pSymEnumerateSymbols64)GetProcAddress(hm, "SymEnumerateSymbols64");
    pSymEnumerateSymbolsW64 fnSymW = (pSymEnumerateSymbolsW64)GetProcAddress(hm, "SymEnumerateSymbolsW64");
    pEnumDirTree fnDirA = (pEnumDirTree)GetProcAddress(hm, "EnumDirTree");
    pEnumDirTreeW fnDirW = (pEnumDirTreeW)GetProcAddress(hm, "EnumDirTreeW");
    pSymFindFileInPath fnFfipA = (pSymFindFileInPath)GetProcAddress(hm, "SymFindFileInPath");
    pSymFindFileInPathW fnFfipW = (pSymFindFileInPathW)GetProcAddress(hm, "SymFindFileInPathW");
    pFindDebugInfoFileEx fnFdiA = (pFindDebugInfoFileEx)GetProcAddress(hm, "FindDebugInfoFileEx");
    pWinDbgExtensionDllInit fnWdbgInit = (pWinDbgExtensionDllInit)GetProcAddress(hm, "WinDbgExtensionDllInit");
    pWdbgCmd fnLmi = (pWdbgCmd)GetProcAddress(hm, "lmi");

    HANDLE proc = GetCurrentProcess();
    CHECK(fnInit && fnInit(proc, NULL, TRUE), "SymInitialize failed");

    struct dbg_cb_cnt c = {0};
    if (fnModA) {
        c.calls = c.bad = 0;
        CHECK(fnModA(proc, dbg_mod64_a, &c) && c.calls >= 1 && c.bad == 0,
              "SymEnumerateModules64 calls=%d bad=%d", c.calls, c.bad);
    }
    if (fnModW) {
        c.calls = c.bad = 0;
        CHECK(fnModW(proc, dbg_mod64_w, &c) && c.calls >= 1 && c.bad == 0,
              "SymEnumerateModulesW64 calls=%d bad=%d", c.calls, c.bad);
    }
    if (fnLoadA) {
        c.calls = c.bad = 0;
        CHECK(fnLoadA(proc, dbg_loaded64_a, &c) && c.calls >= 1 && c.bad == 0,
              "EnumerateLoadedModules64 calls=%d bad=%d", c.calls, c.bad);
    }
    if (fnLoadW) {
        c.calls = c.bad = 0;
        CHECK(fnLoadW(proc, dbg_loaded64_w, &c) && c.calls >= 1 && c.bad == 0,
              "EnumerateLoadedModulesW64 calls=%d bad=%d", c.calls, c.bad);
    }
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (k32 && fnSymA) {
        c.calls = c.bad = 0;
        CHECK(fnSymA(proc, (DWORD64)(uintptr_t)k32, dbg_sym64_a, &c) && c.calls >= 1 && c.bad == 0,
              "SymEnumerateSymbols64 calls=%d bad=%d", c.calls, c.bad);
    }
    if (k32 && fnSymW) {
        c.calls = c.bad = 0;
        CHECK(fnSymW(proc, (DWORD64)(uintptr_t)k32, dbg_sym64_w, &c) && c.calls >= 1 && c.bad == 0,
              "SymEnumerateSymbolsW64 calls=%d bad=%d", c.calls, c.bad);
    }

    /* Temp directory + file for EnumDirTree / SymFindFileInPath / FindDebugInfoFileEx */
    char tdir[MAX_PATH] = {0}, subdir[MAX_PATH] = {0}, fpath[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tdir);
    snprintf(subdir, sizeof(subdir), "%s\\tt_sibu32_%lu", tdir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(subdir, NULL);
    snprintf(fpath, sizeof(fpath), "%s\\probe1440.pdb", subdir);
    HANDLE tf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (tf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(tf, "PDB", 3, &wr, NULL);
        CloseHandle(tf);
    }
    WCHAR wsubdir[MAX_PATH] = {0}, wout[MAX_PATH] = {0};
    MultiByteToWideChar(CP_ACP, 0, subdir, -1, wsubdir, MAX_PATH);
    char aout[MAX_PATH] = {0};

    if (fnDirA) {
        c.calls = c.bad = 0;
        CHECK(fnDirA(proc, subdir, "probe1440.pdb", aout, dbg_dir_a, &c) && c.calls >= 1 && c.bad == 0,
              "EnumDirTree calls=%d bad=%d", c.calls, c.bad);
    }
    if (fnDirW) {
        c.calls = c.bad = 0;
        CHECK(fnDirW(proc, wsubdir, L"probe1440.pdb", wout, dbg_dir_w, &c) && c.calls >= 1 && c.bad == 0,
              "EnumDirTreeW calls=%d bad=%d", c.calls, c.bad);
    }
    if (fnFfipA) {
        c.calls = c.bad = 0;
        CHECK(fnFfipA(proc, subdir, "probe1440.pdb", NULL, 0, 0, 0, aout, dbg_ffip_a, &c) && c.calls >= 1 && c.bad == 0,
              "SymFindFileInPath calls=%d bad=%d", c.calls, c.bad);
    }
    if (fnFfipW) {
        c.calls = c.bad = 0;
        CHECK(fnFfipW(proc, wsubdir, L"probe1440.pdb", NULL, 0, 0, 0, wout, dbg_ffip_w, &c) && c.calls >= 1 && c.bad == 0,
              "SymFindFileInPathW calls=%d bad=%d", c.calls, c.bad);
    }
    if (fnFdiA) {
        c.calls = c.bad = 0;
        HANDLE fh = fnFdiA("probe1440.pdb", subdir, aout, dbg_fdi_a, &c);
        CHECK(fh != NULL && c.calls >= 1 && c.bad == 0,
              "FindDebugInfoFileEx fh=%p calls=%d bad=%d", fh, c.calls, c.bad);
        if (fh) CloseHandle(fh);
    }

    DeleteFileA(fpath);
    RemoveDirectoryA(subdir);

    if (fnWdbgInit && fnLmi) {
        struct wdbg_apis_hdr hdr;
        hdr.nSize = sizeof(hdr);
        hdr.lpOutputRoutine = wdbg_out_cb;
        hdr.lpGetExpressionRoutine = wdbg_eval_cb;
        g_wdbg_out_calls = g_wdbg_out_bad = 0;
        g_wdbg_eval_calls = g_wdbg_eval_bad = 0;
        fnWdbgInit(&hdr, 1, 0);
        fnLmi(proc, GetCurrentThread(), 0, 0, "nonexistent_mod_sym");
        CHECK(g_wdbg_eval_calls >= 1 && g_wdbg_eval_bad == 0,
              "wdbg_eval calls=%d bad=%d", g_wdbg_eval_calls, g_wdbg_eval_bad);
        CHECK(g_wdbg_out_calls >= 1 && g_wdbg_out_bad == 0,
              "wdbg_out calls=%d bad=%d", g_wdbg_out_calls, g_wdbg_out_bad);
    }

    pMiniDumpWriteDump fnMd = (pMiniDumpWriteDump)GetProcAddress(hm, "MiniDumpWriteDump");
    if (fnMd) {
        char dmp_path[MAX_PATH] = {0};
        snprintf(dmp_path, sizeof(dmp_path), "%s\\tt_sibu32_%lu.dmp", tdir, (unsigned long)GetCurrentProcessId());
        HANDLE df = CreateFileA(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(df != INVALID_HANDLE_VALUE, "CreateFileA(%s) failed", dmp_path);
        if (df != INVALID_HANDLE_VALUE) {
            struct md_cb_state ms = {0};
            struct md_cb_info ci;
            ci.CallbackRoutine = minidump_mod_cb;
            ci.CallbackParam = &ms;
            BOOL ok = fnMd(proc, GetCurrentProcessId(), df, 0 /* MiniDumpNormal */, NULL, NULL, &ci);
            CHECK(ok, "MiniDumpWriteDump failed: 0x%08lx", GetLastError());
            CHECK(ms.mod_calls >= 1, "MiniDump ModuleCallback calls=%d", ms.mod_calls);
            CHECK(ms.bad_fullpath == 0 && ms.bad_cv == 0,
                  "MiniDump ModuleCallback non-guest ptrs: fullpath=%d cv=%d", ms.bad_fullpath, ms.bad_cv);
            CloseHandle(df);
            DeleteFileA(dmp_path);
        }
    }

    if (fnClean) fnClean(proc);
    FreeLibrary(hm);
}

/* ---- 5. sib-scan-nw-perf: msvcrt/ucrtbase functional checks ---- */
static void test_msvcrt_leaves(void)
{
    HMODULE msv = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(msv && ucrt, "LoadLibrary msvcrt/ucrtbase failed");
    if (!msv || !ucrt) return;

    typedef double (__cdecl *pFabs)(double);
    typedef int (__cdecl *pMemicmp)(const void *, const void *, size_t);
    typedef int (__cdecl *pMemicmpL)(const void *, const void *, size_t, void *);
    typedef int (__cdecl *pIsnan)(double);
    typedef int (__cdecl *pFinite)(double);
    typedef unsigned (__cdecl *pRot)(unsigned, int);
    typedef uint64_t (__cdecl *pRot64)(uint64_t, int);
    typedef int (__cdecl *pCtypeL)(int, void *);
    typedef int (__cdecl *pGetErrno)(int *);
    typedef ULONG *(__cdecl *pDosErrno)(void);
    typedef int (__cdecl *pGetDosErrno)(ULONG *);
    typedef int (__cdecl *pSetDosErrno)(ULONG);

    pFabs u_fabs = (pFabs)GetProcAddress(ucrt, "fabs");
    CHECK(u_fabs && u_fabs(-3.5) == 3.5 && u_fabs(0.0) == 0.0, "ucrt fabs failed");

    pMemicmp m_mi = (pMemicmp)GetProcAddress(msv, "_memicmp");
    pMemicmp u_mi = (pMemicmp)GetProcAddress(ucrt, "_memicmp");
    pMemicmpL u_mil = (pMemicmpL)GetProcAddress(ucrt, "_memicmp_l");
    CHECK(m_mi && u_mi && u_mil, "memicmp exports missing");
    if (m_mi && u_mi && u_mil) {
        const char a[] = "HelloWorld0123456789ABCDEF";
        const char b[] = "helloworld0123456789abcdef";
        const char c[] = "helloworld0123456789abcdeZ";
        CHECK(m_mi(a, b, sizeof(a) - 1) == 0, "msvcrt _memicmp eq");
        CHECK(u_mi(a, b, sizeof(a) - 1) == 0, "ucrt _memicmp eq");
        CHECK(u_mil(a, b, sizeof(a) - 1, NULL) == 0, "ucrt _memicmp_l eq");
        CHECK(u_mi(a, c, sizeof(a) - 1) < 0, "ucrt _memicmp lt");
        CHECK(u_mi(c, a, sizeof(a) - 1) > 0, "ucrt _memicmp gt");
        CHECK(u_mi("ABC", "abd", 3) < 0, "ucrt _memicmp short lt");
        CHECK(u_mi(NULL, NULL, 0) == 0, "ucrt _memicmp null 0");
    }

    pIsnan fnIsnan = (pIsnan)GetProcAddress(msv, "_isnan");
    pFinite fnFin = (pFinite)GetProcAddress(msv, "_finite");
    CHECK(fnIsnan && fnFin && !fnIsnan(1.0) && fnIsnan(NAN) && fnFin(1.0) && !fnFin(INFINITY),
          "_isnan/_finite failed");

    pRot fnRotl = (pRot)GetProcAddress(msv, "_rotl");
    pRot64 fnRotr64 = (pRot64)GetProcAddress(msv, "_rotr64");
    CHECK(fnRotl && fnRotl(0x12345678u, 4) == 0x23456781u, "_rotl failed");
    CHECK(fnRotr64 && fnRotr64(0x0123456789ABCDEFull, 8) == 0xEF0123456789ABCDull, "_rotr64 failed");

    pCtypeL fnAlnum = (pCtypeL)GetProcAddress(ucrt, "_isalnum_l");
    pCtypeL fnXdig = (pCtypeL)GetProcAddress(ucrt, "_isxdigit_l");
    CHECK(fnAlnum && fnAlnum('A', NULL) && !fnAlnum('!', NULL), "_isalnum_l failed");
    CHECK(fnXdig && fnXdig('f', NULL) && !fnXdig('g', NULL), "_isxdigit_l failed");

    pGetErrno fnGe = (pGetErrno)GetProcAddress(ucrt, "_get_errno");
    pDosErrno fnDe = (pDosErrno)GetProcAddress(ucrt, "__doserrno");
    pGetDosErrno fnGde = (pGetDosErrno)GetProcAddress(ucrt, "_get_doserrno");
    pSetDosErrno fnSde = (pSetDosErrno)GetProcAddress(ucrt, "_set_doserrno");
    int ev = -1;
    ULONG dv = 0;
    CHECK(fnGe && fnGe(&ev) == 0, "_get_errno failed");
    CHECK(fnSde && fnSde(12345) == 0 && fnDe && *fnDe() == 12345 && fnGde && fnGde(&dv) == 0 && dv == 12345,
          "doserrno leaf exports failed");

    FreeLibrary(ucrt);
    FreeLibrary(msv);
}

/* ---- 6. SIB-H16CB2-11: SendMessageCallback{W,A} & SENT_REPLY ---- */
static volatile int g_smc_called = 0;
static volatile ULONG_PTR g_smc_data = 0;
static volatile LRESULT g_smc_res = 0;

static VOID CALLBACK valid_async_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    g_smc_called++;
    g_smc_data = data;
    g_smc_res = res;
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 77) return (LRESULT)(w + 100);
    if (m == WM_USER + 78) {
        /* Make callback page non-executable BEFORE returning so SENT_REPLY sees an NX cb! */
        DWORD old = 0;
        VirtualProtect((LPVOID)(uintptr_t)l, 4096, PAGE_READWRITE, &old);
        return 555;
    }
    return DefWindowProcW(h, m, w, l);
}

struct wthread_ctx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    HWND hwnd;
};

static DWORD WINAPI worker_wnd_thread(LPVOID arg)
{
    struct wthread_ctx *ctx = (struct wthread_ctx *)arg;
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_SIBU32_1440_WND";
    RegisterClassW(&wc);
    ctx->hwnd = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
                                HWND_MESSAGE, NULL, wc.hInstance, NULL);
    SetEvent(ctx->ready_ev);
    MSG msg;
    while (WaitForSingleObject(ctx->stop_ev, 0) != WAIT_OBJECT_0) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        MsgWaitForMultipleObjects(1, &ctx->stop_ev, FALSE, 200, QS_ALLINPUT);
    }
    if (ctx->hwnd) DestroyWindow(ctx->hwnd);
    return 0;
}

static void test_send_message_callback(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_SIBU32_1440_LOCAL";
    RegisterClassW(&wc);
    HWND hlocal = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 0, 0,
                                  HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(hlocal != NULL, "CreateWindowExW local failed");
    if (!hlocal) return;

    /* Allocate RW (non-executable) page with a ret opcode */
    unsigned char *rw_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_page != NULL, "VirtualAlloc RW failed");
    if (rw_page) rw_page[0] = 0xC3;

    /* Same-thread valid callback and NULL callback still work */
    g_smc_called = 0; g_smc_data = 0; g_smc_res = 0;
    CHECK(SendMessageCallbackW(hlocal, WM_USER + 77, 23, 0, valid_async_cb, 0xBEEF),
          "SendMessageCallbackW valid same-thread failed");
    CHECK(g_smc_called == 1 && g_smc_data == 0xBEEF && g_smc_res == 123,
          "valid same-thread cb: called=%d data=%Ix res=%Id", g_smc_called, (size_t)g_smc_data, (intptr_t)g_smc_res);
    CHECK(SendMessageCallbackW(hlocal, WM_USER + 77, 1, 0, NULL, 0),
          "SendMessageCallbackW NULL cb failed");
    CHECK(SendMessageCallbackA(hlocal, WM_USER + 77, 1, 0, NULL, 1),
          "SendMessageCallbackA NULL cb data=1 failed");

    /* Same-thread non-executable callback MUST fail cleanly with ERROR_INVALID_PARAMETER (no NX jump!) */
    if (rw_page) {
        SetLastError(0);
        BOOL rW = SendMessageCallbackW(hlocal, WM_USER + 77, 5, 0, (SENDASYNCPROC)(uintptr_t)rw_page, 7);
        DWORD eW = GetLastError();
        CHECK(!rW && eW == ERROR_INVALID_PARAMETER,
              "SendMessageCallbackW(NX) r=%d err=%lu", rW, eW);

        SetLastError(0);
        BOOL rA = SendMessageCallbackA(hlocal, WM_USER + 77, 5, 0, (SENDASYNCPROC)(uintptr_t)rw_page, 7);
        DWORD eA = GetLastError();
        CHECK(!rA && eA == ERROR_INVALID_PARAMETER,
              "SendMessageCallbackA(NX) r=%d err=%lu", rA, eA);
    }

    /* Cross-thread window for SENT_REPLY tests */
    struct wthread_ctx wctx = {0};
    wctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wctx.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ht = CreateThread(NULL, 0, worker_wnd_thread, &wctx, 0, NULL);
    CHECK(ht != NULL, "CreateThread failed");
    if (ht) {
        WaitForSingleObject(wctx.ready_ev, 5000);
        CHECK(wctx.hwnd != NULL, "worker hwnd failed");
        if (wctx.hwnd) {
            /* 1. Cross-thread valid callback */
            g_smc_called = 0; g_smc_data = 0; g_smc_res = 0;
            CHECK(SendMessageCallbackW(wctx.hwnd, WM_USER + 77, 50, 0, valid_async_cb, 0xCAFE),
                  "cross-thread valid SendMessageCallbackW failed");
            DWORD t0 = GetTickCount();
            MSG msg;
            while (!g_smc_called && GetTickCount() - t0 < 3000) {
                PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
                Sleep(5);
            }
            CHECK(g_smc_called == 1 && g_smc_data == 0xCAFE && g_smc_res == 150,
                  "cross-thread valid cb: called=%d data=%Ix res=%Id",
                  g_smc_called, (size_t)g_smc_data, (intptr_t)g_smc_res);

            /* 2. Cross-thread bad callback rejected immediately */
            if (rw_page) {
                SetLastError(0);
                BOOL rX = SendMessageCallbackW(wctx.hwnd, WM_USER + 77, 1, 0, (SENDASYNCPROC)(uintptr_t)rw_page, 9);
                CHECK(!rX && GetLastError() == ERROR_INVALID_PARAMETER,
                      "cross-thread NX SendMessageCallbackW r=%d err=%lu", rX, GetLastError());
            }

            /* 3. Cross-thread callback valid at send time, flipped to PAGE_READWRITE before SENT_REPLY! */
            unsigned char *flip_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            CHECK(flip_page != NULL, "VirtualAlloc RWX failed");
            if (flip_page) {
                /* x64: ret; i386 stdcall(4 args = 16B): ret 16 */
#ifdef _WIN64
                flip_page[0] = 0xC3;
#else
                flip_page[0] = 0xC2; flip_page[1] = 0x10; flip_page[2] = 0x00;
#endif
                CHECK(SendMessageCallbackW(wctx.hwnd, WM_USER + 78, 0, (LPARAM)(uintptr_t)flip_page,
                                           (SENDASYNCPROC)(uintptr_t)flip_page, 0x1234),
                      "cross-thread flip SendMessageCallbackW failed");
                /* Wait until worker has processed WM_USER+78 (sync SendMessage acts as fence) */
                CHECK(SendMessageW(wctx.hwnd, WM_USER + 77, 1, 0) == 101, "sync fence failed");
                /* Now pump our queue: SENT_REPLY sees flip_page is now PAGE_READWRITE -> must NOT crash! */
                PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
                VirtualFree(flip_page, 0, MEM_RELEASE);
            }
        }
        SetEvent(wctx.stop_ev);
        WaitForSingleObject(ht, 5000);
        CloseHandle(ht);
    }
    CloseHandle(wctx.ready_ev);
    CloseHandle(wctx.stop_ev);
    if (rw_page) VirtualFree(rw_page, 0, MEM_RELEASE);
    DestroyWindow(hlocal);
}

int main(void)
{
    test_dsound_enum();
    test_imagehlp();
    test_cabinet();
    test_dbghelp();
    test_msvcrt_leaves();
    test_send_message_callback();
    if (g_fail) {
        fprintf(stderr, "TEST_H16_SIBU32_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H16_SIBU32_1440 OK\n");
    return 0;
}
