/*
 * sweep274_oracle.c - suite "q1440sysfiles": what a program sees of the system's own files and modules, and whether the answers fit together.
 *   modules  NtQuerySystemInformation classes 11 and 77 against the header of the file each entry names, with and without SeDebugPrivilege
 *   disk     headers, directories, export name and version resource of system files, read from the disk
 *   memory   the same headers of the loaded modules
 *   views    a loaded module against a SEC_IMAGE view of its file and against its \KnownDlls section
 *   names    the loader's names and values of the loaded system modules
 *   trust    WinVerifyTrust by file and by catalog
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "version.lib")

static char o_[5800];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
typedef struct { USHORT n, m; WCHAR *b; } Str; typedef struct { ULONG len; HANDLE root; Str *name; ULONG at; void *sd, *q; } Oa;
typedef LONG(WINAPI *qsi_t)(int, void *, ULONG, ULONG *);
typedef struct { HANDLE section; void *mapped, *base; ULONG size, flags; USHORT load, init, count, off; char path[256]; } Mod;
typedef struct { USHORT next; Mod m; ULONG checksum, stamp; void *def; } ModEx;

/* ---- a PE image, as a file or loaded ---- */
typedef struct { const BYTE *b; DWORD n; int mem; const IMAGE_NT_HEADERS32 *nt; const IMAGE_NT_HEADERS64 *n6; const IMAGE_SECTION_HEADER *s; int ns; const IMAGE_DATA_DIRECTORY *d; DWORD nd; } Pe;
static int pe_open(Pe *p, const void *b, DWORD n, int mem)
{
    const IMAGE_DOS_HEADER *z = b; memset(p, 0, sizeof *p); p->b = b; p->n = n; p->mem = mem; if (n < 0x200 || z->e_magic != 0x5A4D || (DWORD)z->e_lfanew > n - 0x108) return 0; p->nt = (const IMAGE_NT_HEADERS32 *)(p->b + z->e_lfanew); if (p->nt->Signature != 0x4550) return 0;
    p->ns = p->nt->FileHeader.NumberOfSections; p->s = (const IMAGE_SECTION_HEADER *)((const BYTE *)&p->nt->OptionalHeader + p->nt->FileHeader.SizeOfOptionalHeader); if (p->nt->OptionalHeader.Magic == 0x20B) { p->n6 = (const IMAGE_NT_HEADERS64 *)p->nt; p->d = p->n6->OptionalHeader.DataDirectory; p->nd = p->n6->OptionalHeader.NumberOfRvaAndSizes; } else { p->d = p->nt->OptionalHeader.DataDirectory; p->nd = p->nt->OptionalHeader.NumberOfRvaAndSizes; } return 1;
}
#define OPT(p, f) ((p)->n6 ? (ULONGLONG)(p)->n6->OptionalHeader.f : (ULONGLONG)(p)->nt->OptionalHeader.f)
static const void *pe_at(const Pe *p, DWORD rva, DWORD len) { int i; if (!rva) return NULL; if (p->mem) return p->b + rva; for (i = 0; i < p->ns; i++) if (rva >= p->s[i].VirtualAddress && rva - p->s[i].VirtualAddress + len <= p->s[i].SizeOfRawData && p->s[i].PointerToRawData + (rva - p->s[i].VirtualAddress) + len <= p->n) return p->b + p->s[i].PointerToRawData + (rva - p->s[i].VirtualAddress); return NULL; }
static const char *const dn[] = { "export", "import", "resource", "exception", "certificate", "relocation", "debug", "architecture", "globalptr", "tls", "loadconfig", "boundimport", "iat", "delayimport", "clr", "reserved" };
static void pe_say(const Pe *p, const char *base)
{
    int i; const IMAGE_FILE_HEADER *f = &p->nt->FileHeader; const IMAGE_DOS_HEADER *z = (const IMAGE_DOS_HEADER *)p->b; const DWORD *r = (const DWORD *)(p->b + 0x40); int rich = 0; for (i = 0; i < ((int)z->e_lfanew - 0x40) / 4; i++) if (r[i] == 0x68636952) rich = 1;
    SAY("machine=%X sections=%d stamp=%lX characteristics=%X magic=%X linker=%d.%d e_lfanew=%lX rich=%d ImageBase=%s", f->Machine, p->ns, f->TimeDateStamp, f->Characteristics, p->nt->OptionalHeader.Magic, p->nt->OptionalHeader.MajorLinkerVersion, p->nt->OptionalHeader.MinorLinkerVersion, z->e_lfanew, rich, base ? base : ""); if (!base) SAY("%llX", OPT(p, ImageBase));
    SAY(" align=%llX/%llX os=%llu.%llu image=%llu.%llu subsystem=%llu.%llu/%llu SizeOfImage=%llX SizeOfHeaders=%llX CheckSum=%llX DllCharacteristics=%llX SizeOfCode=%llX entry=%s stack=%llX/%llX heap=%llX/%llX", OPT(p, SectionAlignment), OPT(p, FileAlignment), OPT(p, MajorOperatingSystemVersion), OPT(p, MinorOperatingSystemVersion), OPT(p, MajorImageVersion), OPT(p, MinorImageVersion), OPT(p, MajorSubsystemVersion), OPT(p, MinorSubsystemVersion), OPT(p, Subsystem), OPT(p, SizeOfImage), OPT(p, SizeOfHeaders), OPT(p, CheckSum), OPT(p, DllCharacteristics), OPT(p, SizeOfCode), OPT(p, AddressOfEntryPoint) ? "set" : "0", OPT(p, SizeOfStackReserve), OPT(p, SizeOfStackCommit), OPT(p, SizeOfHeapReserve), OPT(p, SizeOfHeapCommit));
    SAY(" | sections (name:virtual size:address:file size:characteristics):"); for (i = 0; i < p->ns; i++) SAY(" %.8s:%lX:%lX:%lX:%lX", (const char *)p->s[i].Name, p->s[i].Misc.VirtualSize, p->s[i].VirtualAddress, p->s[i].SizeOfRawData, p->s[i].Characteristics);
}
static void pe_dirs(const Pe *p)
{
    DWORD i, n; const IMAGE_EXPORT_DIRECTORY *e; const IMAGE_DEBUG_DIRECTORY *d; const DWORD *c; SAY("directories=%lu:", p->nd); for (i = 0; i < p->nd && i < 16; i++) SAY(" %s=%lX/%lX", dn[i], p->d[i].VirtualAddress, p->d[i].Size);
    e = pe_at(p, p->d[0].VirtualAddress, sizeof *e); if (e) { const char *nm = pe_at(p, e->Name, 16); SAY(" | export: name=%.40s stamp=%lX characteristics=%lX version=%d.%d base=%lu functions=%lu names=%lu", nm ? nm : "?", e->TimeDateStamp, e->Characteristics, e->MajorVersion, e->MinorVersion, e->Base, e->NumberOfFunctions, e->NumberOfNames); }
    n = p->d[6].Size / sizeof *d; d = n ? pe_at(p, p->d[6].VirtualAddress, p->d[6].Size) : NULL; if (d) { SAY(" | debug (type:size:stamp):"); for (i = 0; i < n && i < 10; i++) { SAY(" %lu:%lX:%lX", d[i].Type, d[i].SizeOfData, d[i].TimeDateStamp); if (d[i].Type == 2) { const BYTE *v = pe_at(p, d[i].AddressOfRawData, d[i].SizeOfData); if (v && !memcmp(v, "RSDS", 4)) SAY("(RSDS,age %lu,%.40s)", *(const DWORD *)(v + 20), (const char *)v + 24); } } }
    c = p->d[10].Size ? pe_at(p, p->d[10].VirtualAddress, 0x40) : NULL; if (c) { const BYTE *l = (const BYTE *)c; SAY(" | load config: Size=%lX stamp=%lX version=%d.%d", c[0], c[1], ((const WORD *)c)[4], ((const WORD *)c)[5]); if (p->n6 && c[0] >= 0x94 && (l = pe_at(p, p->d[10].VirtualAddress, 0x94))) SAY(" SecurityCookie=%s GuardFlags=%lX", *(const ULONGLONG *)(l + 0x58) ? "set" : "0", *(const DWORD *)(l + 0x90)); if (!p->n6 && c[0] >= 0x5C && (l = pe_at(p, p->d[10].VirtualAddress, 0x5C))) SAY(" SecurityCookie=%s SEHandlerCount=%lu GuardFlags=%lX", *(const DWORD *)(l + 0x3C) ? "set" : "0", *(const DWORD *)(l + 0x44), *(const DWORD *)(l + 0x58)); }
    n = p->d[5].Size; if (n) { DWORD at = 0, blocks = 0, en = 0; while (at + 8 <= n) { const DWORD *r = pe_at(p, p->d[5].VirtualAddress + at, 8); if (!r || r[1] < 8) break; blocks++; en += (r[1] - 8) / 2; at += r[1]; } SAY(" | relocations: blocks=%lu entries=%lu read=%lX", blocks, en, at); }
}
static BYTE *read_all(HANDLE f, DWORD *n) { BYTE *b; DWORD g; *n = GetFileSize(f, NULL); if (*n == INVALID_FILE_SIZE || !(b = malloc(*n + 64))) return NULL; memset(b + *n, 0, 64); if (!ReadFile(f, b, *n, &g, NULL)) { free(b); return NULL; } *n = g; return b; }
static void fs_off(void) { PF(BOOL, (WINAPI *d))(void **) = GET(g_k32, "Wow64DisableWow64FsRedirection"); void *o; if (d) d(&o); }
static HANDLE nt_open(const char *path, LONG *st)      /* the name exactly as the list has it */
{
    PF(LONG, (WINAPI *op))(HANDLE *, DWORD, Oa *, Iosb *, ULONG, ULONG) = GET(g_nt, "NtOpenFile"); WCHAR w[300]; Str s; Oa oa = { sizeof oa, NULL, NULL, 0x40, NULL, NULL }; Iosb io; HANDLE h = NULL; int i; for (i = 0; path[i] && i < 299; i++) w[i] = (BYTE)path[i]; w[i] = 0; s.b = w; s.n = s.m = (USHORT)(i * 2); oa.name = &s; *st = op(&h, GENERIC_READ | SYNCHRONIZE, &oa, &io, 7, 0x20 /* synchronous */); return *st ? NULL : h;
}
static void ver_say(const WCHAR *f)
{
    DWORD z, n = GetFileVersionInfoSizeW(f, &z); BYTE *b; VS_FIXEDFILEINFO *v = NULL; UINT l = 0; WORD *tr = NULL; if (!n) { SAY(" version: none (%lu)", GetLastError()); return; } b = malloc(n); if (!GetFileVersionInfoW(f, 0, n, b) || !VerQueryValueW(b, L"\\", (void **)&v, &l) || !v) { SAY(" version: not readable"); free(b); return; }
    SAY(" version: FileVersion=%u.%u.%u.%u ProductVersion=%u.%u.%u.%u flags=%lX/%lX os=%lX type=%lu subtype=%lu", HIWORD(v->dwFileVersionMS), LOWORD(v->dwFileVersionMS), HIWORD(v->dwFileVersionLS), LOWORD(v->dwFileVersionLS), HIWORD(v->dwProductVersionMS), LOWORD(v->dwProductVersionMS), HIWORD(v->dwProductVersionLS), LOWORD(v->dwProductVersionLS), v->dwFileFlags, v->dwFileFlagsMask, v->dwFileOS, v->dwFileType, v->dwFileSubtype);
    if (VerQueryValueW(b, L"\\VarFileInfo\\Translation", (void **)&tr, &l) && l >= 4) { static const WCHAR *const k[] = { L"CompanyName", L"FileDescription", L"FileVersion", L"InternalName", L"OriginalFilename", L"ProductName", L"ProductVersion" }; int i; SAY(" translation=%04X%04X", tr[0], tr[1]); for (i = 0; i < 7; i++) { WCHAR q[80], *s = NULL; swprintf(q, 80, L"\\StringFileInfo\\%04x%04x\\%ls", tr[0], tr[1], k[i]); if (VerQueryValueW(b, q, (void **)&s, &l) && s) { char u[120]; int j; for (j = 0; s[j] && j < 100; j++) u[j] = s[j] < 127 && s[j] > 31 ? (char)s[j] : '?'; u[j] = 0; SAY(" %ls=\"%s\"", k[i], u); } } } free(b);
}

/* ==== modules ==== */
static LONG list(int c, BYTE **out, ULONG *need) { qsi_t q = (qsi_t)GET(g_nt, "NtQuerySystemInformation"); ULONG n = 0x40000, got = 0; LONG st; *out = malloc(n); st = q(c, *out, n, &got); if (st == (LONG)0xC0000004) { free(*out); n = got + 0x10000; *out = malloc(n); st = q(c, *out, n, &got); } *need = got; return st; }
static ModEx *ex_at(BYTE *b, int i) { ModEx *e = (ModEx *)b; while (i-- > 0) { if (!e->next) return NULL; e = (ModEx *)((BYTE *)e + e->next); } return e; }
static void grp_modules(int arg)
{
    qsi_t q = (qsi_t)GET(g_nt, "NtQuerySystemInformation"); PF(LONG, (WINAPI *adj))(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *) = GET(g_nt, "RtlAdjustPrivilege"); BYTE *a[2], *b[2]; ULONG na[2], nb[2]; LONG sa[2], sb[2]; BOOLEAN old; int i, k, n, bad = 0, gone = 0, sum = 0, st_ = 0, same = 0; WCHAR win[MAX_PATH]; (void)arg; fs_off(); GetWindowsDirectoryW(win, MAX_PATH);
    for (k = 0; k < 2; k++) { LONG r = adj(20, (BOOLEAN)k, FALSE, &old); (void)r; sa[k] = list(11, &a[k], &na[k]); sb[k] = list(77, &b[k], &nb[k]); }
    n = sa[1] ? 0 : *(int *)a[1];
    for (k = 0; k < 2; k++) if (CASE("%s_SeDebugPrivilege.the_lists", k ? "with" : "without")) {
        ULONG g; LONG s; int e = 0, dif = 0, zero = 0, j, m = sa[k] ? 0 : *(int *)a[k]; Mod *l = (Mod *)(a[k] + sizeof(void *)); ModEx *x; o_[0] = 0; adj(20, (BOOLEAN)k, FALSE, &old); SAY("class 11: status=%08lX length==4_or_8+count*%d:%d", sa[k], (int)sizeof(Mod), na[k] == sizeof(void *) + (ULONG)m * sizeof(Mod)); g = 0; s = q(11, NULL, 0, &g); SAY(" length_0=%08lX/%s", s, g == na[k] ? "the needed length" : g ? "another length" : "0"); g = 0; s = q(11, o_ + 5000, 4, &g); SAY(" length_4=%08lX/%s", s, g == na[k] ? "the needed length" : g ? "another length" : "0");
        while (!sb[k] && e < 2000 && (x = ex_at(b[k], e)) != NULL && x->next) { if (e < m && (strcmp(x->m.path, l[e].path) || x->m.size != l[e].size)) dif++; e++; } SAY("; class 77: status=%08lX entries_before_the_last=%d_more_than_class_11 same_order_and_size=%d", sb[k], e - m, !dif); g = 0; s = q(77, NULL, 0, &g); SAY(" length_0=%08lX/%s", s, g == nb[k] ? "the needed length" : g ? "another length" : "0"); SAY(" needed==entries*%d+%d", (int)sizeof(ModEx), (int)(nb[k] - (ULONG)e * sizeof(ModEx)));
        for (j = 0; j < m; j++) zero += !l[j].base; SAY("; ImageBase is 0 in %s", zero == m ? "all" : zero ? "some" : "none"); put_row();
    }
    if (CASE("count")) { g_ret = n; g_exc = 0; g_err = SEED; ROW("modules in class 11 (the machine's drivers)"); }
    adj(20, TRUE, FALSE, &old);
    for (i = 0; i < n; i++) {
        Mod *m = (Mod *)(a[1] + sizeof(void *)) + i, *m0 = !sa[0] && i < *(int *)a[0] ? (Mod *)(a[0] + sizeof(void *)) + i : NULL; ModEx *x = sb[1] ? NULL : ex_at(b[1], i); LONG st; HANDLE f; BYTE h[4096]; DWORD g = 0; Pe p; WCHAR w[MAX_PATH] = L""; int have;
        if (!CASE("module.%.200s", m->path)) continue; o_[0] = 0; f = nt_open(m->path, &st); memset(h, 0, sizeof h); if (f) { ReadFile(f, h, sizeof h, &g, NULL); } have = f && pe_open(&p, h, g, 0);
        SAY("class 11: ImageSize=%lX Flags=%lX LoadCount=%u LoadOrderIndex%s InitOrderIndex=%u Section=%s MappedBase=%s OffsetToFileName=%s", m->size, m->flags, m->count, m->load == i ? "=place" : "<>place", m->init, m->section ? "set" : "0", m->mapped ? "set" : "0", !strcmp(m->path + m->off, strrchr(m->path, '\\') ? strrchr(m->path, '\\') + 1 : m->path) ? "right" : "wrong");
        if (x) SAY("; class 77: ImageSize%s CheckSum=%lX stamp=%lX DefaultBase=%s Flags%s LoadCount=%u", x->m.size == m->size ? "=same" : "<>", x->checksum, x->stamp, !x->def ? "0" : x->def == x->m.base ? "ImageBase" : have && (ULONGLONG)(ULONG_PTR)x->def == (OPT(&p, ImageBase) & (ULONG_PTR)-1) ? "the file's" : "another", x->m.flags == m->flags ? "=same" : "<>", x->m.count);
        if (m0) SAY("; without the privilege: %s", !strcmp(m0->path, m->path) && m0->size == m->size && m0->flags == m->flags && m0->count == m->count ? m0->base ? "the same with ImageBase" : "the same, ImageBase 0" : "differs");
        if (!f) { SAY("; file: %08lX", st); gone++; } else if (!have) SAY("; file: no PE header"); else { int e1 = OPT(&p, SizeOfImage) == m->size, e2 = x && OPT(&p, CheckSum) == x->checksum, e3 = x && p.nt->FileHeader.TimeDateStamp == x->stamp; bad += !e1; sum += !e2; st_ += !e3; same += e1 && e2 && e3; SAY("; file: SizeOfImage=%llX(%s) CheckSum=%llX(%s) stamp=%lX(%s) size=%lX", OPT(&p, SizeOfImage), e1 ? "equal" : "DIFFERS", OPT(&p, CheckSum), e2 ? "equal" : "DIFFERS", p.nt->FileHeader.TimeDateStamp, e3 ? "equal" : "DIFFERS", GetFileSize(f, NULL)); }
        if (f) CloseHandle(f); { char *t = m->path; if (!_strnicmp(t, "\\SystemRoot\\", 12)) _snwprintf(w, MAX_PATH, L"%ls\\%hs", win, t + 12); else if (!strncmp(t, "\\??\\", 4)) _snwprintf(w, MAX_PATH, L"%hs", t + 4); } if (w[0] && have) { DWORD z, vn = GetFileVersionInfoSizeW(w, &z); BYTE *vb = vn ? malloc(vn) : NULL; VS_FIXEDFILEINFO *v = NULL; UINT l; if (vb && GetFileVersionInfoW(w, 0, vn, vb) && VerQueryValueW(vb, L"\\", (void **)&v, &l) && v) SAY(" FileType=%lu FileSubtype=%lu", v->dwFileType, v->dwFileSubtype); else SAY(" no version resource"); free(vb); }
        put_row();
    }
    if (CASE("summary")) { o_[0] = 0; SAY("of the files with a header (rows of this process only): all three equal=%d ImageSize differs=%d CheckSum differs=%d stamp differs=%d; no file=%d", same, bad, sum, st_, gone); put_row(); }
}

/* ==== disk, memory ==== */
static const struct { const WCHAR *f; const char *n; int sys; } files[] = {
    { L"ntdll.dll", "ntdll.dll", 0 }, { L"kernel32.dll", "kernel32.dll", 0 }, { L"kernelbase.dll", "kernelbase.dll", 0 }, { L"user32.dll", "user32.dll", 0 }, { L"advapi32.dll", "advapi32.dll", 0 }, { L"gdi32.dll", "gdi32.dll", 0 }, { L"win32u.dll", "win32u.dll", 0 }, { L"combase.dll", "combase.dll", 0 }, { L"ws2_32.dll", "ws2_32.dll", 0 }, { L"shlwapi.dll", "shlwapi.dll", 0 }, { L"ucrtbase.dll", "ucrtbase.dll", 0 }, { L"msvcrt.dll", "msvcrt.dll", 0 }, { L"wintrust.dll", "wintrust.dll", 0 }, { L"crypt32.dll", "crypt32.dll", 0 },
    { L"ntoskrnl.exe", "ntoskrnl.exe", 1 }, { L"hal.dll", "hal.dll", 1 }, { L"ci.dll", "ci.dll", 1 }, { L"kd.dll", "kd.dll", 1 }, { L"clfs.sys", "clfs.sys", 2 }, { L"drivers\\cng.sys", "cng.sys", 1 }, { L"drivers\\ksecdd.sys", "ksecdd.sys", 1 }, { L"drivers\\Wdf01000.sys", "Wdf01000.sys", 1 }, { L"drivers\\ntfs.sys", "ntfs.sys", 1 }, { L"drivers\\tcpip.sys", "tcpip.sys", 1 }, { L"win32k.sys", "win32k.sys", 1 }, { L"win32kbase.sys", "win32kbase.sys", 1 }, { L"win32kfull.sys", "win32kfull.sys", 1 }, { L"drivers\\ndis.sys", "ndis.sys", 1 }, { L"drivers\\dxgkrnl.sys", "dxgkrnl.sys", 1 }, { L"drivers\\fltmgr.sys", "fltmgr.sys", 1 } };
#define NFILES (int)(sizeof files / sizeof *files)
static void full(WCHAR *w, int i) { WCHAR s[MAX_PATH]; UINT n = 0; if (!files[i].sys) n = GetSystemWow64DirectoryW(s, MAX_PATH); if (!n || sizeof(void *) == 8) GetSystemDirectoryW(s, MAX_PATH); if (i == 18) { _snwprintf(w, MAX_PATH, L"%ls\\%ls", s, files[i].f); if (GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES) return; _snwprintf(w, MAX_PATH, L"%ls\\drivers\\%ls", s, files[i].f); return; } _snwprintf(w, MAX_PATH, L"%ls\\%ls", s, files[i].f); w[MAX_PATH - 1] = 0; }
static void grp_disk(int arg)
{
    int i, k; (void)arg; fs_off();
    for (i = 0; i < NFILES; i++) for (k = 0; k < 3; k++) if (CASE("%s.%s", files[i].n, k == 0 ? "header" : k == 1 ? "directories" : "version")) {
        WCHAR w[MAX_PATH]; HANDLE f; BYTE *b; DWORD n = 0; Pe p; o_[0] = 0; full(w, i); if (k == 2) { ver_say(w); put_row(); continue; } f = CreateFileW(w, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (f == INVALID_HANDLE_VALUE) { SAY("not there: %lu", GetLastError()); put_row(); continue; } b = read_all(f, &n); CloseHandle(f);
        if (!b || !pe_open(&p, b, n, 0)) SAY("no PE header, size=%lX", n); else if (k == 0) { SAY("file size=%lX ", n); pe_say(&p, NULL); } else pe_dirs(&p); put_row(); free(b);
    }
}
static void grp_memory(int arg)
{
    int i, k; (void)arg; fs_off();
    for (i = 0; i < NFILES && !files[i].sys; i++) for (k = 0; k < 3; k++) if (CASE("%s.%s", files[i].n, k == 0 ? "header" : k == 1 ? "directories" : "against_the_file")) {
        HMODULE m = LoadLibraryW(files[i].f); Pe p, q; o_[0] = 0; if (!m || !pe_open(&p, m, 0x1000, 1)) { SAY("not loaded"); put_row(); continue; } if (k == 0) pe_say(&p, OPT(&p, ImageBase) == (ULONG_PTR)m ? "the module's address" : "another address"); else if (k == 1) pe_dirs(&p);
        else { WCHAR w[MAX_PATH]; HANDLE f; BYTE *b; DWORD n = 0, j, off; int s, ndiff = 0; full(w, i); f = CreateFileW(w, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); b = f == INVALID_HANDLE_VALUE ? NULL : read_all(f, &n); if (!b || !pe_open(&q, b, n, 0)) { SAY("no file"); put_row(); continue; } off = (DWORD)((const BYTE *)p.nt - p.b); SAY("header bytes that differ (offset from the PE signature, dos stub first):"); for (j = 0; j < (DWORD)OPT(&q, SizeOfHeaders) && j < 0x1000; j++) if (p.b[j] != b[j]) { if (ndiff++ < 12) { if (j < off) SAY(" dos+%lX", j); else SAY(" %lX", j - off); } } SAY(" total=%d; sections, bytes that differ:", ndiff);
            for (s = 0; s < q.ns; s++) { DWORD z = min(q.s[s].Misc.VirtualSize, q.s[s].SizeOfRawData), d = 0; if (!(q.s[s].Characteristics & IMAGE_SCN_MEM_READ) || (q.s[s].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) { SAY(" %.8s:-", q.s[s].Name); continue; } TRY for (j = 0; j < z; j++) d += p.b[q.s[s].VirtualAddress + j] != b[q.s[s].PointerToRawData + j]; CATCH if (g_exc) { SAY(" %.8s:unreadable", q.s[s].Name); g_exc = 0; } else SAY(" %.8s:%s", q.s[s].Name, !d ? "0" : d * 20 < z ? "few" : "many"); } free(b); CloseHandle(f); }
        put_row();
    }
}

/* ==== views ==== */
static void grp_views(int arg)
{
    static const int fi[] = { 0, 1, 2, 3, 4, 7 }; int i, k; (void)arg; fs_off();
    for (i = 0; i < 6; i++) for (k = 0; k < (sizeof(void *) == 4 ? 4 : 3); k++) if (CASE("%s.%s", files[fi[i]].n, k == 0 ? "SEC_IMAGE_view_of_the_file" : k == 1 ? "KnownDlls_section" : k == 2 ? "SEC_IMAGE_NO_EXECUTE_view" : "KnownDlls32_section")) {
        HMODULE m = LoadLibraryW(files[fi[i]].f); PF(LONG, (WINAPI *mv))(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG) = GET(g_nt, "NtMapViewOfSection"); PF(LONG, (WINAPI *os))(HANDLE *, DWORD, Oa *) = GET(g_nt, "NtOpenSection"); WCHAR w[MAX_PATH]; HANDLE s = NULL; void *v = NULL; SIZE_T z = 0; LONG st; Pe p, q; int j; HANDLE f; o_[0] = 0;
        if (k == 1 || k == 3) { Str n; Oa oa = { sizeof oa, NULL, NULL, 0x40, NULL, NULL }; _snwprintf(w, MAX_PATH, L"\\KnownDlls%ls\\%ls", k == 3 ? L"32" : L"", files[fi[i]].f); n.b = w; n.n = n.m = (USHORT)(wcslen(w) * 2); oa.name = &n; st = os(&s, SECTION_MAP_READ | SECTION_QUERY, &oa); SAY("NtOpenSection=%08lX", st); } else { full(w, fi[i]); f = CreateFileW(w, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); s = CreateFileMappingW(f, NULL, PAGE_READONLY | (k == 2 ? SEC_IMAGE_NO_EXECUTE : SEC_IMAGE), 0, 0, NULL); SAY("section=%d/%lu", s != NULL, s ? 0 : GetLastError()); CloseHandle(f); }
        if (s) { st = mv(s, GetCurrentProcess(), &v, 0, 0, NULL, &z, 1, 0, PAGE_READONLY); SAY(" NtMapViewOfSection=%08lX size=%llX", st, (unsigned long long)z); if (v && pe_open(&p, v, 0x1000, 1) && m && pe_open(&q, m, 0x1000, 1)) { ULONGLONG ib = OPT(&p, ImageBase); MEMORY_BASIC_INFORMATION mi; SAY(" machine=%X ImageBase_in_its_header=%s view=%s", p.nt->FileHeader.Machine, ib == (ULONG_PTR)m ? "the loaded module's address" : ib == (ULONG_PTR)v ? "the view's address" : "another", (HMODULE)v == m ? "at the module's address" : "elsewhere"); VirtualQuery(v, &mi, sizeof mi); SAY(" AllocationProtect=%lX Type=%lX", mi.AllocationProtect, mi.Type);
            if (p.nt->FileHeader.Machine == q.nt->FileHeader.Machine) { DWORD x, d = 0; for (x = 0; x < 0x400; x++) d += p.b[x] != q.b[x]; SAY(" header:%lu_bytes_differ", d); for (j = 0; j < q.ns; j++) { DWORD n = q.s[j].Misc.VirtualSize; d = 0; if (!(q.s[j].Characteristics & IMAGE_SCN_MEM_READ) || (q.s[j].Characteristics & IMAGE_SCN_MEM_DISCARDABLE)) { SAY(" %.8s:-", q.s[j].Name); continue; } TRY for (x = 0; x < n; x++) d += p.b[q.s[j].VirtualAddress + x] != q.b[q.s[j].VirtualAddress + x]; CATCH if (g_exc) { SAY(" %.8s:unreadable", q.s[j].Name); g_exc = 0; } else SAY(" %.8s:%s", q.s[j].Name, !d ? "0" : d < 64 ? "few" : "many"); } } }
            if (v) { MEMORY_BASIC_INFORMATION mi; WCHAR nm[400]; Str *u = (Str *)nm; SIZE_T g = 0; PF(LONG, (WINAPI *qv))(HANDLE, void *, int, void *, SIZE_T, SIZE_T *) = GET(g_nt, "NtQueryVirtualMemory"); (void)mi; memset(nm, 0, sizeof nm); st = qv(GetCurrentProcess(), v, 2, nm, sizeof nm - 2, &g); SAY(" mapped name=%08lX", st); if (!st) { WCHAR *b = wcschr(u->b + 1, '\\'); SAY(" %ls", b && wcschr(b + 1, '\\') ? wcschr(b + 1, '\\') : u->b); } } }
        put_row();
    }
}

/* ==== names ==== */
#ifdef _WIN64
#define P_LDR 0x18
#define E_BASE 0x30
#define E_SIZE 0x40
#define E_FULL 0x48
#define E_NAME 0x58
#define E_FLAGS 0x68
#define E_STAMP 0x80
#define E_ORIG 0xF8
#define E_WHY 0x10C
#else
#define P_LDR 0x0C
#define E_BASE 0x18
#define E_SIZE 0x20
#define E_FULL 0x24
#define E_NAME 0x2C
#define E_FLAGS 0x34
#define E_STAMP 0x44
#define E_ORIG 0x80
#define E_WHY 0x94
#endif
static void grp_names(int arg)
{
    BYTE *teb = (BYTE *)NtCurrentTeb(), *peb = *(BYTE **)(teb + (sizeof(void *) == 8 ? 0x60 : 0x30)), *ldr = *(BYTE **)(peb + P_LDR); LIST_ENTRY *h = (LIST_ENTRY *)(ldr + (sizeof(void *) == 8 ? 0x10 : 0x0C)), *e; int i, place = 0; WCHAR w[MAX_PATH] = L"", x[MAX_PATH]; (void)arg; LoadLibraryW(L"user32.dll"); LoadLibraryW(L"combase.dll"); LoadLibraryW(L"ws2_32.dll");
    if (CASE("directories")) { o_[0] = 0; GetSystemDirectoryW(w, MAX_PATH); SAY("GetSystemDirectoryW=%ls", w); GetWindowsDirectoryW(w, MAX_PATH); SAY(" GetWindowsDirectoryW=%ls", w); w[0] = 0; SetLastError(0); GetSystemWow64DirectoryW(w, MAX_PATH); SAY(" GetSystemWow64DirectoryW=%ls/%lu", w, GetLastError()); w[0] = 0; GetEnvironmentVariableW(L"SystemRoot", w, MAX_PATH); SAY(" SystemRoot=%ls", w); w[0] = 0; GetEnvironmentVariableW(L"windir", w, MAX_PATH); SAY(" windir=%ls", w); w[0] = 0; GetEnvironmentVariableW(L"ComSpec", w, MAX_PATH); SAY(" ComSpec=%ls NtSystemRoot=%ls", w, (WCHAR *)(ULONG_PTR)0x7FFE0030); put_row(); }
    for (e = h->Flink; e != h && place < 60; e = e->Flink, place++) { BYTE *q = (BYTE *)e; Str *full_ = (Str *)(q + E_FULL), *nm = (Str *)(q + E_NAME); HMODULE m = *(HMODULE *)(q + E_BASE); Pe p; if (!place) continue; if (!CASE("loader_entry.%ls", nm->b)) continue; o_[0] = 0; pe_open(&p, m, 0x1000, 1);
        SAY("FullDllName=%ls BaseDllName=%ls lengths=%s SizeOfImage=%s Flags=%lX LoadCount=%d TimeDateStamp=%s OriginalBase=%s LoadReason=%d", full_->b, nm->b, full_->m == full_->n + 2 ? "+2" : full_->m == full_->n ? "+0" : "more", *(DWORD *)(q + E_SIZE) == OPT(&p, SizeOfImage) ? "header's" : "another", *(DWORD *)(q + E_FLAGS), *(short *)(q + E_FLAGS + 4), *(DWORD *)(q + E_STAMP) == p.nt->FileHeader.TimeDateStamp ? "header's" : "another", *(HMODULE *)(q + E_ORIG) == m ? "the module's address" : "another", *(int *)(q + E_WHY));
        w[0] = 0; GetModuleFileNameW(m, w, MAX_PATH); SAY(" GetModuleFileNameW=%ls", !wcscmp(w, full_->b) ? L"same" : w); { PF(DWORD, (WINAPI *mx))(HANDLE, HMODULE, WCHAR *, DWORD) = GET(g_k32, "K32GetModuleFileNameExW"); PF(DWORD, (WINAPI *mf))(HANDLE, void *, WCHAR *, DWORD) = GET(g_k32, "K32GetMappedFileNameW"); x[0] = 0; mx(GetCurrentProcess(), m, x, MAX_PATH); SAY(" GetModuleFileNameExW=%ls", !wcscmp(x, w) ? L"same" : x); x[0] = 0; mf(GetCurrentProcess(), m, x, MAX_PATH); { WCHAR *b = wcschr(x + 1, '\\'); b = b ? wcschr(b + 1, '\\') : NULL; SAY(" GetMappedFileNameW=%ls", b ? b : x); } } put_row(); }
    for (i = 0; i < 3; i++) if (CASE("GetModuleHandleW.%s", i == 0 ? "KERNEL32" : i == 1 ? "C:\\Windows\\System32\\kernelbase.dll" : "ntdll.dll")) { o_[0] = 0; SAY("%s", GetModuleHandleW(i == 0 ? L"KERNEL32" : i == 1 ? L"C:\\Windows\\System32\\kernelbase.dll" : L"ntdll.dll") ? "found" : "not found"); put_row(); }
}

/* ==== trust ==== */
static void grp_trust(int arg)
{
    HMODULE t = LoadLibraryW(L"wintrust.dll"); PF(LONG, (WINAPI *ver))(HWND, GUID *, void *) = GET(t, "WinVerifyTrust"); PF(BOOL, (WINAPI *ac))(HCATADMIN *, const GUID *, const WCHAR *, void *, DWORD) = GET(t, "CryptCATAdminAcquireContext2"); PF(BOOL, (WINAPI *ha))(HCATADMIN, HANDLE, DWORD *, BYTE *, DWORD) = GET(t, "CryptCATAdminCalcHashFromFileHandle2"); PF(HCATINFO, (WINAPI *en))(HCATADMIN, BYTE *, DWORD, DWORD, HCATINFO *) = GET(t, "CryptCATAdminEnumCatalogFromHash"); PF(BOOL, (WINAPI *ci))(HCATINFO, CATALOG_INFO *, DWORD) = GET(t, "CryptCATCatalogInfoFromContext");
    static const int fi[] = { 0, 1, 2, 3, 4, 14, 15, 16, 22, 24 }; int i; GUID act = WINTRUST_ACTION_GENERIC_VERIFY_V2; (void)arg; fs_off(); if (!ver || !ac || !ha || !en || !ci) { INFO("setup", "wintrust.dll lacks a function"); return; }
    for (i = 0; i < 10; i++) if (CASE("%s", files[fi[i]].n)) {
        WCHAR w[MAX_PATH], tag[140] = L""; WINTRUST_FILE_INFO wf; WINTRUST_CATALOG_INFO wc; WINTRUST_DATA wd; LONG r; HCATADMIN ad = NULL; BYTE hash[64]; DWORD n = sizeof hash, j; HANDLE f; HCATINFO c = NULL; o_[0] = 0; full(w, fi[i]);
        memset(&wf, 0, sizeof wf); wf.cbStruct = sizeof wf; wf.pcwszFilePath = w; memset(&wd, 0, sizeof wd); wd.cbStruct = sizeof wd; wd.dwUIChoice = WTD_UI_NONE; wd.fdwRevocationChecks = WTD_REVOKE_NONE; wd.dwUnionChoice = WTD_CHOICE_FILE; wd.pFile = &wf; wd.dwStateAction = WTD_STATEACTION_VERIFY; wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL; r = ver((HWND)INVALID_HANDLE_VALUE, &act, &wd); SAY("by file=%08lX", r); wd.dwStateAction = WTD_STATEACTION_CLOSE; ver((HWND)INVALID_HANDLE_VALUE, &act, &wd);
        f = CreateFileW(w, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (!ac(&ad, NULL, L"SHA256", NULL, 0) || !ha(ad, f, &n, hash, 0)) { SAY("; hash: error %lu", GetLastError()); put_row(); continue; } c = en(ad, hash, n, 0, NULL); SAY("; hash of %lu bytes; catalog=%s", n, c ? "found" : "none");
        if (c) { CATALOG_INFO info; memset(&info, 0, sizeof info); info.cbStruct = sizeof info; ci(c, &info, 0); for (j = 0; j < n; j++) swprintf(tag + 2 * j, 3, L"%02X", hash[j]); memset(&wc, 0, sizeof wc); wc.cbStruct = sizeof wc; wc.pcwszCatalogFilePath = info.wszCatalogFile; wc.pcwszMemberTag = tag; wc.pcwszMemberFilePath = w; wc.hMemberFile = f; wc.pbCalculatedFileHash = hash; wc.cbCalculatedFileHash = n; wc.hCatAdmin = ad; memset(&wd, 0, sizeof wd); wd.cbStruct = sizeof wd; wd.dwUIChoice = WTD_UI_NONE; wd.dwUnionChoice = WTD_CHOICE_CATALOG; wd.pCatalog = &wc; wd.dwStateAction = WTD_STATEACTION_VERIFY; wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL; r = ver((HWND)INVALID_HANDLE_VALUE, &act, &wd); SAY(" %ls by catalog=%08lX", wcsrchr(info.wszCatalogFile, '\\') ? wcsrchr(info.wszCatalogFile, '\\') + 1 : L"?", r); wd.dwStateAction = WTD_STATEACTION_CLOSE; ver((HWND)INVALID_HANDLE_VALUE, &act, &wd); }
        CloseHandle(f); put_row();
    }
}
static const Group groups[] = { { "modules", grp_modules, 0, 0, 30000 }, { "disk", grp_disk, 0, 0, 20000 }, { "memory", grp_memory, 0, 0, 20000 }, { "views", grp_views, 0, 0, 15000 }, { "names", grp_names, 0, 0, 8000 }, { "trust", grp_trust, 0, 0, 25000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sysfiles"); }
