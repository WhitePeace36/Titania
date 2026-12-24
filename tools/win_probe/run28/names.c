/* names.c OUTFILE [FOLDER] - goes through the manifests of the files of this machine and writes which element and attribute names they use, and how often.
 * A line: kind TAB path of the element (v1:, v2:, v3: = urn:schemas-microsoft-com:asm.vN, other namespaces {in braces}) [ @attribute] TAB count TAB name of one file TAB the start tags from the root down to it.
 * The last field stays on the machine (the oracle beside it makes test manifests of it); only names and counts go into the rows. Kinds: exe, dll (embedded), file (.manifest files), sxs (WinSxS\Manifests). */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#ifndef _MSC_VER
#define __try if (1)
#define __except(x) else
#endif
#define NH (1 << 17)
typedef struct { char *key, *file, *doc; LONG n; int kind; } Ent; static Ent *tab; static LONG used; static CRITICAL_SECTION cs; static FILE *out;
static const char *const kn[] = { "exe", "dll", "file", "sxs" };
static volatile LONG seen_files[4], with[4], bad[4], packed, unpacked;
static void add(int kind, const char *key, const char *file, const char *doc)
{
    unsigned h = 2166136261u + (unsigned)kind; const char *p; EnterCriticalSection(&cs); for (p = key; *p; p++) h = (h ^ (BYTE)*p) * 16777619u;
    for (h &= NH - 1; tab[h].key; h = (h + 1) & (NH - 1)) if (tab[h].kind == kind && !strcmp(tab[h].key, key)) { tab[h].n++; LeaveCriticalSection(&cs); return; }
    if (used < NH / 2) { used++; tab[h].key = _strdup(key); tab[h].file = _strdup(file); tab[h].doc = _strdup(doc); tab[h].kind = kind; tab[h].n = 1; } LeaveCriticalSection(&cs);
}
typedef struct { const char *raw; int rl; char q[80]; char key[700]; int nns; int self; } Fr; typedef struct { char p[40], u[160]; } Ns;
static int nm(int c) { return c > ' ' && c != '=' && c != '>' && c != '/' && c != '"' && c != '\'' && c != '<'; }
static void clean(char *s) { for (; *s; s++) if ((BYTE)*s < 0x21 || (BYTE)*s > 0x7E) *s = '?'; }
static const char *look(Ns *ns, int n, const char *p) { while (n--) if (!strcmp(ns[n].p, p)) return ns[n].u; return ""; }
static void label(char *o, size_t z, const char *u, const char *l) { if (!strncmp(u, "urn:schemas-microsoft-com:asm.v", 31) && strlen(u) == 32) snprintf(o, z, "v%c:%s", u[31], l); else snprintf(o, z, "{%s}%s", u, l); }
static void scan(const char *s, size_t n, int kind, const char *file)
{
    const char *e = s + n, *p = s; Fr *f = malloc(12 * sizeof *f); Ns *ns = malloc(64 * sizeof *ns); int d = 0, nn = 0, deep = 0;
    while (p < e && (p = memchr(p, '<', (size_t)(e - p)))) {
        const char *t = p, *q; char quote = 0; if (e - p < 4) break;
        if (p[1] == '?') { q = p + 2; while (q + 1 < e && !(q[0] == '?' && q[1] == '>')) q++; p = q + 2; continue; }
        if (p[1] == '!' && p[2] == '-') { q = p + 4; while (q + 2 < e && !(q[0] == '-' && q[1] == '-' && q[2] == '>')) q++; p = q + 3; continue; }
        if (p[1] == '!' && p[2] == '[') { q = p + 4; while (q + 2 < e && !(q[0] == ']' && q[1] == ']' && q[2] == '>')) q++; p = q + 3; continue; }
        for (q = p + 1; q < e && (quote || *q != '>'); q++) { if (quote) { if (*q == quote) quote = 0; } else if (*q == '"' || *q == '\'') quote = *q; } if (q >= e) break;
        if (p[1] == '!') { p = q + 1; continue; } if (p[1] == '/') { if (deep) deep--; else if (d) { d--; nn = d ? f[d - 1].nns : 0; } p = q + 1; continue; }
        { int self = q[-1] == '/'; if (deep || d >= 7) { if (!self) deep++; p = q + 1; continue; }
          { struct { char k[80]; const char *v; int l; } a[40]; int na = 0, i, l = 0; const char *r = p + 1; Fr *c = &f[d]; char lab[300], *co, key[1000], doc[4000]; int dl = 0, ok = 1;
            while (r < q && nm(*r) && l < 79) c->q[l++] = *r++; c->q[l] = 0; clean(c->q); while (r < q && nm(*r)) r++;
            while (r < q && na < 40) { while (r < q && !nm(*r)) r++; if (r >= q) break; for (l = 0; r < q && nm(*r); r++) if (l < 79) a[na].k[l++] = *r; a[na].k[l] = 0; clean(a[na].k); while (r < q && *r != '"' && *r != '\'') r++; if (r >= q) break; { char z = *r++; a[na].v = r; while (r < q && *r != z) r++; a[na].l = (int)(r - a[na].v); r++; na++; } }
            for (i = 0; i < na; i++) if (!strncmp(a[i].k, "xmlns", 5) && (!a[i].k[5] || a[i].k[5] == ':') && nn < 64) { snprintf(ns[nn].p, 40, "%s", a[i].k[5] ? a[i].k + 6 : ""); snprintf(ns[nn].u, 160, "%.*s", a[i].l, a[i].v); clean(ns[nn].u); nn++; }
            c->raw = t; c->rl = (int)(q - t) - self; c->nns = nn; c->self = self; co = strchr(c->q, ':'); { char pre[80] = ""; if (co) { snprintf(pre, 80, "%.*s", (int)(co - c->q), c->q); } label(lab, 300, look(ns, nn, pre), co ? co + 1 : c->q); } snprintf(c->key, 700, "%s%s%.300s", d ? f[d - 1].key : "", d ? "/" : "", lab);
            for (i = 0; i <= d; i++) { if (dl + f[i].rl + 100 > 3500) { ok = 0; break; } memcpy(doc + dl, f[i].raw, (size_t)f[i].rl); dl += f[i].rl; doc[dl++] = '>'; } for (i = d; ok && i >= 0; i--) dl += sprintf(doc + dl, "</%s>", f[i].q); doc[ok ? dl : 0] = 0; for (i = 0; doc[i]; i++) if (doc[i] == '\r' || doc[i] == '\n' || doc[i] == '\t') doc[i] = ' ';
            if (!(kind == 3 && d > 3)) { add(kind, c->key, file, doc); for (i = 0; i < na; i++) { char al[300], ap[80] = ""; char *ac; if (!strncmp(a[i].k, "xmlns", 5) && (!a[i].k[5] || a[i].k[5] == ':')) continue; ac = strchr(a[i].k, ':'); if (ac) { snprintf(ap, 80, "%.*s", (int)(ac - a[i].k), a[i].k); label(al, 300, !strcmp(ap, "xml") ? "xml" : look(ns, nn, ap), ac + 1); } else snprintf(al, 300, "%s", a[i].k); snprintf(key, 1000, "%s @%s", c->key, al); add(kind, key, file, doc); } }
            if (self) nn = d ? f[d - 1].nns : 0; else d++; } p = q + 1; } }
    free(f); free(ns);
}
static void text(const BYTE *b, size_t n, int kind, const char *file)
{
    if (n > 8 << 20) return; if (n > 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == '<' && b[1] == 0))) { int s = b[0] == 0xFF ? 2 : 0, z = (int)(n - (size_t)s) / 2, m; char *u = malloc((size_t)z * 3 + 4); m = WideCharToMultiByte(CP_UTF8, 0, (WCHAR *)(b + s), z, u, z * 3 + 3, NULL, NULL); if (m > 0) scan(u, (size_t)m, kind, file); free(u); return; } scan((const char *)b, n, kind, file);
}
/* all RT_MANIFEST resources of a mapped PE file, by its headers */
static DWORD off_of(const IMAGE_SECTION_HEADER *s, int n, DWORD rva) { for (; n--; s++) if (rva >= s->VirtualAddress && rva - s->VirtualAddress < s->SizeOfRawData) return rva - s->VirtualAddress + s->PointerToRawData; return 0; }
static int pe(const BYTE *b, size_t n, int kind, const char *file)
{
    DWORD lfa, opt, dir, base; const IMAGE_FILE_HEADER *h; const IMAGE_SECTION_HEADER *s; int ns, i, j, k, got = 0; const IMAGE_RESOURCE_DIRECTORY *r; if (n < 0x200 || b[0] != 'M' || b[1] != 'Z') return 0; lfa = *(const DWORD *)(b + 0x3C); if (lfa > n - 0x120 || *(const DWORD *)(b + lfa) != 0x4550) return 0; h = (const void *)(b + lfa + 4); opt = lfa + 24; ns = h->NumberOfSections; s = (const void *)(b + opt + h->SizeOfOptionalHeader); if ((const BYTE *)(s + ns) > b + n) return 0;
    dir = *(const DWORD *)(b + opt + (*(const WORD *)(b + opt) == 0x20B ? 112 : 96) + 16); if (!dir) return 0; base = off_of(s, ns, dir); if (!base) return 0;
#define DIRAT(x) ((base + (x)) + 16 <= n ? (const IMAGE_RESOURCE_DIRECTORY *)(b + base + (x)) : NULL)
#define CNT(d) ((d)->NumberOfNamedEntries + (d)->NumberOfIdEntries)
#define ENT(d) ((const IMAGE_RESOURCE_DIRECTORY_ENTRY *)((d) + 1))
    r = DIRAT(0); if (!r || (const BYTE *)(ENT(r) + CNT(r)) > b + n) return 0;
    for (i = 0; i < CNT(r); i++) if (ENT(r)[i].Name == 24 && ENT(r)[i].DataIsDirectory) { const IMAGE_RESOURCE_DIRECTORY *q = DIRAT(ENT(r)[i].OffsetToDirectory); if (!q || (const BYTE *)(ENT(q) + CNT(q)) > b + n) return got; for (j = 0; j < CNT(q); j++) { const IMAGE_RESOURCE_DIRECTORY *l = ENT(q)[j].DataIsDirectory ? DIRAT(ENT(q)[j].OffsetToDirectory) : NULL; if (!l || (const BYTE *)(ENT(l) + CNT(l)) > b + n) continue; for (k = 0; k < CNT(l); k++) { const IMAGE_RESOURCE_DATA_ENTRY *d; DWORD o; if (ENT(l)[k].DataIsDirectory || base + ENT(l)[k].OffsetToData + 16 > n) continue; d = (const void *)(b + base + ENT(l)[k].OffsetToData); o = off_of(s, ns, d->OffsetToData); if (!o || o > n || d->Size > n - o) continue; text(b + o, d->Size, kind, file); got++; } } }
    return got;
}
/* the packed manifests of WinSxS: "DCM" 01 and a delta against the text that wcp.dll carries as resource 614/1; msdelta.dll unpacks it */
typedef struct { const void *p; SIZE_T n; BOOL e; } DIn; typedef struct { void *p; SIZE_T n; } DOut; typedef BOOL (WINAPI *apply_t)(INT64, DIn, DIn, DOut *); typedef BOOL (WINAPI *dfree_t)(void *); static apply_t apply; static dfree_t dfree; static DIn dbase;
static void delta_init(void) { WCHAR w[MAX_PATH], p[2 * MAX_PATH]; WIN32_FIND_DATAW fd; HANDLE h; HMODULE m, d = LoadLibraryW(L"msdelta.dll"); GetWindowsDirectoryW(w, MAX_PATH); if (!d) return; swprintf(p, 2 * MAX_PATH, L"%ls\\WinSxS\\amd64_microsoft-windows-servicingstack_*", w); h = FindFirstFileW(p, &fd); if (h == INVALID_HANDLE_VALUE) return; do { HRSRC r; swprintf(p, 2 * MAX_PATH, L"%ls\\WinSxS\\%ls\\wcp.dll", w, fd.cFileName); m = LoadLibraryExW(p, NULL, LOAD_LIBRARY_AS_DATAFILE); if (m && (r = FindResourceW(m, (WCHAR *)1, (WCHAR *)614))) { dbase.p = LockResource(LoadResource(m, r)); dbase.n = SizeofResource(m, r); dbase.e = FALSE; apply = (apply_t)(void *)GetProcAddress(d, "ApplyDeltaB"); dfree = (dfree_t)(void *)GetProcAddress(d, "DeltaFree"); break; } } while (FindNextFileW(h, &fd)); FindClose(h); }
static WCHAR **list; static LONG nlist, clist; static volatile LONG at_; static DWORD until; static int sxs;
static void walk(const WCHAR *dir) { WCHAR p[1200]; WIN32_FIND_DATAW fd; HANDLE h; if (wcslen(dir) > 700) return; swprintf(p, 1200, L"%ls\\*", dir); h = FindFirstFileExW(p, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH); if (h == INVALID_HANDLE_VALUE) return; do { size_t l = wcslen(fd.cFileName); if (GetTickCount() > until) break; if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..") || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue; swprintf(p, 1200, L"%ls\\%ls", dir, fd.cFileName); if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { if (!sxs) walk(p); continue; } if (l < 5 || (_wcsicmp(fd.cFileName + l - 4, L".exe") && _wcsicmp(fd.cFileName + l - 4, L".dll") && (l < 10 || _wcsicmp(fd.cFileName + l - 9, L".manifest")))) continue; if (nlist == clist) { clist = clist ? clist * 2 : 65536; list = realloc(list, (size_t)clist * sizeof *list); } list[nlist++] = _wcsdup(p); } while (FindNextFileW(h, &fd)); FindClose(h); }
static void one_file(const WCHAR *f)
{
    size_t l = wcslen(f); int kind = !_wcsicmp(f + l - 4, L".exe") ? 0 : !_wcsicmp(f + l - 4, L".dll") ? 1 : sxs ? 3 : 2, got = 0; char leaf[200]; HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL), m; LARGE_INTEGER z; const BYTE *b;
    WideCharToMultiByte(CP_ACP, 0, wcsrchr(f, L'\\') + 1, -1, leaf, 199, NULL, NULL); leaf[199] = 0; clean(leaf); InterlockedIncrement(&seen_files[kind]); if (h == INVALID_HANDLE_VALUE) { InterlockedIncrement(&bad[kind]); return; } if (!GetFileSizeEx(h, &z) || !z.QuadPart || z.QuadPart > 0x30000000) { CloseHandle(h); return; } m = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL); b = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
    if (b) { __try { if (kind < 2) got = pe(b, (size_t)z.QuadPart, kind, leaf); else if (z.QuadPart > 4 && !memcmp(b, "DCM\1", 4)) { DIn d; DOut o = { NULL, 0 }; InterlockedIncrement(&packed); d.p = b + 4; d.n = (SIZE_T)z.QuadPart - 4; d.e = FALSE; if (apply && apply(0, dbase, d, &o)) { InterlockedIncrement(&unpacked); text(o.p, o.n, kind, leaf); dfree(o.p); got = 1; } } else { text(b, (size_t)z.QuadPart, kind, leaf); got = 1; } } __except (EXCEPTION_EXECUTE_HANDLER) { InterlockedIncrement(&bad[kind]); } UnmapViewOfFile(b); }
    if (got) InterlockedIncrement(&with[kind]); if (m) CloseHandle(m); CloseHandle(h);
}
static DWORD WINAPI worker(void *x) { LONG i; (void)x; while (GetTickCount() < until && (i = InterlockedIncrement(&at_) - 1) < nlist) one_file(list[i]); return 0; }
static void root(const char *what, const WCHAR *dir, DWORD ms, int is_sxs) { HANDLE t[8]; int i; DWORD t0 = GetTickCount(); nlist = 0; at_ = 0; sxs = is_sxs; until = t0 + ms; walk(dir); for (i = 0; i < 8; i++) t[i] = CreateThread(NULL, 0, worker, NULL, 0, NULL); WaitForMultipleObjects(8, t, TRUE, INFINITE); fprintf(out, "#\t%s: files=%ld read=%ld complete=%s seconds=%lu\t0\t-\t-\n", what, nlist, at_ < nlist ? at_ : nlist, at_ >= nlist && GetTickCount() < until ? "yes" : "no", (GetTickCount() - t0) / 1000); }
int main(int argc, char **argv)
{
    WCHAR w[MAX_PATH], p[MAX_PATH]; int i; if (argc < 2 || !(out = fopen(argv[1], "wb"))) return 1; tab = calloc(NH, sizeof *tab); InitializeCriticalSection(&cs);
    if (argc > 2) { MultiByteToWideChar(CP_ACP, 0, argv[2], -1, p, MAX_PATH); root("folder", p, 5000, 0); }
    else { delta_init(); GetWindowsDirectoryW(w, MAX_PATH); swprintf(p, MAX_PATH, L"%ls\\WinSxS\\Manifests", w); root("WinSxS_Manifests", p, 90000, 1); swprintf(p, MAX_PATH, L"%ls\\System32", w); root("System32", p, 60000, 0); swprintf(p, MAX_PATH, L"%ls\\SysWOW64", w); root("SysWOW64", p, 40000, 0); root("Program_Files_x86", L"C:\\Program Files (x86)", 60000, 0); root("Program_Files", L"C:\\Program Files", 60000, 0); }
    for (i = 0; i < 4; i++) fprintf(out, "#\tkind %s: files=%ld with_a_manifest=%ld not_readable=%ld\t0\t-\t-\n", kn[i], seen_files[i], with[i], bad[i]); fprintf(out, "#\tpacked=%ld unpacked=%ld distinct=%ld\t0\t-\t-\n", packed, unpacked, used);
    for (i = 0; i < NH; i++) if (tab[i].key) fprintf(out, "%s\t%s\t%ld\t%s\t%s\n", kn[tab[i].kind], tab[i].key, tab[i].n, tab[i].file, tab[i].doc); fclose(out); return 0;
}
