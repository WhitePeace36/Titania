/*
 * sweep322_oracle.c - suite "q1440img": how a loaded program looks in memory and to every query (questions IMG-1 to IMG-7).
 *   images  runs probe_images.exe with its three DLLs (as data in probe_images.inc) in C:\pi
 *   place   where a DYNAMIC_BASE program lies: the same file twice, new copies of it, a copy with the flag cleared
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include "probe_images.inc"
#include "bytes_run.inc"
static const WCHAR dir[] = L"C:\\pi";
static void clean(void) { int i; for (i = 0; i < 20 && GetFileAttributesW(dir) != INVALID_FILE_ATTRIBUTES; i++) { if (i) Sleep(100); rmtree(dir); } }
static void grp_images(int arg)
{
    int ok; (void)arg; clean(); CreateDirectoryW(dir, NULL);
    ok = drop(L"C:\\pi\\probe_images.exe", x_probe, n_probe) & drop(L"C:\\pi\\pi_moved.dll", x_moved, n_moved) & drop(L"C:\\pi\\pi_fixed.dll", x_fixed, n_fixed) & drop(L"C:\\pi\\pi_gaps.dll", x_gaps, n_gaps);
    if (!ok) { if (CASE("files")) SKIPROW("not_written"); return; }
    run_lines("p", L"C:\\pi\\probe_images.exe", L"", dir, 14000); clean();
}
static ULONG_PTR where(const WCHAR *f, ULONG_PTR *hdr)
{
    PF(NTS, (WINAPI *qip))(HANDLE, int, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationProcess"); ULONG_PTR pbi[6] = { 0 }, base = 0; SIZE_T n; STARTUPINFOW si; PROCESS_INFORMATION pi; BYTE h[1024]; IMAGE_NT_HEADERS *x;
    memset(&si, 0, sizeof si); si.cb = sizeof si; *hdr = 0; if (!CreateProcessW(f, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) return 0;
    qip(pi.hProcess, 0, pbi, sizeof pbi, NULL); ReadProcessMemory(pi.hProcess, (BYTE *)pbi[1] + 2 * sizeof(void *), &base, sizeof base, &n); if (ReadProcessMemory(pi.hProcess, (void *)base, h, sizeof h, &n)) { x = (IMAGE_NT_HEADERS *)(h + ((IMAGE_DOS_HEADER *)h)->e_lfanew); *hdr = x->OptionalHeader.ImageBase; }
    TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 3000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return base;
}
static void grp_place(int arg)
{
    static BYTE img[n_probe]; IMAGE_NT_HEADERS *x; WCHAR f[MAX_PATH], n[32]; ULONG_PTR want, a[7], h[7]; int i, k; (void)arg; memcpy(img, x_probe, n_probe); x = (IMAGE_NT_HEADERS *)(img + ((IMAGE_DOS_HEADER *)img)->e_lfanew); want = x->OptionalHeader.ImageBase;
    if (!CASE("setup")) return;
    for (i = 0; i < 7; i++) {   /* 0, 1: one file twice; 2 to 4: new copies; 5: without DYNAMIC_BASE; 6: without HIGH_ENTROPY_VA */
        k = i < 2 ? 0 : i; _snwprintf(n, 32, L"place%d.exe", k); path_in(f, n);
        x->OptionalHeader.DllCharacteristics = (WORD)(i == 5 ? 0x100 : i == 6 ? 0x140 : 0x160);
        if (i != 1) drop(f, img, n_probe);
        a[i] = where(f, &h[i]);
    }
    ROW("file's DllCharacteristics 160, ImageBase %llX", (unsigned long long)want);
    for (i = 0; i < 7; i++) if (CASE("%s", i == 0 ? "file.first" : i == 1 ? "file.again" : i == 5 ? "not_dynamic" : i == 6 ? "no_high_entropy" : i == 2 ? "copy1" : i == 3 ? "copy2" : "copy3"))
        ROW("at the file's ImageBase %d, same as first %d, header in memory says %s, above 4 GiB %d, modulo 64K %lu", a[i] == want, a[i] == a[0], h[i] == a[i] ? "its place" : h[i] == want ? "the file's" : "other", (int)((unsigned long long)a[i] >> 32 != 0), (unsigned long)(a[i] & 0xFFFF));
    for (i = 0; i < 7; i++) if (CASE("address%d", i)) ROW("%llX", (unsigned long long)a[i]);
}
static const Group groups[] = { { "images", grp_images, 0, 0, 25000 }, { "place", grp_place, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440img"); }
