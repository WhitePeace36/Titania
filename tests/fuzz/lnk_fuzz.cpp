/* .lnk files (src/lnk.cpp): the parser, then the writer on what it read and the parser again; the
 * ID list helpers on the stored ID list. */
#include "fuzz_common.h"
#include "lnk.h"
#include <stdio.h>
#include <stdlib.h>

/* FUZZ_WRITE_SEEDS=DIR: shortcuts made by lnk.cpp's own writer as the seeds */
static tt_wstr w(const char *s) { tt_wstr r; while (*s) r += (WCHAR)(unsigned char)*s++; return r; }
static void write_seeds(const char *dir)
{
    tt_lnk a;
    a.path = w("C:\\Program Files\\Fuzz Game\\game.exe"); a.args = w("-windowed \"a b\""); a.workdir = w("C:\\Program Files\\Fuzz Game");
    a.desc = w("Fuzz"); a.icon = w("C:\\windows\\system32\\shell32.dll"); a.icon_index = -3; a.show = 7; a.hotkey = 0x0641; a.size = 12345;
    tt_lnk b;
    b.path = w("D:\\Data"); b.env_target = w("%ProgramFiles%\\Data"); b.icon_env = w("%SystemRoot%\\x.ico"); b.relpath = w(".\\Data");
    tt_lnk c;
    c.darwin = w("[{00000000-0000-0000-0000-000000000001}]>advertised"); c.extra_flags = LNK_RUNAS;
    const tt_lnk *all[] = { &a, &b, &c };
    for (int i = 0; i < 3; i++) {
        std::vector<uint8_t> d = tt_lnk_build(*all[i]);
        char p[4096];
        snprintf(p, sizeof p, "%s/written%d.lnk", dir, i);
        FILE *f = fopen(p, "wb");
        if (!f) abort();
        fwrite(d.data(), 1, d.size(), f);
        fclose(f);
    }
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    if (const char *d = getenv("FUZZ_WRITE_SEEDS")) { write_seeds(d); exit(0); }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> copy(data, data + size);   /* exactly size bytes on the heap */
    tt_lnk l;
    if (!tt_lnk_parse(copy.data(), copy.size(), l)) return 0;
    if (!l.idlist.empty()) tt_lnk_idlist_path(l.idlist.data(), l.idlist.size());
    std::vector<uint8_t> b = tt_lnk_build(l);
    tt_lnk again;
    tt_lnk_parse(b.data(), b.size(), again);
    if (!l.path.empty() && l.path.size() < 260) tt_lnk_path_idlist(l.path, false, l.size, l.wtime);
    return 0;
}
