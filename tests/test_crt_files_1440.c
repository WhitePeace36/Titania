/*
 * The file functions of ucrtbase.dll and msvcrt.dll as recorded on Windows 11 26100 (win-26100-q1440, run 22: sweep344 and sweep341),
 * and as the published source of the UCRT has them where that is said.
 *   grow     a file that grows after its end was met: _read, _eof, fgets, fread, fgetc read on, feof stays 1 meanwhile; Ctrl-Z
 *   seek     fread, fgetc, ungetc and fseek in any order give the bytes of the file, also after _setmode
 *   write    a stream buffer of text lines is one write, _write of 6000 bytes at most two
 *   wronly   reading from a stream opened for writing sets its error flag, errno stays
 *   scan     two threads read numbers with fscanf from one stream
 *   modes    each runtime has a _fmode of its own; _O_OBTAIN_DIR; setvbuf with an odd size
 *   kept     fread returns what came before an error; ftell behind a line end that two reads split
 *   bench WHAT N   N rounds of WHAT, for a count of instructions (WHAT: see bench)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* the functions of one runtime */
struct crt {
    const char *name; int ucrt;
    int (__cdecl *open_)(const char *, int, ...), (__cdecl *close_)(int), (__cdecl *read_)(int, void *, unsigned), (__cdecl *write_)(int, const void *, unsigned),
        (__cdecl *eof_)(int), (__cdecl *setmode_)(int, int), (__cdecl *pipe_)(int *, unsigned, int), (__cdecl *creat_)(const char *, int);
    long (__cdecl *lseek_)(int, long, int);
    intptr_t (__cdecl *osf)(int);
    int (__cdecl *of_osf)(intptr_t, int);
    FILE *(__cdecl *fopen_)(const char *, const char *), *(__cdecl *fdopen_)(int, const char *);
    int (__cdecl *fclose_)(FILE *), (__cdecl *fgetc_)(FILE *), (__cdecl *fputs_)(const char *, FILE *), (__cdecl *ungetc_)(int, FILE *),
        (__cdecl *feof_)(FILE *), (__cdecl *ferror_)(FILE *), (__cdecl *fflush_)(FILE *), (__cdecl *fseek_)(FILE *, long, int), (__cdecl *fileno_)(FILE *),
        (__cdecl *setvbuf_)(FILE *, char *, int, size_t), (__cdecl *fputc_)(int, FILE *);
    long (__cdecl *ftell_)(FILE *);
    size_t (__cdecl *fread_)(void *, size_t, size_t, FILE *), (__cdecl *fwrite_)(const void *, size_t, size_t, FILE *);
    char *(__cdecl *fgets_)(char *, int, FILE *);
    void (__cdecl *clearerr_)(FILE *), (__cdecl *rewind_)(FILE *);
    int *(__cdecl *errno_)(void), *(__cdecl *p_fmode)(void), *fmode;
    int (__cdecl *set_fmode)(int), (__cdecl *get_fmode)(int *);
    int (__cdecl *fscanf_)(FILE *, const char *, ...);                                                    /* msvcrt.dll */
    int (__cdecl *vfscanf_)(unsigned __int64, FILE *, const char *, void *, va_list);                     /* ucrtbase.dll */
};
static struct crt rt[2];
static void load(struct crt *c, const char *dll)
{
    HMODULE m = LoadLibraryA(dll);
    c->name = dll; c->ucrt = dll[0] == 'u';
#define F(member, name) do { c->member = (void *)GetProcAddress(m, name); CHECK(c->member, "%s has no %s", dll, name); } while (0)
    F(open_, "_open"); F(close_, "_close"); F(read_, "_read"); F(write_, "_write"); F(eof_, "_eof"); F(setmode_, "_setmode"); F(pipe_, "_pipe"); F(creat_, "_creat");
    F(lseek_, "_lseek"); F(osf, "_get_osfhandle"); F(of_osf, "_open_osfhandle"); F(fopen_, "fopen"); F(fdopen_, "_fdopen"); F(fclose_, "fclose"); F(fgetc_, "fgetc"); F(fputs_, "fputs"); F(ungetc_, "ungetc");
    F(feof_, "feof"); F(ferror_, "ferror"); F(fflush_, "fflush"); F(fseek_, "fseek"); F(fileno_, "_fileno"); F(setvbuf_, "setvbuf"); F(fputc_, "fputc"); F(ftell_, "ftell");
    F(fread_, "fread"); F(fwrite_, "fwrite"); F(fgets_, "fgets"); F(clearerr_, "clearerr"); F(rewind_, "rewind"); F(errno_, "_errno");
    c->p_fmode = (void *)GetProcAddress(m, "__p__fmode");   /* msvcrt.dll exports the variable */
    c->fmode = c->p_fmode ? c->p_fmode() : (int *)GetProcAddress(m, "_fmode"); CHECK(c->fmode, "%s has no _fmode", dll);
    F(set_fmode, "_set_fmode"); F(get_fmode, "_get_fmode");
    if (c->ucrt) F(vfscanf_, "__stdio_common_vfscanf"); else F(fscanf_, "fscanf");
}
static int scan(const struct crt *c, FILE *f, const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt);
    int r = c->ucrt ? c->vfscanf_(0, f, fmt, NULL, ap) : c->fscanf_(f, fmt, va_arg(ap, void *));
    va_end(ap);
    return r;
}

/* files without the runtimes under test */
static void put(const char *name, const void *p, size_t n, int append)
{
    DWORD w = 0;
    HANDLE h = CreateFileA(name, append ? FILE_APPEND_DATA : GENERIC_WRITE, 7, NULL, append ? OPEN_ALWAYS : CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE && WriteFile(h, p, (DWORD)n, &w, NULL) && w == n, "%s: not written", name);
    CloseHandle(h);
}
static void poke(const char *name, long at, const void *p, size_t n)
{
    DWORD w = 0;
    HANDLE h = CreateFileA(name, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    SetFilePointer(h, at, NULL, FILE_BEGIN);
    CHECK(WriteFile(h, p, (DWORD)n, &w, NULL) && w == n, "%s: not changed", name);
    CloseHandle(h);
}
static size_t whole(const char *name, char *b, size_t cap)
{
    DWORD r = 0;
    HANDLE h = CreateFileA(name, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(h, b, (DWORD)cap, &r, NULL);
    CloseHandle(h);
    return r;
}
static char big[300000], text[20000];
static unsigned rnd(void) { static unsigned s = 12345; s = s * 1103515245 + 12345; return s >> 8; }

/* ================================================================== grow */
static void test_grow(const struct crt *c)
{
    static const int mode[] = { _O_TEXT, _O_BINARY, _O_TEXT | _O_RDWR };
    char b[64];
    for (int m = 0; m < 3; m++) for (int z = 0; z < 3; z++) {   /* z: 1 Ctrl-Z at the end, 2 asked for more than there is */
        const char *first = z != 1 ? "ab\n" : mode[m] == _O_BINARY ? "ab\x1a" : "ab";
        unsigned ask = z == 2 ? 20 : 3;
        put("grow.txt", z == 1 ? "ab\x1a" : "ab\n", 3, 0);
        int d = c->open_("grow.txt", mode[m]), n;
        CHECK(c->eof_(d) == 0 && (n = c->read_(d, b, ask)) == (int)strlen(first) && !memcmp(b, first, n), "%s %d %d: the first read", c->name, m, z);
        CHECK(c->eof_(d) == 1 && c->read_(d, b, ask) == 0, "%s %d %d: at the end", c->name, m, z);
        for (int k = 0; k < 2; k++) {
            put("grow.txt", k ? "ef\n" : "cd\n", 3, 1);
            int e = c->eof_(d);
            n = c->read_(d, b, ask);
            CHECK(e == 0 && n == 3 && !memcmp(b, k ? "ef\n" : "cd\n", 3), "%s %d %d: after it grew: _eof %d, _read %d", c->name, m, z, e, n);
            if (!k) CHECK(c->eof_(d) == 1 && c->read_(d, b, ask) == 0, "%s %d %d: at the end again", c->name, m, z);
        }
        c->close_(d);
    }
    /* without _eof, which seeks: the end is forgotten, a Ctrl-Z is not (UCRT source) */
    put("grow.txt", "ab\n", 3, 0);
    int d = c->open_("grow.txt", _O_BINARY), n;
    CHECK(c->read_(d, b, 20) == 3 && c->read_(d, b, 20) == 0, "%s: _read to the end", c->name);
    put("grow.txt", "cd\n", 3, 1);
    n = c->read_(d, b, 20);
    CHECK(n == 3 && !memcmp(b, "cd\n", 3), "%s: _read after the file grew: %d", c->name, n);
    c->close_(d);
    put("grow.txt", "ab\x1a" "cd", 5, 0);
    d = c->open_("grow.txt", _O_TEXT);
    CHECK(c->read_(d, b, 3) == 2 && c->read_(d, b, 3) == 0 && c->read_(d, b, 3) == 0, "%s: a Ctrl-Z stays the end", c->name);
    CHECK(c->eof_(d) == 0 && c->read_(d, b, 3) == 2 && !memcmp(b, "cd", 2), "%s: a seek goes past the Ctrl-Z", c->name);
    c->close_(d);

    static const char *const fm[] = { "r", "rb", "r+", "a+" };
    for (int m = 0; m < 4; m++) for (int how = 0; how < 3; how++) for (int via = 0; via < 3; via++) {   /* how: 1 clearerr, 2 fseek(0, SEEK_CUR); via: fgets, fread, fgetc */
        put("grow.txt", "ab\n", 3, 0);
        FILE *f = c->fopen_("grow.txt", fm[m]);
        if (m == 3) c->fseek_(f, 0, SEEK_SET);
        for (int round = 0; round < 3; round++) {
            static const char *const part[] = { "ab\n", "cd\n", "ef\n" };
            int ok, eof, want = round && (!how || round == 2);   /* feof while there is something to read */
            if (round) {
                put("grow.txt", part[round], 3, 1);
                if (round == 1 && how == 1) c->clearerr_(f);
                if (round == 1 && how == 2) c->fseek_(f, 0, SEEK_CUR);
            }
            memset(b, 0, sizeof b);
            if (via == 0) ok = c->fgets_(b, sizeof b, f) != NULL;
            else if (via == 1) ok = c->fread_(b, 1, 3, f) == 3;
            else { for (int k = 0; k < 3; k++) b[k] = (char)c->fgetc_(f); ok = 1; }
            eof = c->feof_(f);
            CHECK(ok && !strcmp(b, part[round]) && !eof == !want, "%s %s via %d how %d round %d: feof %d", c->name, fm[m], via, how, round, eof);
            if (via == 0) ok = !c->fgets_(b, sizeof b, f); else if (via == 1) ok = !c->fread_(b, 1, 3, f); else ok = c->fgetc_(f) == EOF;
            eof = c->feof_(f);
            CHECK(ok && eof == (c->ucrt ? 1 : 16), "%s %s via %d how %d round %d: at the end, feof %d", c->name, fm[m], via, how, round, eof);
        }
        c->fclose_(f);
    }
    /* a Ctrl-Z that the program did not reach yet, in a file of more than one buffer: the text ends there all the same */
    memset(text, 'x', sizeof text); text[100] = 0x1a;
    put("grow.txt", text, sizeof text, 0);
    FILE *f = c->fopen_("grow.txt", "rt");
    CHECK(c->fread_(b, 1, 10, f) == 10 && !c->feof_(f), "%s: before the Ctrl-Z", c->name);
    size_t got = c->fread_(text, 1, sizeof text, f);
    CHECK(got == 90 && c->feof_(f), "%s: fread went past the Ctrl-Z: %u", c->name, (unsigned)got);
    c->fclose_(f);
    /* the end of a pipe: 0 every time */
    int p[2];
    CHECK(!c->pipe_(p, 256, _O_BINARY) && c->write_(p[1], "xy", 2) == 2 && c->read_(p[0], b, 9) == 2 && !c->close_(p[1]) && !c->read_(p[0], b, 9) && !c->read_(p[0], b, 9) && c->eof_(p[0]) == 1,
          "%s: a pipe without a writer", c->name);
    c->close_(p[0]);
    DeleteFileA("grow.txt");
}

/* ================================================================== seek */
static void test_seek(const struct crt *c)
{
    for (size_t k = 0; k < sizeof big; k++) big[k] = (char)(k * 31 + (k >> 8) * 7);
    put("seek.bin", big, sizeof big, 0);
    char b[9000];
    /* any order of calls gives the bytes of the file, also after ungetc of another character and a read past the buffer */
    static const char *const fm[] = { "rb", "r+b" };
    for (int m = 0; m < 2; m++) for (int vbuf = 0; vbuf < 3; vbuf++) {
        FILE *f = c->fopen_("seek.bin", fm[m]);
        long pos = 0, bad = 0, first = -1;
        if (vbuf) c->setvbuf_(f, NULL, _IOFBF, vbuf == 1 ? 64 : 16384);
        for (int k = 0; k < 3000 && first < 0; k++) {
            unsigned what = rnd() % 10, n;
            long to;
            switch (what) {
            case 0: case 1: case 2:
                n = what == 2 ? rnd() % sizeof b : rnd() % 100;
                if (c->fread_(b, 1, n, f) != n || memcmp(b, big + pos, n)) bad++;
                pos += n;
                break;
            case 3: if (c->fgetc_(f) != (unsigned char)big[pos]) bad++; pos++; break;
            case 4:   /* pushed back: read again as it was pushed; gone after a seek, but in a buffer that ucrtbase.dll keeps it stays
                       * (sweep357 ucrtbase.i.ungetc_fseek_0, ucrtbase.i.ungetc_fseek_cur_0) */
                n = m || (rnd() & 1);   /* "r+b" has to read first */
                if (n) { if (c->fgetc_(f) != (unsigned char)big[pos]) bad++; pos++; }
                if (!pos) break;
                int ch = (rnd() & 1) ? (unsigned char)big[pos - 1] : 'U', kept = c->ucrt && !m && !vbuf && c->lseek_(c->fileno_(f), 0, SEEK_CUR) != pos;
                if (c->ungetc_(ch, f) == EOF) { bad += n; break; }   /* no room before a buffer's first byte */
                if (c->ftell_(f) != pos - 1) bad++;
                if (rnd() & 1) { c->fgetc_(f); if (c->lseek_(c->fileno_(f), 0, SEEK_CUR) == pos) kept = 0; /* nothing left in it */ if (c->fseek_(f, -1, SEEK_CUR)) bad++; }
                else if (c->fseek_(f, 0, SEEK_CUR)) bad++;
                pos--;
                if (kept && ch != (unsigned char)big[pos] && (c->fgetc_(f) != ch || c->ungetc_((unsigned char)big[pos], f) == EOF)) bad++;   /* the file's own again, for the steps to come */
                break;
            case 5: case 6: case 7:
                to = pos + (long)(rnd() % 400) - 200;
                if (what == 7) to = (long)(rnd() % 250000);
                if (to < 0) to = 0;
                if (to > 250000) to = 250000;
                if (rnd() & 1 ? c->fseek_(f, to, SEEK_SET) : c->fseek_(f, to - pos, SEEK_CUR)) bad++;
                pos = to;
                break;
            case 8: if (c->ftell_(f) != pos) bad++; break;
            default:
                if (rnd() % 20) break;
                if (rnd() & 1) { c->rewind_(f); pos = 0; } else { if (c->fseek_(f, -60000, SEEK_END)) bad++; pos = (long)sizeof big - 60000; }
            }
            if (pos > 250000) { if (c->fseek_(f, 7, SEEK_SET)) bad++; pos = 7; }
            if (bad) first = k;
        }
        CHECK(!bad, "%s %s buffer %d: wrong at step %ld", c->name, fm[m], vbuf, first);
        c->fclose_(f);
    }
    /* what the file changed to meanwhile: "r+b" and rewind read it again */
    for (int m = 0; m < 2; m++) {
        FILE *f = c->fopen_("seek.bin", fm[m]);
        CHECK(c->fread_(b, 1, 8, f) == 8, "%s: the first bytes", c->name);
        poke("seek.bin", 0, "CHANGED!", 8);
        if (m) CHECK(!c->fseek_(f, 0, SEEK_SET) && c->fread_(b, 1, 8, f) == 8 && !memcmp(b, "CHANGED!", 8), "%s %s: fseek to 0 in a changed file", c->name, fm[m]);
        c->rewind_(f);
        CHECK(c->fread_(b, 1, 8, f) == 8 && !memcmp(b, "CHANGED!", 8), "%s %s: rewind in a changed file", c->name, fm[m]);
        c->fclose_(f);
        poke("seek.bin", 0, big, 8);
    }
    /* a buffer read as text is none of a binary stream (CFR-1) */
    for (int k = 0; k < 2000; k++) { char t[12]; snprintf(t, sizeof t, "%06d\r\n", k); memcpy(text + 8 * k, t, 8); }
    put("seek.bin", text, 16000, 0);
    for (long to = 0; to <= 4000; to += 500) {
        FILE *f = c->fopen_("seek.bin", "rt");
        CHECK(c->fread_(b, 1, 8, f) == 8 && c->setmode_(c->fileno_(f), _O_BINARY) == _O_TEXT && !c->fseek_(f, to, SEEK_SET) && c->fread_(b, 1, 7, f) == 7 && !memcmp(b, text + to, 7),
              "%s: fseek to %ld after _setmode: %.7s", c->name, to, b);
        c->fclose_(f);
    }
    /* a stream that met its end and goes back */
    put("seek.bin", "0123456789", 10, 0);
    FILE *f = c->fopen_("seek.bin", "rb");
    CHECK(c->fread_(b, 1, 20, f) == 10 && c->feof_(f) && !c->fseek_(f, -3, SEEK_CUR) && !c->feof_(f) && c->fgetc_(f) == '7', "%s: back from the end", c->name);
    CHECK(c->fseek_(f, -1, SEEK_SET) == -1 && c->fseek_(f, -19, SEEK_CUR) == -1 && !c->fseek_(f, 2, SEEK_SET) && c->fgetc_(f) == '2', "%s: before the start", c->name);
    c->fclose_(f);
    DeleteFileA("seek.bin");
}

/* ================================================================== write */
/* each write of the runtime is a message in a pipe: how many wrote exactly these bytes? (how: 1 _write in one call, 0 a stream, line by line) */
static unsigned pieces(const struct crt *c, int how, const char *t, unsigned n, const char *want, size_t w)
{
    char name[64], *got = malloc(40000);
    DWORD r;
    size_t all = 0;
    unsigned count = 0;
    snprintf(name, sizeof name, "\\\\.\\pipe\\crt_files_%lu", GetCurrentProcessId());
    HANDLE s = CreateNamedPipeA(name, PIPE_ACCESS_INBOUND, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE, 1, 65536, 65536, 0, NULL),
           h = CreateFileA(name, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    int d = c->of_osf((intptr_t)h, _O_TEXT);
    CHECK(s != INVALID_HANDLE_VALUE && d >= 0, "%s: a pipe of messages: error %lu", c->name, GetLastError());
    if (how) { CHECK(c->write_(d, t, n) == (int)n, "%s: _write into a pipe", c->name); c->close_(d); }
    else { FILE *f = c->fdopen_(d, "wt"); for (unsigned k = 0; k < n; k += 100) c->fwrite_(t + k, 1, 100, f); c->fclose_(f); }
    while (all < 32000 && ReadFile(s, got + all, 8000, &r, NULL)) { all += r; count++; }
    CHECK(all == w && !memcmp(got, want, w), "%s: %u bytes of text into a pipe: %u bytes", c->name, n, (unsigned)all);
    CloseHandle(s); free(got);
    return count;
}
static void test_write(const struct crt *c)
{
    char *back = malloc(40000), *want = malloc(40000);
    size_t n = 0, w = 0;
    for (int k = 0; k < 163; k++) for (int i = 0; i < 100; i++) { char ch = i == 99 ? '\n' : (char)('a' + (k + i) % 26); text[n++] = ch; if (ch == '\n') want[w++] = '\r'; want[w++] = ch; }
    FILE *f = c->fopen_("write.txt", "wt");
    for (int k = 0; k < 163; k++) c->fwrite_(text + 100 * k, 1, 100, f);
    c->fclose_(f);
    unsigned writes = pieces(c, 0, text, (unsigned)n, want, w);
    CHECK(whole("write.txt", back, 40000) == w && !memcmp(back, want, w), "%s: 163 lines of text", c->name);
    CHECK(writes <= 4, "%s: 163 lines of text: %u writes, 4 stream buffers", c->name, writes);
    put("write.txt", "X", 1, 0);
    int d = c->open_("write.txt", _O_TEXT | _O_APPEND | _O_WRONLY);
    CHECK(c->write_(d, text, 6000) == 6000, "%s: _write of 6000 bytes", c->name);
    c->close_(d);
    writes = pieces(c, 1, text, 6000, want, 6060);
    CHECK(whole("write.txt", back, 40000) == 6061 && *back == 'X' && !memcmp(back + 1, want, 6060), "%s: 6000 bytes appended", c->name);
    CHECK(writes <= 2, "%s: _write of 6000 bytes: %u writes", c->name, writes);
    /* only line ends, over the buffer's border, and UTF-16 as UTF-16 and as UTF-8 */
    memset(text, '\n', 11000);
    d = c->open_("write.txt", _O_TEXT | _O_TRUNC | _O_WRONLY);
    CHECK(c->write_(d, "a", 1) == 1 && c->write_(d, text, 11000) == 11000, "%s: _write of line ends", c->name);
    c->close_(d);
    n = whole("write.txt", back, 40000);
    int bad = n != 22001 || back[0] != 'a';
    for (size_t k = 1; k < n; k += 2) if (back[k] != '\r' || back[k + 1] != '\n') bad = 1;
    CHECK(!bad, "%s: 11000 line ends", c->name);
    WCHAR *t = (WCHAR *)text;
    for (int k = 0; k < 6000; k++) t[k] = k % 50 == 49 ? '\n' : k % 7 == 3 ? 0xD83D : k % 7 == 4 ? 0xDE00 : 0x20AC;
    for (int k = 0; k + 1 < 6000; k++) if (t[k] == 0xD83D && t[k + 1] != 0xDE00) t[k] = 'h';
    for (int k = 1; k < 6000; k++) if (t[k] == 0xDE00 && t[k - 1] != 0xD83D) t[k] = 'l';
    for (int u8 = 0; u8 < 2; u8++) {
        d = c->open_("write.txt", _O_TRUNC | _O_WRONLY | _O_BINARY);
        c->setmode_(d, u8 ? _O_U8TEXT : _O_U16TEXT);
        CHECK(c->write_(d, t, 12000) == 12000, "%s: _write of UTF-16 (%d)", c->name, u8);
        c->close_(d);
        n = whole("write.txt", back, 40000);
        WCHAR *x = malloc(80000);
        int units = u8 ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, back, (int)n, x, 40000) : (memcpy(x, back, n), (int)n / 2), k = 0;
        for (int i = 0; i < units && k < 6000; i++) { if (x[i] == '\r' && x[i + 1] == '\n') continue; if (x[i] != t[k]) break; k++; }
        CHECK(units == 6120 && k == 6000, "%s: UTF-16 text (%d): %d units, right up to %d", c->name, u8, units, k);
        free(x);
    }
    free(back); free(want);
    DeleteFileA("write.txt");
}

/* ================================================================== wronly */
static void test_wronly(const struct crt *c)
{
    char b[8] = "";
    for (int how = 0; how < 4; how++) {
        FILE *f = c->fopen_("wronly.txt", "w");
        *c->errno_() = 77;
        int r = how == 0 ? (int)c->fread_(b, 1, 1, f) : how == 1 ? c->fgetc_(f) : how == 2 ? c->fgets_(b, 8, f) != NULL : (int)c->fread_(b, 0, 1, f);
        int e = *c->errno_(), err = c->ferror_(f), eof = c->feof_(f);
        CHECK(r == (how == 1 ? -1 : 0) && e == 77 && !eof && err == (how == 3 ? 0 : c->ucrt ? 1 : 0x20), "%s %d: from a stream for writing: %d, errno %d, ferror %d, feof %d", c->name, how, r, e, err, eof);
        c->fclose_(f);
    }
    DeleteFileA("wronly.txt");
}

/* ================================================================== scan */
static const struct crt *scan_rt;
static FILE *scan_file;
static LONG scan_n, scan_bad;
static HANDLE scan_go;
static DWORD WINAPI scan_thread(void *u)
{
    (void)u;
    WaitForSingleObject(scan_go, INFINITE);
    for (int v; v = 0, scan(scan_rt, scan_file, "%d", &v) == 1; ) { InterlockedIncrement(&scan_n); if (v != 12345678) InterlockedIncrement(&scan_bad); }
    return 0;
}
/* the stream belongs to a scan from its first character to its last: here it waits in the middle of a number, in a pipe */
static DWORD WINAPI scan_one(void *v) { return scan(scan_rt, scan_file, "%d", v) == 1; }
static DWORD WINAPI get_one(void *v) { *(int *)v = scan_rt->fgetc_(scan_file); return 0; }
static void test_scan(const struct crt *c)
{
    int p[2], v = 0, ch = 0;
    DWORD left;
    scan_rt = c;
    CHECK(!c->pipe_(p, 256, _O_BINARY) && c->write_(p[1], "12", 2) == 2, "%s: _pipe", c->name);
    scan_file = c->fdopen_(p[0], "rb");
    HANDLE t[2] = { CreateThread(NULL, 0, scan_one, &v, 0, NULL), NULL }, rd = (HANDLE)c->osf(p[0]);
    for (int k = 0; k < 2000 && (left = 1, !PeekNamedPipe(rd, NULL, 0, NULL, &left, NULL) || left); k++) Sleep(1);
    Sleep(20);   /* it has the two digits and waits for the third */
    t[1] = CreateThread(NULL, 0, get_one, &ch, 0, NULL);
    Sleep(50);   /* the other thread is in fgetc */
    c->write_(p[1], "3456 x", 6);
    c->close_(p[1]);
    CHECK(WaitForMultipleObjects(2, t, TRUE, 10000) == WAIT_OBJECT_0, "%s: fscanf and fgetc of a pipe do not end", c->name);
    CHECK(v == 123456 && ch == ' ', "%s: fgetc of another thread within a number: %d and '%c'", c->name, v, ch);
    CloseHandle(t[0]); CloseHandle(t[1]);
    c->fclose_(scan_file);

    for (int k = 0; k < 2000; k++) memcpy(text + 9 * k, "12345678 ", 9);
    put("scan.txt", text, 18000, 0);
    scan_file = c->fopen_("scan.txt", "r"); scan_n = scan_bad = 0;
    scan_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int k = 0; k < 2; k++) t[k] = CreateThread(NULL, 0, scan_thread, NULL, 0, NULL);
    SetEvent(scan_go);
    CHECK(WaitForMultipleObjects(2, t, TRUE, 10000) == WAIT_OBJECT_0, "%s: fscanf in two threads does not end", c->name);
    CHECK(scan_n == 2000 && !scan_bad, "%s: fscanf in two threads: %ld numbers of 2000, %ld wrong", c->name, scan_n, scan_bad);
    CloseHandle(t[0]); CloseHandle(t[1]); CloseHandle(scan_go);
    c->fclose_(scan_file);
    DeleteFileA("scan.txt");
}

/* ================================================================== modes */
static void test_modes(void)
{
    struct crt *u = &rt[0], *m = &rt[1];
    char b[8];
    int x = -1;
    CHECK(u->fmode != m->fmode && (void *)m->fmode == (void *)GetProcAddress(GetModuleHandleA("msvcrt"), "_fmode"), "_fmode is one variable");
    for (int k = 0; k < 2; k++) {
        struct crt *own = &rt[k], *other = &rt[!k];
        *u->fmode = _O_TEXT; *m->fmode = 0;
        CHECK(!own->set_fmode(_O_BINARY) && !own->get_fmode(&x) && x == _O_BINARY && *own->fmode == _O_BINARY, "%s: _set_fmode: %x", own->name, x);
        CHECK(!other->get_fmode(&x) && x == (k ? _O_TEXT : 0), "%s: _set_fmode of the other runtime: %x", other->name, x);
        for (int i = 0; i < 2; i++) for (int how = 0; how < 4; how++) {
            struct crt *c = &rt[i];
            int fd = -1, p[2];
            FILE *f = NULL;
            if (how == 0) { f = c->fopen_("mode.txt", "w"); fd = c->fileno_(f); }
            else if (how == 1) fd = c->open_("mode.txt", _O_WRONLY | _O_CREAT | _O_TRUNC, 0600);
            else if (how == 2) fd = c->creat_("mode.txt", 0600);
            else if (!c->pipe_(p, 64, 0)) fd = p[1];
            CHECK(c->write_(fd, "\n", 1) == 1, "%s %d: no write", c->name, how);
            unsigned n;
            if (how == 3) { c->setmode_(p[0], _O_BINARY); n = (unsigned)c->read_(p[0], b, 8); c->close_(p[0]); }
            if (f) c->fclose_(f); else c->close_(fd);
            if (how != 3) n = (unsigned)whole("mode.txt", b, 8);
            CHECK(n == (i == k ? 1u : 2u), "%s %d: a line end is %u bytes, _O_BINARY set in %s", c->name, how, n, own->name);
        }
        *u->fmode = _O_TEXT; *m->fmode = 0;
    }
    DeleteFileA("mode.txt");
    /* _O_OBTAIN_DIR: ucrtbase.dll only (sweep344 calls.*._open.folder) */
    CreateDirectoryA("folder", NULL);
    for (int k = 0; k < 2; k++) {
        struct crt *c = &rt[k];
        *c->errno_() = 77;
        CHECK(c->open_("folder", 0) == -1 && *c->errno_() == EACCES, "%s: _open of a folder: errno %d", c->name, *c->errno_());
        *c->errno_() = 77;
        int d = c->open_("folder", 0x2000), e = *c->errno_();
        BY_HANDLE_FILE_INFORMATION bi = { 0 };
        if (c->ucrt) CHECK(d >= 0 && GetFileInformationByHandle((HANDLE)c->osf(d), &bi) && (bi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY), "%s: _open of a folder with _O_OBTAIN_DIR: %d errno %d", c->name, d, e);
        else CHECK(d == -1 && e == EACCES, "%s: _open of a folder with _O_OBTAIN_DIR: %d errno %d", c->name, d, e);
        if (d >= 0) c->close_(d);
    }
    RemoveDirectoryA("folder");
    /* setvbuf rounds the size down to an even one (source): the byte behind stays the program's */
    for (int k = 0; k < 2; k++) {
        struct crt *c = &rt[k];
        char v[8] = "-------";
        put("mode.txt", "0123456789", 10, 0);
        FILE *f = c->fopen_("mode.txt", "rb");
        CHECK(!c->setvbuf_(f, v, _IOFBF, 5) && c->fgetc_(f) == '0' && !memcmp(v, "0123---", 7) && c->lseek_(c->fileno_(f), 0, SEEK_CUR) == 4, "%s: setvbuf with 5 bytes: %.7s", c->name, v);
        c->fclose_(f);
    }
    DeleteFileA("mode.txt");
}

/* ================================================================== kept */
static void test_kept(const struct crt *c)
{
    char b[9000];
    for (size_t k = 0; k < sizeof b; k++) big[k] = (char)('a' + k % 26);
    put("kept.bin", big, sizeof b, 0);
    /* an error behind the first bytes: the other handle has the rest locked */
    HANDLE h = CreateFileA("kept.bin", GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(LockFile(h, 4096, 0, 4096, 0), "LockFile");
    FILE *f = c->fopen_("kept.bin", "rb");
    memset(b, 0, sizeof b);
    size_t n = c->fread_(b, 1, 5000, f);
    CHECK(n == 4096 && !memcmp(b, big, 4096) && c->ferror_(f) && !c->feof_(f), "%s: fread up to a locked part: %u", c->name, (unsigned)n);
    c->fclose_(f);
    CloseHandle(h);
    /* "\r\n" at the end of the first buffer */
    memcpy(text, big, sizeof b); text[4095] = '\r'; text[4096] = '\n';
    put("kept.bin", text, sizeof b, 0);
    f = c->fopen_("kept.bin", "rt");
    int bad = 0;
    for (int k = 0; k < 4095; k++) if (c->fgetc_(f) != text[k]) bad++;
    CHECK(!bad && c->fgetc_(f) == '\n' && c->fgetc_(f) == text[4097], "%s: a line end that two reads split", c->name);
    long at = c->ftell_(f);
    CHECK(at == 4098, "%s: ftell behind it: %ld, not 4098", c->name, at);
    CHECK(!c->fseek_(f, 0, SEEK_CUR) && c->fgetc_(f) == text[4098], "%s: fseek behind it", c->name);
    c->fclose_(f);
    DeleteFileA("kept.bin");
}

/* ================================================================== bench */
static int bench(const char *what, int n)
{
    const struct crt *c = &rt[0];
    char b[4100];
    int v;
    for (int k = 0; k < 30000; k++) memcpy(big + 10 * k, "123456789\n", 10);
    put("bench.bin", big, 300000, 0);
    int d = c->open_("bench.bin", _O_BINARY);
    FILE *f = c->fopen_("bench.bin", !strncmp(what, "fwrite", 6) ? "wb" : !strcmp(what, "text") ? "wt" : "rb");
    size_t size = strpbrk(what, "0123456789") ? (size_t)atoi(strpbrk(what, "0123456789")) : 0;
    for (int k = 0; k < n; k++) {
        if (!strncmp(what, "fread", 5)) { if (c->fread_(b, 1, size, f) != size) c->rewind_(f); }
        else if (!strncmp(what, "fwrite", 6)) c->fwrite_(big, 1, size, f);
        else if (!strcmp(what, "text")) c->fwrite_(big, 1, 100, f);
        else if (!strcmp(what, "fgetc")) { if (c->fgetc_(f) == EOF) c->rewind_(f); }
        else if (!strcmp(what, "fgets")) { if (!c->fgets_(b, 100, f)) c->rewind_(f); }
        else if (!strcmp(what, "scanf")) { if (scan(c, f, "%d", &v) != 1) c->rewind_(f); }
        else if (!strncmp(what, "_read", 5)) { if (c->read_(d, b, (unsigned)size) <= 0) c->lseek_(d, 0, SEEK_SET); }
        else if (!strcmp(what, "seekcur")) { if (c->fread_(b, 1, 4, f) != 4) c->rewind_(f); c->fseek_(f, 20, SEEK_CUR); }
        else if (!strcmp(what, "seekset")) { c->fseek_(f, 24L * (k % 10000), SEEK_SET); c->fread_(b, 1, 4, f); }
        else if (!strcmp(what, "seekfar")) { c->fseek_(f, k * 7919L % 290000, SEEK_SET); c->fread_(b, 1, 4, f); }
    }
    printf("BENCH %s %d\n", what, n);
    fflush(stdout);
    ExitProcess(0);
}

int main(int argc, char **argv)
{
    char dir[MAX_PATH];
    setvbuf(stdout, NULL, _IONBF, 0);
    load(&rt[0], "ucrtbase.dll"); load(&rt[1], "msvcrt.dll");
    GetTempPathA(sizeof dir, dir);
    SetCurrentDirectoryA(dir);
    if (argc == 4 && !strcmp(argv[1], "bench")) return bench(argv[2], atoi(argv[3]));
    for (int k = 0; k < 2; k++) { test_grow(&rt[k]); test_seek(&rt[k]); test_write(&rt[k]); test_wronly(&rt[k]); test_scan(&rt[k]); test_kept(&rt[k]); }
    test_modes();
    if (!fails) printf("TEST_CRT_FILES_1440 OK\n");
    return fails ? 1 : 0;
}
