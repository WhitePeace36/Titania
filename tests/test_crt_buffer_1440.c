/*
 * The read buffer of the C runtime's files (ucrtbase.dll and msvcrt.dll) as recorded on Windows 11 26100: what fseek, rewind, fflush,
 * setvbuf, _setmode and fwrite after fread leave of it, and what _tell, ftell, errno, feof and ferror say after each step.
 *   rows     each row of crt_buffer_1440.h is a recording and the script at the same time: its steps are done again and must give the same text
 *   more     the same rules where a program meets them: a loop of jumps, a file that is written meanwhile, wide text, pushed back characters
 *   bench WHAT SIZE N   N rounds of fseek and fread of SIZE bytes, for a count of system calls (strace); with STEPS=1 under
 *            step_count.py the instructions of the last one
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const struct { const char *name, *want; } rows[] = {
#include "crt_buffer_1440.h"
};
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static struct crt {
    const char *name;
    FILE *(__cdecl *open_)(const char *, const char *);
    size_t (__cdecl *read_)(void *, size_t, size_t, FILE *), (__cdecl *write_)(const void *, size_t, size_t, FILE *);
    int (__cdecl *seek)(FILE *, long, int), (__cdecl *seek64)(FILE *, __int64, int), (__cdecl *getpos)(FILE *, __int64 *), (__cdecl *setpos)(FILE *, const __int64 *),
        (__cdecl *lread)(int, void *, unsigned), (__cdecl *setvbuf_)(FILE *, char *, int, size_t), (__cdecl *flush)(FILE *), (__cdecl *close_)(FILE *),
        (__cdecl *err)(FILE *), (__cdecl *eof)(FILE *), (__cdecl *no)(FILE *), (__cdecl *setmode_)(int, int), *(__cdecl *errno_)(void),
        (__cdecl *getc_)(FILE *), (__cdecl *ungetc_)(int, FILE *), (__cdecl *getw_)(FILE *);
    char *(__cdecl *gets_)(char *, int, FILE *);
    long (__cdecl *lseek_)(int, long, int), (__cdecl *tell_)(int), (__cdecl *ftell_)(FILE *);
    void (__cdecl *rewind_)(FILE *), (__cdecl *clearerr_)(FILE *);
    wchar_t *(__cdecl *getws)(wchar_t *, int, FILE *);
} rt[2], *c;
static void load(struct crt *r, const char *dll)
{
    HMODULE m = LoadLibraryA(dll);
    r->name = dll;
#define G(f, n) *(void **)&r->f = (void *)GetProcAddress(m, n)
    G(open_, "fopen"); G(read_, "fread"); G(write_, "fwrite"); G(seek, "fseek"); G(seek64, "_fseeki64"); G(getpos, "fgetpos"); G(setpos, "fsetpos");
    G(lread, "_read"); G(setvbuf_, "setvbuf"); G(flush, "fflush"); G(close_, "fclose"); G(err, "ferror"); G(eof, "feof"); G(no, "_fileno");
    G(setmode_, "_setmode"); G(errno_, "_errno"); G(getc_, "fgetc"); G(ungetc_, "ungetc"); G(lseek_, "_lseek"); G(tell_, "_tell"); G(ftell_, "ftell");
    G(rewind_, "rewind"); G(clearerr_, "clearerr"); G(getws, "fgetws"); G(gets_, "fgets"); G(getw_, "_getw");
}

/* ================================================================== rows */
static char out[2000], image[16384];
static size_t outn;
static FILE *f;
static int fd;
#define SAY(...) (outn += (size_t)snprintf(out + outn, sizeof out - outn, __VA_ARGS__))
static const char name_[] = "off.txt";
static HANDLE file(DWORD access, DWORD how) { return CreateFileA(name_, access, 7, NULL, how, 0, NULL); }
static void make_file(void)
{
    DWORD z;
    HANDLE h = file(GENERIC_WRITE, CREATE_ALWAYS);
    WriteFile(h, image, sizeof image, &z, NULL);
    CloseHandle(h);
}
static void change(long at, const char *s)
{
    DWORD z;
    HANDLE h = file(GENERIC_WRITE, OPEN_EXISTING);
    SetFilePointer(h, at, NULL, FILE_BEGIN);
    CHECK(WriteFile(h, s, (DWORD)strlen(s), &z, NULL), "the other handle");
    CloseHandle(h);
}
static void state(void)
{
    int e = *c->errno_();
    long t = c->tell_(fd), p = c->ftell_(f);
    SAY(" {%ld %ld %d %d %d}", t, p, e, c->eof(f) != 0, c->err(f) != 0);
    *c->errno_() = 0;
}
static void show(const char *b, int n)
{
    SAY("[");
    for (int i = 0; i < n; i++) SAY("%c", b[i] == '\r' ? 'r' : b[i] == '\n' ? 'n' : b[i] >= ' ' && b[i] < 127 ? b[i] : '.');
    SAY("]");
}
static void row(const char *name, const char *want)
{
    static char own[20000], b[9000];
    int n, w, g;
    long o;
    c = &rt[!strncmp(name, "msvcrt", 6)];
    const char *mode = strstr(name, ".r+b") ? "r+b" : strstr(name, ".rt") ? "rt" : "rb", *s = want + 5;
    int changed = strstr(name, "changed") != NULL, first = 1;
    make_file();
    f = c->open_(name_, mode);
    CHECK(f != NULL, "%s: fopen", name);
    if (!f) return;
    fd = c->no(f);
    *c->errno_() = 0;
    outn = 0;
    SAY("start");
    state();
    while ((s = strstr(s, "} ")) != NULL) {
        s += 2;
        if (sscanf(s, "fread %d=", &n) == 1) {
            memset(b, '?', sizeof b);
            g = (int)c->read_(b, 1, (size_t)n, f);
            SAY(" fread %d=%d", n, g); show(b, g < 16 ? g : 16);
        } else if (sscanf(s, "_read %d=", &n) == 1) {
            memset(b, '?', sizeof b);
            g = c->lread(fd, b, (unsigned)n);
            SAY(" _read %d=%d", n, g); show(b, g < 16 ? g : 16);
        } else if (sscanf(s, "fseek(%ld,%d)", &o, &w) == 2) SAY(" fseek(%ld,%d)=%d", o, w, c->seek(f, o, w));
        else if (sscanf(s, "_lseek(%ld)", &o) == 1) SAY(" _lseek(%ld)=%ld", o, c->lseek_(fd, o, 0));
        else if (sscanf(s, "setvbuf(own,%d)", &n) == 1) SAY(" setvbuf(own,%d)=%d", n, c->setvbuf_(f, own, strstr(name, "line") ? 0x40 : 0, (size_t)n));
        else if (!strncmp(s, "setvbuf(unb", 11)) SAY(" setvbuf(unbuffered,4096)=%d", c->setvbuf_(f, NULL, 4, 0));
        else if (!strncmp(s, "fflush(NULL)", 12)) SAY(" fflush(NULL)=%d", c->flush(NULL));
        else if (!strncmp(s, "fflush", 6)) SAY(" fflush=%d", c->flush(f));
        else if (!strncmp(s, "fwrite", 6)) SAY(" fwrite=%d", (int)c->write_("NEWBYTES", 1, 8, f));
        else if (!strncmp(s, "rewind", 6)) { c->rewind_(f); SAY(" rewind"); }
        else if (!strncmp(s, "_setmode(b", 10)) SAY(" _setmode(binary)=%X", c->setmode_(fd, 0x8000));
        else if (!strncmp(s, "_setmode(t", 10)) SAY(" _setmode(text)=%X", c->setmode_(fd, 0x4000));
        else if (!strncmp(s, "ungetc", 6)) SAY(" ungetc=%d", c->ungetc_('Z', f));
        else if (!strncmp(s, "fclose", 6)) break;
        else { CHECK(0, "%s: a step the test does not know: %s", name, s); break; }
        state();
        if (first && changed) { change(0, "CHANGED!WHOLE..!"); if (strstr(name, "clearerr")) c->clearerr_(f); }
        first = 0;
    }
    SAY(" fclose=%d", c->close_(f));
    if (strstr(want, " size=")) {
        int at = 0;
        DWORD k = 0;
        HANDLE h = file(GENERIC_READ, OPEN_EXISTING);
        SAY(" size=%lu file=", GetFileSize(h, NULL));
        ReadFile(h, b, 40, &k, NULL); show(b, (int)k);
        sscanf(strstr(want, "] at "), "] at %d=", &at);
        SetFilePointer(h, at, NULL, FILE_BEGIN);
        ReadFile(h, b, 24, &k, NULL); SAY(" at %d=", at); show(b, (int)k);
        CloseHandle(h);
    }
    CHECK(!strcmp(out, want), "%s\n   here    %s\n   Windows %s", name, out, want);
}

/* ================================================================== more */
static void more(void)
{
    char b[9000];
    const int ucrt = c == &rt[0];
    make_file();
    /* jumps of every length, back and forth, by each function: always the bytes of the file, never one from the buffer of another place */
    f = c->open_(name_, "rb");
    fd = c->no(f);
    unsigned s = 1;
    long pos = 0;
    int bad = 0;
    for (int k = 0; k < 4000 && !bad; k++) {
        s = s * 1103515245 + 12345;
        unsigned r = s >> 8;
        long n = (r & 3) == 3 ? (long)(r >> 6) % 6000 : (long)(r >> 6) % 30, to = r & 8 ? (long)(s >> 12) % 10000 : pos + (long)(s >> 12) % 3000 - 1500;
        if (to < 0 || to > 10000) to = 5000;
        __int64 at = to, now = -1;
        switch (r >> 4 & 3) {
        case 0: bad |= c->seek(f, to, 0); break;
        case 1: bad |= c->seek(f, to - pos, 1); break;
        case 2: bad |= c->seek64(f, to - 16384, 2); break;
        default: bad |= c->setpos(f, &at);
        }
        if (r & 0x40) c->flush(ucrt ? f : NULL);
        bad |= c->getpos(f, &now) || now != to || (long)c->read_(b, 1, (size_t)n, f) != n || memcmp(b, image + to, (size_t)n);
        pos = to + n;
        if (r & 0x80) bad |= c->getc_(f) != (unsigned char)image[pos], pos++;
        if (bad) CHECK(0, "%s: step %d, fseek to %ld and fread of %ld bytes", c->name, k, to, n);
    }
    /* the descriptor is moved by its handle's owner in between: a place outside of the buffer is read from the file */
    c->seek(f, 0, 0); c->read_(b, 1, 8, f);
    c->lseek_(fd, 12000, 0);
    CHECK(!c->seek(f, 40, 0) && c->read_(b, 1, 16, f) == 16 && !memcmp(b, image + 40, 16), "%s: fseek after _lseek: %.16s", c->name, b);
    c->close_(f);
    /* a buffer that was read past: a pushed back character does not make it the bytes before the descriptor's place */
    f = c->open_(name_, "rb");
    c->read_(b, 1, 8, f); c->read_(b, 1, 4088, f); c->read_(b, 1, 4096, f);
    CHECK(c->ungetc_(b[4095], f) == b[4095] && !c->seek(f, -39, 1) && c->read_(b, 1, 16, f) == 16 && !memcmp(b, image + 8152, 16), "%s: fseek after a read past the buffer: %.16s", c->name, b);
    /* a reader that waits for new text: all read, back to the start, the new text comes */
    c->rewind_(f);
    while (c->getc_(f) != EOF) { }
    change(0, "CHANGED!");
    CHECK(!c->seek(f, 0, 0) && !c->eof(f) && c->read_(b, 1, 8, f) == 8 && !memcmp(b, "CHANGED!", 8), "%s: from the end to the start of a changed file: %.8s", c->name, b);
    c->close_(f);
    /* errno of good calls, the program's own CreateFile between them (W19-153) */
    *c->errno_() = 0;
    make_file();
    CHECK(*c->errno_() == 0, "%s: errno %d after CreateFile, WriteFile and CloseHandle", c->name, *c->errno_());
    for (int k = 0; k < 2; k++) {
        wchar_t w[20];
        *c->errno_() = 0;
        f = c->open_(name_, k ? "rt" : "rb");
        if (k) CHECK(c->getws(w, 20, f) && !wcscmp(w, L"000000\n"), "%s: fgetws", c->name);
        else CHECK(c->getc_(f) == '0', "%s: fgetc", c->name);
        CHECK(*c->errno_() == 0, "%s: errno %d after a good %s", c->name, *c->errno_(), k ? "fgetws" : "fgetc");
        c->close_(f);
    }
    /* ftell of text in the 512 bytes that are read after an fseek: also when _setmode came after them (CBR-8), and when a character
     * is pushed back behind the last of them */
    f = c->open_(name_, "rb");
    long at;
    c->read_(b, 1, 8, f); c->seek(f, 9000, 0); c->read_(b, 1, 8, f); c->setmode_(c->no(f), 0x4000);
    at = c->ftell_(f);
    CHECK(at == 9009 && !c->seek(f, 4, 1) && c->read_(b, 1, 8, f) == 8 && !memcmp(b, "0\n002338", 8), "%s: ftell after fseek, fread and _setmode: %ld, then %.8s", c->name, at, b);
    c->close_(f);
    for (int k = 0; k < 2; k++) {   /* 1: binary first */
        f = c->open_(name_, k ? "rb" : "rt");
        c->read_(b, 1, 8, f); c->seek(f, 9000, 0);
        for (int i = 0; i < (k ? 512 : 448); i++) c->getc_(f);
        CHECK(c->tell_(c->no(f)) == 9512 && c->ungetc_('\n', f) == '\n', "%s: 512 bytes after fseek", c->name);
        if (k) c->setmode_(c->no(f), 0x4000);
        at = c->ftell_(f);
        CHECK(at == (k ? 9511 + 63 : 9510), "%s %d: ftell with the last of 512 bytes pushed back: %ld", c->name, k, at);
        c->close_(f);
    }
    /* what was written goes to the file before the buffer is read into, however the reading begins (CBR-9) */
    for (int m = 0; m < 5; m++) for (int how = 0; how < 7; how++) {
        static const char *const md[] = { "w+b", "r+b", "a+b", "r+", "a+" };
        static char got[20000];
        const int small = how == 1, before = m ? 16 : 0, at0 = m == 2 || m == 4 ? before : 0;   /* 500 times 8: the reading begins in the buffer */
        const unsigned n = small ? 500 : 512;
        wchar_t w[9];
        int v = 0;
        HANDLE h = file(GENERIC_WRITE, CREATE_ALWAYS);
        DWORD done = 0;
        WriteFile(h, "0123456789ABCDEF", (DWORD)before, &done, NULL);
        CloseHandle(h);
        f = c->open_(name_, md[m]);
        for (unsigned i = 0; i < n; i++) v += (int)c->write_(image + 8 * i, 1, 6, f) + (int)c->write_("..", 1, 2, f);
        CHECK(v == (int)n * 8, "%s %s: fwrite", c->name, md[m]);
        if (how == 0) c->read_(b, 1, 8, f);
        else if (how == 1) { v = (int)c->read_(b, 1, 200, f); CHECK(v == 96, "%s %s: fread at the end of what was written: %d", c->name, md[m], v); }
        else if (how == 2) c->getc_(f);
        else if (how == 3) c->gets_(b, 9, f);
        else if (how == 4) c->getws(w, 9, f);
        else if (how == 5) c->getw_(f);
        else c->read_(b, 1, 5000, f);
        CHECK(!c->close_(f), "%s %s %d: fclose", c->name, md[m], how);
        h = file(GENERIC_READ, OPEN_EXISTING);
        ReadFile(h, got, sizeof got, &done, NULL);
        CloseHandle(h);
        v = done == (DWORD)(at0 + 4096) && !memcmp(got, "0123456789ABCDEF", (size_t)at0);
        for (unsigned i = 0; v && i < n; i++) v = !memcmp(got + at0 + 8 * i, image + 8 * i, 6) && !memcmp(got + at0 + 8 * i + 6, "..", 2);
        CHECK(v, "%s %s: %u bytes written, reading %d, fclose: %lu bytes in the file", c->name, md[m], n * 8, how, done);
    }
    make_file();
    /* Ctrl-Z in the first buffer of a longer text: it ends the text, for _read too, until something asks for the place (sweep369
     * text.*.ctrl_z.fgetc, .fread__read, .fread_fflush_fread; what ftell says at the very end is 1 less there: CFS-3) */
    static char z[5000];
    for (int k = 0; k < 5000; k++) z[k] = (char)('a' + k % 26);
    z[34] = 0x1a;
    HANDLE h = file(GENERIC_WRITE, CREATE_ALWAYS);
    DWORD done;
    WriteFile(h, z, sizeof z, &done, NULL);
    CloseHandle(h);
    for (int k = 0; k < 3; k++) {
        int n = 0;
        f = c->open_(name_, "rt");
        fd = c->no(f);
        if (k == 2) {
            while (c->getc_(f) != EOF) n++;
            CHECK(n == 34 && c->getc_(f) == EOF && c->lread(fd, b, 100) == 0 && c->tell_(fd) == 4096, "%s: fgetc up to a Ctrl-Z: %d", c->name, n);
        } else CHECK((n = (int)c->read_(b, 1, 100, f)) == 34 && c->eof(f) && c->ftell_(f) == 4096, "%s: fread up to a Ctrl-Z: %d", c->name, n);
        if (k == 1) CHECK(c->flush(f) == 0, "%s: fflush at a Ctrl-Z", c->name);
        n = k ? (int)c->read_(b, 1, 100, f) : c->lread(fd, b, 100);
        CHECK(n == 100 && !memcmp(b, z + 4096, 100) && c->eof(f) && c->tell_(fd) == (k ? 5000 : 4196), "%s %d: behind the Ctrl-Z: %d", c->name, k, n);
        c->close_(f);
    }
    make_file();
    /* "r+b", the bytes that would have been lost: ucrtbase.dll says so, and they go in behind an fseek */
    f = c->open_(name_, "r+b");
    c->read_(b, 1, 8, f);
    if (ucrt) CHECK(c->write_("0123456789", 5, 2, f) == 0 && c->ftell_(f) == 8, "%s: fwrite after fread", c->name);
    CHECK(!c->seek(f, 0, 1) && c->write_("0123456789", 5, 2, f) == 2 && !c->close_(f), "%s: fwrite after fseek", c->name);
    f = c->open_(name_, "rb");
    CHECK(c->read_(b, 1, 24, f) == 24 && !memcmp(b, "000000\r\n01234567890010\r\n", 24), "%s: the file: %.24s", c->name, b);
    c->close_(f);
}

/* the instructions of the last round, under step_count.py */
static unsigned steps(int on)
{
    unsigned n = 0, locked;
    if (on) __asm__ volatile("int3; jmp 1f; .ascii \"STEP\"; 1:" ::: "memory");
    else __asm__ volatile("int3; jmp 1f; .ascii \"DONE\"; 1:" : "=a"(n), "=d"(locked) :: "memory");
    return n;
}
static int bench(const char *what, int size, int n)
{
    static char b[70000], big[70000];
    const int count = getenv("STEPS") != NULL, writes = !strncmp(what, "write", 5);
    DWORD z;
    HANDLE h = file(GENERIC_WRITE, CREATE_ALWAYS);
    for (int k = 0; k < 64; k++) WriteFile(h, big, 65536, &z, NULL);
    CloseHandle(h);
    c = &rt[strstr(what, "msvcrt") != NULL];
    f = c->open_(name_, writes ? "wb" : "rb");
    LARGE_INTEGER t0, t1, hz;
    QueryPerformanceFrequency(&hz);
    QueryPerformanceCounter(&t0);
    for (int k = 0; k < n; k++) {
        if (count && k == n - 1) steps(1);
        if (!strncmp(what, "far", 3)) c->seek(f, k * 7919L % 4000 * 1000, 0);
        else if (!strncmp(what, "near", 4)) c->seek(f, k * 37 % 3000, 0);
        else if (!strncmp(what, "skip", 4)) c->seek(f, 24, 1);
        else if (!strncmp(what, "ftell", 5)) c->ftell_(f);
        if (writes) c->write_(big, 1, (size_t)size, f);
        else if (!strncmp(what, "getc", 4)) c->getc_(f);
        else if (c->read_(b, 1, (size_t)size, f) != (size_t)size) c->rewind_(f);
    }
    unsigned ins = count ? steps(0) : 0;
    QueryPerformanceCounter(&t1);
    printf("BENCH %s %d %d: %u instructions of the last round, %d ns a round\n", what, size, n, ins, (int)((t1.QuadPart - t0.QuadPart) * 1000000000 / hz.QuadPart / n));
    ExitProcess(0);
}

int main(int argc, char **argv)
{
    char dir[MAX_PATH], t[12];
    setvbuf(stdout, NULL, _IONBF, 0);
    load(&rt[0], "ucrtbase.dll"); load(&rt[1], "msvcrt.dll");
    GetTempPathA(sizeof dir, dir);
    SetCurrentDirectoryA(dir);
    if (argc == 5 && !strcmp(argv[1], "bench")) return bench(argv[2], atoi(argv[3]), atoi(argv[4]));
    for (int i = 0; i < 2048; i++) { snprintf(t, sizeof t, "%06X\r\n", i * 8); memcpy(image + i * 8, t, 8); }
    for (size_t k = 0; k < sizeof rows / sizeof *rows; k++) row(rows[k].name, rows[k].want);
    for (int k = 0; k < 2; k++) { c = &rt[k]; more(); }
    DeleteFileA(name_);
    printf(fails ? "%d of %d rows and checks wrong\n" : "TEST_CRT_BUFFER_1440 OK\n", fails, (int)(sizeof rows / sizeof *rows));
    return fails ? 1 : 0;
}
