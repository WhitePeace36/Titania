/*
 * regsvr32.exe (builtin program, src/builtin_programs.cpp): registers and unregisters COM servers.
 *   regsvr32 [/s] [/u] [/n] [/i[:cmdline]] dll...
 * /s no message boxes, /u DllUnregisterServer (with /i: DllInstall(FALSE) as well), /i DllInstall(TRUE,
 * cmdline) after DllRegisterServer, /n with /i: DllInstall only. Each DLL is loaded with
 * LOAD_WITH_ALTERED_SEARCH_PATH after OleInitialize, as Windows' regsvr32 does. Exit codes are
 * Windows': 0 done, 1 bad arguments, 2 OleInitialize failed, 3 the DLL did not load, 4 it lacks the
 * entry point, 5 the entry point failed. A 32-bit DLL given to the 64-bit program: that of SysWOW64 does it. Without /s the result is a message box (headless Titania logs it).
 */
#include "titania.h"
#include "util/arg_quote.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/k32_alloc.h"
#include "util/unwind_undo.h"
#include <string>
#include <vector>

bool tt_run_in_syswow64(const char16_t *exe, const WCHAR *args, DWORD *code);   /* builtin_programs.cpp */

namespace {

#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
typedef std::basic_string<char16_t> ustr;

bool opt_eq(const WCHAR *a, const char *b)
{
    for (; *a && *b; a++, b++)
        if ((*a < 128 ? tt_ascii_tolower((uint32_t)*a) : 0u) != tt_ascii_tolower((unsigned char)*b)) return false;
    return !*a && !*b;
}
void message(bool silent, UINT icon, const char *fmt, const char *dll, DWORD code = 0)
{
    char b[1024];
    snprintf(b, sizeof b, fmt, dll, code);
    if (silent) { TT_TRACE("regsvr32: %s\n", b); return; }
    WCHAR *w = tt_u2w(b, -1);
    static const char16_t cap[] = u"RegSvr32";
    TT_API("user32", "MessageBoxW", int (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, UINT))(nullptr, w, (const WCHAR *)cap, icon);
    free(w);
}

/* the same switches for this one DLL */
bool wow64_child(int argc, WCHAR **argv, const WCHAR *dll, DWORD *code)
{
    char *args = nullptr; size_t len = 0;
    for (int i = 1; i < argc; i++) if (argv[i][0] == '/' || argv[i][0] == '-') {
        tt::U8 a(argv[i]);
        if (!a.c_str()) { free(args); return false; }
        tt_append_arg(&args, &len, a.c_str());
    }
    tt::U8 d(dll);
    if (!d.c_str()) { free(args); return false; }
    tt_append_arg(&args, &len, d.c_str());
    WCHAR *w = args ? tt_u2w(args, -1) : nullptr;
    const bool ok = w && tt_run_in_syswow64(u"regsvr32.exe", w, code);
    free(w); free(args);
    return ok;
}

int regsvr32_main()
{
    int argc = 0;
    WCHAR **argv = TT_API("shell32", "CommandLineToArgvW", WCHAR **(WINAPI *)(const WCHAR *, int *))(
        TT_API("kernel32", "GetCommandLineW", const WCHAR *(WINAPI *)(void))(), &argc);
    if (!argv) return 1;
    bool silent = false, unreg = false, install = false, noreg = false;
    tt::GuestScratch<WCHAR> empty_cmd;
    tt::UnwindUndo empty_undo(empty_cmd.heap ? (void *)empty_cmd.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    const WCHAR *cmdline = empty_cmd ? empty_cmd.get() : (const WCHAR *)u"";
    std::vector<WCHAR *> dlls;
    for (int i = 1; i < argc; i++) {
        WCHAR *a = argv[i];
        if (a[0] == '/' || a[0] == '-') {
            if (opt_eq(a + 1, "s")) silent = true;
            else if (opt_eq(a + 1, "u")) unreg = true;
            else if (opt_eq(a + 1, "n")) noreg = true;
            else if (opt_eq(a + 1, "c") || opt_eq(a + 1, "e")) {}   /* console output / no success box: obsolete */
            else if ((a[1] == 'i' || a[1] == 'I') && (!a[2] || a[2] == ':')) { install = true; if (a[2]) cmdline = a + 3; }
            else { tt::U8 ua(a); message(silent, 0x10, "Unrecognized flag: %s", ua.c_str() ? ua.c_str() : ""); return 1; }
        } else dlls.push_back(a);
    }
    if (dlls.empty() || (noreg && !install)) {
        message(silent, 0x10, "%sTo register a module, you must provide a binary name.", "");
        return 1;
    }
    typedef LONG (WINAPI *olei_t)(void *);
    if (TT_API("ole32", "OleInitialize", olei_t)(nullptr) < 0) { message(silent, 0x10, "OleInitialize failed%s", ""); return 2; }
    int rc = 0;
    for (WCHAR *d : dlls) {
        tt::U8 name(d);
        HANDLE m = TT_API("kernel32", "LoadLibraryExW", HANDLE (WINAPI *)(const WCHAR *, HANDLE, DWORD))(d, nullptr, 0x8);
        if (!m) {
            DWORD e = TT_API("kernel32", "GetLastError", DWORD (WINAPI *)(void))(), code = 3;
            if (e == 193 /* ERROR_BAD_EXE_FORMAT */ && wow64_child(argc, argv, d, &code)) { if (code) rc = (int)code; continue; }
            message(silent, 0x10, "The module \"%s\" failed to load (error %u).", name.c_str(), e);
            rc = 3;
            continue;
        }
        auto proc = [&](const char *n) -> void * {
            void *p = TT_API("kernel32", "GetProcAddress", void *(WINAPI *)(HANDLE, const char *))(m, n);
            return (p && tt_code_callable(p)) ? p : nullptr;
        };
        typedef LONG (WINAPI *reg_t)(void);
        typedef LONG (WINAPI *inst_t)(BOOL, const WCHAR *);
        auto call_reg = [](reg_t f) { tt::AppCall app; return f(); };
        auto call_inst = [](inst_t f, BOOL b, const WCHAR *cl) { tt::AppCall app; return f(b, cl); };
        bool ok = true;
        /* registering: DllRegisterServer, then DllInstall(TRUE); unregistering: DllInstall(FALSE), then DllUnregisterServer */
        if (unreg && install) {
            inst_t f = (inst_t)proc("DllInstall");
            if (!f) { message(silent, 0x10, "The module \"%s\" was loaded but the entry-point DllInstall was not found.", name.c_str()); rc = 4; ok = false; }
            else if (LONG hr = call_inst(f, FALSE, cmdline); hr < 0) { message(silent, 0x10, "DllInstall in \"%s\" failed with error code 0x%08x.", name.c_str(), (DWORD)hr); rc = 5; ok = false; }
        }
        if (ok && !noreg) {
            const char *ep = unreg ? "DllUnregisterServer" : "DllRegisterServer";
            reg_t f = (reg_t)proc(ep);
            if (!f) {
                char b[128]; snprintf(b, sizeof b, "The module \"%%s\" was loaded but the entry-point %s was not found.", ep);
                message(silent, 0x10, b, name.c_str()); rc = 4; ok = false;
            } else if (LONG hr = call_reg(f); hr < 0) {
                char b[128]; snprintf(b, sizeof b, "The module \"%%s\" was loaded but the call to %s failed with error code 0x%%08x.", ep);
                message(silent, 0x10, b, name.c_str(), (DWORD)hr); rc = 5; ok = false;
            }
        }
        if (ok && install && !unreg) {
            inst_t f = (inst_t)proc("DllInstall");
            if (!f) { message(silent, 0x10, "The module \"%s\" was loaded but the entry-point DllInstall was not found.", name.c_str()); rc = 4; ok = false; }
            else if (LONG hr = call_inst(f, TRUE, cmdline); hr < 0) { message(silent, 0x10, "DllInstall in \"%s\" failed with error code 0x%08x.", name.c_str(), (DWORD)hr); rc = 5; ok = false; }
        }
        if (ok) message(silent, 0x40, unreg ? "DllUnregisterServer in %s succeeded." : "DllRegisterServer in %s succeeded.", name.c_str());
        TT_API("kernel32", "FreeLibrary", BOOL (WINAPI *)(HANDLE))(m);
    }
    TT_API("ole32", "OleUninitialize", void (WINAPI *)(void))();
    empty_undo.end();
    tt_LocalFree(argv);
    return rc;
}

} // namespace

int tt_regsvr32_main(void) { return regsvr32_main(); }
