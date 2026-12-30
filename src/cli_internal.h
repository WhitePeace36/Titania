/*
 * Shared pieces of the builtin console programs regedit.exe (src/regedit.cpp), reg.exe (src/reg_exe.cpp) and cmd.exe
 * (src/cmd_exe.cpp): Windows APIs looked up once, UTF-16 strings, console output and the .reg file format both
 * regedit and reg read and write. They run as Windows programs do: through the Windows API only.
 */
#pragma once
#include "titania.h"
#include "nls.h"
#include "util/ascii.h"
#include "util/host_io.h"
#include "util/k32_alloc.h"
#include "util/str_conv.h"
#include <string>
#include <vector>

namespace cli {

using ws = std::u16string;

/* a Windows export looked up once: CLI_API(advapi32, RegOpenKeyExW, LONG, (HANDLE, ...)) defines RegOpenKeyExW_() */
#define CLI_API(dll, name, ret, params) \
    static inline ret (WINAPI *name##_())params { static void *slot; return (ret (WINAPI *)params)tt_cached_builtin(&slot, #dll, #name); }

CLI_API(kernel32, GetStdHandle, HANDLE, (DWORD))
CLI_API(kernel32, WriteFile, BOOL, (HANDLE, const void *, DWORD, DWORD *, void *))
CLI_API(kernel32, ReadFile, BOOL, (HANDLE, void *, DWORD, DWORD *, void *))
CLI_API(kernel32, CreateFileW, HANDLE, (const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))
CLI_API(kernel32, CloseHandle, BOOL, (HANDLE))
CLI_API(kernel32, GetConsoleMode, BOOL, (HANDLE, DWORD *))
CLI_API(kernel32, WriteConsoleW, BOOL, (HANDLE, const void *, DWORD, DWORD *, void *))
CLI_API(kernel32, GetConsoleOutputCP, UINT, (void))
CLI_API(kernel32, GetConsoleCP, UINT, (void))
CLI_API(kernel32, WideCharToMultiByte, int, (UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *))
CLI_API(kernel32, MultiByteToWideChar, int, (UINT, DWORD, const char *, int, WCHAR *, int))
CLI_API(kernel32, GetCommandLineW, const WCHAR *, (void))
CLI_API(kernel32, GetLastError, DWORD, (void))
CLI_API(kernel32, SetFilePointer, DWORD, (HANDLE, LONG, LONG *, DWORD))
CLI_API(shell32, CommandLineToArgvW, WCHAR **, (const WCHAR *, int *))
static inline HANDLE (WINAPI *LocalFree_())(void *) { return tt_LocalFree; }
CLI_API(advapi32, RegOpenKeyExW, LONG, (HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *))
CLI_API(advapi32, RegCreateKeyExW, LONG, (HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *))
CLI_API(advapi32, RegCloseKey, LONG, (HANDLE))
CLI_API(advapi32, RegQueryValueExW, LONG, (HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *))
CLI_API(advapi32, RegSetValueExW, LONG, (HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD))
CLI_API(advapi32, RegDeleteValueW, LONG, (HANDLE, const WCHAR *))
CLI_API(advapi32, RegEnumKeyExW, LONG, (HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *))
CLI_API(advapi32, RegEnumValueW, LONG, (HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *))
CLI_API(user32, MessageBoxW, int, (HANDLE, const WCHAR *, const WCHAR *, UINT))
CLI_API(kernel32, GetEnvironmentVariableW, DWORD, (const WCHAR *, WCHAR *, DWORD))
CLI_API(kernel32, SetEnvironmentVariableW, BOOL, (const WCHAR *, const WCHAR *))
CLI_API(kernel32, GetEnvironmentStringsW, WCHAR *, (void))
CLI_API(kernel32, FreeEnvironmentStringsW, BOOL, (WCHAR *))
CLI_API(kernel32, GetCurrentDirectoryW, DWORD, (DWORD, WCHAR *))
CLI_API(kernel32, SetCurrentDirectoryW, BOOL, (const WCHAR *))
CLI_API(kernel32, GetFullPathNameW, DWORD, (const WCHAR *, DWORD, WCHAR *, WCHAR **))
CLI_API(kernel32, GetFileAttributesW, DWORD, (const WCHAR *))
CLI_API(kernel32, CreateProcessW, BOOL, (const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *))
CLI_API(kernel32, WaitForSingleObject, DWORD, (HANDLE, DWORD))
CLI_API(kernel32, GetExitCodeProcess, BOOL, (HANDLE, DWORD *))
CLI_API(kernel32, CreatePipe, BOOL, (HANDLE *, HANDLE *, void *, DWORD))
CLI_API(kernel32, SetHandleInformation, BOOL, (HANDLE, DWORD, DWORD))
CLI_API(kernel32, CopyFileW, BOOL, (const WCHAR *, const WCHAR *, BOOL))
CLI_API(kernel32, MoveFileExW, BOOL, (const WCHAR *, const WCHAR *, DWORD))
CLI_API(kernel32, DeleteFileW, BOOL, (const WCHAR *))
CLI_API(kernel32, CreateDirectoryW, BOOL, (const WCHAR *, void *))
CLI_API(kernel32, CreateSymbolicLinkW, BOOLEAN, (const WCHAR *, const WCHAR *, DWORD))
CLI_API(kernel32, CreateHardLinkW, BOOL, (const WCHAR *, const WCHAR *, void *))
CLI_API(kernel32, RemoveDirectoryW, BOOL, (const WCHAR *))
CLI_API(kernel32, DeviceIoControl, BOOL, (HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, void *))
CLI_API(kernel32, SetFileAttributesW, BOOL, (const WCHAR *, DWORD))
CLI_API(kernel32, FindFirstFileW, HANDLE, (const WCHAR *, void *))
CLI_API(kernel32, FindNextFileW, BOOL, (HANDLE, void *))
CLI_API(kernel32, FindClose, BOOL, (HANDLE))
CLI_API(kernel32, GetModuleFileNameW, DWORD, (HANDLE, WCHAR *, DWORD))
CLI_API(kernel32, SetConsoleOutputCP, BOOL, (UINT))
CLI_API(kernel32, SetConsoleCP, BOOL, (UINT))
CLI_API(kernel32, SetConsoleTitleW, BOOL, (const WCHAR *))
CLI_API(kernel32, GetLocalTime, void, (void *))
CLI_API(kernel32, IsValidCodePage, BOOL, (UINT))
CLI_API(shell32, ShellExecuteExW, BOOL, (void *))
CLI_API(ntdll, RtlGetVersion, LONG, (void *))

enum : DWORD { R_SZ = 1, R_EXPAND_SZ = 2, R_BINARY = 3, R_DWORD = 4, R_DWORD_BE = 5, R_LINK = 6, R_MULTI_SZ = 7, R_QWORD = 11 };
enum : DWORD { K_READ = 0x20019, K_ALL = 0xF003F, K_WOW64_64 = 0x100, K_WOW64_32 = 0x200 };

inline const WCHAR *W(const ws &s) { return (const WCHAR *)s.c_str(); }
inline ws from_u8(const char *s) { return tt_utf8_to_u16(s); }
inline std::string to_u8(const ws &s) { return tt_u16_to_utf8(s); }
inline char16_t lc(char16_t c) { return c < 128 ? (char16_t)tt_ascii_tolower(c) : (char16_t)tt_downcase16_hot(c); }
inline char16_t uc(char16_t c) { return c < 128 ? (char16_t)tt_ascii_toupper(c) : (char16_t)tt_upcase16_hot(c); }
inline bool ieq(const ws &a, const char16_t *b)
{
    size_t i = 0;
    for (; i < a.size() && b[i]; i++) if (lc(a[i]) != lc(b[i])) return false;
    return i == a.size() && !b[i];
}
inline bool ieq(const ws &a, const ws &b) { return ieq(a, b.c_str()) && a.size() == b.size(); }
inline bool istarts(const ws &a, const char16_t *b)
{
    for (size_t i = 0; b[i]; i++) if (i >= a.size() || lc(a[i]) != lc(b[i])) return false;
    return true;
}
inline ws upper(ws s) { for (auto &c : s) c = uc(c); return s; }
inline ws num(unsigned long long v, bool hex = false)
{
    char b[32]; snprintf(b, sizeof b, hex ? "%llx" : "%llu", v);
    return ws(b, b + strlen(b));
}

/* text to a standard handle: the console as UTF-16, a file or pipe in the console's output code page (as Windows'
 * console programs write); "\n" becomes "\r\n" unless raw. False: not written, GetLastError() tells why */
inline bool write_to(HANDLE h, const ws &s, bool raw = false)
{
    if (!h || h == (HANDLE)(LONG_PTR)-1 || s.empty()) return true;
    ws t;
    if (raw) t = s;
    else for (char16_t c : s) { if (c == u'\n' && (t.empty() || t.back() != u'\r')) t += u'\r'; t += c; }
    tt::GuestScratch<DWORD> mode;
    if (!mode) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (GetConsoleMode_()(h, mode.get())) {
        struct ConsoleChunk { WCHAR ch[1024]; DWORD n; };
        tt::GuestScratch<ConsoleChunk> sc;
        if (!sc) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        size_t off = 0;
        while (off < t.size()) {
            size_t step = t.size() - off;
            if (step > 1024u) step = 1024u;
            memcpy(sc->ch, W(t) + off, step * sizeof(WCHAR));
            sc->n = 0;
            if (!WriteConsoleW_()(h, sc->ch, (DWORD)step, &sc->n, nullptr) || !sc->n || sc->n > step)
                return false;
            off += sc->n;
        }
        return true;
    }
    UINT cp = GetConsoleOutputCP_()();
    int len = WideCharToMultiByte_()(cp, 0, W(t), (int)t.size(), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return len == 0;
    std::string b((size_t)len, '\0');
    WideCharToMultiByte_()(cp, 0, W(t), (int)t.size(), &b[0], len, nullptr, nullptr);
    size_t off = 0;
    while (off < b.size()) {
        size_t rem = b.size() - off;
        DWORD want = (DWORD)(rem > (1u << 30) ? (1u << 30) : rem), n = 0;
        if (!tt_file_write_host(h, b.data() + off, want, &n, nullptr) || !n || n > want)
            return false;
        off += n;
    }
    return true;
}
inline void out(const ws &s) { write_to(GetStdHandle_()((DWORD)-11), s); }
inline void err(const ws &s) { write_to(GetStdHandle_()((DWORD)-12), s); }

/* dir exists, but its descriptor or the host does not let us list it (FindFirstFile does not look at the descriptor: LST-1) */
inline bool list_denied(const ws &dir)
{
    const ws d = dir.empty() || dir.back() == ':' ? dir + u"." : dir;   /* ("C:" alone would be the volume) */
    HANDLE h = CreateFileW_()(W(d), 1 /* FILE_LIST_DIRECTORY */, 7, nullptr, 3 /* OPEN_EXISTING */, 0x02000000u /* FILE_FLAG_BACKUP_SEMANTICS */, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1) return GetLastError_()() == 5;
    CloseHandle_()(h);
    return false;
}

/* the whole file as text: UTF-16LE with a BOM, UTF-8 with a BOM, else the ANSI code page; false when it cannot be read */
bool read_text_file(const ws &path, ws &text, bool *unicode = nullptr, UINT cp = 0 /* the ANSI code page */);

/* ---- registry keys by name ---- */

/* the root of a key path ("HKLM", "HKEY_LOCAL_MACHINE"; short forms only when short_ok), its full name in *full and
 * the rest of the path in *rest (no leading backslash); null for an unknown root */
HANDLE parse_root(const ws &path, bool short_ok, ws *full, ws *rest);

/* ---- .reg files (regedit /s and /e, reg import and export) ---- */

struct RegImport {
    DWORD sam = 0;           /* KEY_WOW64_32KEY / 64KEY (reg import /reg:32|64) */
    bool short_roots = false; /* "HKLM\..." in a [key] line (Windows reads only the full names) */
    int keys_failed = 0;     /* [key] lines whose key could not be opened or created */
};
/* imports the text of a .reg file; false when it is not one (no REGEDIT4 / "Windows Registry Editor Version 5.00" header) */
bool reg_import(const ws &text, RegImport &opt);

/* the .reg text of key (a full name such as "HKEY_CURRENT_USER\Software\x"; empty: the whole registry) with its
 * subkeys, without those that may not be opened (Windows); unicode: "Windows Registry Editor Version 5.00" (else
 * REGEDIT4, ANSI). 0 or why the key itself cannot be read */
LONG reg_export(const ws &key, bool unicode, DWORD sam, ws &text);
/* writes text to path: UTF-16LE with a BOM (unicode) or the ANSI code page */
bool write_text_file(const ws &path, const ws &text, bool unicode);

} // namespace cli
