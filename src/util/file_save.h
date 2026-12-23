#pragma once
/* Saving a whole file a program named, in place through kernel32 as Windows does it: share modes, read-only files and
 * byte-range locks are respected, and the file keeps its identity, links, owner, mode, attributes and open handles (a new
 * file plus rename would lose them; Titania's own files use tt_write_file_atomic). The old content is not cut before the
 * new one is written: a full disk leaves the old file, and a program killed meanwhile never leaves an empty one. */
#include "titania.h"
#include <algorithm>
#include <string>

/* from at on, all of data[0, len); 0 or the Win32 error */
static inline DWORD tt_save_tail(HANDLE h, const char *data, uint64_t len, uint64_t at)
{
    static void *s_seek, *s_write;
    auto seek = (BOOL (WINAPI *)(HANDLE, LONGLONG, LONGLONG *, DWORD))tt_cached_builtin(&s_seek, "kernel32", "SetFilePointerEx");
    auto write = (BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *))tt_cached_builtin(&s_write, "kernel32", "WriteFile");
    if (!seek(h, (LONGLONG)at, nullptr, 0 /* FILE_BEGIN */)) return tt_get_last_error();
    while (at < len) {
        DWORD n = (DWORD)std::min<uint64_t>(len - at, 1u << 30), put = 0;
        if (!write(h, data + at, n, &put, nullptr)) return tt_get_last_error();
        if (!put) return 112;   /* ERROR_DISK_FULL */
        at += put;
    }
    return 0;
}
/* h (read and write access) holds old_len bytes, the first min(old_len, len) of them in old: afterwards it holds data.
 * 0, or the Win32 error with the old content put back. Only what differs is written, so a line added to a file cannot
 * damage the lines before it. */
static inline DWORD tt_save_over(HANDLE h, const char *old, uint64_t old_len, const char *data, uint64_t len)
{
    static void *s_eof;
    auto set_end = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_eof, "kernel32", "SetEndOfFile");
    uint64_t both = std::min(old_len, len);
    uint64_t same = (uint64_t)(std::mismatch(old, old + both, data).first - old);
    if (same == len && len == old_len) same = 0;   /* nothing new: written all the same, for the write time */
    DWORD e = tt_save_tail(h, data, len, same);
    if (!e && (len >= old_len || set_end(h))) return 0;
    if (!e) e = tt_get_last_error();
    (void)tt_save_tail(h, old, both, same);   /* (its space is still the file's) */
    if (old_len < len && !tt_save_tail(h, old, old_len, old_len)) (void)set_end(h);
    return e;
}
/* the file path (created if missing) holds data; 0 or the Win32 error */
static inline DWORD tt_save_file(const WCHAR *path, const void *data, size_t len)
{
    static void *s_open, *s_size, *s_read, *s_close;
    auto open = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))tt_cached_builtin(&s_open, "kernel32", "CreateFileW");
    auto size = (BOOL (WINAPI *)(HANDLE, LONGLONG *))tt_cached_builtin(&s_size, "kernel32", "GetFileSizeEx");
    auto read = (BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *))tt_cached_builtin(&s_read, "kernel32", "ReadFile");
    auto close = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle");
    HANDLE h = open(path, 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */, 7 /* denies others nothing */, nullptr, 4 /* OPEN_ALWAYS */,
                    0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == INVALID_HANDLE_VALUE) return tt_get_last_error();
    LONGLONG old_len = 0;
    DWORD e = size(h, &old_len) ? 0 : tt_get_last_error();
    std::string old;
    if (!e) old.resize((size_t)std::min<uint64_t>((uint64_t)old_len, len));
    for (size_t got = 0; !e && got < old.size();) {
        DWORD n = 0;
        if (!read(h, &old[got], (DWORD)std::min<size_t>(old.size() - got, 1u << 30), &n, nullptr)) e = tt_get_last_error();
        else if (!n) { old.resize(got); old_len = (LONGLONG)got; }   /* cut by someone else meanwhile */
        got += n;
    }
    if (!e) e = tt_save_over(h, old.data(), (uint64_t)old_len, (const char *)data, len);
    close(h);
    return e;
}
static inline DWORD tt_save_file(const char *utf8_path, const void *data, size_t len)
{
    tt::U16 w(utf8_path);
    return w.c_str() ? tt_save_file(w.c_str(), data, len) : ERROR_NOT_ENOUGH_MEMORY;
}
