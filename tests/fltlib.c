/* fltlib.dll builtin test: export presence, ABI layout, volume enumeration, FilterGetDosName,
 * filter/instance/comm-port semantics, and bad-pointer probing (x64 & i386).
 * Prints FLTLIB OK. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fltuser.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fails++; \
        printf("FAIL line %d: %s ", __LINE__, #c); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

typedef HRESULT (WINAPI *pFilterAttach)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR);
typedef HRESULT (WINAPI *pFilterAttachAtAltitude)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR);
typedef HRESULT (WINAPI *pFilterClose)(HFILTER);
typedef HRESULT (WINAPI *pFilterConnectCommunicationPort)(LPCWSTR, DWORD, LPCVOID, WORD, LPSECURITY_ATTRIBUTES, HANDLE *);
typedef HRESULT (WINAPI *pFilterCreate)(LPCWSTR, HFILTER *);
typedef HRESULT (WINAPI *pFilterDetach)(LPCWSTR, LPCWSTR, LPCWSTR);
typedef HRESULT (WINAPI *pFilterFindClose)(HANDLE);
typedef HRESULT (WINAPI *pFilterFindFirst)(FILTER_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD, LPHANDLE);
typedef HRESULT (WINAPI *pFilterFindNext)(HANDLE, FILTER_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD);
typedef HRESULT (WINAPI *pFilterGetDosName)(LPCWSTR, LPWSTR, DWORD);
typedef HRESULT (WINAPI *pFilterGetInformation)(HFILTER, FILTER_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD);
typedef HRESULT (WINAPI *pFilterGetMessage)(HANDLE, PFILTER_MESSAGE_HEADER, DWORD, LPOVERLAPPED);
typedef HRESULT (WINAPI *pFilterInstanceClose)(HFILTER_INSTANCE);
typedef HRESULT (WINAPI *pFilterInstanceCreate)(LPCWSTR, LPCWSTR, LPCWSTR, HFILTER_INSTANCE *);
typedef HRESULT (WINAPI *pFilterInstanceFindClose)(HANDLE);
typedef HRESULT (WINAPI *pFilterInstanceFindFirst)(LPCWSTR, INSTANCE_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD, LPHANDLE);
typedef HRESULT (WINAPI *pFilterInstanceFindNext)(HANDLE, INSTANCE_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD);
typedef HRESULT (WINAPI *pFilterInstanceGetInformation)(HFILTER_INSTANCE, INSTANCE_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD);
typedef HRESULT (WINAPI *pFilterLoad)(LPCWSTR);
typedef HRESULT (WINAPI *pFilterReplyMessage)(HANDLE, PFILTER_REPLY_HEADER, DWORD);
typedef HRESULT (WINAPI *pFilterSendMessage)(HANDLE, LPVOID, DWORD, LPVOID, DWORD, LPDWORD);
typedef HRESULT (WINAPI *pFilterUnload)(LPCWSTR);
typedef HRESULT (WINAPI *pFilterVolumeClose)(HANDLE);
typedef HRESULT (WINAPI *pFilterVolumeFindClose)(HANDLE);
typedef HRESULT (WINAPI *pFilterVolumeFindFirst)(FILTER_VOLUME_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD, PHANDLE);
typedef HRESULT (WINAPI *pFilterVolumeFindNext)(HANDLE, FILTER_VOLUME_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD);
typedef HRESULT (WINAPI *pFilterVolumeInstanceFindClose)(HANDLE);
typedef HRESULT (WINAPI *pFilterVolumeInstanceFindFirst)(LPCWSTR, INSTANCE_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD, LPHANDLE);
typedef HRESULT (WINAPI *pFilterVolumeInstanceFindNext)(HANDLE, INSTANCE_INFORMATION_CLASS, LPVOID, DWORD, LPDWORD);

int main(void)
{
    /* ABI layout sanity checks against MinGW fltuserstructures.h */
    CHECK(sizeof(FILTER_FULL_INFORMATION) == 16, "got %u", (unsigned)sizeof(FILTER_FULL_INFORMATION));
    CHECK(sizeof(FILTER_AGGREGATE_BASIC_INFORMATION) == 24, "got %u", (unsigned)sizeof(FILTER_AGGREGATE_BASIC_INFORMATION));
    CHECK(sizeof(FILTER_AGGREGATE_STANDARD_INFORMATION) == 28, "got %u", (unsigned)sizeof(FILTER_AGGREGATE_STANDARD_INFORMATION));
    CHECK(sizeof(FILTER_VOLUME_BASIC_INFORMATION) == 4, "got %u", (unsigned)sizeof(FILTER_VOLUME_BASIC_INFORMATION));
    CHECK(sizeof(FILTER_VOLUME_STANDARD_INFORMATION) == 20, "got %u", (unsigned)sizeof(FILTER_VOLUME_STANDARD_INFORMATION));
    CHECK(sizeof(INSTANCE_BASIC_INFORMATION) == 8, "got %u", (unsigned)sizeof(INSTANCE_BASIC_INFORMATION));
    CHECK(sizeof(INSTANCE_PARTIAL_INFORMATION) == 12, "got %u", (unsigned)sizeof(INSTANCE_PARTIAL_INFORMATION));
    CHECK(sizeof(INSTANCE_FULL_INFORMATION) == 20, "got %u", (unsigned)sizeof(INSTANCE_FULL_INFORMATION));
    CHECK(sizeof(FILTER_MESSAGE_HEADER) == 16 && offsetof(FILTER_MESSAGE_HEADER, MessageId) == 8,
          "size=%u off=%u", (unsigned)sizeof(FILTER_MESSAGE_HEADER), (unsigned)offsetof(FILTER_MESSAGE_HEADER, MessageId));
    CHECK(sizeof(FILTER_REPLY_HEADER) == 16 && offsetof(FILTER_REPLY_HEADER, MessageId) == 8,
          "size=%u off=%u", (unsigned)sizeof(FILTER_REPLY_HEADER), (unsigned)offsetof(FILTER_REPLY_HEADER, MessageId));

    HMODULE m = LoadLibraryW(L"fltlib.dll");
    CHECK(m != NULL, "LoadLibraryW(fltlib.dll) failed: %lu", GetLastError());
    if (!m) return 1;

    static const char *const all_exports[29] = {
        "FilterAttach", "FilterAttachAtAltitude", "FilterClose", "FilterConnectCommunicationPort",
        "FilterCreate", "FilterDetach", "FilterFindClose", "FilterFindFirst", "FilterFindNext",
        "FilterGetDosName", "FilterGetInformation", "FilterGetMessage", "FilterInstanceClose",
        "FilterInstanceCreate", "FilterInstanceFindClose", "FilterInstanceFindFirst",
        "FilterInstanceFindNext", "FilterInstanceGetInformation", "FilterLoad", "FilterReplyMessage",
        "FilterSendMessage", "FilterUnload", "FilterVolumeClose", "FilterVolumeFindClose",
        "FilterVolumeFindFirst", "FilterVolumeFindNext", "FilterVolumeInstanceFindClose",
        "FilterVolumeInstanceFindFirst", "FilterVolumeInstanceFindNext",
    };
    for (int i = 0; i < 29; i++) {
        CHECK(GetProcAddress(m, all_exports[i]) != NULL, "missing export %s", all_exports[i]);
    }

#define LOAD(n) p##n fn_##n = (p##n)(void *)GetProcAddress(m, #n)
    LOAD(FilterAttach); LOAD(FilterAttachAtAltitude); LOAD(FilterClose);
    LOAD(FilterConnectCommunicationPort); LOAD(FilterCreate); LOAD(FilterDetach);
    LOAD(FilterFindClose); LOAD(FilterFindFirst); LOAD(FilterFindNext);
    LOAD(FilterGetDosName); LOAD(FilterGetInformation); LOAD(FilterGetMessage);
    LOAD(FilterInstanceClose); LOAD(FilterInstanceCreate); LOAD(FilterInstanceFindClose);
    LOAD(FilterInstanceFindFirst); LOAD(FilterInstanceFindNext); LOAD(FilterInstanceGetInformation);
    LOAD(FilterLoad); LOAD(FilterReplyMessage); LOAD(FilterSendMessage); LOAD(FilterUnload);
    LOAD(FilterVolumeClose); LOAD(FilterVolumeFindClose); LOAD(FilterVolumeFindFirst);
    LOAD(FilterVolumeFindNext); LOAD(FilterVolumeInstanceFindClose);
    LOAD(FilterVolumeInstanceFindFirst); LOAD(FilterVolumeInstanceFindNext);
#undef LOAD

    /* 1. FilterFindFirst / Next / Close */
    BYTE buf[1024];
    DWORD bytes = 0xdeadbeef;
    HANDLE hfind = (HANDLE)(uintptr_t)0x1234;
    HRESULT hr = fn_FilterFindFirst(FilterFullInformation, buf, sizeof buf, &bytes, &hfind);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS), "hr=0x%08lx", (unsigned long)hr);
    CHECK(hfind == INVALID_HANDLE_VALUE, "hfind=%p", hfind);
    CHECK(bytes == 0, "bytes=%lu", bytes);
    CHECK(fn_FilterFindFirst((FILTER_INFORMATION_CLASS)99, buf, sizeof buf, &bytes, &hfind) == E_INVALIDARG);
    CHECK(fn_FilterFindFirst(FilterFullInformation, buf, sizeof buf, NULL, &hfind) == E_INVALIDARG);
    CHECK(fn_FilterFindFirst(FilterFullInformation, buf, sizeof buf, &bytes, NULL) == E_INVALIDARG);
    CHECK(fn_FilterFindNext(INVALID_HANDLE_VALUE, FilterFullInformation, buf, sizeof buf, &bytes) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterFindClose(INVALID_HANDLE_VALUE) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));

    /* 2. FilterVolumeFindFirst / Next / Close (Basic + Standard) */
    HANDLE vfind = INVALID_HANDLE_VALUE;
    bytes = 0;
    hr = fn_FilterVolumeFindFirst(FilterVolumeBasicInformation, buf, 2, &bytes, &vfind);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && bytes > 2 && vfind == INVALID_HANDLE_VALUE,
          "small buf hr=0x%08lx bytes=%lu", (unsigned long)hr, bytes);

    int vol_count = 0;
    int saw_c = 0;
    hr = fn_FilterVolumeFindFirst(FilterVolumeStandardInformation, buf, sizeof buf, &bytes, &vfind);
    CHECK(hr == S_OK && vfind != INVALID_HANDLE_VALUE && bytes >= sizeof(FILTER_VOLUME_STANDARD_INFORMATION),
          "vol first hr=0x%08lx bytes=%lu", (unsigned long)hr, bytes);
    while (hr == S_OK) {
        FILTER_VOLUME_STANDARD_INFORMATION *vi = (FILTER_VOLUME_STANDARD_INFORMATION *)buf;
        wchar_t vname[256] = { 0 };
        size_t chars = vi->FilterVolumeNameLength / sizeof(WCHAR);
        CHECK(chars > 0 && chars < 255, "chars=%u", (unsigned)chars);
        memcpy(vname, vi->FilterVolumeName, chars * sizeof(WCHAR));
        vname[chars] = 0;
        wchar_t dos[64] = { 0 };
        HRESULT dhr = fn_FilterGetDosName(vname, dos, 64);
        CHECK(dhr == S_OK && wcslen(dos) == 2 && dos[1] == L':', "vol=%ls dhr=0x%08lx dos=%ls", vname, (unsigned long)dhr, dos);
        if (!wcsicmp(dos, L"C:")) saw_c = 1;
        vol_count++;
        hr = fn_FilterVolumeFindNext(vfind, FilterVolumeStandardInformation, buf, sizeof buf, &bytes);
    }
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS), "vol end hr=0x%08lx", (unsigned long)hr);
    CHECK(vol_count >= 1 && saw_c == 1, "vol_count=%d saw_c=%d", vol_count, saw_c);
    CHECK(fn_FilterVolumeFindClose(vfind) == S_OK);
    CHECK(fn_FilterVolumeFindClose(vfind) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));

    /* Basic info class check */
    hr = fn_FilterVolumeFindFirst(FilterVolumeBasicInformation, buf, sizeof buf, &bytes, &vfind);
    CHECK(hr == S_OK && vfind != INVALID_HANDLE_VALUE, "basic hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        FILTER_VOLUME_BASIC_INFORMATION *vb = (FILTER_VOLUME_BASIC_INFORMATION *)buf;
        CHECK(vb->FilterVolumeNameLength > 0);
        CHECK(fn_FilterVolumeFindClose(vfind) == S_OK);
    }

    /* 3. FilterGetDosName */
    wchar_t dos[128] = { 0 };
    CHECK(fn_FilterGetDosName(L"\\Device\\HarddiskVolume1", dos, 128) == S_OK && !wcsicmp(dos, L"C:"), "dos=%ls", dos);
    CHECK(fn_FilterGetDosName(L"\\Device\\HarddiskVolume1\\", dos, 128) == S_OK && !wcsicmp(dos, L"C:"), "dos=%ls", dos);
    CHECK(fn_FilterGetDosName(L"\\Device\\HarddiskVolume1\\Windows\\System32", dos, 128) == S_OK &&
          !wcsicmp(dos, L"C:\\Windows\\System32"), "dos=%ls", dos);
    CHECK(fn_FilterGetDosName(L"C:", dos, 128) == S_OK && !wcsicmp(dos, L"C:"), "dos=%ls", dos);
    CHECK(fn_FilterGetDosName(L"\\DosDevices\\C:", dos, 128) == S_OK && !wcsicmp(dos, L"C:"), "dos=%ls", dos);
    CHECK(fn_FilterGetDosName(L"\\Device\\HarddiskVolume1", dos, 2) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(fn_FilterGetDosName(L"\\Device\\HarddiskVolume999", dos, 128) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(fn_FilterGetDosName(NULL, dos, 128) == E_INVALIDARG);
    CHECK(fn_FilterGetDosName(L"\\Device\\HarddiskVolume1", NULL, 128) == E_INVALIDARG);

    /* 4. FilterConnectCommunicationPort / FilterSendMessage / GetMessage / ReplyMessage */
    HANDLE hport = (HANDLE)(uintptr_t)0x5678;
    DWORD ctx = 42;
    hr = fn_FilterConnectCommunicationPort(L"\\NeacSafePort", 0, &ctx, sizeof ctx, NULL, &hport);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) && hport == INVALID_HANDLE_VALUE, "port hr=0x%08lx", (unsigned long)hr);
    CHECK(fn_FilterConnectCommunicationPort(NULL, 0, NULL, 0, NULL, &hport) == E_INVALIDARG);
    CHECK(fn_FilterConnectCommunicationPort(L"\\TestPort", 0, NULL, 0, NULL, NULL) == E_INVALIDARG);
    CHECK(fn_FilterSendMessage(INVALID_HANDLE_VALUE, &ctx, sizeof ctx, buf, sizeof buf, &bytes) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    FILTER_MESSAGE_HEADER mhdr = { 0 };
    FILTER_REPLY_HEADER rhdr = { 0 };
    CHECK(fn_FilterGetMessage(INVALID_HANDLE_VALUE, &mhdr, sizeof mhdr, NULL) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterReplyMessage(INVALID_HANDLE_VALUE, &rhdr, sizeof rhdr) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));

    /* 5. FilterLoad / Unload / Create / Attach / Detach / Instance APIs */
    CHECK(fn_FilterLoad(L"NoSuchMiniFilter") == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
    CHECK(fn_FilterLoad(NULL) == E_INVALIDARG);
    CHECK(fn_FilterLoad(L"") == E_INVALIDARG);
    CHECK(fn_FilterUnload(L"NoSuchMiniFilter") == (HRESULT)0x801F0013);
    CHECK(fn_FilterUnload(NULL) == E_INVALIDARG);

    HFILTER hflt = (HANDLE)(uintptr_t)0x1;
    CHECK(fn_FilterCreate(L"NoSuchMiniFilter", &hflt) == (HRESULT)0x801F0013 && hflt == INVALID_HANDLE_VALUE);
    CHECK(fn_FilterClose(INVALID_HANDLE_VALUE) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterGetInformation(INVALID_HANDLE_VALUE, FilterFullInformation, buf, sizeof buf, &bytes) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterAttach(L"NoSuchMiniFilter", L"C:", NULL, 0, NULL) == (HRESULT)0x801F0013);
    CHECK(fn_FilterAttachAtAltitude(L"NoSuchMiniFilter", L"C:", L"370000", NULL, 0, NULL) == (HRESULT)0x801F0013);
    CHECK(fn_FilterDetach(L"NoSuchMiniFilter", L"C:", NULL) == (HRESULT)0x801F0013);

    HFILTER_INSTANCE hinst = (HANDLE)(uintptr_t)0x1;
    CHECK(fn_FilterInstanceCreate(L"NoSuchMiniFilter", L"C:", NULL, &hinst) == (HRESULT)0x801F0013 && hinst == INVALID_HANDLE_VALUE);
    CHECK(fn_FilterInstanceClose(INVALID_HANDLE_VALUE) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterInstanceGetInformation(INVALID_HANDLE_VALUE, InstanceBasicInformation, buf, sizeof buf, &bytes) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterInstanceFindFirst(L"NoSuchMiniFilter", InstanceBasicInformation, buf, sizeof buf, &bytes, &hfind) == (HRESULT)0x801F0013);
    CHECK(fn_FilterInstanceFindNext(INVALID_HANDLE_VALUE, InstanceBasicInformation, buf, sizeof buf, &bytes) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterInstanceFindClose(INVALID_HANDLE_VALUE) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterVolumeInstanceFindFirst(L"C:", InstanceBasicInformation, buf, sizeof buf, &bytes, &hfind) == HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS));
    CHECK(fn_FilterVolumeInstanceFindFirst(L"\\Device\\HarddiskVolume999", InstanceBasicInformation, buf, sizeof buf, &bytes, &hfind) == (HRESULT)0x801F0014);
    CHECK(fn_FilterVolumeInstanceFindNext(INVALID_HANDLE_VALUE, InstanceBasicInformation, buf, sizeof buf, &bytes) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterVolumeInstanceFindClose(INVALID_HANDLE_VALUE) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));
    CHECK(fn_FilterVolumeClose(INVALID_HANDLE_VALUE) == HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE));

    /* 6. Bad guest pointer probing (must return ERROR_NOACCESS, never crash) */
    void *bad = (void *)(uintptr_t)0x1000;
    CHECK(fn_FilterGetDosName((LPCWSTR)bad, dos, 128) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    CHECK(fn_FilterGetDosName(L"\\Device\\HarddiskVolume1", (LPWSTR)bad, 128) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    CHECK(fn_FilterConnectCommunicationPort((LPCWSTR)bad, 0, NULL, 0, NULL, &hport) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    CHECK(fn_FilterConnectCommunicationPort(L"\\Port", 0, bad, 16, NULL, &hport) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    CHECK(fn_FilterConnectCommunicationPort(L"\\Port", 0, NULL, 0, NULL, (HANDLE *)bad) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    CHECK(fn_FilterFindFirst(FilterFullInformation, bad, 64, &bytes, &hfind) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    CHECK(fn_FilterVolumeFindFirst(FilterVolumeBasicInformation, bad, 64, &bytes, &vfind) == HRESULT_FROM_WIN32(ERROR_NOACCESS));
    CHECK(fn_FilterLoad((LPCWSTR)bad) == HRESULT_FROM_WIN32(ERROR_NOACCESS));

    FreeLibrary(m);
    if (!fails) printf("FLTLIB OK\n");
    return fails != 0;
}
