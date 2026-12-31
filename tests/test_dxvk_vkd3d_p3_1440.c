/* Regression test for Hunt 64 P3 #2 & #3 native-host vkd3d-proton bridge callbacks:
 * - wait_handle (Win32 semaphore/event WaitForSingleObject acquire & timeout)
 * - d3dkmt_share_fd_ex (attributes/SD/inherit, access, name) + d3dkmt_open_nt_handle_from_name
 * (dual-arch x64 + i386). */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>

typedef HRESULT (WINAPI *pfn_vkd3d_p3_check)(
    HANDLE hEv, const SECURITY_ATTRIBUTES *saInherit, const SECURITY_ATTRIBUTES *saDeny,
    const WCHAR *nameRes, const WCHAR *nameResCi, const WCHAR *nameSem, const WCHAR *nameDeny,
    const void *badPtr, HANDLE *outInheritHandle);

static DWORD WINAPI signal_event_thread(LPVOID param)
{
    Sleep(15);
    SetEvent((HANDLE)param);
    return 0;
}

int main(void)
{
    HMODULE h = LoadLibraryA("d3d12.dll");
    if (!h) {
        printf("FAIL: LoadLibraryA(d3d12.dll) failed (%lu)\n", GetLastError());
        return 1;
    }

    pfn_vkd3d_p3_check pCheck = (pfn_vkd3d_p3_check)GetProcAddress(h, "D3D12MockVkd3dP3Check1440");
    if (!pCheck) {
        printf("FAIL: GetProcAddress(D3D12MockVkd3dP3Check1440) failed (%lu)\n", GetLastError());
        return 1;
    }

    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!ev) {
        printf("FAIL: CreateEventW failed (%lu)\n", GetLastError());
        return 1;
    }
    HANDLE th = CreateThread(NULL, 0, signal_event_thread, ev, 0, NULL);
    if (!th) {
        printf("FAIL: CreateThread failed (%lu)\n", GetLastError());
        CloseHandle(ev);
        return 1;
    }

    SECURITY_ATTRIBUTES saInherit = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };

    SECURITY_DESCRIPTOR sdDeny;
    ACL emptyAcl;
    if (!InitializeSecurityDescriptor(&sdDeny, SECURITY_DESCRIPTOR_REVISION) ||
        !InitializeAcl(&emptyAcl, sizeof(emptyAcl), ACL_REVISION) ||
        !SetSecurityDescriptorDacl(&sdDeny, TRUE, &emptyAcl, FALSE)) {
        printf("FAIL: SD setup failed (%lu)\n", GetLastError());
        return 1;
    }
    SECURITY_ATTRIBUTES saDeny = { sizeof(SECURITY_ATTRIBUTES), &sdDeny, FALSE };

    void *badPage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!badPage) {
        printf("FAIL: VirtualAlloc(PAGE_NOACCESS) failed (%lu)\n", GetLastError());
        return 1;
    }

    HANDLE hInherit = NULL;
    HRESULT hr = pCheck(ev, &saInherit, &saDeny,
                        L"TitaniaP3NamedRes1440", L"titaniap3namedres1440",
                        L"TitaniaP3NamedSem1440", L"TitaniaP3DenyObj1440",
                        badPage, &hInherit);

    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    CloseHandle(ev);
    VirtualFree(badPage, 0, MEM_RELEASE);

    if (hr != (HRESULT)0x00630000) {
        printf("FAIL: D3D12MockVkd3dP3Check1440 returned 0x%08lx (expected 0x00630000)\n", (unsigned long)hr);
        if (hInherit) CloseHandle(hInherit);
        return 1;
    }

    if (!hInherit) {
        printf("FAIL: hInherit is NULL\n");
        return 1;
    }
    DWORD hflags = 0;
    if (!GetHandleInformation(hInherit, &hflags) || !(hflags & HANDLE_FLAG_INHERIT)) {
        printf("FAIL: GetHandleInformation expected HANDLE_FLAG_INHERIT (got 0x%lx, err=%lu)\n",
               (unsigned long)hflags, GetLastError());
        CloseHandle(hInherit);
        return 1;
    }
    CloseHandle(hInherit);

    printf("TEST_DXVK_VKD3D_P3_1440 OK\n");
    return 0;
}
