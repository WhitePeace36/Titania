/* Regression test for Hunt 59 Native-Host vkd3d-proton & D3D Bridge wave
 * (H59-PRF-01/02/06, H59-D3D-01/02/03, dual-arch x64 + i386). */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef HRESULT (WINAPI *pfn_h59_check)(void);

#ifdef _WIN64
/* Call a WINAPI function with an intentionally 8-byte-misaligned RSP (+0x8 off 16-byte ABI)
 * to verify native-host stack realignment prevents #GP on SSE movaps spills. */
static HRESULT call_misaligned_8(pfn_h59_check fn)
{
    HRESULT hr;
    __asm__ __volatile__(
        "subq $40, %%rsp\n\t"
        "call *%1\n\t"
        "addq $40, %%rsp\n\t"
        : "=a"(hr)
        : "r"(fn)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory", "cc"
    );
    return hr;
}
#endif

int main(void)
{
    HMODULE h = LoadLibraryA("d3d12.dll");
    if (!h) {
        printf("FAIL: LoadLibraryA(d3d12.dll) failed (%lu)\n", GetLastError());
        return 1;
    }

    pfn_h59_check pCheck = (pfn_h59_check)GetProcAddress(h, "D3D12MockH59Check1440");
    if (!pCheck) {
        printf("FAIL: GetProcAddress(D3D12MockH59Check1440) failed (%lu)\n", GetLastError());
        return 1;
    }

    HRESULT hr = pCheck();
    if (hr != (HRESULT)0x00590000) {
        printf("FAIL: D3D12MockH59Check1440 returned 0x%08lx (expected 0x00590000)\n", (unsigned long)hr);
        return 1;
    }

#ifdef _WIN64
    hr = call_misaligned_8(pCheck);
    if (hr != (HRESULT)0x00590000) {
        printf("FAIL: misaligned-8 call returned 0x%08lx\n", (unsigned long)hr);
        return 1;
    }
#endif

    printf("TEST_H59_D3D_NATIVE_1440 OK\n");
    return 0;
}
