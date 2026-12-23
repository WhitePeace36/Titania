/* LOCK-5: a swapchain on another process's window whose thread was ended with TerminateThread inside
 * vkAcquireNextImageKHR. The calls in the swapchain and its poller were a plain count and a flag, which the ended
 * thread never took back: vkDestroySwapchainKHR waited for good.
 * TitaniaXpTest(op, 8) makes a swapchain whose owner is this test: no compositor and no GPU are needed. */
#include <windows.h>
#include <stdio.h>

typedef int (WINAPI *xp_fn)(HWND, int);
static xp_fn xp;
static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static DWORD WINAPI op(void *n) { return (DWORD)xp((HWND)n, 8); }
static HANDLE start(int n) { return CreateThread(NULL, 0, op, (void *)(ULONG_PTR)n, 0, NULL); }
/* calls in the swapchain | polling threads << 8 */
static int until_state(int want)
{
    int s = -1;
    for (int i = 0; i < 2000 && (s = xp((HWND)4, 8)) != want; i++) Sleep(1);
    return s;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    xp = (xp_fn)(void *)GetProcAddress(LoadLibraryA("user32.dll"), "TitaniaXpTest");
    if (!xp || xp((HWND)0, 8) != 0) { printf("FAIL: no swapchain\n"); return 1; }

    HANDLE a = start(1);
    int s = until_state(0x101);
    CHECK(s == 0x101, "the first thread waits for an image: %#x", s);
    CHECK(TerminateThread(a, 77), "TerminateThread: %lu", GetLastError());
    CHECK(WaitForSingleObject(a, 3000) == WAIT_OBJECT_0, "the first thread did not end");

    DWORD code = 99;
    HANDLE b = start(1);   /* the others go on */
    CHECK(xp((HWND)2, 8) == 0, "the owner gives the image back");
    CHECK(WaitForSingleObject(b, 3000) == WAIT_OBJECT_0, "the second thread got no image");
    GetExitCodeThread(b, &code);
    CHECK(code == 0, "the second thread: %lu instead of image 0", code);

    HANDLE live = start(1);   /* a running call is still waited for, and ends with an error */
    s = until_state(0x102);   /* (the ended one stays counted until somebody waits) */
    CHECK(s == 0x102, "the third thread waits for an image: %#x", s);
    HANDLE d = start(3);
    CHECK(WaitForSingleObject(d, 3000) == WAIT_OBJECT_0, "vkDestroySwapchainKHR waits for the ended thread");
    CHECK(WaitForSingleObject(live, 3000) == WAIT_OBJECT_0, "the call that was running did not end");

    printf(fails ? "RSWAP_ENDED FAIL (%d)\n" : "RSWAP_ENDED OK\n", fails);
    TerminateProcess(GetCurrentProcess(), fails != 0);
}
