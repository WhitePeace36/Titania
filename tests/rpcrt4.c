/* rpcrt4 UUID functions, and GetProcAddress's kernel32/kernelbase split (Windows exports WaitOnAddress
 * from kernelbase and the synch API set only; VLC relies on the kernel32 probe failing). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <rpc.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

int main(void)
{
    UUID a, b, n;
    CHECK(UuidCreate(&a) == RPC_S_OK && UuidCreate(&b) == RPC_S_OK && memcmp(&a, &b, sizeof a));
    CHECK((a.Data3 >> 12) == 4 && (a.Data4[0] & 0xC0) == 0x80);   /* version 4, RFC 4122 variant */
    RPC_STATUS st;
    /* UuidCreateSequential: version 1 with the first adapter's MAC address as node, RPC_S_OK; only
     * without a network adapter a random multicast node and RPC_S_UUID_LOCAL_ONLY. Bug: a random
     * node in every process (4Classic sends it as a hardware id). */
    RPC_STATUS sq = UuidCreateSequential(&b);
    CHECK((b.Data3 >> 12) == 1 && (b.Data4[0] & 0xC0) == 0x80);
    ULONG alen = 0; IP_ADAPTER_INFO *ai = NULL;
    if (GetAdaptersInfo(NULL, &alen) == ERROR_BUFFER_OVERFLOW && (ai = malloc(alen)) && GetAdaptersInfo(ai, &alen) == NO_ERROR && ai->AddressLength == 6) {
        CHECK(sq == RPC_S_OK && !memcmp(b.Data4 + 2, ai->Address, 6) && !(b.Data4[2] & 1));
        UUID c;
        CHECK(UuidCreateSequential(&c) == RPC_S_OK && !memcmp(c.Data4 + 2, ai->Address, 6) && memcmp(&b, &c, sizeof b));
    } else CHECK(sq == RPC_S_UUID_LOCAL_ONLY && (b.Data4[2] & 1));
    free(ai);
    UuidCreateNil(&n);
    CHECK(UuidIsNil(&n, &st) && !UuidIsNil(&a, &st));
    CHECK(UuidCompare(&a, &a, &st) == 0 && UuidEqual(&a, &a, &st) && UuidCompare(&n, &a, &st) == -1);

    RPC_CSTR s = NULL;
    CHECK(UuidToStringA(&a, &s) == RPC_S_OK && s && strlen((char *)s) == 36 && s[8] == '-');
    UUID back;
    CHECK(UuidFromStringA(s, &back) == RPC_S_OK && !memcmp(&a, &back, sizeof a));
    RpcStringFreeA(&s);
    CHECK(s == NULL);
    CHECK(UuidFromStringA((RPC_CSTR)"6B29FC40-CA47-1067-B31D-00DD010662DA", &back) == RPC_S_OK &&
          back.Data1 == 0x6B29FC40 && back.Data2 == 0xCA47 && back.Data3 == 0x1067 && back.Data4[0] == 0xB3 && back.Data4[7] == 0xDA);
    CHECK(UuidFromStringA((RPC_CSTR)"{6B29FC40-CA47-1067-B31D-00DD010662DA}", &back) == RPC_S_INVALID_STRING_UUID);
    CHECK(UuidFromStringA((RPC_CSTR)"6B29FC40-CA47-1067-B31D-00DD010662DX", &back) == RPC_S_INVALID_STRING_UUID);
    CHECK(UuidFromStringA(NULL, &back) == RPC_S_OK && UuidIsNil(&back, &st));
    RPC_WSTR w = NULL;
    CHECK(UuidToStringW(&a, &w) == RPC_S_OK && w && wcslen(w) == 36 && UuidFromStringW(w, &back) == RPC_S_OK && !memcmp(&a, &back, sizeof a));
    RpcStringFreeW(&w);
    CHECK(UuidHash(&n, &st) == 0);

    /* kernel32 does not export WaitOnAddress on Windows; kernelbase and the API set do */
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "WaitOnAddress") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
    CHECK(GetProcAddress(GetModuleHandleA("kernel32.dll"), "InitializeConditionVariable") != NULL);
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb && GetProcAddress(kb, "WaitOnAddress") != NULL);
    HMODULE as = LoadLibraryA("api-ms-win-core-synch-l1-2-0.dll");
    CHECK(as && GetProcAddress(as, "WakeByAddressAll") != NULL);

    /* API sets route to the DLL group that hosts them */
    HMODULE ds = LoadLibraryA("api-ms-win-downlevel-shell32-l1-1-0.dll");
    CHECK(ds && GetProcAddress(ds, "CommandLineToArgvW") != NULL);
    HMODULE com = LoadLibraryA("api-ms-win-core-com-l1-1-0.dll");
    CHECK(com && GetProcAddress(com, "CoCreateInstance") != NULL);
    HMODULE nu = LoadLibraryA("ext-ms-win-ntuser-window-l1-1-0.dll");
    CHECK(nu && GetProcAddress(nu, "GetWindowLongPtrW") != NULL);

    /* Topic 358: manual PE EAT walk of rpcrt4.dll (zero GetProcAddress), resolving and calling
     * RpcStringBindingComposeW + RpcStringFreeW live, and checking GetProcAddress consistency. */
    {
        HMODULE rpc = GetModuleHandleA("rpcrt4.dll");
        CHECK(rpc != NULL);
        if (rpc) {
            BYTE *rb = (BYTE *)rpc;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(rb + ((IMAGE_DOS_HEADER *)rb)->e_lfanew);
            IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            CHECK(nt->Signature == IMAGE_NT_SIGNATURE && dd->VirtualAddress != 0 && dd->Size > 0);
            IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(rb + dd->VirtualAddress);
            CHECK(ed->NumberOfNames >= 50 && ed->NumberOfFunctions >= ed->NumberOfNames);
            DWORD *names = (DWORD *)(rb + ed->AddressOfNames);
            DWORD *funcs = (DWORD *)(rb + ed->AddressOfFunctions);
            WORD *ords = (WORD *)(rb + ed->AddressOfNameOrdinals);
            int sorted = 1;
            for (DWORD i = 1; i < ed->NumberOfNames; i++)
                if (strcmp((const char *)(rb + names[i - 1]), (const char *)(rb + names[i])) >= 0) sorted = 0;
            CHECK(sorted);

            void *pCompose = NULL, *pFreeW = NULL, *pBogus = NULL, *pU32 = NULL;
            const char *targets[4] = { "RpcStringBindingComposeW", "RpcStringFreeW", "NoSuchRpcExport", "MessageBoxW" };
            void **outs[4] = { &pCompose, &pFreeW, &pBogus, &pU32 };
            for (int t = 0; t < 4; t++) {
                long lo = 0, hi = (long)ed->NumberOfNames - 1;
                while (lo <= hi) {
                    long mid = (lo + hi) / 2;
                    int c = strcmp((const char *)(rb + names[mid]), targets[t]);
                    if (!c) { *outs[t] = rb + funcs[ords[mid]]; break; }
                    if (c < 0) lo = mid + 1; else hi = mid - 1;
                }
            }
            CHECK(pCompose != NULL && pCompose == (void *)GetProcAddress(rpc, "RpcStringBindingComposeW"));
            CHECK(pFreeW != NULL && pFreeW == (void *)GetProcAddress(rpc, "RpcStringFreeW"));
            CHECK(pBogus == NULL && pU32 == NULL);   /* no user32 group pollution in rpcrt4 EAT */
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(pCompose && VirtualQuery(pCompose, &mbi, sizeof mbi) == sizeof mbi &&
                  mbi.Type == MEM_IMAGE && mbi.AllocationBase == rpc && mbi.Protect == PAGE_EXECUTE_READ);
            if (pCompose && pFreeW) {
                typedef RPC_STATUS (WINAPI *compose_w_fn)(RPC_WSTR, RPC_WSTR, RPC_WSTR, RPC_WSTR, RPC_WSTR, RPC_WSTR *);
                typedef RPC_STATUS (WINAPI *free_w_fn)(RPC_WSTR *);
                RPC_WSTR binding = NULL;
                RPC_STATUS cst = ((compose_w_fn)pCompose)(NULL, (RPC_WSTR)L"ncacn_ip_tcp", (RPC_WSTR)L"127.0.0.1",
                                                          (RPC_WSTR)L"135", NULL, &binding);
                CHECK(cst == RPC_S_OK && binding != NULL && !wcscmp(binding, L"ncacn_ip_tcp:127.0.0.1[135]"));
                CHECK(((free_w_fn)pFreeW)(&binding) == RPC_S_OK && binding == NULL);
            }
        }
    }

    if (!fails) printf("RPCRT4 OK\n");
    return fails;
}
