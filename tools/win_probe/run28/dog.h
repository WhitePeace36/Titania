/* dog.h - a time limit inside a case: when the time is over the row is written with what is known so far and the process ends; the next case gets a new one */
#pragma once
#include "../q20.h"
static volatile LONG dog_no;
static DWORD WINAPI dog_run(void *x) { ULONG_PTR v = (ULONG_PTR)x; Sleep((DWORD)(v & 0xFFFF)); if (InterlockedCompareExchange(&dog_no, -1, (LONG)(v >> 16)) == (LONG)(v >> 16)) { SAY(" STANDS STILL"); put_row(); NEXT_PROCESS(); } return 0; }
static void dog(int ms) { LONG n = InterlockedIncrement(&dog_no) & 0x7FFF; dog_no = n; CloseHandle(CreateThread(NULL, 0, dog_run, (void *)(((ULONG_PTR)n << 16) | (ULONG_PTR)ms), 0, NULL)); }
static void dog_off(void) { if (dog_no == -1) Sleep(INFINITE); InterlockedIncrement(&dog_no); }
#define BEGIN(ms) do { o_[0] = 0; dog(ms); } while (0)
#define END_ROW() do { dog_off(); put_row(); } while (0)
