/* shared by tests/d3dbench*.c */
#pragma once
#include <windows.h>
#include <stdio.h>
#include <string.h>
extern int DRAWS;
extern double SECONDS;
extern HWND wnd;
double now(void);
void pump(void);
void place(int i, float *x, float *y);
DWORD colour(int i, int f);
int report(const char *api, int frames, double secs);
#define FAILIF(c, what) do { if (c) { printf("FAIL %s\n", what); return 1; } } while (0)
