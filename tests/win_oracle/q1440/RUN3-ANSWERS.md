# Run 3: real Windows Server 2025 Datacenter, 10.0.26100.34034, x64 and x86, elevated account (2026-12-23)
Raw data in run3/ (sweep112 = GUI, sweep113 = volume and files, sweep115 = timer order and backlog; `<suite>_win26100_<arch>.tsv`; Titania 9bdeee4b9 with the same binaries: `<suite>_titania-9bdeee4b9_<arch>.tsv`). Results commit e4deb3bb37e394b3dba1d89426c7e870257c495c. Ran twice per arch. x64 and x86 agree unless noted.
Environment: session 2, interactive window station, shell window present, the test window became the foreground window, DWM on, 1024x768x32, 96 dpi, OpenGL renderer "GDI Generic" (no graphics driver).

## Tests proven wrong
- tests/wave_1028_audit29_31.c:199: after wglMakeCurrent with a DC without pixel format (2000) the old context STAYS current. The test expects none and fails today; Titania is right. (None is right for a DC of another format and for a bad or deleted context, both not tested there.)
- tests/wave_1335_track4_pass4_opengl32.c:360: wglMakeCurrent on the DC of a destroyed window is 2004, not 6. Line 361 (context stays) is right.
- tests/test_user32_win_msg_1434.c:361: FlashWindow of an active window returns 0x8000, not 1, and the third call (invert 0 after 1, 1) returns 0. Windows for invert 1,1,0: 0x8000, 0, 0. The test expects TRUE, FALSE, TRUE.
- tests/wlhints.c:1741 and 1752: FlashWindowEx and FlashWindow with a null window are 0/87, not 1400 (a bad or destroyed window too).
- tests/wlhints.c:1756 and 1757: the same calls in the same order gave 0x8000 for the inactive window (ALL|TIMERNOFG; the test expects FALSE) and 0x8000 for the active one (test: TRUE). 1743, 1746, 1749 and 1759 are right.
- tests/wave_1167_wayland_u32_gdi_clip_repeat.c:380 (ExtTextOutW with a bad string returns FALSE): Windows raises C0000005. 379 and 381 (bad rectangle, bad dx array: FALSE) are right if the array starts in the bad page.
Right: gdi.c:1874, wave_1040:334 (GetTextExtentExPointW without string), wave_1167:373 (GetGlyphIndicesW), opengl.c.

## Drawing into a DIB section with protected pages (Q6, Q44c)
GDI ignores the page protection completely. PAGE_NOACCESS and PAGE_READONLY, whole section, lower half or one page, 8/16/24/32 bpp, batching on or off: all 27 calls (BitBlt, StretchBlt, AlphaBlend, GradientFill, FillRect, text, lines, GetPixel, SetPixel, GetDIBits, SetDIBits, StretchDIBits, DrawIconEx, ...) return the same as without protection, and the pixels change. No exception, no error. (GDI writes through its own kernel mapping.) Titania: crashes with C0000005, from the first call that touches such a page.

## Bad pointers in GDI calls (Q44b)
Same for the default font and a TrueType font unless noted. "av" = C0000005 raised in the caller, "kept" = last error untouched.
| call, argument | null | not readable | read-only |
|---|---|---|---|
| TextOutW/A string | 0/87 | av | works |
| ExtTextOutW string | 0 kept | av | works |
| ExtTextOutW dx, rect | works | 0/0; dx array that runs into a bad page: av that kills the process | works |
| DrawTextW string | 0 kept | av | works |
| DrawTextW rect; FillRect, FrameRect, InvertRect, DrawFocusRect, DrawEdge rect | av | av | works |
| DrawFrameControl rect | av | av | 0 kept |
| PolyTextOutW array | av | av | works |
| GetTextExtentPoint32W, GetTextExtentPointW string | av | av | works |
| GetTextExtentPoint32W size | default font 0 kept; TrueType x64 av, x86 0 kept | default font 0/0; TrueType x64 av, x86 0/0 | like not readable |
| GetTextExtentExPointW string | 1 kept, size set | av | works |
| GetTextExtentExPointW fit, dx | works | 0/0, size is set | 0/0 |
| GetTextExtentExPointW size | 0 kept | 0/0 | 0/0 |
| GetTextMetricsW / A out | 0 kept / av | av | av |
| GetGlyphIndicesW string or out | GDI_ERROR kept | GDI_ERROR kept | string works, out GDI_ERROR |
| GetCharWidth32W, GetCharABCWidthsW out | 0/87 | 0 kept; GetCharWidth32W TrueType x64: av | like not readable |
| GetTextFaceW, GetFontUnicodeRanges, GetObjectW out | needed size | 0 kept (GetObjectW on x86 0/998) | same |
| GetOutlineTextMetricsW out | needed size | 0 kept, x86 -1/998 | same |
| Polyline, Polygon points | 0 kept | 0 kept | works |
| SetDIBits, SetDIBitsToDevice, StretchDIBits bits | 0 kept | 64 lines, no error | 64 |
| ... info | 0 kept, SetDIBits av | av | 0 kept |
| GetDIBits bits / info | query / av | 0 kept / av | 0 kept |
| CreateDIBitmap header | 0/87 | av | works |
| CreateBitmap, CreateDIBitmap bits | works | works (bitmap made) | works |
| CreateFontIndirectW | 0 kept | av | works |
| GetTextExtentPointI indices, size | 0 kept | 0 kept (Titania: crash) | |
| TabbedTextOutW, GetTabbedTextExtentW string | 0 kept | av | works |
| GrayStringW string | 0/87 | av | works |
Successful text calls set the last error to 0. Titania: TextOutW and ExtTextOutW with a null string return 1; bad strings give 0; GetTextExtentPoint32W with an unreadable string and GetTextExtentPointI crash.

## GetBoundsRect (Q44a)
The bounds are the text cell, not the ink: height of the font, width of the extent; the same for transparent and opaque. A space counts. An empty string adds nothing (return value 1 = DCB_RESET, rectangle 0). With an antialiased TrueType font the cell is one or two pixels wider on both sides (text at x=10, extent 11 wide: 8..23). Null rectangle: 0. Titania: bounds of the ink; for an empty string or a transparent space the whole earlier rectangle.

## Flash (Q27)
- The return value is 0x8000 when the window was drawn active before the call, else 0. Never 1. The toggle is a state of its own: FlashWindow(TRUE) alternates, FlashWindow(FALSE) restores the real state.
- FlashWindowEx: unknown flag 0x10 is 0/87, null 0/998, bad window or size 0/87. STOP with count 0 alternates nothing. Inactive window with CAPTION or ALL: the first call already returns 0x8000; TRAY, TIMER, TIMERNOFG: 0 first.
- WM_NCACTIVATE is sent for each toggle (rows `ncactivate=`); Titania sends none.
- ForegroundFlashCount in HKCU is 7.

## Wheel routing, OpenGL, shared images
- SPI_GETMOUSEWHEELROUTING: 2 (HKCU\Control Panel\Desktop\MouseWheelRouting = 2). uiParam 4: 0/87; null pointer 0/998. Titania returns 1 and does not write the value.
- wglMakeCurrent: DC null or bad 6, DC without format or memory DC 2000, DC of a destroyed window 2004: old context stays. DC of another format 2000, context bad or deleted 6: NO context is current afterwards (Titania keeps the old one). (bad DC, null context) succeeds.
- LoadIcon/LoadCursor/LoadImage(LR_SHARED) from two threads at once: always the same handle in both (0 of 200 differ; Titania up to 8). LoadIcon and LoadImage(default size, LR_SHARED) share one handle; 16 px has its own.

## New client area before it is painted (Q43)
Popup window: 0C0C0C (almost black); overlapped window: FFFFFF; child of a white parent: FFFFFF. The old area keeps its picture in all cases, also after ValidateRect or an empty BeginPaint/EndPaint. Titania: FFFFFF for the popup, and it loses the old area of a child after ValidateRect or BeginPaint.

## Web browser control (Q16, 25, 39)
- Classes: AtlAxWin style 0x4000, background COLOR_WINDOW+1 (6), arrow cursor; WM_ERASEBKGND paints white and returns 1 (Titania: no brush, no cursor, not painted). AtlAxWinLic does not exist in atl.dll 26100 (1411); Titania registers it. Once a control is shown: "Shell Embedding" (ieframe.dll, style 8, 16 extra window bytes, background 6), "Shell DocObject View" (ieframe.dll, 0x80, 8 bytes, 6), "Internet Explorer_Server" (mshtml.dll, 8, 0 bytes, none). They belong to those modules, GetClassInfo with a null instance fails with 1411, before and after. wave_1163:410 and 412 (null instance) register them first through DllRegisterWindowClasses, which was not measured.
- Draw: a control that was never sited: 80040007 for every aspect and bad argument. With about:blank: S_OK for all (white), also with a null DC. HTML document: content, docprint S_OK; thumbnail, aspect 0 and 3 8004006B; icon 80004005; null DC 80070006; null bounds S_OK. Titania: S_OK without drawing, null DC 80070057; its document has no IViewObject.
- Persistence: IPersistStreamInit and IPersistStorage, NO IPersistMemory (Titania has it). GetSizeMax 8224. Save writes 156 bytes when fresh, 214 with about:blank (Titania 0). IsDirty S_FALSE.
- Document Save after Load gives back the loaded bytes unchanged, in the page's own character set; an empty document gives a 181 byte HTML 4.0 skeleton (run3 rows `save_after_load`).
- Navigate: javascript:'text' sets the location; javascript:void(0) stays at about:blank with ready state 1 (Titania: location javascript:void(0), state 4); mailto: did not come back within 15 s (probably a dialog).

## Full volume, second part (Q18), and lost disks (Q19)
- Overlapped WriteFile: 0/112 at once, Internal stays 0x103. WritePrivateProfileString: 0/112, a file of 0 bytes. ReplaceFile works, with and without backup. CreateHardLink ends with 112. RegSaveKeyEx 112 with an empty file.
- Disk detached while mapped: C0000006 with [access, address, C000026E]; ReadProcessMemory 299; ReadFile and WriteFile on the old handle 21; WriteFile from such a page 999; CreateFile 3.
- Write-protected disk: 19 for create, delete, mkdir, rmdir, move, copy, hard link and attributes, but opening an existing file for writing SUCCEEDS.
- FAT32: writes and SetEndOfFile at or past 4 GiB are 112 (never 223).

## Timers (Q36) and backlog
- The due time decides. Timers with the same due time run their APCs mostly in REVERSE order of setting (321; 123 in 2 of 18 rounds). Against a user APC the queue order counts. Titania always 123.
- AF_UNIX backlog without accept: listen 0 or 1 takes 5 connections, 5 takes 25, SOMAXCONN at least 400; the next connect fails AT ONCE with 10055, blocking or not. Titania 1, 2, 6, then 10035.
- TCP loopback: listen 0 and 1 take 1, 5 takes 5, SOMAXCONN 200; then connect waits (non-blocking 10035). Titania takes one more, and 400.

## Not answered
- Wheel messages with real hardware input (no mouse on the runner). OpenGL with a graphics driver.
