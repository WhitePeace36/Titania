# Run 5: real Windows Server 2025 Datacenter, 10.0.26100.34034, x64 and x86, elevated account (2026-12-23)
Raw data in run5/ (sweep118; `<suite>_win26100_<arch>.tsv`; Titania 9bdeee4b9 with the same binaries: `<suite>_titania-9bdeee4b9_<arch>.tsv`). Results commit 4b4be374e0096e816431cffca1f471e2c42faeb3. Ran twice per arch. x64 and x86 agree unless noted. Wrong test lines of all runs: TESTS-PROVEN-WRONG.md.

## Cookies (Q59), WinINet and WinHTTP, over a local server acting as proxy
| set on www.x.test | sent to |
|---|---|
| no domain, `domain=www.x.test`, `domain=.www.x.test`, `path=/` | www.x.test AND a.www.x.test, not x.test or b.x.test |
| `domain=x.test`, `domain=.x.test` | all of x.test |
| `domain=a.www.x.test` | nowhere; InternetSetCookie 0/87 |
| `domain=` (empty) | WinINet: nowhere, InternetSetCookie 0/87; WinHTTP: like no domain |
So a cookie without a domain also goes to subdomains, from InternetSetCookie and from a Set-Cookie header, in both libraries (this is not RFC 6265). InternetGetCookie shows the same. Titania: right for InternetSetCookie; a Set-Cookie header without domain stays on the host itself; the empty domain is accepted.
- Parallel answers: the order of the ANSWERS counts. A deletion that arrives last removes the cookie, although its request went out before; a set that arrives last brings it back.
- WinHTTP ignores `max-age=0`: the cookie stays. `expires` in the past deletes it. WinINet honours both. Titania honours both in both.

## Response timeout of WinHTTP (Q61)
Not set: 90000 on the session, connection and request handle, before and after WinHttpSendRequest and WinHttpReceiveResponse, after closing the request, for all three access types tried and for async sessions. Setting other timeouts, also with WinHttpSetTimeouts(positive values) or RECEIVE_TIMEOUT 0x1234, does not change it. After WinHttpSetTimeouts(session, 0,0,0,0) or (-1,-1,-1,-1) it reads ~0 on every handle. That fits Wine's test (dlls/winhttp/tests/winhttp.c:2167), which passes on 26100: it queries after the timeouts were changed; I did not repeat its exact steps. With run 1 (0xDEAD against 48880 reads 0xDEAD) the value fits "the larger of response timeout and receive timeout"; -1 counts as the largest. Buffer smaller than 4 or null: 0/122 with size 4; 8 bytes: size 4. Titania: ~0 always.

## Owner of a TCP entry (Q62), GetOwnerModuleFromTcpEntry and Tcp6Entry
Process id that does not exist (99999999, 1, FFFFFFFF): 87, whatever the buffer. Id 0: 1168. Id 4 (System): 122, with a large buffer 0. Own id: 122, then 0. Titania: 87 for id 4; the rest is right.

## Metafile handles (Q63)
| handle | DeleteObject | DeleteDC | CloseMetaFile | ReleaseDC | GetObjectType afterwards |
|---|---|---|---|---|---|
| CreateMetaFile(NULL) DC | FALSE, untouched | 0/6 | works | 0/1425 | 4 (OBJ_METADC) in every case, also after CloseMetaFile |
| closed metafile | FALSE, untouched | 0/6 | 0/6 | 0/1425 | 9, also after DeleteMetaFile |
| CreateEnhMetaFile DC | TRUE | TRUE | 0/6 | 0/1425, and the DC is gone | 0, last error 6 |
| closed enhanced metafile | FALSE, untouched | 0/6 | 0/6 | 0/1425 | 13 |
Titania: DeleteObject deletes all four kinds, DeleteDC deletes a metafile DC.

## Console calls without a buffer (Q64)
| call | null | null, count 0 | unreadable |
|---|---|---|---|
| WriteConsoleInputW/A, PeekConsoleInputW, ReadConsoleInputW, WriteConsoleW, WriteConsoleOutputCharacterW, WriteConsoleOutputAttribute | 0/998 | TRUE | 0/998 |
| WriteConsoleOutputW/A | raises C0000005 | 0/87 | raises C0000005 |
| ReadConsoleOutputW | raises C0000005 | 0/1 | raises C0000005 |
12 never occurs. (Wine's console.c accepts 998 or 12 for WriteConsoleInputW, so its pass did not prove 12.) Titania: 12 or 87 for null, no exception.

## Control calls on an overlapped handle (Q65)
| result | return | Internal | InternalHigh | event | bytes returned |
|---|---|---|---|---|---|
| success | TRUE | 0 | count | set | count |
| warning (STATUS_BUFFER_OVERFLOW: QUERY_ALLOCATED_RANGES or GET_RETRIEVAL_POINTERS with room for one) | FALSE/234 | 80000005 | count | set | count |
| error (122, 87, 38, 4390, 1784, 5) | FALSE/error | 0x103 | untouched | RESET, also when it was set before | untouched |
So after an error GetOverlappedResult gives 996. The same on a handle without FILE_FLAG_OVERLAPPED when an OVERLAPPED is passed. Without an OVERLAPPED the call waits and gives the same codes, on an overlapped handle too. One exception: an unknown control code on a file (0/5) leaves a set event set.
- GET_REPARSE_POINT: 24 or 4 bytes 122; no buffer 1784; no link 4390. ENUM_USN_DATA: below 8 bytes 122, no room for a record TRUE with 8 bytes, past the end 38, on a file handle 5. GET_DRIVE_LAYOUT_EX: too small 122 (error, not a warning); on a file 87.
Titania: Internal is not written on an error; a sparse file in the test folder reports one range, so the warning did not occur; GET_RETRIEVAL_POINTERS is 50, ENUM_USN_DATA 1, the physical disk cannot be opened (5).

## Waits on handles without SYNCHRONIZE (Q50)
- RegisterWaitForSingleObject and SetThreadpoolWait(Ex) on an event, process or file handle without SYNCHRONIZE raise C000070A (STATUS_THREADPOOL_HANDLE_EXCEPTION) in the caller. The wait object exists by then: UnregisterWaitEx and WaitForThreadpoolWaitCallbacks after it HANG.
- Closed handle: NOT answered. The rows `closed.*` are meaningless: the probe's next thread could get the same handle number. Fixed in the committed source, not run again. Null: RegisterWaitForSingleObject 0/87, SetThreadpoolWait clears the wait. Pseudo handle GetCurrentProcess: Register 0/87, SetThreadpoolWait accepts it (timeout). WaitForSingleObject without SYNCHRONIZE: 0/5.
Titania: accepts all of them, also null (no callback then); the callback comes with the timeout.

## Draw with y pointing up, and with a bad DC (Q60)
Browser control and HTML document behave alike unless noted; content red on top, blue below.
- MM_TEXT, normal rectangle: drawn. Bottom above top, right to left, empty: S_OK, nothing drawn.
- MM_LOMETRIC or MM_HIMETRIC with bottom < top (the picture the caller wants): S_OK, NOTHING drawn. With top < bottom (0,-200 to 200,0) the area is filled black, no content. With positive y (0,0 to 200,200) only the top pixel row is touched (x86). The x64 rows `lometric.positive` say CRASH: that is a fault of my probe (its pixel check read before the bitmap), not of Windows; fixed in the committed source, not run again. MM_ANISOTROPIC upwards: nothing.
- DC null, bad or a bitmap handle: document 80070006, control S_OK without drawing. A deleted DC: the document returns the caller's last error as HRESULT.
Titania: control S_OK, never draws; OleDraw with a null DC 80070057; the document has no IViewObject.
