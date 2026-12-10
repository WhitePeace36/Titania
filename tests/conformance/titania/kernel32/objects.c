/* kernel32 functions Wine's tests leave out: kernel objects, threads and processors. */
#include <windows.h>
#include "wine/test.h"

/* not in Wine's headers */
ATOM WINAPI GlobalAddAtomExW( const WCHAR *name, DWORD flags );
void WINAPI *AddVectoredContinueHandler( ULONG first, PVECTORED_EXCEPTION_HANDLER handler );
ULONG WINAPI RemoveVectoredContinueHandler( void *handle );
HANDLE WINAPI PowerCreateRequest( REASON_CONTEXT *context );
BOOL WINAPI PowerSetRequest( HANDLE request, POWER_REQUEST_TYPE type );
BOOL WINAPI PowerClearRequest( HANDLE request, POWER_REQUEST_TYPE type );

static void test_CreateMutexExW(void)
{
    static const WCHAR name[] = L"titania-conformance-mutex";
    HANDLE a, b;
    BOOL ret;

    SetLastError( 0xdeadbeef );
    a = CreateMutexExW( NULL, name, CREATE_MUTEX_INITIAL_OWNER, MUTEX_ALL_ACCESS );
    ok( a != NULL, "error %lu\n", GetLastError() );
    ok( GetLastError() == 0, "error %lu\n", GetLastError() );
    b = CreateMutexExW( NULL, name, 0, SYNCHRONIZE );
    ok( b != NULL, "error %lu\n", GetLastError() );
    ok( GetLastError() == ERROR_ALREADY_EXISTS, "error %lu\n", GetLastError() );
    ret = ReleaseMutex( a );
    ok( ret, "not owned: error %lu\n", GetLastError() );
    ret = ReleaseMutex( a );
    ok( !ret && GetLastError() == ERROR_NOT_OWNER, "got %d, error %lu\n", ret, GetLastError() );
    CloseHandle( b );
    b = CreateEventW( NULL, FALSE, FALSE, name );
    ok( !b && GetLastError() == ERROR_INVALID_HANDLE, "got %p, error %lu\n", b, GetLastError() );
    CloseHandle( a );
    SetLastError( 0xdeadbeef );
    a = CreateMutexExW( NULL, NULL, 2, MUTEX_ALL_ACCESS );
    ok( !a && GetLastError() == ERROR_INVALID_PARAMETER, "got %p, error %lu\n", a, GetLastError() );
}

static void test_CreateSemaphoreExW(void)
{
    LONG prev = -1;
    HANDLE h;
    BOOL ret;

    h = CreateSemaphoreExW( NULL, 1, 2, NULL, 0, SEMAPHORE_ALL_ACCESS );
    ok( h != NULL, "error %lu\n", GetLastError() );
    ret = ReleaseSemaphore( h, 1, &prev );
    ok( ret && prev == 1, "got %d, previous %ld\n", ret, prev );
    ret = ReleaseSemaphore( h, 1, &prev );
    ok( !ret && GetLastError() == ERROR_TOO_MANY_POSTS, "got %d, error %lu\n", ret, GetLastError() );
    CloseHandle( h );
    h = CreateSemaphoreExW( NULL, 0, 1, NULL, 0, SYNCHRONIZE );
    ok( h != NULL, "error %lu\n", GetLastError() );
    ret = ReleaseSemaphore( h, 1, NULL );
    ok( !ret && GetLastError() == ERROR_ACCESS_DENIED, "got %d, error %lu\n", ret, GetLastError() );
    CloseHandle( h );
    SetLastError( 0xdeadbeef );
    h = CreateSemaphoreExW( NULL, 2, 1, NULL, 0, SEMAPHORE_ALL_ACCESS );
    ok( !h && GetLastError() == ERROR_INVALID_PARAMETER, "got %p, error %lu\n", h, GetLastError() );
}

static void test_pointers(void)
{
    void (WINAPI *pRestoreLastError)(DWORD) = (void *)GetProcAddress( GetModuleHandleA( "kernel32" ), "RestoreLastError" );
    int x;

    ok( DecodeSystemPointer( EncodeSystemPointer( &x ) ) == &x, "not the same pointer\n" );
    ok( EncodeSystemPointer( &x ) == EncodeSystemPointer( &x ), "two results\n" );
    ok( pRestoreLastError != NULL, "no RestoreLastError\n" );
    if (!pRestoreLastError) return;
    pRestoreLastError( 1234 );
    ok( GetLastError() == 1234, "got %lu\n", GetLastError() );
}

static void test_shutdown_parameters(void)
{
    DWORD level = 0xdead, flags = 0xdead;
    BOOL ret;

    ret = GetProcessShutdownParameters( &level, &flags );
    ok( ret && level == 0x280 && flags == 0, "got %d, level %#lx, flags %#lx\n", ret, level, flags );
    ret = SetProcessShutdownParameters( 0x100, SHUTDOWN_NORETRY );
    ok( ret, "error %lu\n", GetLastError() );
    ret = GetProcessShutdownParameters( &level, &flags );
    ok( ret && level == 0x100 && flags == SHUTDOWN_NORETRY, "got %d, level %#lx, flags %#lx\n", ret, level, flags );
}

static void test_processors(void)
{
    PROCESSOR_NUMBER pn;
    USHORT count, groups[64];
    ULONG64 t1 = 0, t2 = 0;
    volatile int spin;
    BOOL ret;

    ok( GetMaximumProcessorGroupCount() >= 1, "got %u\n", GetMaximumProcessorGroupCount() );
    memset( &pn, 0xcc, sizeof(pn) );
    GetCurrentProcessorNumberEx( &pn );
    ok( pn.Group < GetMaximumProcessorGroupCount(), "group %u\n", pn.Group );
    ok( pn.Number < 64 && !pn.Reserved, "number %u, reserved %u\n", pn.Number, pn.Reserved );

    count = 0;
    SetLastError( 0xdeadbeef );
    ret = GetProcessGroupAffinity( GetCurrentProcess(), &count, groups );
    ok( !ret && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "got %d, error %lu\n", ret, GetLastError() );
    ok( count >= 1, "got %u\n", count );
    count = ARRAY_SIZE(groups);
    groups[0] = 0xdead;
    ret = GetProcessGroupAffinity( GetCurrentProcess(), &count, groups );
    ok( ret && count >= 1 && groups[0] < GetMaximumProcessorGroupCount(), "got %d, %u groups\n", ret, count );

    ret = QueryThreadCycleTime( GetCurrentThread(), &t1 );
    ok( ret && t1, "got %d, error %lu\n", ret, GetLastError() );
    for (spin = 0; spin < 1000000; spin++) ;
    ret = QueryThreadCycleTime( GetCurrentThread(), &t2 );
    ok( ret && t2 > t1, "got %d, %I64u after %I64u\n", ret, t2, t1 );
    ret = QueryThreadCycleTime( (HANDLE)0xdead0, &t1 );
    ok( !ret && GetLastError() == ERROR_INVALID_HANDLE, "got %d, error %lu\n", ret, GetLastError() );
}

static int calls;

static LONG CALLBACK handled( EXCEPTION_POINTERS *ptrs )
{
    return ptrs->ExceptionRecord->ExceptionCode == 0xe0001234 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}

static LONG CALLBACK continued( EXCEPTION_POINTERS *ptrs )
{
    if (ptrs->ExceptionRecord->ExceptionCode == 0xe0001234) calls++;
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_continue_handler(void)
{
    void *h = AddVectoredExceptionHandler( TRUE, handled );
    void *c = AddVectoredContinueHandler( TRUE, continued );

    ok( h && c, "got %p %p\n", h, c );
    RaiseException( 0xe0001234, 0, 0, NULL );
    ok( calls == 1, "called %d times\n", calls );
    ok( RemoveVectoredContinueHandler( c ), "not removed\n" );
    ok( !RemoveVectoredContinueHandler( c ), "removed twice\n" );
    RaiseException( 0xe0001234, 0, 0, NULL );
    ok( calls == 1, "called %d times\n", calls );
    RemoveVectoredExceptionHandler( h );
}

static void test_power_request(void)
{
    static WCHAR why[] = L"conformance test";
    REASON_CONTEXT reason = { POWER_REQUEST_CONTEXT_VERSION, POWER_REQUEST_CONTEXT_SIMPLE_STRING };
    HANDLE h;

    reason.Reason.SimpleReasonString = why;
    h = PowerCreateRequest( &reason );
    ok( h && h != INVALID_HANDLE_VALUE, "got %p, error %lu\n", h, GetLastError() );
    ok( PowerSetRequest( h, PowerRequestSystemRequired ), "error %lu\n", GetLastError() );
    ok( PowerClearRequest( h, PowerRequestSystemRequired ), "error %lu\n", GetLastError() );
    ok( CloseHandle( h ), "error %lu\n", GetLastError() );
}

static DWORD CALLBACK unload_thread( void *arg )
{
    FreeLibraryAndExitThread( arg, 42 );
    ok( 0, "still here\n" );
    return 0;
}

static void test_FreeLibraryAndExitThread(void)
{
    HMODULE mod = LoadLibraryA( "lz32.dll" );
    DWORD code = 0;
    HANDLE thread;

    ok( mod != NULL, "error %lu\n", GetLastError() );
    thread = CreateThread( NULL, 0, unload_thread, mod, 0, NULL );
    ok( !WaitForSingleObject( thread, 5000 ), "still running\n" );
    ok( GetExitCodeThread( thread, &code ) && code == 42, "exit code %lu\n", code );
    ok( !GetModuleHandleA( "lz32.dll" ), "still loaded\n" );
    CloseHandle( thread );
}

static void test_GlobalAddAtomExW(void)
{
    ATOM atom = GlobalAddAtomExW( L"titania-conformance-atom", 0 );

    ok( atom >= 0xc000, "got %#x\n", atom );
    ok( GlobalFindAtomW( L"TITANIA-conformance-atom" ) == atom, "not found\n" );
    ok( !GlobalDeleteAtom( atom ), "not deleted\n" );
    ok( !GlobalFindAtomW( L"titania-conformance-atom" ), "still there\n" );
}

static void test_FindFirstFileExW(void)
{
    WIN32_FIND_DATAW data;
    HANDLE h;

    ok( CreateDirectoryW( L"findex", NULL ), "error %lu\n", GetLastError() );
    CloseHandle( CreateFileW( L"findex\\A long file name.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL ) );
    memset( &data, 0xcc, sizeof(data) );
    h = FindFirstFileExW( L"findex\\a*", FindExInfoBasic, &data, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH );
    ok( h != INVALID_HANDLE_VALUE, "error %lu\n", GetLastError() );
    ok( !lstrcmpW( data.cFileName, L"A long file name.txt" ), "got %s\n", wine_dbgstr_w( data.cFileName ) );
    ok( !data.cAlternateFileName[0], "got short name %s\n", wine_dbgstr_w( data.cAlternateFileName ) );
    ok( !FindNextFileW( h, &data ) && GetLastError() == ERROR_NO_MORE_FILES, "error %lu\n", GetLastError() );
    FindClose( h );
    h = FindFirstFileExW( L"findex\\*", FindExInfoMaxInfoLevel, &data, FindExSearchNameMatch, NULL, 0 );
    ok( h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER, "got %p, error %lu\n", h, GetLastError() );
    ok( DeleteFileW( L"findex\\A long file name.txt" ), "error %lu\n", GetLastError() );
    ok( RemoveDirectoryW( L"findex" ), "error %lu\n", GetLastError() );
}

START_TEST(objects)
{
    test_CreateMutexExW();
    test_CreateSemaphoreExW();
    test_pointers();
    test_shutdown_parameters();
    test_processors();
    test_continue_handler();
    test_power_request();
    test_FreeLibraryAndExitThread();
    test_GlobalAddAtomExW();
    test_FindFirstFileExW();
}
