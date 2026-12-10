/* combase functions Wine's tests leave out */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <olectl.h>
#include "wine/test.h"

/* not in Wine's headers */
#define CWMO_DEFAULT 0
HRESULT WINAPI CLSIDFromProgIDEx( const WCHAR *progid, CLSID *clsid );

static void test_CLSIDFromProgIDEx(void)
{
    CLSID a, b;
    HRESULT hr;

    hr = CLSIDFromProgIDEx( L"StdFont", &a );
    ok( hr == S_OK, "got %#lx\n", hr );
    ok( IsEqualCLSID( &a, &CLSID_StdFont ), "got %s\n", wine_dbgstr_guid( &a ) );
    hr = CLSIDFromProgID( L"StdFont", &b );
    ok( hr == S_OK && IsEqualCLSID( &a, &b ), "got %#lx\n", hr );
    hr = CLSIDFromProgIDEx( L"Titania.NoSuchClass", &a );
    ok( hr == CO_E_CLASSSTRING, "got %#lx\n", hr );
    hr = CLSIDFromProgIDEx( NULL, &a );
    ok( hr == E_INVALIDARG, "got %#lx\n", hr );
    ok( !CoIsOle1Class( &CLSID_StdFont ), "an OLE 1 class\n" );
}

static void test_wait(void)
{
    HANDLE event = CreateEventW( NULL, TRUE, TRUE, NULL );
    DWORD index = 0xdead;
    HRESULT (WINAPI *pCoWait)( DWORD flags, DWORD timeout, ULONG count, const HANDLE *handles, DWORD *index );
    HRESULT hr;

    pCoWait = (void *)GetProcAddress( GetModuleHandleA( "combase" ), "CoWaitForMultipleObjects" );
    ok( pCoWait != NULL, "no CoWaitForMultipleObjects\n" );
    if (!pCoWait) return;
    hr = pCoWait( CWMO_DEFAULT, 0, 1, &event, &index );
    ok( hr == S_OK && index == 0, "got %#lx, index %lu\n", hr, index );
    ResetEvent( event );
    hr = pCoWait( CWMO_DEFAULT, 10, 1, &event, &index );
    ok( hr == RPC_S_CALLPENDING, "got %#lx\n", hr );
    hr = pCoWait( CWMO_DEFAULT, 0, 0, &event, &index );
    ok( hr == RPC_E_NO_SYNC, "got %#lx\n", hr );
    CloseHandle( event );
}

static void test_libraries(void)
{
    static WCHAR name[] = L"version.dll";
    HINSTANCE mod = CoLoadLibrary( name, TRUE );

    ok( mod != NULL, "not loaded\n" );
    ok( GetModuleHandleW( name ) == mod, "another module\n" );
    CoFreeLibrary( mod );
    CoFreeUnusedLibrariesEx( 0, 0 );
}

static void test_class_objects(void)
{
    HRESULT hr = CoSuspendClassObjects();

    ok( hr == S_OK, "got %#lx\n", hr );
    hr = CoResumeClassObjects();
    ok( hr == S_OK, "got %#lx\n", hr );
}

START_TEST(apartment)
{
    CoInitializeEx( NULL, COINIT_APARTMENTTHREADED );
    test_CLSIDFromProgIDEx();
    test_wait();
    test_libraries();
    test_class_objects();
    CoUninitialize();
}
