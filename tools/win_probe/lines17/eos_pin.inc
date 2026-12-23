/* tests/amstream.c lines 388-440, unchanged; which commit: lines17.h */
#line 388 "amstream.c"
static ULONG WINAPI fake_seek_ref(IMediaSeeking *t) { (void)t; return 1; }
static HRESULT WINAPI fake_seek_duration(IMediaSeeking *t, LONGLONG *d) { (void)t; *d = 10000000; return S_OK; }
static HRESULT WINAPI fake_seek_qi(IMediaSeeking *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static HRESULT WINAPI fake_seek_format(IMediaSeeking *t, const GUID *f) { (void)t; return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI fake_seek_set_format(IMediaSeeking *t, const GUID *f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI fake_seek_caps(IMediaSeeking *t, DWORD *c) { (void)t; *c = 0; return S_OK; }
static HRESULT WINAPI fake_seek_position(IMediaSeeking *t, LONGLONG *p) { (void)t; *p = 0; return S_OK; }
static HRESULT WINAPI fake_seek_positions(IMediaSeeking *t, LONGLONG *c, DWORD cf, LONGLONG *s, DWORD sf) { (void)t; (void)c; (void)cf; (void)s; (void)sf; return S_OK; }
static HRESULT WINAPI fake_seek_get_rate(IMediaSeeking *t, double *r) { (void)t; *r = 1; return S_OK; }
static HRESULT WINAPI fake_seek_preroll(IMediaSeeking *t, LONGLONG *p) { (void)t; *p = 0; return S_OK; }
static HRESULT WINAPI fake_seek_check_caps(IMediaSeeking *t, DWORD *c) { (void)t; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_preferred(IMediaSeeking *t, GUID *f) { (void)t; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_convert(IMediaSeeking *t, LONGLONG *to, const GUID *tf, LONGLONG from, const GUID *ff) { (void)t; (void)to; (void)tf; (void)from; (void)ff; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_get_positions(IMediaSeeking *t, LONGLONG *c, LONGLONG *s) { (void)t; (void)c; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fake_seek_set_rate(IMediaSeeking *t, double r) { (void)t; (void)r; return E_NOTIMPL; }
static IMediaSeekingVtbl fake_seek_vtbl = { .QueryInterface = fake_seek_qi, .AddRef = fake_seek_ref, .Release = fake_seek_ref,
                                            .GetCapabilities = fake_seek_caps, .IsFormatSupported = fake_seek_format,
                                            .IsUsingTimeFormat = fake_seek_format, .SetTimeFormat = fake_seek_set_format,
                                            .GetDuration = fake_seek_duration, .GetStopPosition = fake_seek_duration,
                                            .GetCurrentPosition = fake_seek_position, .SetPositions = fake_seek_positions,
                                            .GetRate = fake_seek_get_rate, .GetPreroll = fake_seek_preroll,
                                            .CheckCapabilities = fake_seek_check_caps, .QueryPreferredFormat = fake_seek_preferred,
                                            .ConvertTimeFormat = fake_seek_convert, .GetPositions = fake_seek_get_positions,
                                            .GetAvailable = fake_seek_get_positions, .SetRate = fake_seek_set_rate };
static IMediaSeeking fake_seek = { &fake_seek_vtbl };
static HRESULT WINAPI fake_pin_qi(IPin *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = t; return S_OK; }
    if (IsEqualIID(iid, &IID_IMediaSeeking)) { *out = &fake_seek; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_pin_ref(IPin *t) { (void)t; return 1; }
static HRESULT WINAPI fake_pin_disconnect(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI fake_pin_query_accept(IPin *t, const AM_MEDIA_TYPE *mt) { (void)t; (void)mt; return S_OK; }
static HRESULT WINAPI fake_pin_connect(IPin *t, IPin *p, const AM_MEDIA_TYPE *mt) { (void)t; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_connected(IPin *t, IPin **p) { (void)t; *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fake_pin_type(IPin *t, AM_MEDIA_TYPE *mt) { (void)t; memset(mt, 0, sizeof *mt); return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fake_pin_info(IPin *t, PIN_INFO *i) { (void)t; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI fake_pin_direction(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI fake_pin_id(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_types(IPin *t, IEnumMediaTypes **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_inside(IPin *t, IPin **p, ULONG *n) { (void)t; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fake_pin_event(IPin *t) { (void)t; return E_UNEXPECTED; }
static HRESULT WINAPI fake_pin_segment(IPin *t, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)t; (void)s; (void)e; (void)r; return E_UNEXPECTED; }
static IPinVtbl fake_pin_vtbl = { .QueryInterface = fake_pin_qi, .AddRef = fake_pin_ref, .Release = fake_pin_ref,
                                  .Disconnect = fake_pin_disconnect, .QueryAccept = fake_pin_query_accept, .Connect = fake_pin_connect,
                                  .ReceiveConnection = fake_pin_connect, .ConnectedTo = fake_pin_connected, .ConnectionMediaType = fake_pin_type,
                                  .QueryPinInfo = fake_pin_info, .QueryDirection = fake_pin_direction, .QueryId = fake_pin_id,
                                  .EnumMediaTypes = fake_pin_types, .QueryInternalConnections = fake_pin_inside, .EndOfStream = fake_pin_event,
                                  .BeginFlush = fake_pin_event, .EndFlush = fake_pin_event, .NewSegment = fake_pin_segment };
static IPin fake_pin = { &fake_pin_vtbl };

