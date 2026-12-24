# COM and audio (`include/com.h`, `src/audio.cpp`)

## COM

**COM.** Interfaces are C++ abstract classes whose virtual methods are `ms_abi`. With single
inheritance, no virtual destructor and no RTTI, the Itanium vtable has exactly the COM
layout, so a `tt::Com<Impl, IAudioClient3>` object can be handed to PE code directly.
Objects that expose several interfaces use tear-offs instead of multiple inheritance, so no
this-adjusting thunks cross the ABI. Classes register with `TT_COM_CLASS(clsid, factory)`;
`CoCreateInstance`, `CoCreateInstanceEx` and `CoGetClassObject` (a generic `IClassFactory`)
find them.

## Out-of-process COM

**Out-of-process COM** (`src/orpc.cpp`, `src/orpc_types.cpp`, `include/orpc.h`). Both ends are always
Titania processes of one prefix and user, so the protocol is Titania's own and architecture-neutral
(32- and 64-bit clients and servers mix). Every exporting process listens on a unix stream socket in
`$XDG_RUNTIME_DIR/titania-<prefix hash>/com/` (without it `$TMPDIR/titania-<uid>/<prefix hash>/com/`;
every level must be a 0700 directory of the user, not a symlink, or out-of-process COM is off; peers
are checked with `SO_PEERCRED`); a calling
thread keeps one connection per server and the server one dispatcher thread per connection, so a call
is one write and one blocking read (about 3 us above a bare socket ping-pong for an MTA object; an STA
object adds the hop to its thread). Interfaces are described by type trees from builtin descriptions
(IClassFactory, IDispatch with by-reference arguments, enumerators, connection points, the shell
interfaces) or MSFT type libraries (oleautomation and dual interfaces); their client proxies are
generic: every vtable slot is an asm thunk into one marshaller; stubs build an `ms_abi`/stdcall frame and
call the object. Interfaces of MIDL proxy/stub DLLs use the DLL's own proxies and stubs, as Windows'
standard marshaller does: the proxy (aggregated by the proxy manager) marshals NDR into an
`IRpcChannelBuffer` whose `SendReceive` is one orpc call; the server passes the bytes to the stub's
`Invoke`. Stubless methods run in the NDR engine (`src/ndr.cpp` types, `src/ndr_call.cpp`
NdrClientCall2/3 and NdrStubCall2/3); every length, offset and correlation from the wire is checked,
failures are `RPC_X_BAD_STUB_DATA`; a client never writes more into the caller's memory than the request
described, and a refused message frees exactly what its unmarshalling made. A delegated base without a MIDL
factory (IDispatch of a dual interface) is the proxy manager's own proxy for it: the DLL proxy's base slots
forward there, the stub has no base stub. Plain RPC (`src/rpc_rt.cpp`): ncalrpc and ncacn_np endpoints are
Unix sockets in `com/rpc/` (peers checked like the handle broker's), a per-prefix endpoint mapper
(`ep-*` files), context handles per client association with rundown when its last connection closes. An endpoint's
security descriptor (`sd-*` file) is asked with the client thread's token at every new connection. STA objects are
called on their thread through the apartment's `OleMainThreadWndClass` window, and a thread waiting for
its own call runs incoming ones (callbacks). Class objects registered for `CLSCTX_LOCAL_SERVER` are
published as `com/class-{CLSID}.<pid>`; activation asks the latest publisher or starts `LocalServer32`
with `-Embedding`. The running object table is published the same way (`com/rot/`), keyed by display
name. `explorer.exe` is a builtin program serving `CLSID_ShellWindows` for the de-elevation path of
Chromium/WebView2 (`IShellDispatch2::ShellExecute` from Explorer's token).

## Tokens and UAC

**Tokens and UAC** (`src/security.cpp`). By default programs run as an elevated administrator, like
Proton (launchers, installers and anti-cheat setups expect it). `TITANIA_UAC=1` models UAC as on Windows
for an administrator: programs start with the filtered token (medium integrity, Administrators for deny
only); a `requireAdministrator` or `highestAvailable` manifest, ShellExecute `runas`, and UAC's installer
detection (32-bit, no run level, "setup/install/update" in the name) start a program elevated. In both
modes a child inherits its parent's token unless it is elevated so, Explorer (the de-elevation path
Chromium/WebView2 take) runs filtered, the builtin `msiexec` always runs elevated (the Installer service's
custom actions), and the compatibility layers work per program as on Windows: `HKCU`/`HKLM\Software\
Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers` (value = the program's path) or
`__COMPAT_LAYER` with `RUNASADMIN` elevates; `RUNASINVOKER` keeps a manifest from elevating and, in the
default mode, starts a top-level program with the filtered token. Every request is approved (no consent
UI: one Linux user's processes share no security boundary); CreateProcess elevates too, where Windows
fails with `ERROR_ELEVATION_REQUIRED`.

## MMDevAPI/WASAPI

**MMDevAPI/WASAPI** sits on a small sound-server interface (`src/audio_be.h`), so everything above it
(winmm, DirectSound, XAudio2) is backend-neutral. Titania is PipeWire only: no PulseAudio, JACK or
ALSA audio path ([UNSUPPORTED.md](../UNSUPPORTED.md)).
- **PipeWire** (`src/audio_pw.cpp`): libpipewire-0.3 is loaded with `dlopen`, so Titania starts
  without it. Devices are the registry's Audio/Sink and Audio/Source nodes, the defaults come from
  the `default` metadata, volume and mute are the nodes' Props, the mix rate is the node's
  negotiated Format. Streams ask the graph for the WASAPI period as their quantum (`node.latency`,
  IAudioClient3's 3 ms included) and meet WASAPI's period thread in a lock-free ring; the process
  callback runs on PipeWire's real-time thread (`PW_STREAM_FLAG_RT_PROCESS`) and never locks,
  allocates or touches a TEB. Render keeps one period ahead of the granted quantum queued.
- No server (headless, CI) or no libpipewire: one stderr line, then the null endpoint (below).
  `TITANIA_AUDIO=null` skips connecting. While there is no server, at the start or after it ended, a timer on
  the PipeWire loop tries again once a second (`on_retry`); it is armed only then, and only in programs that opened sound.
  A server that ends invalidates every stream (`AUDCLNT_E_DEVICE_INVALIDATED`), the devices come back as `ACTIVE` with it. Endpoint ids derive from `node.name`, so they stay stable.
- Endpoints are the server's sinks (render) and sources (capture; monitor sources are reached
  through loopback instead), with stable `{0.0.0.00000000}.{guid}` / `{0.0.1.00000000}.{guid}`
  ids. The default endpoint connects with no device name, so it follows the user's default
  device in Plasma or pavucontrol. The lists follow the server: new devices are added, removed
  ones become `DEVICE_STATE_NOTPRESENT`, and `IMMNotificationClient` hears about both and about
  default-device changes.
- A process's first `IMMDeviceEnumerator`, or its first registry open of a path through `MMDevices` (as Windows' Audio
  Endpoint Builder fills the store at boot: `registry.cpp` `mmdevices_open`), writes each endpoint to Windows' store,
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\{Render,Capture}\{guid}` (`DeviceState`,
  `Properties` with description, interface name, form factor, GUID; a key shared by both registry views, as since
  Windows 10 2004); programs read it directly. Endpoints of earlier sessions that are gone become `NOTPRESENT`.
  Unchanged values are not rewritten. Later state changes are not mirrored (`sync_endpoint_registry`,
  `tt_audio_ensure_mmdevices_registry`).
- `mmdevapi.dll` (`src/mmdevapi.cpp`, on the public interfaces above): `ActivateAudioInterfaceAsync`
  resolves `{DEVINTERFACE_AUDIO_RENDER/CAPTURE}` (the default endpoint, following changes), MediaDevice's
  `\\?\SWD#MMDEVAPI#<id>#{class}` paths and endpoint ids, activates on a thread-pool thread and calls the
  completion handler there; process loopback (`VAD\Process_Loopback`) answers E_NOTIMPL.
  `Windows.Media.Devices.MediaDevice`: default ids, AQS selectors, default-change events (eConsole ->
  Default, eCommunications -> Communications) from an `IMMNotificationClient`.
- `IAudioClient3` covers shared mode (any well-formed PCM/float format; the server resamples
  and remaps) and emulated exclusive mode, in both event-driven and timer-driven styles,
  with Windows' period and buffer rules and error codes.
- Each stream owns the endpoint buffer the app writes into. A period thread (10 ms by
  default, 3 ms minimum through `IAudioClient3`) hands the server exactly as much as it
  requests, so pacing follows the sink's clock and there is no drift. It then signals the
  app's event.
- Capture (`IAudioCaptureClient`) runs the same way in reverse: the period thread moves what the
  server recorded into the endpoint buffer, which is handed out in packets of one period with
  device positions; overruns drop the oldest data and flag `AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY`.
  `AUDCLNT_STREAMFLAGS_LOOPBACK` on a render endpoint records the sink's monitor.
- `IAudioClock`/`IAudioClock2` report the *audible* position from the server's interpolated
  timing, like Windows. `StreamClock` (`src/audio_be.h`) holds the model: the server thread counts
  what it hands over, silence too, and publishes which frame is heard when; a stopped stream reports
  what the engine took (written - padding). Stop at padding 0 lets the server play the rest of the ring first.
- The events of a render stream follow the device's clock, not the system's (`follow_device` in `AudioClient::run`).
- Sessions: streams with the same session GUID on an endpoint share `ISimpleAudioVolume` and
  `IChannelAudioVolume` (also reachable through `IAudioSessionManager2`); session and stream
  volume (`IAudioStreamVolume`) are applied in software on the way out, so per-application
  volume on the desktop stays independent. `IAudioSessionControl2` reports state changes and
  the other session events.
- `IAudioEndpointVolume(Ex)` is the device's volume on the server (the scalar is the server's
  volume, dB its software curve), with `OnNotify` for changes from either side. Requests go
  out one at a time and stale reports are ignored until the server confirms them: the node
  answers with the state it last reported, so back-to-back changes would otherwise undo each other.
- Notifications (`IMMNotificationClient`, `IAudioEndpointVolumeCallback`, `IAudioSessionEvents`)
  run on one Windows notification thread, never on the caller's or the server's thread.
- Without a server or a sink (or with `TITANIA_AUDIO=null`) a null endpoint consumes audio in real
  time, so games that insist on an audio device still run. The first sink that comes takes its place: all its streams
  go on there (`AudioClient::open_late`, the position continues), and its ID means the default endpoint from then on.
- The last device of a direction goes: streams on the default endpoint are invalidated and their event is set after
  3 s (a Bluetooth headset that changes its profile is back by then). A default that the server has not named
  yet is told after 200 ms (`tell_default_locked`), so that `OnDefaultDeviceChanged` comes once, with the right endpoint.
- winmm's waveOut/waveIn devices are the active endpoints; PlaySound plays through waveOut.
- Sound that does not play wakes nobody. A program's own event-driven client gives its event each period while stopped too, as on
  Windows; the clients of winmm, DirectSound and XAudio2 rest (`tt_audio_client_rests`): no events while the stream is stopped,
  or after 5 of them with nothing queued, until the owner writes or starts, or the device goes. Their workers then wait
  without a timeout. The server's stream of a started client goes on, so the first sound after a rest is not later.

## MIDI and MCI

- **MIDI** (`src/winmm_midi.cpp`, `src/midi_synth.cpp`): output device 0 is the "Microsoft GS Wavetable
  Synth" (`MOD_SWSYNTH`), plus the MIDI mapper, as on Windows since Vista. The ports of the host's MIDI sequencer (keyboards,
  synthesisers) follow as input and output devices; `TITANIA_VIRTUAL_MIDI=1` adds a loopback pair for tests. Synthesis choice: a General MIDI SoundFont sounds best, but none ships with Titania and most
  systems lack one, while games must never get silence or `MMSYSERR_NODRIVER`. So FluidSynth
  (libfluidsynth loaded with dlopen, only once a SoundFont is found: `TITANIA_SOUNDFONT`, else the
  distributions' default paths such as `/usr/share/soundfonts/default.sf2`) is used when available,
  and otherwise a small builtin GM synthesiser: 64 two-operator FM voices with per-family patches
  for the 128 programs, a synthesised drum kit, the common controllers/RPNs, GM/GS/XG resets and
  master volume. `TITANIA_MIDI_SYNTH=builtin|fluidsynth` forces one. The synthesiser is shared by all
  handles of a process (each handle ends only its own notes on close/reset/pause); applications
  append time-stamped events to a lock-free ring (producers serialise among themselves) and the
  render thread plays each a fixed latency (50 ms, more if an event arrives late; `TITANIA_MIDI_LATENCY_MS` sets it) after its
  stamp at the exact frame, so onsets keep their spacing whatever the server's quantum (within
  1 ms on PipeWire at 1024 frames). It queues only what the server takes, stops the stream after
  2 s of silence, never locks or allocates in the callback; builtin synthesis costs ~7 us per
  period on average (`TITANIA_MIDI_STATS=1` prints callback times,
  `TITANIA_MIDI_DUMP=file.wav` records the output). `midiStream*` handles have a player thread
  each (tempo, PPQN/SMPTE time division, `MEVT_F_CALLBACK`, pause/restart/stop, positions).
  DirectMusic (`src/dmusic.cpp`): the objects answer, but nothing is heard yet; only `IDirectMusicSynth::Render` gives samples.
- **MCI** (`src/winmm_mci.cpp`): `mciSendString`/`mciSendCommand` A/W on builtin drivers:
  waveaudio (WAV files through waveOut and the ACM mapper), sequencer (standard MIDI files on the
  MIDI mapper, tempo map, controller chase on seek), mpegvideo/avivideo (the audio of anything
  FFmpeg reads, decoded while it plays; setaudio volume; the picture in a window of its own or the one given with "window handle"), cdaudio answers `MCIERR_CANNOT_LOAD_DRIVER` (no
  drive). One lock serialises commands (released while `play ... wait` waits); plays run on a player thread and post
  `MM_MCINOTIFY` (successful/aborted/superseded). The string parser maps to the binary commands and
  follows Windows' error codes; auto-open ("play file.wav") closes the device when playback ends.
  Not yet: recording into a file, installable MCI drivers.
- **ACM choosers** (`src/msacm_choose.cpp`): `acmFormatChooseA/W` is a Titania dialog with msacm32's control
  IDs (101 tag, 102 format, 9 help) listing what `acmFormatEnum` returns for `fdwEnum`/`pwfxEnum`; app templates,
  hooks (WM_INITDIALOG gets `lCustData`) and `INITTOWFXSTRUCT` work. Nothing to list is `MMSYSERR_NODRIVER`
  (no dialog); a too small `pwfx` is `ACMERR_NOTPOSSIBLE`. The built-in drivers have no filters, so
  `acmFilterChooseA/W` validates and answers `MMSYSERR_NODRIVER` (derived from `ACM_METRIC_COUNT_FILTERS`).
  `ENABLETEMPLATEHANDLE` takes a global memory handle or the template pointer itself. Not yet: named formats
  (`CMB_CUSTOM`); the `MM_ACM_FORMATCHOOSE` verify messages to hooks (a hook cannot drop tags or formats, only
  `fdwEnum` restricts the list); `STYLEF_CONTEXTHELP` is accepted but sends no `acmchoose_contextmenu` /
  `acmchoose_contexthelp` to the owner.

## XAudio2

- **XAudio2** (`src/xaudio2.cpp`): builtin 2.8 and 2.9 with X3DAudio (a `xaudio2_9redist.dll` beside the game wins). 2.0-2.7,
  X3DAudio 1.x and XAPOFX 1.x come from Microsoft's DirectX runtime, which Titania installs ([crt.md](crt.md)). One engine
  thread renders 10 ms passes (source voices with rate conversion, submix stages, the mastering
  voice) into a WASAPI stream; XAPO effect chains, including builtin volume meter and reverb.
  xWMA (WMA v2/Pro) and XMA2 source voices decode with FFmpeg (`src/xaudio2_codec.cpp`, libavcodec
  loaded with dlopen) packet by packet into a small cache; the `XAUDIO2_BUFFER_WMA` packet tables
  locate play and loop regions. A plain xWMA `WAVEFORMATEX` gets the decoder setup Microsoft's
  encoder uses; an ASF-style `WMAUDIO2WAVEFORMAT` tail is used as given. 
- Lifetime: `DestroyVoice` is synchronous and drops the voice's pending operation-set changes (as a
  source and as a send destination). From a callback (Windows forbids it; games do it) the voice leaves
  the engine at once, gets no more callbacks and is freed at the end of the pass. Voices (also submix and
  mastering voices) created by a callback start with the next pass. The final `Release` waits for the
  engine thread; from a callback the engine thread frees the engine after it and no further callback or
  XAPO runs. An invalidated `IAudioClient` stays invalid when its endpoint returns (as on Windows). A mastering
  voice on an explicit endpoint id whose device goes away gets `OnCriticalError(XAUDIO2_E_DEVICE_INVALIDATED)`
  once and the engine stops until a new mastering voice exists; one on the default device follows the
  default (a PipeWire stream without a target) and sees no error. Test hook: `mmdevapi!TitaniaAudioTest`.
- Callbacks (voice, engine, XAPO `Process`) run on the engine thread without the engine lock, so API
  calls from other threads never wait for a running callback (a callback waiting for an app mutex
  whose owner calls `SubmitSourceBuffer` froze games). Only `DestroyVoice`, `UnregisterForCallbacks`
  and effect chain changes (`SetEffectChain`, `SetOutputVoices` re-locking effects) from another
  thread wait until the callback or effect of that voice/callback returns, as on Windows; from the
  callback itself they do not wait. The engine re-checks the voice and its queue after each callback.
  App code still called under the lock (it only delays other XAudio2 callers): XAPO `SetParameters`/
  `GetParameters` (`SetEffectParameters`, `CommitChanges`, `GetEffectParameters`), `LockForProcess`/
  `UnlockForProcess`/`Release` (effect chain changes, `DestroyVoice`, voices freed at the end of a pass); if
  that code waits for a running callback (lock held recursively) the wait is skipped with a FIXME.

## DirectSound

- **DirectSound** (`src/dsound.cpp`): every `IDirectSound` object mixes into one shared-mode WASAPI
  stream (float, the endpoint's format, 20 ms, event driven) on a Windows mixer thread, as dsound does
  since Vista: all buffers are software buffers. The mix reads straight from buffer memory (PCM
  8/16/24/32-bit, float, `WAVEFORMATEXTENSIBLE` layouts), resamples with Catmull-Rom (an exact copy at
  equal rates) and adds with a per-buffer channel matrix from volume, pan and the 3D model; it never
  allocates and mixes with the device lock dropped (the lock covers taking down each buffer's state and,
  after the pass, moving the cursors), so a call of the program never waits for a mixing pass. The write cursor is the mix position, the play cursor
  trails it by what the device still holds, and goes on by the clock between two quanta of the server;
  2 s after the last buffer stopped the mixer rests, until `Play` or a look at the primary buffer's cursor;
  notifications fire when the mix position passes them,
  `DSBPN_OFFSETSTOP` on Stop and at the end of one-shot buffers. 3D: inverse-distance rolloff, cones,
  Doppler, head-relative/disabled modes, deferred settings, constant-power panning over the
  endpoint's speakers (HRTF algorithms answer `DS_NO_VIRTUALIZATION`, as on Windows since Vista). The
  nine standard DirectX effects are builtin DSP behind their parameter interfaces (`SetFX`,
  `GetObjectInPath`); they run after rate conversion. `DSSCL_WRITEPRIMARY` gives the application the
  primary buffer (secondary buffers are lost until `Restore`). Capture buffers sit on a WASAPI capture
  stream in their own format; capture effects (AEC, noise suppression) answer `DSERR_FXUNAVAILABLE`.
  `IKsPropertySet` exists and supports no property sets (no EAX), like Windows since Vista.

## WASAPI: meters, effects, spatial audio

- `IAudioMeterInformation` (from the endpoint or a session's `IAudioSessionControl`): the peaks of
  the last period of this process's streams, after session/stream volume; 0 while nothing runs.
  Other processes' audio is mixed by the server and not metered.
- `IDeviceTopology` (from the endpoint): one connector and no subunit, as every endpoint has on Windows; the sound
  server behind it is no device topology, so `GetConnectedTo` answers `E_NOTFOUND`.
- xapofx (`CreateFX` in xapofx1_0-1_5 and xaudio2_8/2_9, by either generation's CLSIDs): FXEQ (four
  peaking bands), FXEcho (with `FXECHO_INITDATA`), FXMasteringLimiter (loudness gain, instant-attack
  peak limiting below -0.1 dBFS) and FXReverb, as in-place XAPOs.
- hrtfapo (`src/xaudio2_hrtf.cpp`, `CreateHrtfApo`): the HRTF XAPO (mono in, stereo out) with a generic
  spherical-head HRTF (per-ear interaural delay and head-shadow filter), the documented distance decay,
  cardioid/cone directivity, source gain and a small room per environment; parameters reach the engine
  thread through a trylock (no waiting, no allocation per quantum). 
- `ISpatialAudioClient`(2): static and up to 128 dynamic objects, mixed into an ordinary stream.
- Not yet: PipeWire device Routes (hardware sinks get their node volume). No ducking: the desktop's sound server does not
  lower other streams during a call, so `SetDuckingPreference` succeeds and changes nothing.

## Media Foundation

- **Media Foundation** (`src/mfplat.cpp`, `src/mfreader.cpp`, `src/mfsource.cpp`, `src/mftransform.cpp`,
  `src/mfsession.cpp`, `src/mfsinks.cpp`, `src/mfformat.cpp` for the format helpers mfplat and evr export; FFmpeg loaded with dlopen in `src/mfav.cpp`: all five
  libraries from one directory with at least the headers' version (`TITANIA_FFMPEG_PATH`, the system,
  or Titania's own 32-bit build next to the runtime; XAudio2 also works with libavcodec alone),
  `src/ffmpeg_libs.h`). Attribute
  stores, media types, samples and event queues in mfplat; the source reader decodes inside itself.
  Playback follows Windows' architecture: the source resolver (URLs, `MFCreateFile` byte streams,
  sync and async) opens Titania's media source, which demuxes anything libavformat reads and delivers
  compressed samples (H.264/HEVC as Annex B with `MF_MT_MPEG_SEQUENCE_HEADER`, AAC user data in the
  `HEAACWAVEINFO` layout) through `IMFMediaStream` events. The decoders and converters are
  synchronous MFTs under Windows' CLSIDs (H.264, HEVC, MPEG-4, VP8/9, WMV, MPEG-2, AAC, MP3, Opus, WMA,
  FLAC; video processor, colour converter, resampler), each able to output any uncompressed type
  (one libswscale/libswresample pass), with `MF_E_TRANSFORM_STREAM_CHANGE` like Windows' decoders;
  `MFTEnum`/`MFTEnumEx`/`MFTGetInfo` list them with `MFTRegister`/`MFTRegisterLocal` MFTs. The
  session activates the output nodes' sinks, the topology loader inserts one transform per branch
  that goes straight to a type the sink takes, and the session then answers stream-sink sample
  requests by pulling through the branch, ends segments with markers and the presentation when every
  sink has rendered its marker. Commands run in order on a work queue and complete with their events.
  Sinks run a presenter thread each against the presentation clock (system time source): sample
  grabber (callback at presentation time, or at once with `MF_SAMPLEGRABBERSINK_IGNORE_CLOCK`), the
  audio renderer on WASAPI (writes so each sample is heard at its time, volume and per-channel volume,
  end marker after the device drained) and the EVR painting RGB32 frames into the window with GDI
  (letterboxed, `IMFVideoDisplayControl`). The sink writer (`src/mfwriter.cpp`) encodes with libavcodec
  (H.264 through libx264/OpenH264, AAC, ...; RGB/YUV/PCM input converted first) on a worker thread per
  writer and muxes with libavformat into the URL's file or the application's byte stream (container
  from `MF_TRANSCODE_CONTAINERTYPE` or the extension), or feeds an application's media sink on its
  sample requests under the writer's clock; markers and `DoFinalize` complete through
  `MF_SINK_WRITER_ASYNC_CALLBACK`. `src/mfbuffer.cpp`: system-memory 2D buffers (64/128-byte pitch,
  contiguous copies), `MFCreateMediaBufferFromMediaType`, the video sample allocator over tracked
  samples (textures of the DXGI manager's device, or 2D buffers). Decoding uses the GPU where it can (`TITANIA_HWVIDEO`: VA-API by default, `vulkan`, or `0` for the CPU). Not yet: `ICodecAPI`,
  time-stretched audio at rates other than 1 (muted), tee nodes, custom EVR presenters and mixers in the media session. The sink
  writer's `GetTransformForStream` returns a transform beside the encoder that runs: settings on it change nothing.

## Media Foundation video for games

- **Media Foundation video for games** (`src/mfdxgi.cpp`, `src/mfengine.cpp`, `src/mf_d3d.h`). The
  DXGI device manager (`MFCreateDXGIDeviceManager`, `MFLockDXGIDeviceManager`) holds the application's
  D3D11 device (DXVK) with Windows' handle, lock and reset rules; `MFCreateDXGISurfaceBuffer` wraps a
  texture (`IMF2DBuffer2`, `IMFDXGIBuffer`; the linear lock goes through a staging copy). With
  `MF_SOURCE_READER_D3D_MANAGER` the source reader hands out each frame (NV12, RGB32, ARGB32) in pooled textures on that device. The media engine
  (`CLSID_MFMediaEngineClassFactory`, `IMFMediaEngine`/`Ex`, Unity's and Unreal's video players) runs a
  media session: audio to the audio renderer, video to a sample grabber (frame-server mode) or the EVR
  (`MF_MEDIA_ENGINE_PLAYBACK_HWND`). A source reader probes metadata and the first frame before the
  session starts. The engine's own thread sends every `IMFMediaEngineNotify` event (SEEKING from inside
  `SetCurrentTime`, as Windows); a paused seek briefly runs the session muted to present the new frame.
  `TransferVideoFrame` letterboxes the newest frame with libswscale into BGRA/RGBA/NV12 textures
  (`UpdateSubresource` or `Map`) or, without a DXGI manager, 32bpp WIC bitmaps. Not yet: the windowless swap chain mode, D3D12 textures,
  balance (stored, not applied), stereo 3D, media source extensions (appended data is not played) and media keys (no decryption).

## DirectShow

- **DirectShow** (`src/quartz.cpp`, `src/dshow_base.cpp`, `src/dshow_source.cpp`,
  `src/dshow_render.cpp`, `src/qedit.cpp`; interfaces and base classes in `src/dshow.h`). The filter
  graph manager (`CLSID_FilterGraph`: `IGraphBuilder`/`IFilterGraph2`, `IMediaControl`,
  `IMediaEventEx` with the default handling of `EC_COMPLETE` per renderer, `IMediaSeeking`,
  `IMediaPosition`, and `IBasicAudio`/`IBasicVideo`/`IVideoWindow` forwarded to its renderers),
  `RenderFile`/`AddSourceFilter`/`Render`/`Connect` with intelligent connect (filters already in the
  graph first, then the splitter, the default video renderer, DirectSound then WaveOut), the system
  clock, the memory allocator. The File Source (Async) feeds the "Splitter" (FFmpeg)
  (`CLSID_TtFFmpegSplitter`), which demuxes and decodes with FFmpeg and exposes decoded pins
  ("Video": RGB32/24/565/555, YUY2, YV12, NV12, I420; "Audio": PCM 16 bit) with `IMediaSeeking`;
  applications enumerate and connect them to their own filters. Renderers: the Video Renderer and
  VMR-7 (windowed; the default), VMR-9 (windowed, windowless with `IVMRWindowlessControl9`,
  renderless with `IVMRSurfaceAllocatorNotify9`: frames uploaded into the application's Direct3D 9
  surfaces and handed to its `IVMRImagePresenter9`), a minimal EVR (`IMFVideoDisplayControl`),
  DirectSound and WaveOut audio renderers, the Null Renderer, and qedit's Sample Grabber. The
  renderer's window lives on a thread of its own; `IVideoWindow::put_Owner` makes it a child of the
  application's window. amstream (`dshow_classes.cpp`): `IAMMultiMediaStream` builds such a graph around
  its MediaStreamFilter, whose stream pins fill the application's samples on `IStreamSample::Update`
  (video frames copied upright into the sample's DirectDraw surface at their time on the graph clock,
  audio bytes queued and copied into `IAudioData`); the end-of-stream handle is the graph's event in
  `AM_MEDIAEVENT_NONOTIFY` mode (signalled at `EC_COMPLETE`). Not yet: `CLSID_AMMediaTypeStream`; frame stepping
  (accepted, no effect); `IAMStreamSelect` except on the MPEG-1 splitter; the mixer settings of VMR-7, VMR-9 and EVR (alpha, order, output
  rectangle, background colour, bitmap, picture controls: stored, not drawn). 32-bit programs play through the same code on
  the 32-bit FFmpeg that `packaging/ffmpeg.sh` builds (its decoders, encoders and muxers are listed there).

## Windows Media Format SDK

- **Windows Media Format SDK** (`src/wmvcore.cpp`): `IWMSyncReader(2)` and the asynchronous `IWMReader`
  wrap a source reader of their own (`tt_mf_create_reader`; container details through
  `tt_mf_reader_format`/`tt_mf_reader_stream`). Stream numbers are the ASF ones, outputs list audio
  before video and default to RGB24 bottom-up / 16-bit PCM like Windows; RGB rows are flipped and
  DWORD-padded when copied, other outputs hand out the decoder's buffer without a copy. Reading "any
  stream" picks the stream that is furthest behind, so samples come in time order. `SetRange` drops
  the frames decoded before the start time. The asynchronous reader runs one delivery thread per open
  (operations queued in order, real clock or `DeliverTime` + `OnTime`); `Close` waits for
  `WMT_CLOSED` unless it is called from that thread (an `Open` from another thread then waits for it
  to end). No reader lock is held while the application's allocator or callbacks run, and a sample
  read before `SetOutputProps` is dropped; `Start(WM_START_CURRENTPOSITION)` resumes from where
  playback stopped, keeping the sample already read. Not yet: the writer, its sinks and the
  indexer (they accept every call and write nothing), network sources, DRM.
