/*
 * FFmpeg's shared libraries, opened once per process (src/mfav.cpp) for Media Foundation, XAudio2
 * and MCI: TITANIA_FFMPEG_PATH, the distribution's (multilib for i386), else Titania's own build
 * (packaging/ffmpeg.sh) next to the runtime. The libraries come from one directory, with the headers'
 * major version and at least their minor.
 */
#pragma once
enum { TT_AVU, TT_SWR, TT_AVC, TT_AVF, TT_SWS, TT_AV_NLIBS, TT_AV_CODEC = TT_AVC + 1 };
/* dlopen handles indexed by the enum when at least the first `need` (TT_AV_NLIBS: all; TT_AV_CODEC:
 * libavutil, libswresample, libavcodec) are open; else nullptr. Missing FFmpeg is logged once. */
void *const *tt_av_libs(int need);
