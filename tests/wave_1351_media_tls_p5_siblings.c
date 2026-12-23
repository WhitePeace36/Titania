/*
 * wave_1351_media_tls_p5_siblings.c — Wave 1351 Pass-5 Media/ACM/MF/MSVFW + Schannel + ComCtl32 Siblings:
 *   1. SIB5B-4:  msacm32 K_MP3 decode via FFmpeg AV_CODEC_ID_MP3 + ACMERR_NOTPOSSIBLE when FFmpeg unavailable.
 *   2. SIB5B-5:  dshow CLSID_ACMWrapper via msacm32 + CLSID_CMpegAudioCodec / CLSID_MPEGLayer3Decoder /
 *                CLSID_CMpegVideoCodec real FFmpeg decode (and clean connect fail when FFmpeg unavailable).
 *   3. SIB5B-14: dshow CLSID_Colour 4-byte DIB row alignment on odd-width RGB24/RGB565/RGB555/RGB8 frames.
 *   4. SIB5B-11: mfav MFVideoFormat_AYUV <-> AV_PIX_FMT_VUYA roundtrip color fidelity (no BGRA scramble).
 *   5. SIB5B-12: mftransform VideoProcessorMFT YUV formats (NV11/P208/Y216/v410/Y41P/Y41T/Y42T/420O)
 *                roundtrip ProcessInput->ProcessOutput + consistent rejection of unsupported subtypes.
 *   6. SIB5B-13: msvfw32 IYUV/I420 16bpp RGB555 and 8bpp BI_RGB decompress parity with QUERY/BEGIN.
 *   7. SIB5D-9:  schannel QueryContextAttributes (CIPHER_INFO, ISSUER_LIST_EX, KEY_INFO, SESSION_INFO,
 *                UNIQUE_BINDINGS, ENDPOINT_BINDINGS, PACKAGE_INFO) + PAGE_READONLY writable probes.
 *   8. SIB5A-15: comctl32 SysIPAddress32 & SysDateTimePick32 ctl_base/ctl_pin re-entrant DestroyWindow safety.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define SECURITY_WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <vfw.h>
#include <commctrl.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <wincrypt.h>
#include <schannel.h>
#include <security.h>
#include <sspi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_fixtures.h"

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* Real 440Hz sine 44.1kHz mono MP3 frames (835 bytes) */
static const BYTE k_mp3_data[835] = {
    0xff, 0xfb, 0x50, 0xc4, 0x00, 0x00, 0x07, 0x4c, 0x01, 0x65, 0xb4, 0x30, 0x80, 0x31, 0xbd, 0x9a,
    0x25, 0x9b, 0x3b, 0x00, 0x00, 0x00, 0x00, 0x53, 0x92, 0xcb, 0xbe, 0xd6, 0xdc, 0x0f, 0x9f, 0x10,
    0x02, 0x07, 0x0b, 0x83, 0xe0, 0xf9, 0xf0, 0x40, 0x10, 0x04, 0x1c, 0xe2, 0xe0, 0xf9, 0xfc, 0x40,
    0x18, 0xd6, 0x0f, 0xbf, 0x51, 0xca, 0x3c, 0x3f, 0xc1, 0xc7, 0x65, 0x03, 0xfa, 0xc1, 0xc3, 0x98,
    0x80, 0x1f, 0xd6, 0x04, 0x39, 0x90, 0x07, 0xf5, 0x81, 0x0e, 0x68, 0x07, 0xfa, 0x3d, 0xfd, 0x00,
    0x40, 0x02, 0x00, 0x00, 0x80, 0x10, 0x18, 0x9a, 0x50, 0x18, 0xb3, 0xe4, 0x03, 0x00, 0xe3, 0x1d,
    0x6f, 0xc1, 0x20, 0x20, 0xc9, 0x54, 0x38, 0xde, 0x42, 0xd4, 0xc0, 0x70, 0x70, 0xe9, 0x41, 0x49,
    0x3f, 0xcf, 0x26, 0x0b, 0x10, 0x22, 0x62, 0x58, 0x4c, 0x61, 0x18, 0x48, 0x93, 0x5d, 0x7e, 0xb6,
    0x16, 0x22, 0x0d, 0xb1, 0xf0, 0x6d, 0x51, 0x1d, 0x07, 0xcd, 0xf8, 0x7c, 0x43, 0x92, 0x2e, 0x51,
    0x5a, 0xff, 0x8e, 0x50, 0xb9, 0x85, 0x6c, 0x43, 0x47, 0x37, 0xff, 0x20, 0x26, 0x44, 0x58, 0x8b,
    0x18, 0x97, 0x7f, 0xfc, 0xba, 0x64, 0x5e, 0x2f, 0x22, 0x5d, 0x2e, 0xff, 0xfe, 0x64, 0x5e, 0x2f,
    0x22, 0x6a, 0x12, 0x06, 0xbf, 0xe2, 0x50, 0x90, 0x34, 0x57, 0xff, 0xcb, 0x15, 0x3a, 0x79, 0x00,
    0x50, 0x39, 0x80, 0x48, 0x02, 0x39, 0x80, 0x4c, 0x02, 0x39, 0x81, 0x6c, 0x06, 0xb9, 0x80, 0x2c,
    0xff, 0xfb, 0x52, 0xc4, 0x08, 0x82, 0x0b, 0x4c, 0x25, 0x0e, 0xbd, 0xf1, 0x00, 0x01, 0x4b, 0x84,
    0xa1, 0xe5, 0xbf, 0xec, 0x48, 0x05, 0xc1, 0x80, 0xaa, 0x08, 0x21, 0x9a, 0x06, 0xc8, 0xa9, 0x94,
    0x74, 0x30, 0x39, 0x86, 0x38, 0x0f, 0xd9, 0x82, 0xf4, 0x08, 0x59, 0x81, 0x56, 0x06, 0xd1, 0x81,
    0x8a, 0x05, 0xf1, 0x81, 0xae, 0x05, 0x01, 0x80, 0x7a, 0x01, 0xa4, 0x0d, 0x23, 0x7f, 0x6c, 0xe4,
    0x33, 0x56, 0x66, 0x9d, 0x7e, 0xa7, 0x68, 0xe4, 0xbb, 0x32, 0xad, 0xff, 0xad, 0x76, 0xfc, 0x9c,
    0x76, 0x8e, 0xa4, 0xfd, 0xe9, 0xb4, 0x6e, 0xcb, 0xdc, 0xbf, 0xaf, 0xaa, 0xfe, 0x9d, 0x20, 0x40,
    0x40, 0xaa, 0x81, 0x40, 0x4c, 0x98, 0xa8, 0xd6, 0xd9, 0xce, 0xe3, 0x98, 0xc1, 0xc3, 0x0b, 0x9c,
    0xcb, 0xd8, 0x5a, 0x8c, 0xcb, 0x91, 0x0b, 0xa4, 0xc1, 0xca, 0x04, 0x00, 0xf3, 0xe9, 0xcd, 0x9d,
    0xd4, 0xd7, 0x19, 0x8d, 0x76, 0xec, 0xcc, 0xcb, 0x50, 0x18, 0xff, 0xd2, 0x53, 0xd8, 0x04, 0xe8,
    0xe1, 0x46, 0x75, 0xd5, 0x8b, 0x7b, 0xf2, 0x54, 0x77, 0xe1, 0xfb, 0xbb, 0x72, 0x2e, 0x3d, 0xb3,
    0xa2, 0xcf, 0x5d, 0xcb, 0xfd, 0x09, 0x7f, 0x44, 0xaa, 0x0c, 0x3d, 0xc4, 0xd1, 0x59, 0x5a, 0x68,
    0x72, 0x55, 0x30, 0x30, 0x40, 0x71, 0x30, 0x10, 0xc0, 0x45, 0x30, 0x15, 0x81, 0x82, 0x30, 0x98,
    0x82, 0xde, 0x31, 0x0f, 0x07, 0xec, 0x33, 0x40, 0x21, 0x54, 0x34, 0x03, 0xc0, 0xc7, 0x30, 0x09,
    0xc0, 0xff, 0xfb, 0x52, 0xc4, 0x0f, 0x80, 0x0c, 0x2c, 0x57, 0x0a, 0x15, 0xf1, 0x00, 0x01, 0xac,
    0x96, 0xad, 0x77, 0x1e, 0xb0, 0x02, 0xd9, 0x10, 0x80, 0x88, 0x24, 0x01, 0xa8, 0x40, 0x12, 0xe6,
    0x00, 0x38, 0x21, 0xa6, 0x02, 0xd0, 0x06, 0xa6, 0x01, 0x38, 0x01, 0x25, 0xc7, 0x73, 0xe9, 0x2c,
    0x21, 0x1e, 0xd5, 0xe9, 0x0a, 0x7f, 0xf6, 0x06, 0x36, 0x56, 0x1b, 0xf7, 0x56, 0xec, 0xd2, 0xcc,
    0x77, 0x94, 0xa5, 0x54, 0x6f, 0xe4, 0x15, 0xdb, 0x7e, 0xb6, 0x6c, 0xe4, 0xa3, 0xdb, 0x7f, 0x5d,
    0x5b, 0x07, 0x3e, 0xff, 0x54, 0x67, 0x35, 0xb5, 0x00, 0x94, 0x8c, 0x90, 0x48, 0x24, 0x12, 0x09,
    0x04, 0x82, 0x41, 0x20, 0x90, 0x49, 0xc8, 0xd2, 0x9c, 0x7a, 0xa5, 0x7a, 0x25, 0x38, 0x6e, 0xa1,
    0x0d, 0xd8, 0x77, 0xd2, 0x8a, 0x34, 0x39, 0x0e, 0xf0, 0x70, 0x62, 0x91, 0x3b, 0xf1, 0xd6, 0x46,
    0x1d, 0xef, 0x49, 0x7f, 0xf2, 0x7a, 0xa4, 0xfb, 0x47, 0x93, 0x5f, 0xfc, 0xde, 0xce, 0x17, 0xa1,
    0x2d, 0x6c, 0xb7, 0xff, 0xce, 0x38, 0xd2, 0x90, 0x64, 0x4e, 0xed, 0xdf, 0xff, 0xbc, 0xe4, 0x9f,
    0xa0, 0x7c, 0x28, 0x78, 0x89, 0xdf, 0x13, 0x97, 0x02, 0x01, 0x0e, 0x09, 0x4a, 0xac, 0x67, 0xd4,
    0x18, 0x0c, 0x03, 0x82, 0x70, 0x1c, 0xf1, 0x14, 0xff, 0xc7, 0xbc, 0xf8, 0x64, 0x30, 0x20, 0x28,
    0x56, 0x77, 0x61, 0x65, 0x00, 0x4a, 0xa0, 0x0a, 0x00, 0x20, 0x14, 0x45, 0x88, 0xe8, 0x42, 0x11,
    0x9d, 0x3a, 0xff, 0xfb, 0x52, 0xc4, 0x07, 0x03, 0xc9, 0x18, 0x5b, 0x00, 0x3c, 0xc3, 0x00, 0x00,
    0x00, 0x00, 0x34, 0x80, 0x00, 0x00, 0x04, 0x32, 0x8c, 0xe4, 0xc6, 0x23, 0xa1, 0x29, 0x40, 0xc0,
    0x20, 0xad, 0x99, 0xf5, 0xea, 0xaa, 0xb5, 0xe5, 0x1d, 0x99, 0xf5, 0x5b, 0x24, 0x40, 0xa0, 0xa9,
    0x61, 0xe7, 0x41, 0x50, 0xd4, 0x8e, 0x0a, 0x96, 0x3c, 0x0d, 0x4e, 0x88, 0x94, 0x1d, 0xfc, 0x4b,
    0x72, 0x56, 0x74, 0x4b, 0xff, 0xc4, 0x4a, 0x3d, 0xff, 0xce, 0xf4, 0x2c, 0x35, 0xf8, 0x8b, 0xa8,
    0xf0, 0x89, 0x4c, 0x41, 0x4d, 0x45, 0x34, 0x2e, 0x30, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55,
};

/* Real 440Hz sine 44.1kHz mono MP2 frames (626 bytes) */
static const BYTE k_mp2_data[626] = {
    0xff, 0xfd, 0x40, 0xc4, 0x43, 0x22, 0x13, 0x11, 0x11, 0x12, 0x4a, 0x20, 0x00, 0x00, 0x00, 0xb3,
    0xff, 0xfc, 0xff, 0x31, 0x47, 0xdc, 0xbf, 0x87, 0x71, 0x87, 0x38, 0x35, 0x97, 0x68, 0xef, 0x9f,
    0x09, 0x75, 0xa7, 0x69, 0xf6, 0xce, 0xac, 0xe8, 0xd2, 0xbc, 0xe9, 0xb9, 0xef, 0x7b, 0xbb, 0xb6,
    0xdf, 0x35, 0xb6, 0xd6, 0xb5, 0xad, 0x6b, 0x5a, 0xf9, 0xaf, 0x7b, 0xdd, 0xa1, 0xb6, 0xf9, 0xad,
    0xb6, 0xb5, 0xad, 0x6b, 0x5a, 0xd7, 0xcd, 0x7b, 0x3c, 0x7c, 0xa7, 0x66, 0xa2, 0x59, 0xd5, 0x45,
    0x84, 0x94, 0x88, 0x64, 0x4c, 0x03, 0xb9, 0x67, 0x8d, 0xbe, 0x6b, 0x6d, 0xad, 0x6b, 0x5a, 0xd6,
    0xb5, 0xf3, 0x66, 0x0c, 0x6b, 0x16, 0x6e, 0x71, 0xad, 0x8b, 0x51, 0xd9, 0x1b, 0x8d, 0xaf, 0x55,
    0x70, 0x53, 0x5c, 0x5b, 0x6d, 0x4f, 0x1d, 0x22, 0xa0, 0xcb, 0xc0, 0x2d, 0x72, 0x1d, 0x02, 0x39,
    0x20, 0xdb, 0x6b, 0x0b, 0x61, 0x17, 0x06, 0xc6, 0x6a, 0x73, 0x70, 0xf0, 0x4c, 0xab, 0x16, 0xdb,
    0xa7, 0xc9, 0x18, 0x27, 0x93, 0x57, 0x4b, 0x59, 0x93, 0xc5, 0x4c, 0xe0, 0xa4, 0xd0, 0xbf, 0x58,
    0x95, 0xbd, 0xb7, 0xb1, 0x32, 0x31, 0x3e, 0x41, 0x5f, 0x49, 0x28, 0x85, 0xee, 0xd2, 0x0b, 0x04,
    0xcb, 0x86, 0xda, 0x21, 0xf3, 0x04, 0xba, 0x62, 0x01, 0x0f, 0x8d, 0x8c, 0xb5, 0x0e, 0x9c, 0x98,
    0x1a, 0x07, 0x20, 0x04, 0xe5, 0x99, 0xa5, 0x85, 0xb4, 0x05, 0xa9, 0x32, 0xe4, 0xc5, 0x02, 0x80,
    0xff, 0xfd, 0x42, 0xc4, 0x43, 0x33, 0x14, 0x21, 0x11, 0x12, 0x4a, 0x20, 0x00, 0x00, 0x00, 0xaa,
    0x2a, 0xaa, 0xaa, 0x31, 0xfe, 0x31, 0xdb, 0x5c, 0xb5, 0xda, 0xfc, 0x35, 0xd7, 0x3c, 0xb6, 0xce,
    0xed, 0x50, 0x05, 0xac, 0x62, 0x72, 0x16, 0x4b, 0xe0, 0x91, 0x24, 0xda, 0x29, 0x88, 0x72, 0x5f,
    0x00, 0x1c, 0x87, 0x78, 0x6c, 0xb6, 0x2b, 0x18, 0x79, 0xb7, 0x2d, 0x23, 0x4f, 0x92, 0x7b, 0x08,
    0xdd, 0x23, 0xdb, 0x62, 0xab, 0x78, 0xb3, 0xcc, 0x79, 0x73, 0x72, 0x1c, 0x8f, 0xe8, 0xc2, 0xae,
    0x8d, 0xdc, 0x13, 0x5f, 0xd0, 0x1e, 0x63, 0xc9, 0x15, 0xa3, 0xe3, 0x5f, 0x8c, 0x31, 0x96, 0x62,
    0xe1, 0x54, 0xe4, 0x6a, 0x13, 0x26, 0x5c, 0xd8, 0xbd, 0x19, 0xfc, 0xa1, 0x6d, 0xa7, 0x77, 0x0a,
    0xe2, 0x20, 0xcf, 0x50, 0x5d, 0x05, 0x64, 0x38, 0xc9, 0xd7, 0x12, 0xf5, 0x43, 0x2a, 0x5d, 0x65,
    0x9f, 0x7a, 0xd8, 0xd8, 0x03, 0x2c, 0xc6, 0x1d, 0xc9, 0x0f, 0x6c, 0x50, 0xc4, 0x2b, 0x2c, 0xf3,
    0xd6, 0xd7, 0x40, 0x31, 0x48, 0x00, 0x66, 0xca, 0x5a, 0xcc, 0xc2, 0xc2, 0xc0, 0xee, 0x5e, 0x26,
    0x69, 0xa3, 0xc9, 0xb6, 0x02, 0xb9, 0x71, 0xc4, 0x74, 0x12, 0x16, 0xc6, 0x0b, 0x52, 0xa6, 0x30,
    0x54, 0x5b, 0xb0, 0x11, 0xe4, 0x8d, 0xef, 0x30, 0x70, 0xb6, 0x28, 0x6a, 0x95, 0xb7, 0xc8, 0x34,
    0xf5, 0x82, 0x6f, 0xac, 0x64, 0x5e, 0x02, 0xa5, 0x9a, 0xc2, 0xd4, 0xa9, 0x2e, 0x41, 0x97, 0xa0,
    0x00, 0xff, 0xfd, 0x42, 0xc4, 0x43, 0x22, 0x14, 0x10, 0x11, 0x12, 0x4a, 0x20, 0x00, 0x00, 0x00,
    0x80, 0x00, 0x00, 0x00, 0xb7, 0xd3, 0xb7, 0x75, 0xb0, 0xc9, 0x8c, 0xf2, 0x6b, 0x9d, 0x1b, 0xfb,
    0x56, 0xf3, 0xc1, 0xcd, 0xf6, 0x77, 0x9d, 0x9e, 0xd7, 0x57, 0x75, 0xd1, 0xdf, 0x35, 0x7b, 0x8d,
    0x9f, 0xe6, 0xf7, 0xf0, 0x3a, 0xb7, 0x82, 0xe1, 0x9d, 0x28, 0x5e, 0x14, 0x54, 0xe6, 0xc1, 0x6b,
    0x34, 0xa4, 0xfb, 0xd2, 0x66, 0x64, 0xc2, 0xcb, 0xe4, 0x41, 0x1d, 0x90, 0xc2, 0x60, 0x18, 0x5d,
    0x69, 0xa3, 0x8b, 0x31, 0x61, 0x71, 0x9d, 0x88, 0xb8, 0xf2, 0x70, 0x30, 0x26, 0x39, 0x48, 0x49,
    0x34, 0xf0, 0xd8, 0xe0, 0x07, 0x58, 0x76, 0xa2, 0x09, 0x8e, 0xae, 0xee, 0xdb, 0x7c, 0xd5, 0xb1,
    0xad, 0x6b, 0x5a, 0xd6, 0xbe, 0x6d, 0x85, 0x37, 0x80, 0x6e, 0x57, 0x25, 0x62, 0x4b, 0x12, 0xc4,
    0x6d, 0x86, 0x5a, 0xaf, 0x86, 0x3c, 0x66, 0xdd, 0xc5, 0x59, 0x63, 0x18, 0xb7, 0x39, 0xd1, 0x18,
    0xf7, 0xbd, 0xdd, 0xdb, 0x6f, 0x9a, 0xb6, 0x35, 0xad, 0x6b, 0x5a, 0xd7, 0xcd, 0x7b, 0xdf, 0xce,
    0xf9, 0xb8, 0x0e, 0x64, 0x18, 0xc6, 0x39, 0xcc, 0x8b, 0x46, 0x3d, 0xef, 0x77, 0x76, 0xdb, 0xe6,
    0xad, 0x8d, 0x6b, 0x5a, 0xd6, 0xb5, 0xf3, 0x5e, 0xf7, 0xbb, 0xbb, 0x6d, 0xf3, 0x56, 0xc6, 0xb5,
    0xad, 0x6b, 0x5a, 0xf9, 0xaf, 0x7b, 0xdd, 0xdd, 0xb6, 0xf9, 0xab, 0x63, 0x5a, 0xd6, 0xb5, 0xad,
    0x7c, 0xd0,
};

/* Real 32x24 solid bright-red MPEG-1 video I-frames (120 bytes) */
static const BYTE k_m1v_data[120] = {
    0x00, 0x00, 0x01, 0xb3, 0x02, 0x00, 0x18, 0x13, 0xff, 0xff, 0xe0, 0x18, 0x00, 0x00, 0x01, 0xb8,
    0x00, 0x08, 0x00, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00, 0x0f, 0xff, 0xf8, 0x00, 0x00, 0x01, 0x01,
    0x13, 0xf2, 0x14, 0xa5, 0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22, 0x00, 0x00, 0x01, 0x02,
    0x13, 0xf2, 0x14, 0xa5, 0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22, 0x00, 0x00, 0x01, 0xb3,
    0x02, 0x00, 0x18, 0x13, 0xff, 0xff, 0xe0, 0x18, 0x00, 0x00, 0x01, 0xb8, 0x00, 0x08, 0x00, 0xc0,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x0f, 0xff, 0xf8, 0x00, 0x00, 0x01, 0x01, 0x13, 0xf2, 0x14, 0xa5,
    0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22, 0x00, 0x00, 0x01, 0x02, 0x13, 0xf2, 0x14, 0xa5,
    0x2f, 0x99, 0xbf, 0x70, 0xb9, 0x4a, 0x52, 0x22,
};

/* GUIDs */
static const GUID T_CLSID_ACMWrapper       = { 0x6a08cf80, 0x0e18, 0x11cf, { 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67 } };
static const GUID T_CLSID_CMpegAudioCodec  = { 0x4a2286e0, 0x7bef, 0x11ce, { 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c } };
static const GUID T_CLSID_CMpegVideoCodec  = { 0xfeb50740, 0x7bef, 0x11ce, { 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c } };
static const GUID T_CLSID_MPEGLayer3Dec    = { 0x38be3000, 0xdbf4, 0x11d0, { 0x86, 0x0e, 0x00, 0xa0, 0x24, 0xcf, 0xef, 0x6d } };
static const GUID T_CLSID_Colour           = { 0x1643e180, 0x90f5, 0x11ce, { 0x97, 0xd5, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID T_CLSID_VideoProcessor   = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82 } };
static const GUID T_SUB_MPEG1Payload       = { 0xe436eb81, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID T_SUB_MPEG1AudioPayload  = { 0x00000050, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_SUB_MP3                = { 0x00000055, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_SUB_ULAW               = { 0x00000007, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_FORMAT_MPEGVideo       = { 0x05589f82, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

#define MK_MF_FOURCC(a,b,c,d) { ((DWORD)(a) | ((DWORD)(b)<<8) | ((DWORD)(c)<<16) | ((DWORD)(d)<<24)), 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } }
static const GUID T_MF_AYUV = MK_MF_FOURCC('A','Y','U','V');
static const GUID T_MF_NV11 = MK_MF_FOURCC('N','V','1','1');
static const GUID T_MF_P208 = MK_MF_FOURCC('P','2','0','8');
static const GUID T_MF_Y216 = MK_MF_FOURCC('Y','2','1','6');
static const GUID T_MF_v410 = MK_MF_FOURCC('v','4','1','0');
static const GUID T_MF_Y41P = MK_MF_FOURCC('Y','4','1','P');
static const GUID T_MF_Y41T = MK_MF_FOURCC('Y','4','1','T');
static const GUID T_MF_Y42T = MK_MF_FOURCC('Y','4','2','T');
static const GUID T_MF_420O = MK_MF_FOURCC('4','2','0','O');
static const GUID T_MF_BOGUS = { 0xdead1351, 0xbeef, 0x4123, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };

/* ================================================================== 1. SIB5B-4: msacm32 MP3 */
static void test_msacm_mp3(int no_ffmpeg)
{
    MPEGLAYER3WAVEFORMAT mp3;
    memset(&mp3, 0, sizeof(mp3));
    mp3.wfx.wFormatTag = WAVE_FORMAT_MPEGLAYER3;
    mp3.wfx.nChannels = 1;
    mp3.wfx.nSamplesPerSec = 44100;
    mp3.wfx.nAvgBytesPerSec = 8000;
    mp3.wfx.nBlockAlign = 1;
    mp3.wfx.wBitsPerSample = 0;
    mp3.wfx.cbSize = MPEGLAYER3_WFX_EXTRA_BYTES;
    mp3.wID = MPEGLAYER3_ID_MPEG;
    mp3.fdwFlags = MPEGLAYER3_FLAG_PADDING_ISO;
    mp3.nBlockSize = 208;
    mp3.nFramesPerBlock = 1;
    mp3.nCodecDelay = 0;

    WAVEFORMATEX pcm;
    memset(&pcm, 0, sizeof(pcm));
    pcm.wFormatTag = WAVE_FORMAT_PCM;
    pcm.nChannels = 1;
    pcm.nSamplesPerSec = 44100;
    pcm.wBitsPerSample = 16;
    pcm.nBlockAlign = 2;
    pcm.nAvgBytesPerSec = 44100 * 2;

    HACMSTREAM has = NULL;
    MMRESULT mm = acmStreamOpen(&has, NULL, &mp3.wfx, &pcm, NULL, 0, 0, 0);
    if (no_ffmpeg) {
        CHECK(mm == ACMERR_NOTPOSSIBLE && has == NULL, "SIB5B-4 no-ffmpeg acmStreamOpen expected ACMERR_NOTPOSSIBLE, got %u", mm);
        mm = acmStreamOpen(NULL, NULL, &mp3.wfx, &pcm, NULL, 0, 0, ACM_STREAMOPENF_QUERY);
        CHECK(mm == ACMERR_NOTPOSSIBLE, "SIB5B-4 no-ffmpeg QUERY expected ACMERR_NOTPOSSIBLE, got %u", mm);
        return;
    }
    CHECK(mm == MMSYSERR_NOERROR && has != NULL, "SIB5B-4 acmStreamOpen MP3->PCM16 failed: %u", mm);
    if (mm != MMSYSERR_NOERROR || !has) return;

    DWORD dst_need = 0;
    CHECK(acmStreamSize(has, sizeof(k_mp3_data), &dst_need, ACM_STREAMSIZEF_SOURCE) == MMSYSERR_NOERROR && dst_need > 0,
          "SIB5B-4 acmStreamSize failed");
    DWORD dst_cap = dst_need < 32768 ? 32768 : dst_need;
    BYTE *dst = (BYTE *)calloc(1, dst_cap);
    ACMSTREAMHEADER hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.cbStruct = sizeof(hdr);
    hdr.pbSrc = (LPBYTE)k_mp3_data;
    hdr.cbSrcLength = sizeof(k_mp3_data);
    hdr.pbDst = dst;
    hdr.cbDstLength = dst_cap;

    CHECK(acmStreamPrepareHeader(has, &hdr, 0) == MMSYSERR_NOERROR, "SIB5B-4 prepare failed");
    CHECK(acmStreamConvert(has, &hdr, ACM_STREAMCONVERTF_START | ACM_STREAMCONVERTF_END) == MMSYSERR_NOERROR, "SIB5B-4 convert failed");
    CHECK(hdr.cbSrcLengthUsed > 0, "SIB5B-4 cbSrcLengthUsed == 0");
    CHECK(hdr.cbDstLengthUsed >= 1152 * 2, "SIB5B-4 cbDstLengthUsed too small: %lu", hdr.cbDstLengthUsed);
    int peak = 0;
    const int16_t *s16 = (const int16_t *)dst;
    for (DWORD i = 0; i < hdr.cbDstLengthUsed / 2; i++) {
        int a = s16[i] < 0 ? -s16[i] : s16[i];
        if (a > peak) peak = a;
    }
    CHECK(peak > 1000, "SIB5B-4 decoded MP3 audio is silent (peak=%d)", peak);
    CHECK(acmStreamUnprepareHeader(has, &hdr, 0) == MMSYSERR_NOERROR, "SIB5B-4 unprepare failed");
    CHECK(acmStreamReset(has, 0) == MMSYSERR_NOERROR, "SIB5B-4 reset failed");
    CHECK(acmStreamClose(has, 0) == MMSYSERR_NOERROR, "SIB5B-4 close failed");
    free(dst);
}

/* ================================================================== Minimal DirectShow Sink & Source helpers */
typedef struct {
    IPin IPin_iface;
    IMemInputPin IMemInputPin_iface;
    LONG ref;
    IPin *peer;
    IMemAllocator *alloc;
    AM_MEDIA_TYPE mt;
    BYTE *buf;
    LONG buf_cap;
    LONG got_len;
    int got_calls;
} MiniSink;

static inline MiniSink *sink_from_pin(IPin *p) { return (MiniSink *)p; }
static inline MiniSink *sink_from_mem(IMemInputPin *m) { return (MiniSink *)((BYTE *)m - offsetof(MiniSink, IMemInputPin_iface)); }

static HRESULT WINAPI ms_QI(IPin *iface, REFIID iid, void **out)
{
    MiniSink *s = sink_from_pin(iface);
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = &s->IPin_iface; InterlockedIncrement(&s->ref); return S_OK; }
    if (IsEqualIID(iid, &IID_IMemInputPin)) { *out = &s->IMemInputPin_iface; InterlockedIncrement(&s->ref); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(IPin *iface) { return InterlockedIncrement(&sink_from_pin(iface)->ref); }
static ULONG WINAPI ms_Release(IPin *iface)
{
    MiniSink *s = sink_from_pin(iface);
    ULONG r = InterlockedDecrement(&s->ref);
    if (!r) {
        if (s->alloc) IMemAllocator_Release(s->alloc);
        if (s->mt.pbFormat) CoTaskMemFree(s->mt.pbFormat);
        free(s->buf);
        free(s);
    }
    return r;
}
static HRESULT WINAPI ms_Connect(IPin *i, IPin *p, const AM_MEDIA_TYPE *m) { (void)i; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI ms_ReceiveConnection(IPin *iface, IPin *conn, const AM_MEDIA_TYPE *pmt)
{
    MiniSink *s = sink_from_pin(iface);
    s->peer = conn;
    IPin_AddRef(conn);
    if (s->mt.pbFormat) { CoTaskMemFree(s->mt.pbFormat); s->mt.pbFormat = NULL; }
    s->mt = *pmt;
    if (pmt->cbFormat && pmt->pbFormat) {
        s->mt.pbFormat = (BYTE *)CoTaskMemAlloc(pmt->cbFormat);
        memcpy(s->mt.pbFormat, pmt->pbFormat, pmt->cbFormat);
    }
    return S_OK;
}
static HRESULT WINAPI ms_Disconnect(IPin *iface)
{
    MiniSink *s = sink_from_pin(iface);
    if (s->peer) { IPin_Release(s->peer); s->peer = NULL; }
    return S_OK;
}
static HRESULT WINAPI ms_ConnectedTo(IPin *iface, IPin **pp)
{
    MiniSink *s = sink_from_pin(iface);
    *pp = s->peer;
    if (s->peer) { IPin_AddRef(s->peer); return S_OK; }
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI ms_ConnMT(IPin *iface, AM_MEDIA_TYPE *pmt)
{
    MiniSink *s = sink_from_pin(iface);
    *pmt = s->mt;
    if (s->mt.cbFormat && s->mt.pbFormat) {
        pmt->pbFormat = (BYTE *)CoTaskMemAlloc(s->mt.cbFormat);
        memcpy(pmt->pbFormat, s->mt.pbFormat, s->mt.cbFormat);
    }
    return S_OK;
}
static HRESULT WINAPI ms_QueryPinInfo(IPin *i, PIN_INFO *pi) { (void)i; memset(pi, 0, sizeof(*pi)); pi->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI ms_QueryDir(IPin *i, PIN_DIRECTION *d) { (void)i; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI ms_QueryId(IPin *i, LPWSTR *id) { (void)i; *id = (LPWSTR)CoTaskMemAlloc(8); memcpy(*id, L"In", 6); return S_OK; }
static HRESULT WINAPI ms_QueryAccept(IPin *i, const AM_MEDIA_TYPE *m) { (void)i; (void)m; return S_OK; }
static HRESULT WINAPI ms_EnumMT(IPin *i, IEnumMediaTypes **e) { (void)i; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ms_QueryInt(IPin *i, IPin **p, ULONG *n) { (void)i; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ms_EOS(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI ms_BF(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI ms_EF(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI ms_NS(IPin *i, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)i; (void)a; (void)b; (void)r; return S_OK; }

static const IPinVtbl kSinkPinVtbl = {
    ms_QI, ms_AddRef, ms_Release, ms_Connect, ms_ReceiveConnection, ms_Disconnect, ms_ConnectedTo,
    ms_ConnMT, ms_QueryPinInfo, ms_QueryDir, ms_QueryId, ms_QueryAccept, ms_EnumMT, ms_QueryInt,
    ms_EOS, ms_BF, ms_EF, ms_NS
};

static HRESULT WINAPI mm_QI(IMemInputPin *m, REFIID iid, void **out) { return ms_QI(&sink_from_mem(m)->IPin_iface, iid, out); }
static ULONG WINAPI mm_AddRef(IMemInputPin *m) { return ms_AddRef(&sink_from_mem(m)->IPin_iface); }
static ULONG WINAPI mm_Release(IMemInputPin *m) { return ms_Release(&sink_from_mem(m)->IPin_iface); }
static HRESULT WINAPI mm_GetAlloc(IMemInputPin *m, IMemAllocator **a)
{
    MiniSink *s = sink_from_mem(m);
    if (!s->alloc) CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&s->alloc);
    *a = s->alloc;
    if (s->alloc) { IMemAllocator_AddRef(s->alloc); return S_OK; }
    return E_FAIL;
}
static HRESULT WINAPI mm_NotifyAlloc(IMemInputPin *m, IMemAllocator *a, BOOL ro)
{
    (void)ro;
    MiniSink *s = sink_from_mem(m);
    if (s->alloc) IMemAllocator_Release(s->alloc);
    s->alloc = a;
    if (a) IMemAllocator_AddRef(a);
    return S_OK;
}
static HRESULT WINAPI mm_GetAllocReq(IMemInputPin *m, ALLOCATOR_PROPERTIES *p) { (void)m; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mm_Receive(IMemInputPin *m, IMediaSample *smp)
{
    MiniSink *s = sink_from_mem(m);
    BYTE *p = NULL;
    LONG len = IMediaSample_GetActualDataLength(smp);
    if (len > 0 && SUCCEEDED(IMediaSample_GetPointer(smp, &p)) && p) {
        if (s->got_len + len <= s->buf_cap) {
            memcpy(s->buf + s->got_len, p, (size_t)len);
            s->got_len += len;
        }
    }
    s->got_calls++;
    return S_OK;
}
static HRESULT WINAPI mm_ReceiveMultiple(IMemInputPin *m, IMediaSample **a, long n, long *done)
{
    long i;
    for (i = 0; i < n; i++) mm_Receive(m, a[i]);
    if (done) *done = n;
    return S_OK;
}
static HRESULT WINAPI mm_CanBlock(IMemInputPin *m) { (void)m; return S_FALSE; }

static const IMemInputPinVtbl kSinkMemVtbl = {
    mm_QI, mm_AddRef, mm_Release, mm_GetAlloc, mm_NotifyAlloc, mm_GetAllocReq, mm_Receive, mm_ReceiveMultiple, mm_CanBlock
};

static MiniSink *create_mini_sink(LONG cap)
{
    MiniSink *s = (MiniSink *)calloc(1, sizeof(MiniSink));
    s->IPin_iface.lpVtbl = (IPinVtbl *)&kSinkPinVtbl;
    s->IMemInputPin_iface.lpVtbl = (IMemInputPinVtbl *)&kSinkMemVtbl;
    s->ref = 1;
    s->buf = (BYTE *)calloc(1, (size_t)cap);
    s->buf_cap = cap;
    return s;
}

typedef struct {
    IPin IPin_iface;
    LONG ref;
    IPin *peer;
} MiniSrc;

static HRESULT WINAPI sr_QI(IPin *iface, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = iface; InterlockedIncrement(&((MiniSrc *)iface)->ref); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sr_AddRef(IPin *i) { return InterlockedIncrement(&((MiniSrc *)i)->ref); }
static ULONG WINAPI sr_Release(IPin *i)
{
    MiniSrc *s = (MiniSrc *)i;
    ULONG r = InterlockedDecrement(&s->ref);
    if (!r) free(s);
    return r;
}
static HRESULT WINAPI sr_Connect(IPin *i, IPin *p, const AM_MEDIA_TYPE *m) { (void)i; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sr_RC(IPin *i, IPin *p, const AM_MEDIA_TYPE *m) { (void)i; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sr_Disc(IPin *i) { MiniSrc *s = (MiniSrc *)i; if (s->peer) { IPin_Release(s->peer); s->peer = NULL; } return S_OK; }
static HRESULT WINAPI sr_ConnTo(IPin *i, IPin **pp) { MiniSrc *s = (MiniSrc *)i; *pp = s->peer; if (s->peer) { IPin_AddRef(s->peer); return S_OK; } return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI sr_ConnMT(IPin *i, AM_MEDIA_TYPE *m) { (void)i; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI sr_QPI(IPin *i, PIN_INFO *pi) { (void)i; memset(pi, 0, sizeof(*pi)); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI sr_QD(IPin *i, PIN_DIRECTION *d) { (void)i; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI sr_QId(IPin *i, LPWSTR *id) { (void)i; *id = (LPWSTR)CoTaskMemAlloc(8); memcpy(*id, L"Out", 8); return S_OK; }
static HRESULT WINAPI sr_QA(IPin *i, const AM_MEDIA_TYPE *m) { (void)i; (void)m; return S_OK; }
static HRESULT WINAPI sr_EMT(IPin *i, IEnumMediaTypes **e) { (void)i; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI sr_QInt(IPin *i, IPin **p, ULONG *n) { (void)i; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI sr_EOS(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI sr_BF(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI sr_EF(IPin *i) { (void)i; return S_OK; }
static HRESULT WINAPI sr_NS(IPin *i, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)i; (void)a; (void)b; (void)r; return S_OK; }

static const IPinVtbl kSrcPinVtbl = {
    sr_QI, sr_AddRef, sr_Release, sr_Connect, sr_RC, sr_Disc, sr_ConnTo, sr_ConnMT,
    sr_QPI, sr_QD, sr_QId, sr_QA, sr_EMT, sr_QInt, sr_EOS, sr_BF, sr_EF, sr_NS
};
static MiniSrc *create_mini_src(void)
{
    MiniSrc *s = (MiniSrc *)calloc(1, sizeof(MiniSrc));
    s->IPin_iface.lpVtbl = (IPinVtbl *)&kSrcPinVtbl;
    s->ref = 1;
    return s;
}

static HRESULT run_filter_one_sample(const CLSID *clsid, LPCWSTR in_id, LPCWSTR out_id,
                                     const AM_MEDIA_TYPE *in_mt, const AM_MEDIA_TYPE *out_mt,
                                     const BYTE *in_data, LONG in_len, int send_eos,
                                     MiniSink **out_sink, int expect_connect_fail)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    if (FAILED(hr)) return hr;
    IPin *pin_in = NULL, *pin_out = NULL;
    hr = IBaseFilter_FindPin(flt, in_id, &pin_in);
    if (FAILED(hr)) { IBaseFilter_Release(flt); return hr; }
    hr = IBaseFilter_FindPin(flt, out_id, &pin_out);
    if (FAILED(hr)) { IPin_Release(pin_in); IBaseFilter_Release(flt); return hr; }

    MiniSrc *src = create_mini_src();
    hr = IPin_ReceiveConnection(pin_in, &src->IPin_iface, in_mt);
    if (expect_connect_fail) {
        IPin_Release(&src->IPin_iface);
        IPin_Release(pin_out);
        IPin_Release(pin_in);
        IBaseFilter_Release(flt);
        return hr;
    }
    if (FAILED(hr)) {
        IPin_Release(&src->IPin_iface);
        IPin_Release(pin_out);
        IPin_Release(pin_in);
        IBaseFilter_Release(flt);
        return hr;
    }
    src->peer = pin_in;
    IPin_AddRef(pin_in);

    MiniSink *sink = create_mini_sink(1 << 20);
    hr = IPin_Connect(pin_out, &sink->IPin_iface, out_mt);
    if (FAILED(hr)) {
        IPin_Release(&sink->IPin_iface);
        IPin_Disconnect(pin_in);
        IPin_Release(&src->IPin_iface);
        IPin_Release(pin_out);
        IPin_Release(pin_in);
        IBaseFilter_Release(flt);
        return hr;
    }

    IMemInputPin *mip = NULL;
    IPin_QueryInterface(pin_in, &IID_IMemInputPin, (void **)&mip);
    IMemAllocator *in_alloc = NULL;
    CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&in_alloc);
    ALLOCATOR_PROPERTIES req = { 2, in_len > 4096 ? in_len : 4096, 1, 0 }, act = { 0 };
    IMemAllocator_SetProperties(in_alloc, &req, &act);
    IMemInputPin_NotifyAllocator(mip, in_alloc, FALSE);
    IMemAllocator_Commit(in_alloc);

    IBaseFilter_Run(flt, 0);

    IMediaSample *smp = NULL;
    if (SUCCEEDED(IMemAllocator_GetBuffer(in_alloc, &smp, NULL, NULL, 0))) {
        BYTE *p = NULL;
        IMediaSample_GetPointer(smp, &p);
        memcpy(p, in_data, (size_t)in_len);
        IMediaSample_SetActualDataLength(smp, in_len);
        IMediaSample_SetSyncPoint(smp, TRUE);
        REFERENCE_TIME t0 = 0, t1 = 400000;
        IMediaSample_SetTime(smp, &t0, &t1);
        hr = IMemInputPin_Receive(mip, smp);
        IMediaSample_Release(smp);
    }
    if (send_eos) IPin_EndOfStream(pin_in);

    IBaseFilter_Stop(flt);
    IMemAllocator_Decommit(in_alloc);
    IMemAllocator_Release(in_alloc);
    IMemInputPin_Release(mip);
    IPin_Disconnect(pin_out);
    IPin_Disconnect(&sink->IPin_iface);
    IPin_Disconnect(pin_in);
    IPin_Disconnect(&src->IPin_iface);
    IPin_Release(&src->IPin_iface);
    IPin_Release(pin_out);
    IPin_Release(pin_in);
    IBaseFilter_Release(flt);

    *out_sink = sink;
    return hr;
}

/* ================================================================== 2 & 3. SIB5B-5 & SIB5B-14: DirectShow */
static void test_dshow_codecs(int no_ffmpeg)
{
    /* 2a. CLSID_ACMWrapper: G.711 u-Law -> 16-bit PCM (works even without FFmpeg) */
    if (!no_ffmpeg) {
        WAVEFORMATEX uwf = { WAVE_FORMAT_MULAW, 1, 8000, 8000, 1, 8, 0 };
        WAVEFORMATEX pwf = { WAVE_FORMAT_PCM, 1, 8000, 16000, 2, 16, 0 };
        AM_MEDIA_TYPE imt = { 0 }, omt = { 0 };
        imt.majortype = MEDIATYPE_Audio; imt.subtype = T_SUB_ULAW; imt.bFixedSizeSamples = TRUE;
        imt.lSampleSize = 1; imt.formattype = FORMAT_WaveFormatEx; imt.cbFormat = sizeof(uwf); imt.pbFormat = (BYTE *)&uwf;
        omt.majortype = MEDIATYPE_Audio; omt.subtype = MEDIASUBTYPE_PCM; omt.bFixedSizeSamples = TRUE;
        omt.lSampleSize = 2; omt.formattype = FORMAT_WaveFormatEx; omt.cbFormat = sizeof(pwf); omt.pbFormat = (BYTE *)&pwf;
        BYTE ulaw_in[64];
        memset(ulaw_in, 0x80, sizeof(ulaw_in)); /* u-Law 0x80 -> strong positive linear PCM (~+32124) */
        MiniSink *sink = NULL;
        HRESULT hr = run_filter_one_sample(&T_CLSID_ACMWrapper, L"In", L"Out", &imt, &omt, ulaw_in, sizeof(ulaw_in), 0, &sink, 0);
        CHECK(hr == S_OK && sink != NULL, "SIB5B-5 ACMWrapper run failed hr=%#lx", hr);
        if (sink) {
            CHECK(sink->got_len == 128, "SIB5B-5 ACMWrapper expected 128 PCM bytes (2x u-Law), got %ld", sink->got_len);
            int16_t s0 = 0;
            if (sink->got_len >= 2) memcpy(&s0, sink->buf, 2);
            CHECK(s0 > 16000, "SIB5B-5 ACMWrapper decoded u-Law 0x80 expected >16000, got %d (raw passthrough would be -32640)", (int)s0);
            IPin_Release(&sink->IPin_iface);
        }
    }

    /* 2b. CLSID_MPEGLayer3Decoder: real MP3 -> non-silent PCM */
    {
        MPEGLAYER3WAVEFORMAT mwf;
        memset(&mwf, 0, sizeof(mwf));
        mwf.wfx.wFormatTag = WAVE_FORMAT_MPEGLAYER3;
        mwf.wfx.nChannels = 1; mwf.wfx.nSamplesPerSec = 44100;
        mwf.wfx.nAvgBytesPerSec = 8000; mwf.wfx.nBlockAlign = 1; mwf.wfx.cbSize = 12;
        mwf.wID = 1; mwf.nBlockSize = 208; mwf.nFramesPerBlock = 1;
        WAVEFORMATEX pwf = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
        AM_MEDIA_TYPE imt = { 0 }, omt = { 0 };
        imt.majortype = MEDIATYPE_Audio; imt.subtype = T_SUB_MP3; imt.formattype = FORMAT_WaveFormatEx;
        imt.cbFormat = sizeof(mwf); imt.pbFormat = (BYTE *)&mwf;
        omt.majortype = MEDIATYPE_Audio; omt.subtype = MEDIASUBTYPE_PCM; omt.bFixedSizeSamples = TRUE;
        omt.lSampleSize = 2304; omt.formattype = FORMAT_WaveFormatEx; omt.cbFormat = sizeof(pwf); omt.pbFormat = (BYTE *)&pwf;
        MiniSink *sink = NULL;
        HRESULT hr = run_filter_one_sample(&T_CLSID_MPEGLayer3Dec, L"In", L"Out", &imt, &omt, k_mp3_data, sizeof(k_mp3_data), 0, &sink, no_ffmpeg);
        if (no_ffmpeg) {
            CHECK(FAILED(hr), "SIB5B-5 no-ffmpeg MPEGLayer3Decoder should reject connect, got %#lx", hr);
        } else {
            CHECK(hr == S_OK && sink != NULL, "SIB5B-5 MPEGLayer3Decoder failed hr=%#lx", hr);
            if (sink) {
                int peak = 0;
                const int16_t *p = (const int16_t *)sink->buf;
                for (LONG i = 0; i < sink->got_len / 2; i++) { int a = p[i] < 0 ? -p[i] : p[i]; if (a > peak) peak = a; }
                CHECK(sink->got_len >= 2304 && peak > 1000, "SIB5B-5 MPEGLayer3Decoder silent/short: len=%ld peak=%d", sink->got_len, peak);
                IPin_Release(&sink->IPin_iface);
            }
        }
    }

    /* 2c. CLSID_CMpegAudioCodec: real MP2 -> non-silent PCM */
    {
        MPEG1WAVEFORMAT m1w;
        memset(&m1w, 0, sizeof(m1w));
        m1w.wfx.wFormatTag = WAVE_FORMAT_MPEG;
        m1w.wfx.nChannels = 1; m1w.wfx.nSamplesPerSec = 44100;
        m1w.wfx.nAvgBytesPerSec = 8000; m1w.wfx.nBlockAlign = 1; m1w.wfx.cbSize = 22;
        m1w.fwHeadLayer = ACM_MPEG_LAYER2;
        m1w.dwHeadBitrate = 64000;
        WAVEFORMATEX pwf = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
        AM_MEDIA_TYPE imt = { 0 }, omt = { 0 };
        imt.majortype = MEDIATYPE_Audio; imt.subtype = T_SUB_MPEG1AudioPayload; imt.formattype = FORMAT_WaveFormatEx;
        imt.cbFormat = sizeof(m1w); imt.pbFormat = (BYTE *)&m1w;
        omt.majortype = MEDIATYPE_Audio; omt.subtype = MEDIASUBTYPE_PCM; omt.bFixedSizeSamples = TRUE;
        omt.lSampleSize = 2; omt.formattype = FORMAT_WaveFormatEx; omt.cbFormat = sizeof(pwf); omt.pbFormat = (BYTE *)&pwf;
        MiniSink *sink = NULL;
        HRESULT hr = run_filter_one_sample(&T_CLSID_CMpegAudioCodec, L"In", L"Out", &imt, &omt, k_mp2_data, sizeof(k_mp2_data), 0, &sink, no_ffmpeg);
        if (no_ffmpeg) {
            CHECK(FAILED(hr), "SIB5B-5 no-ffmpeg CMpegAudioCodec should reject connect, got %#lx", hr);
        } else {
            CHECK(hr == S_OK && sink != NULL, "SIB5B-5 CMpegAudioCodec failed hr=%#lx", hr);
            if (sink) {
                int peak = 0;
                const int16_t *p = (const int16_t *)sink->buf;
                for (LONG i = 0; i < sink->got_len / 2; i++) { int a = p[i] < 0 ? -p[i] : p[i]; if (a > peak) peak = a; }
                CHECK(sink->got_len >= 2304 && peak > 1000, "SIB5B-5 CMpegAudioCodec silent/short: len=%ld peak=%d", sink->got_len, peak);
                IPin_Release(&sink->IPin_iface);
            }
        }
    }

    /* 2d. CLSID_CMpegVideoCodec: real bright-red 32x24 MPEG-1 video -> non-black RGB32 */
    {
        VIDEOINFOHEADER ivh = { 0 }, ovh = { 0 };
        ivh.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        ivh.bmiHeader.biWidth = 32; ivh.bmiHeader.biHeight = 24; ivh.bmiHeader.biPlanes = 1;
        ovh.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        ovh.bmiHeader.biWidth = 32; ovh.bmiHeader.biHeight = 24; ovh.bmiHeader.biPlanes = 1;
        ovh.bmiHeader.biBitCount = 32; ovh.bmiHeader.biCompression = BI_RGB; ovh.bmiHeader.biSizeImage = 32 * 24 * 4;
        AM_MEDIA_TYPE imt = { 0 }, omt = { 0 };
        imt.majortype = MEDIATYPE_Video; imt.subtype = T_SUB_MPEG1Payload; imt.formattype = T_FORMAT_MPEGVideo;
        imt.cbFormat = sizeof(ivh); imt.pbFormat = (BYTE *)&ivh;
        omt.majortype = MEDIATYPE_Video; omt.subtype = MEDIASUBTYPE_RGB32; omt.bFixedSizeSamples = TRUE;
        omt.lSampleSize = 32 * 24 * 4; omt.formattype = FORMAT_VideoInfo; omt.cbFormat = sizeof(ovh); omt.pbFormat = (BYTE *)&ovh;
        MiniSink *sink = NULL;
        HRESULT hr = run_filter_one_sample(&T_CLSID_CMpegVideoCodec, L"In", L"Out", &imt, &omt, k_m1v_data, sizeof(k_m1v_data), 1, &sink, no_ffmpeg);
        if (no_ffmpeg) {
            CHECK(FAILED(hr), "SIB5B-5 no-ffmpeg CMpegVideoCodec should reject connect, got %#lx", hr);
        } else {
            CHECK(hr == S_OK && sink != NULL, "SIB5B-5 CMpegVideoCodec failed hr=%#lx", hr);
            if (sink) {
                CHECK(sink->got_len >= 32 * 24 * 4, "SIB5B-5 CMpegVideoCodec got_len=%ld", sink->got_len);
                /* Center pixel of solid bright-red frame in BGR0: R > 180, G < 40, B < 40 */
                if (sink->got_len >= 32 * 24 * 4) {
                    const BYTE *px = sink->buf + (12 * 32 + 16) * 4;
                    CHECK(px[2] > 180 && px[1] < 40 && px[0] < 40,
                          "SIB5B-5 CMpegVideoCodec expected bright red pixel, got BGR=(%u,%u,%u)", px[0], px[1], px[2]);
                }
                IPin_Release(&sink->IPin_iface);
            }
        }
    }
}

static void test_dshow_colour_odd_stride(void)
{
    /* SIB5B-14: 5x3 odd-width RGB24 -> RGB32 and RGB32 -> RGB24 (RGB24 DIB stride = ((5*3+3)&~3) = 16, NOT 15) */
    VIDEOINFOHEADER vh24 = { 0 }, vh32 = { 0 };
    vh24.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vh24.bmiHeader.biWidth = 5; vh24.bmiHeader.biHeight = -3; vh24.bmiHeader.biPlanes = 1;
    vh24.bmiHeader.biBitCount = 24; vh24.bmiHeader.biCompression = BI_RGB; vh24.bmiHeader.biSizeImage = 16 * 3;
    vh32.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vh32.bmiHeader.biWidth = 5; vh32.bmiHeader.biHeight = -3; vh32.bmiHeader.biPlanes = 1;
    vh32.bmiHeader.biBitCount = 32; vh32.bmiHeader.biCompression = BI_RGB; vh32.bmiHeader.biSizeImage = 20 * 3;

    AM_MEDIA_TYPE mt24 = { 0 }, mt32 = { 0 };
    mt24.majortype = MEDIATYPE_Video; mt24.subtype = MEDIASUBTYPE_RGB24; mt24.bFixedSizeSamples = TRUE;
    mt24.lSampleSize = 48; mt24.formattype = FORMAT_VideoInfo; mt24.cbFormat = sizeof(vh24); mt24.pbFormat = (BYTE *)&vh24;
    mt32.majortype = MEDIATYPE_Video; mt32.subtype = MEDIASUBTYPE_RGB32; mt32.bFixedSizeSamples = TRUE;
    mt32.lSampleSize = 60; mt32.formattype = FORMAT_VideoInfo; mt32.cbFormat = sizeof(vh32); mt32.pbFormat = (BYTE *)&vh32;

    /* Fill 5x3 RGB24 with 4-byte aligned rows (stride=16): row y has BGR = (y*40+10, y*40+20, y*40+30), pad byte = 0xAA */
    BYTE in24[48];
    memset(in24, 0xAA, sizeof(in24));
    for (int y = 0; y < 3; y++) {
        for (int x = 0; x < 5; x++) {
            in24[y * 16 + x * 3 + 0] = (BYTE)(y * 40 + 10 + x);
            in24[y * 16 + x * 3 + 1] = (BYTE)(y * 40 + 20 + x);
            in24[y * 16 + x * 3 + 2] = (BYTE)(y * 40 + 30 + x);
        }
    }
    MiniSink *sink = NULL;
    HRESULT hr = run_filter_one_sample(&T_CLSID_Colour, L"In", L"Out", &mt24, &mt32, in24, sizeof(in24), 0, &sink, 0);
    CHECK(hr == S_OK && sink != NULL && sink->got_len == 60, "SIB5B-14 RGB24->RGB32 hr=%#lx len=%ld", hr, sink ? sink->got_len : -1);
    if (sink && sink->got_len == 60) {
        int ok_all = 1;
        for (int y = 0; y < 3; y++) {
            for (int x = 0; x < 5; x++) {
                const BYTE *p = sink->buf + y * 20 + x * 4;
                if (p[0] != (BYTE)(y * 40 + 10 + x) || p[1] != (BYTE)(y * 40 + 20 + x) || p[2] != (BYTE)(y * 40 + 30 + x))
                    ok_all = 0;
            }
        }
        CHECK(ok_all, "SIB5B-14 odd-width RGB24->RGB32 sheared on row 1/2 (got row1 px0 BGR=%u,%u,%u)",
              sink->buf[20], sink->buf[21], sink->buf[22]);
    }
    if (sink) IPin_Release(&sink->IPin_iface);

    /* Reverse direction: RGB32 -> odd-width RGB24 must output 48 bytes with 16-byte stride */
    BYTE in32[60];
    memset(in32, 0, sizeof(in32));
    for (int y = 0; y < 3; y++) {
        for (int x = 0; x < 5; x++) {
            in32[y * 20 + x * 4 + 0] = (BYTE)(y * 50 + 5 + x);
            in32[y * 20 + x * 4 + 1] = (BYTE)(y * 50 + 15 + x);
            in32[y * 20 + x * 4 + 2] = (BYTE)(y * 50 + 25 + x);
        }
    }
    sink = NULL;
    hr = run_filter_one_sample(&T_CLSID_Colour, L"In", L"Out", &mt32, &mt24, in32, sizeof(in32), 0, &sink, 0);
    CHECK(hr == S_OK && sink != NULL && sink->got_len == 48, "SIB5B-14 RGB32->RGB24 hr=%#lx len=%ld (expected 48)", hr, sink ? sink->got_len : -1);
    if (sink && sink->got_len == 48) {
        int ok_all = 1;
        for (int y = 0; y < 3; y++) {
            for (int x = 0; x < 5; x++) {
                const BYTE *p = sink->buf + y * 16 + x * 3;
                if (p[0] != (BYTE)(y * 50 + 5 + x) || p[1] != (BYTE)(y * 50 + 15 + x) || p[2] != (BYTE)(y * 50 + 25 + x))
                    ok_all = 0;
            }
        }
        CHECK(ok_all, "SIB5B-14 odd-width RGB32->RGB24 sheared on row 1/2");
    }
    if (sink) IPin_Release(&sink->IPin_iface);
}

/* ================================================================== 4 & 5. SIB5B-11 & SIB5B-12: MF AYUV + YUV formats */
static HRESULT vp_convert_one(const GUID *in_sub, const GUID *out_sub, UINT32 w, UINT32 h,
                              const BYTE *in_bytes, DWORD in_len, BYTE *out_bytes, DWORD out_cap, DWORD *out_len)
{
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_VideoProcessor, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    if (FAILED(hr)) return hr;
    IMFMediaType *imt = NULL, *omt = NULL;
    MFCreateMediaType(&imt);
    IMFMediaType_SetGUID(imt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(imt, &MF_MT_SUBTYPE, in_sub);
    IMFMediaType_SetUINT64(imt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    hr = IMFTransform_SetInputType(mft, 0, imt, 0);
    IMFMediaType_Release(imt);
    if (FAILED(hr)) { IMFTransform_Release(mft); return hr; }

    MFCreateMediaType(&omt);
    IMFMediaType_SetGUID(omt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(omt, &MF_MT_SUBTYPE, out_sub);
    IMFMediaType_SetUINT64(omt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    hr = IMFTransform_SetOutputType(mft, 0, omt, 0);
    IMFMediaType_Release(omt);
    if (FAILED(hr)) { IMFTransform_Release(mft); return hr; }

    IMFSample *is = NULL;
    IMFMediaBuffer *ib = NULL;
    MFCreateSample(&is);
    MFCreateMemoryBuffer(in_len, &ib);
    BYTE *p = NULL;
    IMFMediaBuffer_Lock(ib, &p, NULL, NULL);
    memcpy(p, in_bytes, in_len);
    IMFMediaBuffer_Unlock(ib);
    IMFMediaBuffer_SetCurrentLength(ib, in_len);
    IMFSample_AddBuffer(is, ib);
    IMFSample_SetSampleTime(is, 0);
    IMFSample_SetSampleDuration(is, 400000);
    IMFMediaBuffer_Release(ib);

    hr = IMFTransform_ProcessInput(mft, 0, is, 0);
    IMFSample_Release(is);
    if (FAILED(hr)) { IMFTransform_Release(mft); return hr; }

    MFT_OUTPUT_DATA_BUFFER odb = { 0 };
    DWORD status = 0;
    hr = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &status);
    if (SUCCEEDED(hr) && odb.pSample) {
        IMFMediaBuffer *ob = NULL;
        if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(odb.pSample, &ob)) && ob) {
            BYTE *op = NULL; DWORD olen = 0;
            if (SUCCEEDED(IMFMediaBuffer_Lock(ob, &op, NULL, &olen)) && op) {
                DWORD cp = olen < out_cap ? olen : out_cap;
                memcpy(out_bytes, op, cp);
                *out_len = olen;
                IMFMediaBuffer_Unlock(ob);
            }
            IMFMediaBuffer_Release(ob);
        }
        IMFSample_Release(odb.pSample);
    }
    if (odb.pEvents) IMFCollection_Release(odb.pEvents);
    IMFTransform_Release(mft);
    return hr;
}

static void test_mf_ayuv_and_yuv_subtypes(void)
{
    /* Pure bright red 16x16 ARGB32 (BGRA memory order: B=0, G=0, R=255, A=255) */
    BYTE red_bgra[16 * 16 * 4];
    for (int i = 0; i < 16 * 16; i++) {
        red_bgra[i * 4 + 0] = 0;
        red_bgra[i * 4 + 1] = 0;
        red_bgra[i * 4 + 2] = 255;
        red_bgra[i * 4 + 3] = 255;
    }

    /* SIB5B-11: ARGB32 -> AYUV -> ARGB32 */
    BYTE ayuv[16 * 16 * 4], rt[16 * 16 * 4];
    DWORD len1 = 0, len2 = 0;
    HRESULT hr = vp_convert_one(&MFVideoFormat_ARGB32, &T_MF_AYUV, 16, 16, red_bgra, sizeof(red_bgra), ayuv, sizeof(ayuv), &len1);
    CHECK(hr == S_OK && len1 == sizeof(ayuv), "SIB5B-11 ARGB32->AYUV failed hr=%#lx len=%lu", hr, len1);
    if (hr == S_OK) {
        /* AYUV = [V, U, Y, A]; pure red -> V~240, U~90, Y~81, A=255 */
        CHECK(ayuv[0] > 200 && ayuv[1] < 120 && ayuv[2] >= 50 && ayuv[2] <= 110 && ayuv[3] == 255,
              "SIB5B-11 AYUV bytes wrong (expected V>200,U<120,Y~81,A=255; got [%u,%u,%u,%u])",
              ayuv[0], ayuv[1], ayuv[2], ayuv[3]);
        hr = vp_convert_one(&T_MF_AYUV, &MFVideoFormat_ARGB32, 16, 16, ayuv, len1, rt, sizeof(rt), &len2);
        CHECK(hr == S_OK && len2 == sizeof(rt), "SIB5B-11 AYUV->ARGB32 failed hr=%#lx", hr);
        if (hr == S_OK) {
            CHECK(rt[0] < 25 && rt[1] < 25 && rt[2] > 230 && rt[3] == 255,
                  "SIB5B-11 AYUV roundtrip wrong BGR=(%u,%u,%u) A=%u", rt[0], rt[1], rt[2], rt[3]);
        }
    }

    /* SIB5B-12: All VideoProcessorMFT YUV subtypes roundtrip ARGB32 -> sub -> ARGB32 */
    const struct { const char *name; const GUID *sub; } fmts[] = {
        { "NV11", &T_MF_NV11 }, { "P208", &T_MF_P208 }, { "Y216", &T_MF_Y216 },
        { "v410", &T_MF_v410 }, { "Y41P", &T_MF_Y41P }, { "Y41T", &T_MF_Y41T },
        { "Y42T", &T_MF_Y42T },
    };
    BYTE mid[16 * 16 * 4];
    for (size_t i = 0; i < sizeof(fmts) / sizeof(fmts[0]); i++) {
        len1 = len2 = 0;
        hr = vp_convert_one(&MFVideoFormat_ARGB32, fmts[i].sub, 16, 16, red_bgra, sizeof(red_bgra), mid, sizeof(mid), &len1);
        CHECK(hr == S_OK && len1 > 0, "SIB5B-12 ARGB32->%s failed hr=%#lx len=%lu", fmts[i].name, hr, len1);
        if (hr == S_OK && len1 > 0) {
            hr = vp_convert_one(fmts[i].sub, &MFVideoFormat_ARGB32, 16, 16, mid, len1, rt, sizeof(rt), &len2);
            CHECK(hr == S_OK && len2 == sizeof(rt), "SIB5B-12 %s->ARGB32 failed hr=%#lx len=%lu", fmts[i].name, hr, len2);
            if (hr == S_OK && len2 == sizeof(rt)) {
                CHECK(rt[0] < 40 && rt[1] < 40 && rt[2] > 200,
                      "SIB5B-12 %s roundtrip color mismatch BGR=(%u,%u,%u)", fmts[i].name, rt[0], rt[1], rt[2]);
            }
        }
    }
    /* 420O input -> ARGB32 */
    BYTE yuv420o[16 * 16 * 3 / 2];
    memset(yuv420o, 81, 16 * 16);
    memset(yuv420o + 16 * 16, 90, 8 * 8);
    memset(yuv420o + 16 * 16 + 64, 240, 8 * 8);
    len2 = 0;
    hr = vp_convert_one(&T_MF_420O, &MFVideoFormat_ARGB32, 16, 16, yuv420o, sizeof(yuv420o), rt, sizeof(rt), &len2);
    CHECK(hr == S_OK && len2 == sizeof(rt) && rt[2] > 200 && rt[1] < 40 && rt[0] < 40,
          "SIB5B-12 420O->ARGB32 failed hr=%#lx BGR=(%u,%u,%u)", hr, rt[0], rt[1], rt[2]);

    /* Review #4: P208 input via IMF2DBuffer must not NULL-deref in wrap_input */
    {
        IMFTransform *mft = NULL;
        HRESULT hr2 = CoCreateInstance(&T_CLSID_VideoProcessor, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
        CHECK(hr2 == S_OK && mft != NULL, "Review #4 VideoProcessorMFT create failed");
        if (hr2 == S_OK && mft) {
            IMFMediaType *imt = NULL, *omt = NULL;
            MFCreateMediaType(&imt);
            IMFMediaType_SetGUID(imt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(imt, &MF_MT_SUBTYPE, &T_MF_P208);
            IMFMediaType_SetUINT64(imt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            MFCreateMediaType(&omt);
            IMFMediaType_SetGUID(omt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(omt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
            IMFMediaType_SetUINT64(omt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            CHECK(IMFTransform_SetInputType(mft, 0, imt, 0) == S_OK, "Review #4 SetInputType P208 failed");
            CHECK(IMFTransform_SetOutputType(mft, 0, omt, 0) == S_OK, "Review #4 SetOutputType ARGB32 failed");
            IMFMediaBuffer *b2 = NULL;
            hr2 = MFCreate2DMediaBuffer(16, 32, 0x38303250u /* P208 */, FALSE, &b2);
            if (FAILED(hr2) || !b2) hr2 = MFCreate2DMediaBuffer(16, 32, 0, FALSE, &b2);
            if (SUCCEEDED(hr2) && b2) {
                BYTE *bp = NULL;
                if (SUCCEEDED(IMFMediaBuffer_Lock(b2, &bp, NULL, NULL)) && bp) {
                    memset(bp, 81, 16 * 16);
                    for (int i = 0; i < 16 * 8; i++) { bp[256 + i * 2] = 90; bp[256 + i * 2 + 1] = 240; }
                    IMFMediaBuffer_Unlock(b2);
                }
                IMFMediaBuffer_SetCurrentLength(b2, 512);
                IMFSample *is = NULL;
                MFCreateSample(&is);
                IMFSample_AddBuffer(is, b2);
                IMFSample_SetSampleTime(is, 0);
                IMFSample_SetSampleDuration(is, 400000);
                CHECK(IMFTransform_ProcessInput(mft, 0, is, 0) == S_OK, "Review #4 ProcessInput P208 2D failed");
                MFT_OUTPUT_DATA_BUFFER odb = { 0 }; DWORD st2 = 0;
                hr2 = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st2);
                CHECK(hr2 == S_OK && odb.pSample != NULL, "Review #4 ProcessOutput P208 2D failed hr=%#lx", hr2);
                if (odb.pSample) IMFSample_Release(odb.pSample);
                if (odb.pEvents) IMFCollection_Release(odb.pEvents);
                IMFSample_Release(is);
                IMFMediaBuffer_Release(b2);
            }
            /* Review #5: huge overflowing frame size for custom YUV output rejected with MF_E_INVALIDMEDIATYPE */
            IMFMediaType *huge = NULL;
            MFCreateMediaType(&huge);
            IMFMediaType_SetGUID(huge, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(huge, &MF_MT_SUBTYPE, &T_MF_NV11);
            IMFMediaType_SetUINT64(huge, &MF_MT_FRAME_SIZE, ((UINT64)0xFFFFFFF0u << 32) | 16u);
            CHECK(IMFTransform_SetOutputType(mft, 0, huge, 0) == MF_E_INVALIDMEDIATYPE,
                  "Review #5 huge NV11 SetOutputType should fail with MF_E_INVALIDMEDIATYPE");
            IMFMediaType_Release(huge);
            IMFMediaType_Release(imt);
            IMFMediaType_Release(omt);
            IMFTransform_Release(mft);
        }
    }

    /* Review #6: v410 / NV11 aperture crop offset (YUV444P / YUV411P chroma offset) */
    {
        IMFTransform *mft = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_VideoProcessor, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft)) && mft) {
            IMFMediaType *imt = NULL, *omt = NULL;
            MFCreateMediaType(&imt);
            IMFMediaType_SetGUID(imt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(imt, &MF_MT_SUBTYPE, &MFVideoFormat_ARGB32);
            IMFMediaType_SetUINT64(imt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            MFCreateMediaType(&omt);
            IMFMediaType_SetGUID(omt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(omt, &MF_MT_SUBTYPE, &T_MF_v410);
            IMFMediaType_SetUINT64(omt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            MFVideoArea area = { { 0, 4 }, { 0, 4 }, { 8, 8 } };
            IMFMediaType_SetBlob(omt, &MF_MT_MINIMUM_DISPLAY_APERTURE, (const UINT8 *)&area, sizeof(area));
            CHECK(IMFTransform_SetInputType(mft, 0, imt, 0) == S_OK && IMFTransform_SetOutputType(mft, 0, omt, 0) == S_OK,
                  "Review #6 v410 aperture setup failed");
            IMFSample *is = NULL; IMFMediaBuffer *ib = NULL;
            MFCreateSample(&is); MFCreateMemoryBuffer(sizeof(red_bgra), &ib);
            BYTE *p = NULL; IMFMediaBuffer_Lock(ib, &p, NULL, NULL); memcpy(p, red_bgra, sizeof(red_bgra)); IMFMediaBuffer_Unlock(ib);
            IMFMediaBuffer_SetCurrentLength(ib, sizeof(red_bgra));
            IMFSample_AddBuffer(is, ib); IMFSample_SetSampleTime(is, 0); IMFSample_SetSampleDuration(is, 400000);
            IMFMediaBuffer_Release(ib);
            CHECK(IMFTransform_ProcessInput(mft, 0, is, 0) == S_OK, "Review #6 ProcessInput failed");
            IMFSample_Release(is);
            MFT_OUTPUT_DATA_BUFFER odb = { 0 }; DWORD st2 = 0;
            HRESULT hr2 = IMFTransform_ProcessOutput(mft, 0, 1, &odb, &st2);
            CHECK(hr2 == S_OK && odb.pSample != NULL, "Review #6 v410 aperture ProcessOutput failed hr=%#lx", hr2);
            if (odb.pSample) {
                IMFMediaBuffer *ob = NULL;
                if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(odb.pSample, &ob)) && ob) {
                    BYTE *op = NULL; DWORD olen = 0;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(ob, &op, NULL, &olen)) && op && olen == 16 * 16 * 4) {
                        /* Pixel (4,4) inside aperture has red chroma (V>200); pixel (0,0) outside aperture has 0 */
                        uint32_t w0 = 0, w44 = 0;
                        memcpy(&w0, op, 4);
                        memcpy(&w44, op + (4 * 16 + 4) * 4, 4);
                        CHECK(((w44 >> 24) & 0xFFu) > 200 && w0 == 0,
                              "Review #6 v410 aperture pixel mismatch w0=%#lx w44=%#lx", (unsigned long)w0, (unsigned long)w44);
                    }
                    IMFMediaBuffer_Unlock(ob);
                    IMFMediaBuffer_Release(ob);
                }
                IMFSample_Release(odb.pSample);
            }
            if (odb.pEvents) IMFCollection_Release(odb.pEvents);
            IMFMediaType_Release(imt); IMFMediaType_Release(omt);
            IMFTransform_Release(mft);
        }
    }

    /* Unsupported bogus video subtype rejected consistently */
    len1 = 0;
    hr = vp_convert_one(&T_MF_BOGUS, &MFVideoFormat_ARGB32, 16, 16, red_bgra, sizeof(red_bgra), rt, sizeof(rt), &len1);
    CHECK(hr == MF_E_INVALIDMEDIATYPE, "SIB5B-12 bogus input expected MF_E_INVALIDMEDIATYPE, got %#lx", hr);
    hr = vp_convert_one(&MFVideoFormat_ARGB32, &T_MF_BOGUS, 16, 16, red_bgra, sizeof(red_bgra), rt, sizeof(rt), &len1);
    CHECK(hr == MF_E_INVALIDMEDIATYPE, "SIB5B-12 bogus output expected MF_E_INVALIDMEDIATYPE, got %#lx", hr);
}

/* ================================================================== 6. SIB5B-13: msvfw32 IYUV/I420 16bpp & 8bpp */
static void test_msvfw32_iyuv_16_8bpp(void)
{
    static const DWORD fccs[2] = { mmioFOURCC('I','Y','U','V'), mmioFOURCC('I','4','2','0') };
    BYTE yuv[16 * 16 * 3 / 2];
    memset(yuv, 81, 16 * 16);
    memset(yuv + 256, 90, 64);
    memset(yuv + 320, 240, 64);

    for (int f = 0; f < 2; f++) {
        HIC hic = ICOpen(ICTYPE_VIDEO, fccs[f], ICMODE_DECOMPRESS);
        CHECK(hic != NULL, "SIB5B-13 ICOpen failed for fcc[%d]", f);
        if (!hic) continue;

        BITMAPINFOHEADER bi = { 0 };
        bi.biSize = sizeof(bi); bi.biWidth = 16; bi.biHeight = 16; bi.biPlanes = 1;
        bi.biBitCount = 12; bi.biCompression = fccs[f]; bi.biSizeImage = sizeof(yuv);

        /* 16bpp BI_RGB (RGB555) */
        BITMAPINFOHEADER bo16 = { 0 };
        bo16.biSize = sizeof(bo16); bo16.biWidth = 16; bo16.biHeight = 16; bo16.biPlanes = 1;
        bo16.biBitCount = 16; bo16.biCompression = BI_RGB;
        BYTE out16[16 * 16 * 2];
        memset(out16, 0, sizeof(out16));
        CHECK(ICDecompressQuery(hic, &bi, &bo16) == ICERR_OK, "SIB5B-13 16bpp QUERY failed");
        CHECK(ICDecompressBegin(hic, &bi, &bo16) == ICERR_OK, "SIB5B-13 16bpp BEGIN failed");
        DWORD r16 = ICDecompress(hic, 0, &bi, yuv, &bo16, out16);
        CHECK(r16 == ICERR_OK, "SIB5B-13 16bpp ICDecompress failed: %ld", (long)r16);
        uint16_t px16 = (uint16_t)(out16[0] | (out16[1] << 8));
        unsigned r5 = (px16 >> 10) & 31, g5 = (px16 >> 5) & 31, b5 = px16 & 31;
        CHECK(r5 >= 28 && g5 <= 3 && b5 <= 3, "SIB5B-13 16bpp RGB555 expected red, got (%u,%u,%u)", r5, g5, b5);
        ICDecompressEnd(hic);

        /* 8bpp BI_RGB (no palette -> luma) */
        BITMAPINFOHEADER bo8 = { 0 };
        bo8.biSize = sizeof(bo8); bo8.biWidth = 16; bo8.biHeight = 16; bo8.biPlanes = 1;
        bo8.biBitCount = 8; bo8.biCompression = BI_RGB;
        BYTE out8[16 * 16];
        memset(out8, 0, sizeof(out8));
        CHECK(ICDecompressQuery(hic, &bi, &bo8) == ICERR_OK, "SIB5B-13 8bpp QUERY failed");
        CHECK(ICDecompressBegin(hic, &bi, &bo8) == ICERR_OK, "SIB5B-13 8bpp BEGIN failed");
        DWORD r8 = ICDecompress(hic, 0, &bi, yuv, &bo8, out8);
        CHECK(r8 == ICERR_OK && out8[0] == 81, "SIB5B-13 8bpp gray ICDecompress failed: r=%ld px=%u", (long)r8, out8[0]);
        ICDecompressEnd(hic);

        /* 8bpp BI_RGB with palette -> picks red entry (index 2) */
        struct { BITMAPINFOHEADER h; RGBQUAD pal[4]; } bo8p;
        memset(&bo8p, 0, sizeof(bo8p));
        bo8p.h.biSize = sizeof(BITMAPINFOHEADER); bo8p.h.biWidth = 16; bo8p.h.biHeight = 16; bo8p.h.biPlanes = 1;
        bo8p.h.biBitCount = 8; bo8p.h.biCompression = BI_RGB; bo8p.h.biClrUsed = 4;
        bo8p.pal[0].rgbBlue = 255;
        bo8p.pal[1].rgbGreen = 255;
        bo8p.pal[2].rgbRed = 255;
        bo8p.pal[3].rgbRed = 255; bo8p.pal[3].rgbGreen = 255; bo8p.pal[3].rgbBlue = 255;
        memset(out8, 0, sizeof(out8));
        CHECK(ICDecompress(hic, 0, &bi, yuv, &bo8p.h, out8) == ICERR_OK && out8[0] == 2,
              "SIB5B-13 8bpp palettized expected index 2, got %u", out8[0]);

        ICClose(hic);
    }
}

/* ================================================================== 7. SIB5D-9: Schannel QueryContextAttributes */
typedef struct {
    DWORD dwVersion, dwProtocol, dwCipherSuite, dwBaseCipherSuite;
    WCHAR szCipherSuite[64], szCipher[64];
    DWORD dwCipherLen, dwCipherBlockLen;
    WCHAR szHash[64];
    DWORD dwHashLen;
    WCHAR szExchange[64];
    DWORD dwMinExchangeLen, dwMaxExchangeLen;
    WCHAR szCertificate[64];
    DWORD dwKeyType;
} T_SecPkgContext_CipherInfo;

typedef struct {
    DWORD dwFlags;
    DWORD cbSessionId;
    BYTE rgbSessionId[32];
} T_SecPkgContext_SessionInfo;

static void test_schannel_attrs(void)
{
    CRYPT_DATA_BLOB pfx = { (DWORD)sizeof(fx_leaf_pfx), (BYTE *)fx_leaf_pfx };
    HCERTSTORE store = PFXImportCertStore(&pfx, L"titania", PKCS12_NO_PERSIST_KEY);
    CHECK(store != NULL, "SIB5D-9 PFXImportCertStore failed");
    if (!store) return;

    PCCERT_CONTEXT srv_cert = NULL, cur = NULL;
    while ((cur = CertEnumCertificatesInStore(store, cur)) != NULL) {
        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE hk = 0; DWORD ks = 0; BOOL mf = FALSE;
        if (CryptAcquireCertificatePrivateKey(cur, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, NULL, &hk, &ks, &mf)) {
            if (mf && hk && ks != CERT_NCRYPT_KEY_SPEC) CryptReleaseContext(hk, 0);
            srv_cert = CertDuplicateCertificateContext(cur);
            CertFreeCertificateContext(cur);
            break;
        }
    }
    CHECK(srv_cert != NULL, "SIB5D-9 no server cert with key");
    if (!srv_cert) { CertCloseStore(store, 0); return; }

    SCHANNEL_CRED sc = { 0 }, cc = { 0 };
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &srv_cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    cc.dwVersion = SCHANNEL_CRED_VERSION;
    cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    cc.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;

    CredHandle scred = { 0 }, ccred = { 0 };
    CHECK(AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, NULL) == SEC_E_OK,
          "SIB5D-9 server AcquireCredentialsHandleW failed");
    CHECK(AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, NULL) == SEC_E_OK,
          "SIB5D-9 client AcquireCredentialsHandleW failed");

    CtxtHandle cctx = { 0 }, sctx = { 0 };
    BYTE c2s[32768], s2c[32768];
    DWORD c2s_len = 0, s2c_len = 0;
    int c_started = 0, s_started = 0, c_done = 0, s_done = 0;
    DWORD creq = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION;
    DWORD sreq = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

    for (int it = 0; it < 16 && !(c_done && s_done); it++) {
        if (!c_done) {
            SecBuffer ib[2] = { { s2c_len, SECBUFFER_TOKEN, s2c }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            DWORD attr = 0;
            SECURITY_STATUS st = InitializeSecurityContextW(&ccred, c_started ? &cctx : NULL, (SEC_WCHAR *)L"localhost",
                                                            creq, 0, 0, c_started ? &id : NULL, 0, c_started ? NULL : &cctx, &od, &attr, NULL);
            c_started = 1;
            if (ob.cbBuffer && ob.pvBuffer) { memcpy(c2s + c2s_len, ob.pvBuffer, ob.cbBuffer); c2s_len += ob.cbBuffer; FreeContextBuffer(ob.pvBuffer); }
            s2c_len = 0;
            if (st == SEC_E_OK) c_done = 1;
            else if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) break;
        }
        if (!s_done && c2s_len > 0) {
            SecBuffer ib[2] = { { c2s_len, SECBUFFER_TOKEN, c2s }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc id = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob = { 0, SECBUFFER_TOKEN, NULL };
            SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
            DWORD attr = 0;
            SECURITY_STATUS st = AcceptSecurityContext(&scred, s_started ? &sctx : NULL, &id, sreq, 0, s_started ? NULL : &sctx, &od, &attr, NULL);
            s_started = 1;
            if (ob.cbBuffer && ob.pvBuffer) { memcpy(s2c + s2c_len, ob.pvBuffer, ob.cbBuffer); s2c_len += ob.cbBuffer; FreeContextBuffer(ob.pvBuffer); }
            c2s_len = 0;
            if (st == SEC_E_OK) s_done = 1;
            else if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) break;
        }
    }
    CHECK(c_done && s_done, "SIB5D-9 in-memory TLS handshake failed (c=%d s=%d)", c_done, s_done);
    if (c_done && s_done) {
        /* 1. SECPKG_ATTR_CIPHER_INFO (0x64) */
        T_SecPkgContext_CipherInfo ci;
        memset(&ci, 0, sizeof(ci));
        SECURITY_STATUS st = QueryContextAttributesW(&cctx, 0x64, &ci);
        CHECK(st == SEC_E_OK && ci.dwVersion == 1 && ci.dwProtocol == 0x303 && ci.dwCipherSuite != 0 &&
              ci.dwCipherLen >= 128 && ci.szCipherSuite[0] != 0 && ci.szCipher[0] != 0 && ci.szCertificate[0] != 0,
              "SIB5D-9 CIPHER_INFO failed st=%#lx ver=%lu proto=%#lx suite=%#lx len=%lu",
              st, ci.dwVersion, ci.dwProtocol, ci.dwCipherSuite, ci.dwCipherLen);

        /* 2. SECPKG_ATTR_ISSUER_LIST_EX (0x59) */
        SecPkgContext_IssuerListInfoEx il = { (PCERT_NAME_BLOB)(uintptr_t)0xdead, 99 };
        st = QueryContextAttributesW(&cctx, 0x59, &il);
        CHECK(st == SEC_E_OK && il.cIssuers == 0 && il.aIssuers == NULL, "SIB5D-9 ISSUER_LIST_EX st=%#lx c=%lu", st, il.cIssuers);

        /* 3. SECPKG_ATTR_KEY_INFO (5) A & W */
        SecPkgContext_KeyInfoW kiw = { 0 };
        st = QueryContextAttributesW(&cctx, SECPKG_ATTR_KEY_INFO, &kiw);
        CHECK(st == SEC_E_OK && kiw.KeySize >= 128 && kiw.sSignatureAlgorithmName && kiw.sEncryptAlgorithmName &&
              kiw.SignatureAlgorithm != 0,
              "SIB5D-9 KEY_INFO W st=%#lx bits=%lu sig=%#lx", st, kiw.KeySize, kiw.SignatureAlgorithm);
        if (st == SEC_E_OK) { FreeContextBuffer(kiw.sSignatureAlgorithmName); FreeContextBuffer(kiw.sEncryptAlgorithmName); }

        SecPkgContext_KeyInfoA kia = { 0 };
        st = QueryContextAttributesA(&cctx, SECPKG_ATTR_KEY_INFO, &kia);
        CHECK(st == SEC_E_OK && kia.KeySize >= 128 && kia.sSignatureAlgorithmName && kia.sEncryptAlgorithmName,
              "SIB5D-9 KEY_INFO A st=%#lx", st);
        if (st == SEC_E_OK) { FreeContextBuffer(kia.sSignatureAlgorithmName); FreeContextBuffer(kia.sEncryptAlgorithmName); }

        /* 4. SECPKG_ATTR_SESSION_INFO (0x5d) */
        T_SecPkgContext_SessionInfo si;
        memset(&si, 0xCC, sizeof(si));
        st = QueryContextAttributesW(&cctx, 0x5d, &si);
        CHECK(st == SEC_E_OK && si.dwFlags == 0 && si.cbSessionId <= 32,
              "SIB5D-9 SESSION_INFO st=%#lx flags=%lu idlen=%lu", st, si.dwFlags, si.cbSessionId);

        /* 5. SECPKG_ATTR_UNIQUE_BINDINGS (0x19) */
        SecPkgContext_Bindings ub = { 0, NULL };
        st = QueryContextAttributesW(&cctx, 0x19, &ub);
        CHECK(st == SEC_E_OK && ub.Bindings != NULL && ub.BindingsLength > sizeof(SEC_CHANNEL_BINDINGS) + 11 &&
              ub.Bindings->dwApplicationDataOffset == sizeof(SEC_CHANNEL_BINDINGS) &&
              memcmp((const BYTE *)ub.Bindings + sizeof(SEC_CHANNEL_BINDINGS), "tls-unique:", 11) == 0,
              "SIB5D-9 UNIQUE_BINDINGS st=%#lx len=%lu", st, ub.BindingsLength);
        if (ub.Bindings) FreeContextBuffer(ub.Bindings);

        /* 6. SECPKG_ATTR_ENDPOINT_BINDINGS (0x1a) */
        SecPkgContext_Bindings eb = { 0, NULL };
        st = QueryContextAttributesW(&cctx, 0x1a, &eb);
        CHECK(st == SEC_E_OK && eb.Bindings != NULL && eb.BindingsLength >= sizeof(SEC_CHANNEL_BINDINGS) + 21 + 32 &&
              eb.Bindings->dwApplicationDataOffset == sizeof(SEC_CHANNEL_BINDINGS) &&
              memcmp((const BYTE *)eb.Bindings + sizeof(SEC_CHANNEL_BINDINGS), "tls-server-end-point:", 21) == 0,
              "SIB5D-9 ENDPOINT_BINDINGS st=%#lx len=%lu", st, eb.BindingsLength);
        if (eb.Bindings) FreeContextBuffer(eb.Bindings);

        /* 7. SECPKG_ATTR_PACKAGE_INFO (10) A & W */
        SecPkgContext_PackageInfoW piw = { NULL };
        st = QueryContextAttributesW(&cctx, SECPKG_ATTR_PACKAGE_INFO, &piw);
        CHECK(st == SEC_E_OK && piw.PackageInfo != NULL && piw.PackageInfo->wRPCID == 14 &&
              piw.PackageInfo->Name && wcscmp(piw.PackageInfo->Name, UNISP_NAME_W) == 0,
              "SIB5D-9 PACKAGE_INFO W st=%#lx", st);
        if (piw.PackageInfo) FreeContextBuffer(piw.PackageInfo);

        SecPkgContext_PackageInfoA pia = { NULL };
        st = QueryContextAttributesA(&cctx, SECPKG_ATTR_PACKAGE_INFO, &pia);
        CHECK(st == SEC_E_OK && pia.PackageInfo != NULL && pia.PackageInfo->wRPCID == 14 &&
              pia.PackageInfo->Name && strcmp(pia.PackageInfo->Name, UNISP_NAME_A) == 0,
              "SIB5D-9 PACKAGE_INFO A st=%#lx", st);
        if (pia.PackageInfo) FreeContextBuffer(pia.PackageInfo);

        /* 8. PAGE_READONLY writable probes for all attrs */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        static const ULONG probe_attrs[] = { 0, 4, 5, 10, 0x19, 0x1a, 0x59, 0x5a, 0x5d, 0x64 };
        for (size_t i = 0; i < sizeof(probe_attrs) / sizeof(probe_attrs[0]); i++) {
            st = QueryContextAttributesW(&cctx, probe_attrs[i], ro);
            CHECK(st == SEC_E_INVALID_PARAMETER, "SIB5D-9 attr %#lx on PAGE_READONLY expected SEC_E_INVALID_PARAMETER, got %#lx",
                  probe_attrs[i], st);
        }
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    if (c_started) DeleteSecurityContext(&cctx);
    if (s_started) DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&ccred);
    FreeCredentialsHandle(&scred);
    CertFreeCertificateContext(srv_cert);
    CertCloseStore(store, 0);
}

/* ================================================================== 8. SIB5A-15: ComCtl32 IPAddr & DTP lifetime */
static HWND g_ip_target;
static int g_cbt_edits_seen;
static int g_cbt_destroyed;
static LRESULT CALLBACK ip_cbt_hook(int code, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (code == HCBT_CREATEWND && g_ip_target) {
        WCHAR cls[32] = { 0 };
        GetClassNameW((HWND)wp, cls, 32);
        if (lstrcmpiW(cls, L"Edit") == 0) {
            g_cbt_edits_seen++;
            if (g_cbt_edits_seen == 2 && !g_cbt_destroyed) {
                g_cbt_destroyed = 1;
                DestroyWindow(g_ip_target);
            }
        }
    }
    return CallNextHookEx(NULL, code, wp, lp);
}

static WNDPROC g_orig_edit_proc;
static HWND g_sub_parent;
static UINT g_trigger_msg;
static int g_sub_fired;
static LRESULT CALLBACK edit_destroy_subclass(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == g_trigger_msg && g_sub_parent && !g_sub_fired) {
        g_sub_fired = 1;
        DestroyWindow(g_sub_parent);
    }
    return CallWindowProcW(g_orig_edit_proc, h, m, wp, lp);
}

static HWND g_dtp_target;
static int g_dtp_destroyed;
static void CALLBACK dtp_winevent_hook(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD tid, DWORD ms)
{
    (void)h; (void)obj; (void)child; (void)tid; (void)ms;
    if (ev == EVENT_OBJECT_VALUECHANGE && hwnd == g_dtp_target && !g_dtp_destroyed) {
        g_dtp_destroyed = 1;
        DestroyWindow(g_dtp_target);
    }
}

static void test_comctl32_reentrant_destroy(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_INTERNET_CLASSES | ICC_DATE_CLASSES };
    InitCommonControlsEx(&icc);

    /* Case A: Destroy SysIPAddress32 mid-WM_CREATE via WH_CBT hook on child Edit #2 */
    g_ip_target = NULL; g_cbt_edits_seen = 0; g_cbt_destroyed = 0;
    /* We need the parent HWND inside the CBT hook; track it when SysIPAddress32 itself is created! */
    HWND parent = CreateWindowExW(0, L"Static", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "SIB5A-15 parent window failed");

    /* Subclass child Edit #0 to destroy SysIPAddress32 during IPM_SETADDRESS, IPM_CLEARADDRESS, WM_SETFONT, WM_SIZE */
    static const UINT trigger_msgs[4] = { WM_SETTEXT, WM_SETTEXT, WM_SETFONT, WM_WINDOWPOSCHANGING };
    static const UINT send_msgs[4]    = { IPM_SETADDRESS, IPM_CLEARADDRESS, WM_SETFONT, WM_SIZE };
    for (int t = 0; t < 4; t++) {
        HWND ip = CreateWindowExW(0, WC_IPADDRESSW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 160, 24, parent, NULL, NULL, NULL);
        CHECK(ip != NULL, "SIB5A-15 CreateWindowExW(SysIPAddress32) #%d failed", t);
        if (!ip) continue;
        HWND ed0 = GetWindow(ip, GW_CHILD);
        CHECK(ed0 != NULL, "SIB5A-15 child edit #0 missing");
        if (ed0) {
            g_sub_parent = ip;
            g_trigger_msg = trigger_msgs[t];
            g_sub_fired = 0;
            g_orig_edit_proc = (WNDPROC)SetWindowLongPtrW(ed0, GWLP_WNDPROC, (LONG_PTR)edit_destroy_subclass);
            if (send_msgs[t] == IPM_SETADDRESS) SendMessageW(ip, IPM_SETADDRESS, 0, MAKEIPADDRESS(10, 20, 30, 40));
            else if (send_msgs[t] == IPM_CLEARADDRESS) SendMessageW(ip, IPM_CLEARADDRESS, 0, 0);
            else if (send_msgs[t] == WM_SETFONT) SendMessageW(ip, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
            else MoveWindow(ip, 0, 0, 200, 30, TRUE);
            CHECK(g_sub_fired == 1 && !IsWindow(ip), "SIB5A-15 IPAddr destroy test #%d fired=%d alive=%d", t, g_sub_fired, (int)IsWindow(ip));
        }
        if (IsWindow(ip)) DestroyWindow(ip);
    }

    /* Case B: Destroy SysIPAddress32 mid-WM_CREATE via WH_CBT when creating child edits */
    HWND ip_create = CreateWindowExW(0, WC_IPADDRESSW, L"", WS_CHILD, 0, 0, 120, 24, parent, NULL, NULL, NULL);
    if (ip_create) {
        g_ip_target = ip_create; g_cbt_edits_seen = 0; g_cbt_destroyed = 0;
        HHOOK hk = SetWindowsHookExW(WH_CBT, ip_cbt_hook, NULL, GetCurrentThreadId());
        SendMessageW(ip_create, WM_CREATE, 0, 0);
        if (hk) UnhookWindowsHookEx(hk);
        CHECK(g_cbt_destroyed == 1 && !IsWindow(ip_create), "SIB5A-15 IPAddr WM_CREATE CBT destroy failed");
        if (IsWindow(ip_create)) DestroyWindow(ip_create);
    }

    /* Case C: DTM_SETFORMATW raises no EVENT_OBJECT_VALUECHANGE, so a hook that would destroy the control never runs (Win11
     * 26100, sweep131 dtp.DTM_SETFORMATW.out_of_context.destroys: no event, the control lives at once and 100 ms later) */
    HWND dtp = CreateWindowExW(0, DATETIMEPICK_CLASSW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 160, 24, parent, NULL, NULL, NULL);
    CHECK(dtp != NULL, "SIB5A-15 CreateWindowExW(SysDateTimePick32) failed");
    if (dtp) {
        g_dtp_target = dtp; g_dtp_destroyed = 0;
        HWINEVENTHOOK wh = SetWinEventHook(EVENT_OBJECT_VALUECHANGE, EVENT_OBJECT_VALUECHANGE, NULL,
                                           dtp_winevent_hook, GetCurrentProcessId(), GetCurrentThreadId(),
                                           WINEVENT_OUTOFCONTEXT);
        SendMessageW(dtp, DTM_SETFORMATW, 0, (LPARAM)L"yyyy-MM-dd");
        CHECK(wh && g_dtp_destroyed == 0 && IsWindow(dtp), "SIB5A-15 DTM_SETFORMATW raised a value change");
        MSG dm;
        for (int i = 0; i < 5; i++) { while (PeekMessageW(&dm, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&dm); Sleep(20); }
        if (wh) UnhookWinEvent(wh);
        CHECK(g_dtp_destroyed == 0 && IsWindow(dtp), "SIB5A-15 DTM_SETFORMATW raised a value change later");
        if (IsWindow(dtp)) DestroyWindow(dtp);
    }

    if (parent) DestroyWindow(parent);
}

int main(int argc, char **argv)
{
    int no_ffmpeg = (argc > 1 && strcmp(argv[1], "--no-ffmpeg") == 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);

    if (no_ffmpeg) {
        test_msacm_mp3(1);
        test_dshow_codecs(1);
        MFShutdown();
        CoUninitialize();
        if (g_fails) {
            printf("WAVE_1351_MEDIA_TLS_P5_SIBLINGS_NOFFMPEG FAILED (%d)\n", g_fails);
            return 1;
        }
        printf("WAVE_1351_MEDIA_TLS_P5_SIBLINGS_NOFFMPEG OK\n");
        return 0;
    }

    test_msacm_mp3(0);
    test_dshow_codecs(0);
    test_dshow_colour_odd_stride();
    test_mf_ayuv_and_yuv_subtypes();
    test_msvfw32_iyuv_16_8bpp();
    test_schannel_attrs();
    test_comctl32_reentrant_destroy();

    MFShutdown();
    CoUninitialize();
    if (g_fails) {
        printf("WAVE_1351_MEDIA_TLS_P5_SIBLINGS FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1351_MEDIA_TLS_P5_SIBLINGS OK\n");
    return 0;
}
