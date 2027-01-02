/*
 * imagehlp.dll: PE integrity, Authenticode certificate table, digest stream,
 * loaded-image mapping/caching, load-config, header space, TouchFileTimes,
 * BindImage(Ex), and ReBaseImage(64).
 *
 * CheckSumMappedFile and MapFileAndCheckSumA/W live in src/dbghelp.cpp;
 * symbol functions forward to dbghelp.dll via src/loader.cpp.
 */
#include "titania.h"

#define IMGHLP_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/code_ptr.h"
#include "util/handle_rights.h"
#include "util/endian.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/pe_view.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
extern __thread bool tt_unwind_ending;

#include <algorithm>
#include <memory>
#include <new>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {

/* ---- Win32 / imagehlp constants ---- */
constexpr DWORD ERROR_BAD_FORMAT_       = 11;
constexpr DWORD ERROR_BAD_EXE_FORMAT_   = 193;
constexpr DWORD FILE_READ_DATA_         = 0x0001u;
constexpr DWORD FILE_WRITE_DATA_        = 0x0002u;
constexpr DWORD GENERIC_READ_           = 0x80000000u;
constexpr DWORD GENERIC_WRITE_          = 0x40000000u;
constexpr DWORD FILE_SHARE_READ_        = 0x00000001u;
constexpr DWORD FILE_SHARE_WRITE_       = 0x00000002u;
constexpr DWORD OPEN_EXISTING_          = 3u;
constexpr DWORD PAGE_READONLY_          = 0x02u;
constexpr DWORD PAGE_READWRITE_         = 0x04u;
constexpr DWORD FILE_MAP_WRITE_         = 0x02u;
constexpr DWORD FILE_MAP_READ_          = 0x04u;

constexpr WORD  CERT_SECTION_TYPE_ANY_               = 0x00FFu;
constexpr DWORD CERT_PE_IMAGE_DIGEST_DEBUG_INFO_     = 0x01u;
constexpr DWORD CERT_PE_IMAGE_DIGEST_RESOURCES_      = 0x02u;
constexpr DWORD CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO_= 0x04u;
constexpr DWORD CERT_PE_IMAGE_DIGEST_NON_PE_INFO_    = 0x08u;

constexpr DWORD BIND_NO_BOUND_IMPORTS_  = 0x00000001u;
constexpr DWORD BIND_NO_UPDATE_         = 0x00000002u;

constexpr WORD  IMAGE_DOS_SIG_          = 0x5A4Du;
constexpr DWORD IMAGE_NT_SIG_           = 0x00004550u;
constexpr WORD  IMAGE_OPT32_MAGIC_      = 0x010Bu;
constexpr WORD  IMAGE_OPT64_MAGIC_      = 0x020Bu;
constexpr WORD  IMAGE_SUBSYS_NATIVE_    = 1u;
constexpr WORD  IMAGE_FILE_RELOCS_STRIPPED_ = 0x0001u;

constexpr unsigned DIR_IMPORT_          = 1;
constexpr unsigned DIR_RESOURCE_        = 2;
constexpr unsigned DIR_SECURITY_        = 4;
constexpr unsigned DIR_BASERELOC_       = 5;
constexpr unsigned DIR_DEBUG_           = 6;
constexpr unsigned DIR_LOAD_CONFIG_     = 10;
constexpr unsigned DIR_BOUND_IMPORT_    = 11;
constexpr unsigned DIR_IAT_             = 12;

constexpr size_t   STREAM_CHUNK_BYTES   = 65536u;

/* ---- Exact Windows ABI structures ---- */

struct WIN_CERTIFICATE_ {
    DWORD dwLength;
    WORD  wRevision;
    WORD  wCertificateType;
    BYTE  bCertificate[1];
};
static_assert(sizeof(WIN_CERTIFICATE_) == 12, "WIN_CERTIFICATE ABI size");
static_assert(offsetof(WIN_CERTIFICATE_, bCertificate) == 8, "WIN_CERTIFICATE header size");

struct IMAGE_DOS_HEADER_ {
    WORD e_magic;
    WORD e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc;
    WORD e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    WORD e_res[4];
    WORD e_oemid, e_oeminfo;
    WORD e_res2[10];
    LONG e_lfanew;
};
static_assert(sizeof(IMAGE_DOS_HEADER_) == 64, "IMAGE_DOS_HEADER ABI size");
static_assert(offsetof(IMAGE_DOS_HEADER_, e_lfanew) == 60, "IMAGE_DOS_HEADER.e_lfanew");

struct IMAGE_FILE_HEADER_ {
    WORD  Machine;
    WORD  NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;
};
static_assert(sizeof(IMAGE_FILE_HEADER_) == 20, "IMAGE_FILE_HEADER ABI size");

struct IMAGE_DATA_DIRECTORY_ {
    DWORD VirtualAddress;
    DWORD Size;
};
static_assert(sizeof(IMAGE_DATA_DIRECTORY_) == 8, "IMAGE_DATA_DIRECTORY ABI size");

struct IMAGE_OPTIONAL_HEADER32_ {
    WORD  Magic;
    BYTE  MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    DWORD AddressOfEntryPoint, BaseOfCode, BaseOfData;
    DWORD ImageBase, SectionAlignment, FileAlignment;
    WORD  MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    WORD  MajorImageVersion, MinorImageVersion;
    WORD  MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum;
    WORD  Subsystem, DllCharacteristics;
    DWORD SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY_ DataDirectory[16];
};
static_assert(sizeof(IMAGE_OPTIONAL_HEADER32_) == 224, "IMAGE_OPTIONAL_HEADER32 ABI size");
static_assert(offsetof(IMAGE_OPTIONAL_HEADER32_, CheckSum) == 64, "OPT32.CheckSum");
static_assert(offsetof(IMAGE_OPTIONAL_HEADER32_, DataDirectory) == 96, "OPT32.DataDirectory");

struct IMAGE_OPTIONAL_HEADER64_ {
    WORD  Magic;
    BYTE  MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    DWORD AddressOfEntryPoint, BaseOfCode;
    ULONGLONG ImageBase;
    DWORD SectionAlignment, FileAlignment;
    WORD  MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    WORD  MajorImageVersion, MinorImageVersion;
    WORD  MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue, SizeOfImage, SizeOfHeaders, CheckSum;
    WORD  Subsystem, DllCharacteristics;
    ULONGLONG SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY_ DataDirectory[16];
};
static_assert(sizeof(IMAGE_OPTIONAL_HEADER64_) == 240, "IMAGE_OPTIONAL_HEADER64 ABI size");
static_assert(offsetof(IMAGE_OPTIONAL_HEADER64_, CheckSum) == 64, "OPT64.CheckSum");
static_assert(offsetof(IMAGE_OPTIONAL_HEADER64_, DataDirectory) == 112, "OPT64.DataDirectory");

struct IMAGE_NT_HEADERS32_ {
    DWORD Signature;
    IMAGE_FILE_HEADER_ FileHeader;
    IMAGE_OPTIONAL_HEADER32_ OptionalHeader;
};
static_assert(sizeof(IMAGE_NT_HEADERS32_) == 248, "IMAGE_NT_HEADERS32 ABI size");

struct IMAGE_NT_HEADERS64_ {
    DWORD Signature;
    IMAGE_FILE_HEADER_ FileHeader;
    IMAGE_OPTIONAL_HEADER64_ OptionalHeader;
};
static_assert(sizeof(IMAGE_NT_HEADERS64_) == 264, "IMAGE_NT_HEADERS64 ABI size");

struct IMAGE_SECTION_HEADER_ {
    BYTE  Name[8];
    DWORD VirtualSize;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD  NumberOfRelocations;
    WORD  NumberOfLinenumbers;
    DWORD Characteristics;
};
static_assert(sizeof(IMAGE_SECTION_HEADER_) == 40, "IMAGE_SECTION_HEADER ABI size");

struct IMAGE_IMPORT_DESCRIPTOR_ {
    DWORD OriginalFirstThunk;
    DWORD TimeDateStamp;
    DWORD ForwarderChain;
    DWORD Name;
    DWORD FirstThunk;
};
static_assert(sizeof(IMAGE_IMPORT_DESCRIPTOR_) == 20, "IMAGE_IMPORT_DESCRIPTOR ABI size");

struct IMAGE_DEBUG_DIRECTORY_ {
    DWORD Characteristics;
    DWORD TimeDateStamp;
    WORD  MajorVersion;
    WORD  MinorVersion;
    DWORD Type;
    DWORD SizeOfData;
    DWORD AddressOfRawData;
    DWORD PointerToRawData;
};
static_assert(sizeof(IMAGE_DEBUG_DIRECTORY_) == 28, "IMAGE_DEBUG_DIRECTORY ABI size");

struct IMAGE_BASE_RELOCATION_ {
    DWORD VirtualAddress;
    DWORD SizeOfBlock;
};
static_assert(sizeof(IMAGE_BASE_RELOCATION_) == 8, "IMAGE_BASE_RELOCATION ABI size");

struct IMAGE_LOAD_CONFIG_CODE_INTEGRITY_ {
    WORD  Flags;
    WORD  Catalog;
    DWORD CatalogOffset;
    DWORD Reserved;
};
static_assert(sizeof(IMAGE_LOAD_CONFIG_CODE_INTEGRITY_) == 12, "IMAGE_LOAD_CONFIG_CODE_INTEGRITY ABI size");

struct IMAGE_LOAD_CONFIG_DIRECTORY32_ {
    DWORD Size;
    DWORD TimeDateStamp;
    WORD  MajorVersion;
    WORD  MinorVersion;
    DWORD GlobalFlagsClear;
    DWORD GlobalFlagsSet;
    DWORD CriticalSectionDefaultTimeout;
    DWORD DeCommitFreeBlockThreshold;
    DWORD DeCommitTotalFreeThreshold;
    DWORD LockPrefixTable;
    DWORD MaximumAllocationSize;
    DWORD VirtualMemoryThreshold;
    DWORD ProcessHeapFlags;
    DWORD ProcessAffinityMask;
    WORD  CSDVersion;
    WORD  DependentLoadFlags;
    DWORD EditList;
    DWORD SecurityCookie;
    DWORD SEHandlerTable;
    DWORD SEHandlerCount;
    DWORD GuardCFCheckFunctionPointer;
    DWORD GuardCFDispatchFunctionPointer;
    DWORD GuardCFFunctionTable;
    DWORD GuardCFFunctionCount;
    DWORD GuardFlags;
    IMAGE_LOAD_CONFIG_CODE_INTEGRITY_ CodeIntegrity;
    DWORD GuardAddressTakenIatEntryTable;
    DWORD GuardAddressTakenIatEntryCount;
    DWORD GuardLongJumpTargetTable;
    DWORD GuardLongJumpTargetCount;
    DWORD DynamicValueRelocTable;
    DWORD CHPEMetadataPointer;
    DWORD GuardRFFailureRoutine;
    DWORD GuardRFFailureRoutineFunctionPointer;
    DWORD DynamicValueRelocTableOffset;
    WORD  DynamicValueRelocTableSection;
    WORD  Reserved2;
    DWORD GuardRFVerifyStackPointerFunctionPointer;
    DWORD HotPatchTableOffset;
    DWORD Reserved3;
    DWORD EnclaveConfigurationPointer;
    DWORD VolatileMetadataPointer;
    DWORD GuardEHContinuationTable;
    DWORD GuardEHContinuationCount;
    DWORD GuardXFGCheckFunctionPointer;
    DWORD GuardXFGDispatchFunctionPointer;
    DWORD GuardXFGTableDispatchFunctionPointer;
    DWORD CastGuardOsDeterminedFailureMode;
    DWORD GuardMemcpyFunctionPointer;
};
static_assert(sizeof(IMAGE_LOAD_CONFIG_DIRECTORY32_) == 192, "IMAGE_LOAD_CONFIG_DIRECTORY32 ABI size");

struct IMAGE_LOAD_CONFIG_DIRECTORY64_ {
    DWORD Size;
    DWORD TimeDateStamp;
    WORD  MajorVersion;
    WORD  MinorVersion;
    DWORD GlobalFlagsClear;
    DWORD GlobalFlagsSet;
    DWORD CriticalSectionDefaultTimeout;
    ULONGLONG DeCommitFreeBlockThreshold;
    ULONGLONG DeCommitTotalFreeThreshold;
    ULONGLONG LockPrefixTable;
    ULONGLONG MaximumAllocationSize;
    ULONGLONG VirtualMemoryThreshold;
    ULONGLONG ProcessAffinityMask;
    DWORD ProcessHeapFlags;
    WORD  CSDVersion;
    WORD  DependentLoadFlags;
    ULONGLONG EditList;
    ULONGLONG SecurityCookie;
    ULONGLONG SEHandlerTable;
    ULONGLONG SEHandlerCount;
    ULONGLONG GuardCFCheckFunctionPointer;
    ULONGLONG GuardCFDispatchFunctionPointer;
    ULONGLONG GuardCFFunctionTable;
    ULONGLONG GuardCFFunctionCount;
    DWORD GuardFlags;
    IMAGE_LOAD_CONFIG_CODE_INTEGRITY_ CodeIntegrity;
    ULONGLONG GuardAddressTakenIatEntryTable;
    ULONGLONG GuardAddressTakenIatEntryCount;
    ULONGLONG GuardLongJumpTargetTable;
    ULONGLONG GuardLongJumpTargetCount;
    ULONGLONG DynamicValueRelocTable;
    ULONGLONG CHPEMetadataPointer;
    ULONGLONG GuardRFFailureRoutine;
    ULONGLONG GuardRFFailureRoutineFunctionPointer;
    DWORD DynamicValueRelocTableOffset;
    WORD  DynamicValueRelocTableSection;
    WORD  Reserved2;
    ULONGLONG GuardRFVerifyStackPointerFunctionPointer;
    DWORD HotPatchTableOffset;
    DWORD Reserved3;
    ULONGLONG EnclaveConfigurationPointer;
    ULONGLONG VolatileMetadataPointer;
    ULONGLONG GuardEHContinuationTable;
    ULONGLONG GuardEHContinuationCount;
    ULONGLONG GuardXFGCheckFunctionPointer;
    ULONGLONG GuardXFGDispatchFunctionPointer;
    ULONGLONG GuardXFGTableDispatchFunctionPointer;
    ULONGLONG CastGuardOsDeterminedFailureMode;
    ULONGLONG GuardMemcpyFunctionPointer;
};
static_assert(sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64_) == 320, "IMAGE_LOAD_CONFIG_DIRECTORY64 ABI size");

#ifdef __x86_64__
using IMAGE_LOAD_CONFIG_DIRECTORY_ = IMAGE_LOAD_CONFIG_DIRECTORY64_;
#else
using IMAGE_LOAD_CONFIG_DIRECTORY_ = IMAGE_LOAD_CONFIG_DIRECTORY32_;
#endif

struct LOADED_IMAGE_ {
    char *ModuleName;
    HANDLE hFile;
    BYTE *MappedAddress;
    void *FileHeader;
    IMAGE_SECTION_HEADER_ *LastRvaSection;
    ULONG NumberOfSections;
    IMAGE_SECTION_HEADER_ *Sections;
    ULONG Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    UCHAR Version;
    LIST_ENTRY Links;
    ULONG SizeOfImage;
};
static_assert(sizeof(LOADED_IMAGE_) == (TT_64 ? 88 : 48), "LOADED_IMAGE ABI size");
static_assert(offsetof(LOADED_IMAGE_, FileHeader) == (TT_64 ? 24 : 12), "LOADED_IMAGE.FileHeader");
static_assert(offsetof(LOADED_IMAGE_, NumberOfSections) == (TT_64 ? 40 : 20), "LOADED_IMAGE.NumberOfSections");
static_assert(offsetof(LOADED_IMAGE_, Sections) == (TT_64 ? 48 : 24), "LOADED_IMAGE.Sections");
static_assert(offsetof(LOADED_IMAGE_, Characteristics) == (TT_64 ? 56 : 28), "LOADED_IMAGE.Characteristics");
static_assert(offsetof(LOADED_IMAGE_, fSystemImage) == (TT_64 ? 60 : 32), "LOADED_IMAGE.fSystemImage");
static_assert(offsetof(LOADED_IMAGE_, Links) == (TT_64 ? 64 : 36), "LOADED_IMAGE.Links");
static_assert(offsetof(LOADED_IMAGE_, SizeOfImage) == (TT_64 ? 80 : 44), "LOADED_IMAGE.SizeOfImage");

struct SYSTEMTIME_ {
    WORD wYear, wMonth, wDayOfWeek, wDay;
    WORD wHour, wMinute, wSecond, wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME_) == 16, "SYSTEMTIME ABI size");

struct FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(FILETIME_) == 8, "FILETIME ABI size");

typedef void *DIGEST_HANDLE_;
typedef BOOL (WINAPI *DIGEST_FUNCTION_)(DIGEST_HANDLE_ refdata, BYTE *pData, DWORD dwLength);
typedef BOOL (WINAPI *PIMAGEHLP_STATUS_ROUTINE_)(DWORD Reason, const char *ImageName, const char *DllName,
                                                  ULONG_PTR Va, ULONG_PTR Parameter);

/* ---- Little-endian unaligned-safe helpers ---- */

static inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
static inline uint64_t rd64(const uint8_t *p) { return tt_rd64_le(p); }
static inline void wr16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
static inline void wr32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }
static inline void wr64(uint8_t *p, uint64_t v) { tt_wr64_le(p, v); }

/* Fault-safe (SIGSEGV/SIGBUS) reads/writes for live file-mapped PE views. */
static inline bool peek_rd16(const uint8_t *p, uint16_t &v) { uint8_t b[2]; if (!tt_peek_copy(b, p, 2)) return false; v = rd16(b); return true; }
static inline bool peek_rd32(const uint8_t *p, uint32_t &v) { uint8_t b[4]; if (!tt_peek_copy(b, p, 4)) return false; v = rd32(b); return true; }
static inline bool peek_rd64(const uint8_t *p, uint64_t &v) { uint8_t b[8]; if (!tt_peek_copy(b, p, 8)) return false; v = rd64(b); return true; }
static inline bool poke_wr16(uint8_t *p, uint16_t v) { uint8_t b[2]; wr16(b, v); return tt_poke_copy(p, b, 2); }
static inline bool poke_wr32(uint8_t *p, uint32_t v) { uint8_t b[4]; wr32(b, v); return tt_poke_copy(p, b, 4); }
static inline bool poke_wr64(uint8_t *p, uint64_t v) { uint8_t b[8]; wr64(b, v); return tt_poke_copy(p, b, 8); }

static inline BOOL fail(DWORD err)
{
    tt_set_last_error(err);
    return FALSE;
}

static bool copy_guest_cstr(const char *p, std::string &out)
{
    return tt_peek_guest_astr(p, out);
}

/* ---- Kernel32 builtin dispatch helpers ---- */

static HANDLE k32_CreateFileA(const char *path, DWORD access, DWORD share, void *sa,
                              DWORD disp, DWORD flags, HANDLE tmpl)
{
    auto fn = TT_BUILTIN_FN("kernel32", CreateFileA, HANDLE,
                            const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    return fn ? fn(path, access, share, sa, disp, flags, tmpl) : INVALID_HANDLE_VALUE;
}
static BOOL k32_CloseHandle(HANDLE h)
{
    auto fn = TT_BUILTIN_FN("kernel32", CloseHandle, BOOL, HANDLE);
    return fn ? fn(h) : FALSE;
}
static HANDLE k32_CreateFileMappingA(HANDLE f, void *sa, DWORD prot, DWORD hi, DWORD lo, const char *name)
{
    auto fn = TT_BUILTIN_FN("kernel32", CreateFileMappingA, HANDLE,
                            HANDLE, void *, DWORD, DWORD, DWORD, const char *);
    return fn ? fn(f, sa, prot, hi, lo, name) : nullptr;
}
static void *k32_MapViewOfFile(HANDLE m, DWORD access, DWORD hi, DWORD lo, SIZE_T bytes)
{
    auto fn = TT_BUILTIN_FN("kernel32", MapViewOfFile, void *, HANDLE, DWORD, DWORD, DWORD, SIZE_T);
    return fn ? fn(m, access, hi, lo, bytes) : nullptr;
}
static BOOL k32_UnmapViewOfFile(const void *base)
{
    auto fn = TT_BUILTIN_FN("kernel32", UnmapViewOfFile, BOOL, const void *);
    return fn ? fn(base) : FALSE;
}
static BOOL k32_FlushViewOfFile(const void *base, SIZE_T bytes)
{
    auto fn = TT_BUILTIN_FN("kernel32", FlushViewOfFile, BOOL, const void *, SIZE_T);
    return fn ? fn(base, bytes) : FALSE;
}
static BOOL k32_GetFileSizeEx(HANDLE h, LONGLONG *sz)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFileSizeEx, BOOL, HANDLE, LONGLONG *);
    return fn ? fn(h, sz) : FALSE;
}
static DWORD k32_SearchPathA(const char *path, const char *file, const char *ext,
                             DWORD len, char *buf, char **part)
{
    auto fn = TT_BUILTIN_FN("kernel32", SearchPathA, DWORD,
                            const char *, const char *, const char *, DWORD, char *, char **);
    return fn ? fn(path, file, ext, len, buf, part) : 0;
}
static void k32_GetSystemTimeAsFileTime(FILETIME_ *ft)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetSystemTimeAsFileTime, void, FILETIME_ *);
    if (fn) fn(ft);
}
static BOOL k32_SystemTimeToFileTime(const SYSTEMTIME_ *st, FILETIME_ *ft)
{
    auto fn = TT_BUILTIN_FN("kernel32", SystemTimeToFileTime, BOOL, const SYSTEMTIME_ *, FILETIME_ *);
    return fn ? fn(st, ft) : FALSE;
}
static BOOL k32_SetFileTime(HANDLE h, const FILETIME_ *c, const FILETIME_ *a, const FILETIME_ *w)
{
    auto fn = TT_BUILTIN_FN("kernel32", SetFileTime, BOOL, HANDLE, const FILETIME_ *, const FILETIME_ *, const FILETIME_ *);
    return fn ? fn(h, c, a, w) : FALSE;
}

/* ---- Low-level fd helpers (preserve file pointer via pread/pwrite) ---- */

static bool acquire_file_fd(HANDLE hFile, bool need_write, tt::Ref &ref_out, int &fd_out, uint64_t &size_out)
{
    fd_out = -1;
    size_out = 0;
    if (!hFile || hFile == INVALID_HANDLE_VALUE) {
        tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    DWORD acc = 0;
    ref_out = tt_ref_rights(hFile, TT_OBJ_FILE, &acc);
    if (!ref_out) {
        tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    if (ref_out->u.file.fd < 0 || ref_out->u.file.is_dir || ref_out->u.file.pipe ||
        ref_out->u.file.sock || ref_out->u.file.hid || ref_out->u.file.comm || ref_out->u.file.xusb) {
        ref_out = tt::Ref();
        tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    if (!acc) acc = ref_out->u.file.access;
    if (acc) {
        if (!(acc & FILE_READ_DATA_) || (need_write && !(acc & FILE_WRITE_DATA_))) {
            ref_out = tt::Ref();
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return false;
        }
    }
    int fl = fcntl(ref_out->u.file.fd, F_GETFL);
    if (fl < 0) {
        ref_out = tt::Ref();
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return false;
    }
    int accmode = fl & O_ACCMODE;
    if (accmode == O_WRONLY || (need_write && accmode == O_RDONLY)) {
        ref_out = tt::Ref();
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return false;
    }
    struct stat st;
    if (fstat(ref_out->u.file.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        ref_out = tt::Ref();
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return false;
    }
    fd_out = ref_out->u.file.fd;
    size_out = (uint64_t)st.st_size;
    return true;
}


static bool copy_range_fd(int fd, uint64_t src_off, uint64_t dst_off, uint64_t len)
{
    if (len == 0 || src_off == dst_off) return true;
    std::vector<uint8_t> buf(STREAM_CHUNK_BYTES);
    uint64_t rem = len;
    uint64_t pos = 0;
    while (rem > 0) {
        size_t chunk = (size_t)std::min<uint64_t>(rem, buf.size());
        if (!tt_pread_all(fd, buf.data(), chunk, src_off + pos)) return false;
        if (!tt_pwrite_all(fd, buf.data(), chunk, dst_off + pos)) return false;
        pos += chunk;
        rem -= chunk;
    }
    return true;
}

/* ---- Overflow-safe PE header parsing ---- */

struct PeInfo {
    bool is_pe64 = false;
    uint64_t file_size = 0;
    uint32_t e_lfanew = 0;
    uint32_t opt_off = 0;
    uint32_t opt_size = 0;
    uint32_t opt_fixed = 0;
    uint32_t checksum_off = 0;
    uint32_t dir_off = 0;
    uint32_t num_rva = 0;
    uint32_t sections_off = 0;
    uint16_t num_sections = 0;
    uint16_t characteristics = 0;
    uint16_t subsystem = 0;
    uint32_t size_of_headers = 0;
    uint32_t size_of_image = 0;
    uint64_t image_base = 0;
    bool has_sec_dir = false;
    uint32_t sec_dir_off = 0;
    uint32_t sec_table_off = 0;
    uint32_t sec_table_size = 0;
    IMAGE_DATA_DIRECTORY_ dirs[16] = {};
    std::vector<IMAGE_SECTION_HEADER_> sections;
};

template <class ReadFn>
static bool parse_pe_from(uint64_t file_size, ReadFn &&read_at, PeInfo &pe, bool load_sections)
{
    pe = PeInfo{};
    pe.file_size = file_size;
    if (file_size < sizeof(IMAGE_DOS_HEADER_)) return false;

    uint8_t dos[64];
    if (!read_at(0, dos, sizeof dos)) return false;
    if (rd16(dos) != IMAGE_DOS_SIG_) return false;
    uint32_t lfanew = rd32(dos + 60);
    if (lfanew > file_size || file_size - lfanew < 24u) return false;

    uint8_t nthdr[24];
    if (!read_at(lfanew, nthdr, sizeof nthdr)) return false;
    if (rd32(nthdr) != IMAGE_NT_SIG_) return false;

    IMAGE_FILE_HEADER_ fh;
    memcpy(&fh, nthdr + 4, sizeof fh);
    uint64_t opt_off64 = (uint64_t)lfanew + 24u;
    if (opt_off64 > UINT32_MAX || fh.SizeOfOptionalHeader < 96u ||
        (uint64_t)fh.SizeOfOptionalHeader > file_size - opt_off64)
        return false;

    uint64_t sections_off64 = opt_off64 + fh.SizeOfOptionalHeader;
    uint64_t sec_bytes = (uint64_t)fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER_);
    if (sections_off64 > UINT32_MAX || sec_bytes > UINT32_MAX - sections_off64 ||
        sec_bytes > file_size - sections_off64)
        return false;

    std::vector<uint8_t> opt(fh.SizeOfOptionalHeader);
    if (!read_at(opt_off64, opt.data(), opt.size())) return false;

    uint16_t magic = rd16(opt.data());
    uint32_t opt_fixed = 0;
    if (magic == IMAGE_OPT32_MAGIC_) {
        opt_fixed = 96u;
        pe.is_pe64 = false;
    } else if (magic == IMAGE_OPT64_MAGIC_) {
        opt_fixed = 112u;
        pe.is_pe64 = true;
    } else {
        return false;
    }
    if (fh.SizeOfOptionalHeader < opt_fixed) return false;

    pe.e_lfanew = lfanew;
    pe.opt_off = (uint32_t)opt_off64;
    pe.opt_size = fh.SizeOfOptionalHeader;
    pe.opt_fixed = opt_fixed;
    pe.checksum_off = pe.opt_off + 64u;
    pe.dir_off = pe.opt_off + opt_fixed;
    pe.sections_off = (uint32_t)sections_off64;
    pe.num_sections = fh.NumberOfSections;
    pe.characteristics = fh.Characteristics;
    pe.size_of_image = rd32(opt.data() + 56u);
    pe.size_of_headers = rd32(opt.data() + 60u);
    pe.subsystem = rd16(opt.data() + 68u);
    pe.image_base = pe.is_pe64 ? rd64(opt.data() + 24u) : (uint64_t)rd32(opt.data() + 28u);

    uint32_t hdr_rva_cnt = rd32(opt.data() + opt_fixed - 4u);
    uint32_t max_rva_cnt = (fh.SizeOfOptionalHeader - opt_fixed) / 8u;
    pe.num_rva = std::min<uint32_t>({ hdr_rva_cnt, max_rva_cnt, 16u });
    for (uint32_t i = 0; i < pe.num_rva; i++) {
        pe.dirs[i].VirtualAddress = rd32(opt.data() + opt_fixed + i * 8u);
        pe.dirs[i].Size = rd32(opt.data() + opt_fixed + i * 8u + 4u);
    }
    if (pe.num_rva > DIR_SECURITY_) {
        pe.has_sec_dir = true;
        pe.sec_dir_off = pe.dir_off + DIR_SECURITY_ * 8u;
        pe.sec_table_off = pe.dirs[DIR_SECURITY_].VirtualAddress;
        pe.sec_table_size = pe.dirs[DIR_SECURITY_].Size;
    }

    if (load_sections && fh.NumberOfSections > 0) {
        if (!tt::try_vec_grow(pe.sections, fh.NumberOfSections)) return false;
        pe.sections.resize(fh.NumberOfSections);
        if (!read_at(sections_off64, pe.sections.data(), (size_t)sec_bytes)) return false;
    }
    return true;
}

static bool parse_pe_fd(int fd, uint64_t file_size, PeInfo &pe, bool load_sections = false)
{
    return parse_pe_from(file_size, [&](uint64_t off, void *dst, size_t n) {
        return tt_pread_all(fd, dst, n, off);
    }, pe, load_sections);
}

static bool parse_pe_mem(const uint8_t *base, uint64_t file_size, PeInfo &pe, bool load_sections = false)
{
    if (!base) return false;
    return parse_pe_from(file_size, [&](uint64_t off, void *dst, size_t n) {
        if (off > file_size || n > file_size - off) return false;
        return tt_peek_copy(dst, base + off, n);
    }, pe, load_sections);
}

static bool rva_to_file_offset(const std::vector<IMAGE_SECTION_HEADER_> &sections, uint64_t file_size,
                               uint32_t rva, uint64_t &file_off, uint64_t *sec_end_out = nullptr)
{
    for (const auto &s : sections) {
        if (s.SizeOfRawData == 0) continue;
        if (rva < s.VirtualAddress) continue;
        uint32_t delta = rva - s.VirtualAddress;
        if (delta >= s.SizeOfRawData) continue;
        if ((uint64_t)s.PointerToRawData > file_size ||
            (uint64_t)s.SizeOfRawData > file_size - s.PointerToRawData)
            return false;
        file_off = (uint64_t)s.PointerToRawData + delta;
        if (sec_end_out) *sec_end_out = (uint64_t)s.PointerToRawData + s.SizeOfRawData;
        return true;
    }
    return false;
}

/* ---- Streaming PE Checksum ---- */

static bool update_pe_checksum_fd(int fd, uint64_t file_size, uint32_t cks_off)
{
    if ((uint64_t)cks_off > file_size || file_size - (uint64_t)cks_off < 4u) return false;
    std::vector<uint8_t> buf(STREAM_CHUNK_BYTES);
    uint32_t sum = 0;
    uint64_t pos = 0;
    const uint64_t skip0 = cks_off, skip1 = (uint64_t)cks_off + 4u;
    while (pos < file_size) {
        size_t chunk = (size_t)std::min<uint64_t>(file_size - pos, buf.size());
        if (!tt_pread_all(fd, buf.data(), chunk, pos)) return false;
        if (pos < skip1 && pos + chunk > skip0) {
            uint64_t s0 = std::max(pos, skip0);
            uint64_t s1 = std::min(pos + chunk, skip1);
            memset(buf.data() + (size_t)(s0 - pos), 0, (size_t)(s1 - s0));
        }
        sum = tt_pe_checksum_update(sum, (size_t)(pos & 1u), buf.data(), chunk);
        pos += chunk;
    }
    uint32_t cks = tt_pe_checksum_finalize(sum, (size_t)(file_size & 0xFFFFFFFFu));
    uint8_t raw[4];
    wr32(raw, cks);
    return tt_pwrite_all(fd, raw, 4, cks_off);
}

static bool compute_pe_checksum_mem(const uint8_t *base, uint64_t file_size, uint32_t cks_off, uint32_t &out_cks)
{
    uint8_t buf[2048];
    uint32_t sum = 0;
    uint64_t pos = 0;
    while (pos < file_size) {
        size_t chunk = (size_t)std::min<uint64_t>(file_size - pos, sizeof buf);
        if (!tt_peek_copy(buf, base + pos, chunk)) return false;
        sum = tt_pe_checksum_update_skip(sum, (size_t)pos, buf, chunk, cks_off, 4u);
        pos += chunk;
    }
    out_cks = tt_pe_checksum_finalize(sum, (size_t)file_size);
    return true;
}

/* ---- Certificate Table Walking ---- */

struct CertEntry {
    uint64_t file_off;
    uint32_t dwLength;
    uint16_t wRevision;
    uint16_t wCertificateType;
};

static bool walk_certs_fd(int fd, const PeInfo &pe, std::vector<CertEntry> &certs)
{
    certs.clear();
    if (!pe.has_sec_dir) return true;
    if (pe.sec_table_size == 0) return true;
    if (pe.sec_table_off == 0) return false;
    if (pe.sec_table_off < pe.sec_dir_off + 8u) return false;
    if ((uint64_t)pe.sec_table_size > pe.file_size ||
        (uint64_t)pe.sec_table_off > pe.file_size - pe.sec_table_size)
        return false;

    uint32_t rel = 0;
    while (rel < pe.sec_table_size) {
        uint32_t rem = pe.sec_table_size - rel;
        if (rem < 8u) return false;

        uint8_t hdr[8];
        uint64_t entry_off = (uint64_t)pe.sec_table_off + rel;
        if (!tt_pread_all(fd, hdr, 8, entry_off)) return false;

        uint32_t len = rd32(hdr);
        uint16_t rev = rd16(hdr + 4);
        uint16_t type = rd16(hdr + 6);
        if (len < 8u || len > rem) return false;

        certs.push_back(CertEntry{ entry_off, len, rev, type });

        uint64_t step = ((uint64_t)len + 7u) & ~7ull;
        if (step >= rem) break;
        rel += (uint32_t)step;
    }
    return true;
}

static bool cert_pe_headers_valid(const PeInfo &pe)
{
    if (pe.size_of_headers == 0 || pe.file_size <= pe.size_of_headers) return false;
    for (const auto &s : pe.sections) {
        if (s.PointerToRawData != 0 && (uint64_t)s.PointerToRawData >= pe.file_size) return false;
        if (s.SizeOfRawData != 0 &&
            ((uint64_t)s.PointerToRawData > pe.file_size ||
             (uint64_t)s.SizeOfRawData > pe.file_size - s.PointerToRawData))
            return false;
    }
    return true;
}

/* ---- ImageEnumerateCertificates / Header / Data / Add / Remove ---- */

static WINAPI BOOL tt_ImageEnumerateCertificates(HANDLE FileHandle, WORD TypeFilter,
                                                 DWORD *CertificateCount, DWORD *Indices, DWORD IndexCount)
{
    tt::Ref ref;
    int fd = -1;
    uint64_t fsize = 0;
    if (!acquire_file_fd(FileHandle, false, ref, fd, fsize)) return FALSE;

    if (!CertificateCount || !tt_mem_writable(CertificateCount, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);
    if (Indices && IndexCount > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul<size_t>(IndexCount, sizeof(DWORD), &bytes) || !tt_mem_writable(Indices, bytes))
            return fail(ERROR_INVALID_PARAMETER);
    }

    PeInfo pe;
    if (!parse_pe_fd(fd, fsize, pe, true) || !cert_pe_headers_valid(pe))
        return fail(ERROR_INVALID_PARAMETER);

    std::vector<CertEntry> certs;
    if (!walk_certs_fd(fd, pe, certs)) return fail(ERROR_INVALID_DATA);

    std::vector<DWORD> matches;
    for (size_t i = 0; i < certs.size(); i++) {
        if (TypeFilter == CERT_SECTION_TYPE_ANY_ || certs[i].wCertificateType == TypeFilter)
            matches.push_back((DWORD)i);
    }

    *CertificateCount = (DWORD)matches.size();
    if (!Indices) return TRUE;

    size_t to_copy = std::min<size_t>(matches.size(), IndexCount);
    for (size_t i = 0; i < to_copy; i++) Indices[i] = matches[i];
    return TRUE;
}

static WINAPI BOOL tt_ImageGetCertificateHeader(HANDLE FileHandle, DWORD CertificateIndex,
                                                WIN_CERTIFICATE_ *Certificateheader)
{
    tt::Ref ref;
    int fd = -1;
    uint64_t fsize = 0;
    if (!acquire_file_fd(FileHandle, false, ref, fd, fsize)) return FALSE;

    if (!Certificateheader || !tt_mem_writable(Certificateheader, 8))
        return fail(ERROR_INVALID_PARAMETER);

    PeInfo pe;
    if (!parse_pe_fd(fd, fsize, pe, true) || !cert_pe_headers_valid(pe))
        return fail(ERROR_INVALID_PARAMETER);

    std::vector<CertEntry> certs;
    if (!walk_certs_fd(fd, pe, certs)) return fail(ERROR_INVALID_DATA);
    if (CertificateIndex >= certs.size()) return fail(ERROR_INVALID_PARAMETER);

    const CertEntry &c = certs[CertificateIndex];
    Certificateheader->dwLength = c.dwLength;
    Certificateheader->wRevision = c.wRevision;
    Certificateheader->wCertificateType = c.wCertificateType;
    return TRUE;
}

static WINAPI BOOL tt_ImageGetCertificateData(HANDLE FileHandle, DWORD CertificateIndex,
                                              WIN_CERTIFICATE_ *Certificate, DWORD *RequiredLength)
{
    tt::Ref ref;
    int fd = -1;
    uint64_t fsize = 0;
    if (!acquire_file_fd(FileHandle, false, ref, fd, fsize)) return FALSE;

    if (!RequiredLength || !tt_mem_writable(RequiredLength, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);

    PeInfo pe;
    if (!parse_pe_fd(fd, fsize, pe, true) || !cert_pe_headers_valid(pe))
        return fail(ERROR_INVALID_PARAMETER);

    std::vector<CertEntry> certs;
    if (!walk_certs_fd(fd, pe, certs)) return fail(ERROR_INVALID_DATA);
    if (CertificateIndex >= certs.size()) return fail(ERROR_INVALID_PARAMETER);

    const CertEntry &c = certs[CertificateIndex];
    DWORD need = c.dwLength;
    if (!Certificate || *RequiredLength < need) {
        *RequiredLength = need;
        return fail(ERROR_INSUFFICIENT_BUFFER);
    }
    if (!tt_mem_writable(Certificate, need)) return fail(ERROR_INVALID_PARAMETER);

    size_t chunk_sz = std::min<size_t>(need, STREAM_CHUNK_BYTES);
    std::unique_ptr<uint8_t[]> chunk_buf(new (std::nothrow) uint8_t[chunk_sz]);
    if (!chunk_buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
    uint8_t *dst = reinterpret_cast<uint8_t *>(Certificate);
    uint64_t pos = 0;
    while (pos < need) {
        size_t n = (size_t)std::min<uint64_t>(need - pos, chunk_sz);
        if (!tt_pread_all(fd, chunk_buf.get(), n, c.file_off + pos)) return fail(ERROR_INVALID_DATA);
        memcpy(dst + pos, chunk_buf.get(), n);
        pos += n;
    }
    *RequiredLength = need;
    return TRUE;
}

static WINAPI BOOL tt_ImageAddCertificate(HANDLE FileHandle, WIN_CERTIFICATE_ *Certificate, DWORD *Index)
{
    tt::Ref ref;
    int fd = -1;
    uint64_t fsize = 0;
    if (!acquire_file_fd(FileHandle, true, ref, fd, fsize)) return FALSE;

    if (!Certificate || !tt_mem_readable(Certificate, 8))
        return fail(ERROR_INVALID_PARAMETER);
    if (Index && !tt_mem_writable(Index, sizeof(DWORD)))
        return fail(ERROR_INVALID_PARAMETER);

    DWORD cert_len = Certificate->dwLength;
    if (cert_len < 8u)
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_readable(Certificate, cert_len))
        return fail(ERROR_INVALID_PARAMETER);

    uint64_t padded_len64 = ((uint64_t)cert_len + 7u) & ~7ull;
    if (padded_len64 > UINT32_MAX) return fail(ERROR_INVALID_PARAMETER);
    uint32_t padded_len = (uint32_t)padded_len64;

    /* Copy caller's certificate up front and pin dwLength to prevent TOCTOU (fallible alloc). */
    std::unique_ptr<uint8_t[], decltype(&free)> entry((uint8_t *)calloc(1, padded_len), &free);
    if (!entry) return fail(ERROR_NOT_ENOUGH_MEMORY);
    if (!tt_peek_copy(entry.get(), Certificate, cert_len)) return fail(ERROR_INVALID_PARAMETER);
    wr32(entry.get(), cert_len);

    PeInfo pe;
    if (!parse_pe_fd(fd, fsize, pe, true) || !cert_pe_headers_valid(pe)) return fail(ERROR_INVALID_PARAMETER);
    if (!pe.has_sec_dir) return fail(ERROR_INVALID_DATA);

    std::vector<CertEntry> certs;
    if (!walk_certs_fd(fd, pe, certs)) return fail(ERROR_INVALID_DATA);

    uint32_t new_sec_off = 0;
    uint32_t new_sec_size = 0;
    uint64_t new_fsize = fsize;
    static const uint8_t zeros[8] = {};
    /* the space first: a full disk then leaves the image as it was */
    auto reserve = [&](uint64_t end) {
        int e = tt_file_grow(fd, fsize, end);
        if (!e) return true;
        int tr;
        do { tr = ftruncate(fd, (off_t)fsize); } while (tr < 0 && errno == EINTR);
        tt_set_last_error(tt_errno_to_win(e));   /* (inferred) */
        return false;
    };

    if (pe.sec_table_size == 0) {
        uint64_t pad_pre = (8u - (fsize & 7u)) & 7u;
        uint64_t write_off = 0;
        if (!tt::checked_add(fsize, pad_pre, &write_off) ||
            write_off > UINT32_MAX ||
            padded_len > UINT32_MAX - write_off)
            return fail(ERROR_INVALID_DATA);
        if (!reserve(write_off + padded_len)) return FALSE;
        if (pad_pre && !tt_pwrite_all(fd, zeros, (size_t)pad_pre, fsize))
            return fail(ERROR_ACCESS_DENIED);
        if (!tt_pwrite_all(fd, entry.get(), padded_len, write_off))
            return fail(ERROR_ACCESS_DENIED);
        new_sec_off = (uint32_t)write_off;
        new_sec_size = padded_len;
        new_fsize = write_off + padded_len;
    } else if ((uint64_t)pe.sec_table_off + pe.sec_table_size == fsize) {
        /* Existing security directory sits at EOF: align existing table size to 8 bytes then append */
        uint64_t pad_mid = (8u - (pe.sec_table_size & 7u)) & 7u;
        uint64_t write_off = 0;
        uint64_t total_sec = 0;
        if (!tt::checked_add(fsize, pad_mid, &write_off) ||
            write_off > UINT32_MAX ||
            padded_len > UINT32_MAX - write_off ||
            !tt::checked_add<uint64_t>(pe.sec_table_size, pad_mid + padded_len, &total_sec) ||
            total_sec > UINT32_MAX)
            return fail(ERROR_INVALID_DATA);
        if (!reserve(write_off + padded_len)) return FALSE;
        if (pad_mid && !tt_pwrite_all(fd, zeros, (size_t)pad_mid, fsize))
            return fail(ERROR_ACCESS_DENIED);
        if (!tt_pwrite_all(fd, entry.get(), padded_len, write_off))
            return fail(ERROR_ACCESS_DENIED);
        new_sec_off = pe.sec_table_off;
        new_sec_size = (uint32_t)total_sec;
        new_fsize = write_off + padded_len;
    } else {
        /* Security directory is not at EOF: relocate existing table to EOF (8-byte aligned) and append */
        uint64_t pad_pre = (8u - (fsize & 7u)) & 7u;
        uint64_t pad_mid = (8u - (pe.sec_table_size & 7u)) & 7u;
        uint64_t reloc_off = 0, append_off = 0, total_sec = 0;
        if (!tt::checked_add(fsize, pad_pre, &reloc_off) ||
            !tt::checked_add<uint64_t>(pe.sec_table_size, pad_mid, &total_sec) ||
            !tt::checked_add(reloc_off, total_sec, &append_off) ||
            !tt::checked_add(total_sec, (uint64_t)padded_len, &total_sec) ||
            reloc_off > UINT32_MAX || total_sec > UINT32_MAX ||
            append_off > UINT32_MAX || padded_len > UINT32_MAX - append_off)
            return fail(ERROR_INVALID_DATA);
        if (!reserve(append_off + padded_len)) return FALSE;
        if (pad_pre && !tt_pwrite_all(fd, zeros, (size_t)pad_pre, fsize))
            return fail(ERROR_ACCESS_DENIED);
        if (!copy_range_fd(fd, pe.sec_table_off, reloc_off, pe.sec_table_size))
            return fail(ERROR_ACCESS_DENIED);
        if (pad_mid && !tt_pwrite_all(fd, zeros, (size_t)pad_mid, reloc_off + pe.sec_table_size))
            return fail(ERROR_ACCESS_DENIED);
        if (!tt_pwrite_all(fd, entry.get(), padded_len, append_off))
            return fail(ERROR_ACCESS_DENIED);
        new_sec_off = (uint32_t)reloc_off;
        new_sec_size = (uint32_t)total_sec;
        new_fsize = append_off + padded_len;
    }

    uint8_t dir_raw[8];
    wr32(dir_raw, new_sec_off);
    wr32(dir_raw + 4, new_sec_size);
    if (!tt_pwrite_all(fd, dir_raw, 8, pe.sec_dir_off))
        return fail(ERROR_ACCESS_DENIED);

    if (!update_pe_checksum_fd(fd, new_fsize, pe.checksum_off))
        return fail(ERROR_ACCESS_DENIED);

    if (Index) *Index = (DWORD)certs.size();
    return TRUE;
}

static WINAPI BOOL tt_ImageRemoveCertificate(HANDLE FileHandle, DWORD Index)
{
    tt::Ref ref;
    int fd = -1;
    uint64_t fsize = 0;
    if (!acquire_file_fd(FileHandle, true, ref, fd, fsize)) return FALSE;

    PeInfo pe;
    if (!parse_pe_fd(fd, fsize, pe, true) || !cert_pe_headers_valid(pe)) return fail(ERROR_INVALID_PARAMETER);
    if (!pe.has_sec_dir) return fail(ERROR_INVALID_DATA);

    std::vector<CertEntry> certs;
    if (!walk_certs_fd(fd, pe, certs)) return fail(ERROR_INVALID_DATA);
    if (Index >= certs.size()) return fail(ERROR_INVALID_PARAMETER);

    /* Never shift raw section data if a crafted PE placed the security directory before a section */
    uint64_t highest_sec_end = (uint64_t)pe.sections_off + (uint64_t)pe.num_sections * sizeof(IMAGE_SECTION_HEADER_);
    for (const auto &s : pe.sections) {
        if (s.SizeOfRawData == 0) continue;
        if ((uint64_t)s.PointerToRawData > fsize || (uint64_t)s.SizeOfRawData > fsize - s.PointerToRawData)
            return fail(ERROR_INVALID_DATA);
        uint64_t se = (uint64_t)s.PointerToRawData + s.SizeOfRawData;
        if (se > highest_sec_end) highest_sec_end = se;
    }
    if ((uint64_t)pe.sec_table_off < highest_sec_end)
        return fail(ERROR_INVALID_DATA);

    uint64_t entry_off = certs[Index].file_off;
    uint64_t table_end = (uint64_t)pe.sec_table_off + pe.sec_table_size;
    uint64_t entry_end = (Index + 1 < certs.size()) ? certs[Index + 1].file_off : table_end;
    if (entry_end < entry_off || entry_end > table_end) return fail(ERROR_INVALID_DATA);

    uint64_t remove_len = entry_end - entry_off;
    uint64_t tail_len = fsize - entry_end;
    if (tail_len > 0) {
        if (!copy_range_fd(fd, entry_end, entry_off, tail_len))
            return fail(ERROR_ACCESS_DENIED);
    }

    uint64_t new_fsize = fsize - remove_len;
    while (ftruncate(fd, (off_t)new_fsize) != 0) {
        if (errno == EINTR) continue;
        return fail(ERROR_ACCESS_DENIED);
    }

    uint32_t new_sec_size = pe.sec_table_size - (uint32_t)remove_len;
    uint32_t new_sec_off = new_sec_size ? pe.sec_table_off : 0u;
    uint8_t dir_raw[8];
    wr32(dir_raw, new_sec_off);
    wr32(dir_raw + 4, new_sec_size);
    if (!tt_pwrite_all(fd, dir_raw, 8, pe.sec_dir_off))
        return fail(ERROR_ACCESS_DENIED);

    if (!update_pe_checksum_fd(fd, new_fsize, pe.checksum_off))
        return fail(ERROR_ACCESS_DENIED);

    return TRUE;
}

/* ---- ImageGetDigestStream (Authenticode PE Digest Stream) ---- */

struct FileRange {
    uint64_t start;
    uint64_t end;
};

static void merge_ranges(std::vector<FileRange> &ranges)
{
    if (ranges.empty()) return;
    std::sort(ranges.begin(), ranges.end(), [](const FileRange &a, const FileRange &b) {
        return a.start < b.start || (a.start == b.start && a.end < b.end);
    });
    size_t out = 0;
    for (size_t i = 0; i < ranges.size(); i++) {
        if (ranges[i].end <= ranges[i].start) continue;
        if (out > 0 && ranges[i].start <= ranges[out - 1].end) {
            if (ranges[i].end > ranges[out - 1].end) ranges[out - 1].end = ranges[i].end;
        } else {
            ranges[out++] = ranges[i];
        }
    }
    ranges.resize(out);
}

static bool stream_fd_range(int fd, uint64_t start, uint64_t end,
                            DIGEST_FUNCTION_ fn, DIGEST_HANDLE_ handle,
                            uint8_t *scratch, size_t scratch_sz)
{
    if (end <= start) return true;
    uint64_t pos = start;
    while (pos < end) {
        size_t chunk = (size_t)std::min<uint64_t>(end - pos, scratch_sz);
        if (!tt_pread_all(fd, scratch, chunk, pos)) {
            tt_set_last_error(ERROR_INVALID_DATA);
            return false;
        }
        /* Strictly unlocked guest callback */
        BOOL cb_ok = FALSE;
        { tt::AppCall app; cb_ok = fn(handle, scratch, (DWORD)chunk); }
        if (!cb_ok) return false;
        pos += chunk;
    }
    return true;
}

static bool stream_fd_excluding(int fd, uint64_t start, uint64_t end,
                                const std::vector<FileRange> &excl,
                                DIGEST_FUNCTION_ fn, DIGEST_HANDLE_ handle,
                                uint8_t *scratch, size_t scratch_sz)
{
    uint64_t cur = start;
    for (const auto &ex : excl) {
        if (ex.end <= cur) continue;
        if (ex.start >= end) break;
        if (ex.start > cur) {
            if (!stream_fd_range(fd, cur, ex.start, fn, handle, scratch, scratch_sz)) return false;
        }
        if (ex.end > cur) cur = ex.end;
    }
    if (cur < end) {
        if (!stream_fd_range(fd, cur, end, fn, handle, scratch, scratch_sz)) return false;
    }
    return true;
}

static void collect_import_exclusions(int fd, const PeInfo &pe, std::vector<FileRange> &excl)
{
    if (pe.num_rva <= DIR_IMPORT_) return;
    uint32_t imp_rva = pe.dirs[DIR_IMPORT_].VirtualAddress;
    uint32_t imp_size = pe.dirs[DIR_IMPORT_].Size;
    if (!imp_rva || !imp_size) return;

    uint64_t imp_off = 0, sec_end = 0;
    if (!rva_to_file_offset(pe.sections, pe.file_size, imp_rva, imp_off, &sec_end)) return;

    uint64_t max_bytes = std::min<uint64_t>(imp_size, sec_end - imp_off);
    uint64_t max_descs = max_bytes / sizeof(IMAGE_IMPORT_DESCRIPTOR_);
    const uint32_t thunk_size = pe.is_pe64 ? 8u : 4u;

    for (uint64_t i = 0; i < max_descs; i++) {
        uint64_t desc_off = imp_off + i * sizeof(IMAGE_IMPORT_DESCRIPTOR_);
        IMAGE_IMPORT_DESCRIPTOR_ d;
        if (!tt_pread_all(fd, &d, sizeof d, desc_off)) break;
        if (!d.OriginalFirstThunk && !d.TimeDateStamp && !d.ForwarderChain && !d.Name && !d.FirstThunk)
            break;

        /* Exclude TimeDateStamp and ForwarderChain (modified by image binding) */
        excl.push_back(FileRange{ desc_off + 4u, desc_off + 12u });

        /* Exclude IAT thunk table pointed to by FirstThunk (modified by image binding) */
        if (d.FirstThunk) {
            uint64_t iat_off = 0, iat_sec_end = 0;
            if (rva_to_file_offset(pe.sections, pe.file_size, d.FirstThunk, iat_off, &iat_sec_end)) {
                uint64_t cur = iat_off;
                uint64_t limit = iat_sec_end;
                while (cur + thunk_size <= limit) {
                    uint8_t raw[8] = {};
                    if (!tt_pread_all(fd, raw, thunk_size, cur)) break;
                    uint64_t val = pe.is_pe64 ? rd64(raw) : (uint64_t)rd32(raw);
                    cur += thunk_size;
                    if (val == 0) break;
                }
                if (cur > iat_off) excl.push_back(FileRange{ iat_off, cur });
            }
        }
    }
}

static void collect_debug_exclusions(int fd, const PeInfo &pe, std::vector<FileRange> &excl)
{
    if (pe.num_rva <= DIR_DEBUG_) return;
    uint32_t dbg_rva = pe.dirs[DIR_DEBUG_].VirtualAddress;
    uint32_t dbg_size = pe.dirs[DIR_DEBUG_].Size;
    if (!dbg_rva || !dbg_size) return;

    uint64_t dbg_off = 0, sec_end = 0;
    if (!rva_to_file_offset(pe.sections, pe.file_size, dbg_rva, dbg_off, &sec_end)) return;
    uint64_t max_bytes = std::min<uint64_t>(dbg_size, sec_end - dbg_off);
    uint64_t count = max_bytes / sizeof(IMAGE_DEBUG_DIRECTORY_);

    for (uint64_t i = 0; i < count; i++) {
        IMAGE_DEBUG_DIRECTORY_ d;
        if (!tt_pread_all(fd, &d, sizeof d, dbg_off + i * sizeof(IMAGE_DEBUG_DIRECTORY_))) break;
        if (d.PointerToRawData && d.SizeOfData &&
            (uint64_t)d.PointerToRawData <= pe.file_size &&
            (uint64_t)d.SizeOfData <= pe.file_size - d.PointerToRawData) {
            excl.push_back(FileRange{ d.PointerToRawData, (uint64_t)d.PointerToRawData + d.SizeOfData });
        }
    }
}

struct DigestState {
    tt::Ref ref;
    PeInfo pe;
    std::vector<CertEntry> certs;
    uint8_t *scratch = nullptr;
    std::vector<FileRange> hdr_excl;
    uint8_t *nt_buf = nullptr;
    std::vector<FileRange> excl;
    std::vector<size_t> order;
    ~DigestState() {
        tt_heap_free(scratch);
        tt_heap_free(nt_buf);
    }
};

static WINAPI BOOL tt_ImageGetDigestStream(HANDLE FileHandle, DWORD DigestLevel,
                                           DIGEST_FUNCTION_ DigestFunction, DIGEST_HANDLE_ DigestHandle)
{
    auto *st = new (std::nothrow) DigestState();
    if (!st) return fail(ERROR_NOT_ENOUGH_MEMORY);
    struct StateGuard { DigestState *p; ~StateGuard() { delete p; } } st_guard{ st };
    tt::UnwindUndo st_undo(st, [](void *p) { delete (DigestState *)p; });

    int fd = -1;
    uint64_t fsize = 0;
    if (!acquire_file_fd(FileHandle, false, st->ref, fd, fsize)) return FALSE;

    if (!DigestFunction || !tt_code_callable((const void *)DigestFunction)) return fail(ERROR_INVALID_PARAMETER);

    PeInfo &pe = st->pe;
    if (!parse_pe_fd(fd, fsize, pe, true))
        return fail(ERROR_INVALID_PARAMETER);

    /* Validate security directory bounds if present */
    if (!walk_certs_fd(fd, pe, st->certs))
        return fail(ERROR_INVALID_DATA);

    st->scratch = (uint8_t *)tt_heap_alloc(STREAM_CHUNK_BYTES, false);
    if (!st->scratch) return fail(ERROR_NOT_ENOUGH_MEMORY);
    uint8_t *scratch = st->scratch;

    /* 1. Headers:
     *    - When CERT_PE_IMAGE_DIGEST_NON_PE_INFO is set (full Authenticode PE digest), stream
     *      [0, header_end) omitting CheckSum (4B) and omitted data directories, keeping
     *      SizeOfInitializedData/SizeOfImage and header padding up to SizeOfHeaders.
     *    - Otherwise (standard PE image digest per Windows ImageGetDigestStream), emit 3 updates:
     *      DOS header+stub [0, e_lfanew), NT headers [e_lfanew, sections_off) with CheckSum,
     *      SizeOfInitializedData, SizeOfImage, and omitted directories zeroed in-place, and
     *      section headers [sections_off, sections_end). */
    uint64_t sections_end = (uint64_t)pe.sections_off + (uint64_t)pe.num_sections * sizeof(IMAGE_SECTION_HEADER_);
    uint64_t header_end = std::min<uint64_t>(fsize, std::max<uint64_t>(pe.size_of_headers, sections_end));

    if (DigestLevel & CERT_PE_IMAGE_DIGEST_NON_PE_INFO_) {
        std::vector<FileRange> &hdr_excl = st->hdr_excl;
        hdr_excl.push_back(FileRange{ pe.checksum_off, (uint64_t)pe.checksum_off + 4u });
        auto omit_dir = [&](unsigned idx) {
            if (idx < pe.num_rva) {
                uint64_t o = (uint64_t)pe.dir_off + (uint64_t)idx * 8u;
                if (o + 8u <= header_end) hdr_excl.push_back(FileRange{ o, o + 8u });
            }
        };
        if (pe.has_sec_dir) omit_dir(DIR_SECURITY_);
        if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO_)) {
            omit_dir(DIR_BOUND_IMPORT_);
            omit_dir(DIR_IAT_);
        }
        if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_RESOURCES_)) omit_dir(DIR_RESOURCE_);
        if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_DEBUG_INFO_)) omit_dir(DIR_DEBUG_);
        merge_ranges(hdr_excl);
        if (!stream_fd_excluding(fd, 0, header_end, hdr_excl, DigestFunction, DigestHandle, scratch, STREAM_CHUNK_BYTES))
            return FALSE;
    } else {
        if (pe.e_lfanew > 0 && !stream_fd_range(fd, 0, pe.e_lfanew, DigestFunction, DigestHandle, scratch, STREAM_CHUNK_BYTES))
            return FALSE;

        if (pe.sections_off < pe.e_lfanew || pe.sections_off > fsize)
            return fail(ERROR_INVALID_DATA);
        uint32_t nt_len = pe.sections_off - pe.e_lfanew;
        st->nt_buf = (uint8_t *)tt_heap_alloc(nt_len ? nt_len : 1, false);
        if (!st->nt_buf) return fail(ERROR_NOT_ENOUGH_MEMORY);
        uint8_t *nt_buf = st->nt_buf;
        if (!tt_pread_all(fd, nt_buf, nt_len, pe.e_lfanew))
            return fail(ERROR_INVALID_DATA);

        auto zero_nt_field = [&](uint32_t file_off, uint32_t len) {
            if (file_off >= pe.e_lfanew && (uint64_t)(file_off - pe.e_lfanew) + len <= nt_len)
                memset(nt_buf + (file_off - pe.e_lfanew), 0, len);
        };
        zero_nt_field(pe.opt_off + 8u, 4u);   /* SizeOfInitializedData */
        zero_nt_field(pe.opt_off + 56u, 4u);  /* SizeOfImage */
        zero_nt_field(pe.checksum_off, 4u);   /* CheckSum */
        auto zero_dir = [&](unsigned idx) {
            if (idx < pe.num_rva) zero_nt_field(pe.dir_off + idx * 8u, 8u);
        };
        if (pe.has_sec_dir) zero_dir(DIR_SECURITY_);
        if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO_)) {
            zero_dir(DIR_BOUND_IMPORT_);
            zero_dir(DIR_IAT_);
        }
        if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_RESOURCES_)) {
            zero_dir(DIR_RESOURCE_);
        }
        if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_DEBUG_INFO_)) {
            zero_dir(DIR_DEBUG_);
        }
        BOOL nt_ok = FALSE;
        { tt::AppCall app; nt_ok = DigestFunction(DigestHandle, nt_buf, (DWORD)nt_len); }
        if (!nt_ok)
            return FALSE;

        if (sections_end > pe.sections_off && sections_end <= fsize) {
            if (!stream_fd_range(fd, pe.sections_off, sections_end, DigestFunction, DigestHandle, scratch, STREAM_CHUNK_BYTES))
                return FALSE;
        }
    }

    /* Build sorted exclusion ranges for sections and trailing data */
    std::vector<FileRange> &excl = st->excl;
    if (pe.has_sec_dir && pe.sec_table_size > 0) {
        excl.push_back(FileRange{ pe.sec_table_off, (uint64_t)pe.sec_table_off + pe.sec_table_size });
    }
    if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_ALL_IMPORT_INFO_)) {
        collect_import_exclusions(fd, pe, excl);
    }
    if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_DEBUG_INFO_)) {
        collect_debug_exclusions(fd, pe, excl);
    }
    if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_RESOURCES_) && pe.num_rva > DIR_RESOURCE_ &&
        pe.dirs[DIR_RESOURCE_].VirtualAddress && pe.dirs[DIR_RESOURCE_].Size) {
        uint64_t rsrc_off = 0, rsrc_sec_end = 0;
        if (rva_to_file_offset(pe.sections, pe.file_size, pe.dirs[DIR_RESOURCE_].VirtualAddress, rsrc_off, &rsrc_sec_end)) {
            uint64_t rsrc_end = std::min<uint64_t>(rsrc_sec_end, rsrc_off + pe.dirs[DIR_RESOURCE_].Size);
            excl.push_back(FileRange{ rsrc_off, rsrc_end });
        }
    }
    merge_ranges(excl);

    /* 2. Sections sorted by PointerToRawData ascending */
    std::vector<size_t> &order = st->order;
    order.reserve(pe.sections.size());
    for (size_t i = 0; i < pe.sections.size(); i++) {
        const auto &s = pe.sections[i];
        if (s.SizeOfRawData == 0 || s.PointerToRawData == 0) continue;
        if ((uint64_t)s.PointerToRawData > fsize ||
            (uint64_t)s.SizeOfRawData > fsize - s.PointerToRawData)
            return fail(ERROR_INVALID_DATA);
        order.push_back(i);
    }
    std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        return pe.sections[a].PointerToRawData < pe.sections[b].PointerToRawData;
    });

    uint64_t highest_end = header_end;

    for (size_t idx : order) {
        const auto &s = pe.sections[idx];
        uint64_t s_start = s.PointerToRawData;
        uint64_t s_end = s_start + s.SizeOfRawData;
        if (s_end > highest_end) highest_end = s_end;

        /* Skip whole section if it is the resource section and resources are excluded */
        if (!(DigestLevel & CERT_PE_IMAGE_DIGEST_RESOURCES_) && pe.num_rva > DIR_RESOURCE_ &&
            pe.dirs[DIR_RESOURCE_].VirtualAddress &&
            s.VirtualAddress == pe.dirs[DIR_RESOURCE_].VirtualAddress) {
            continue;
        }
        if (!stream_fd_excluding(fd, s_start, s_end, excl, DigestFunction, DigestHandle, scratch, STREAM_CHUNK_BYTES))
            return FALSE;
    }

    /* 3. Trailing non-certificate data (outside sections and outside security directory),
     *    matching pe_image_hash_any's 8-byte alignment padding for unsigned non-8B-aligned PEs
     *    so unsigned and signed digests are identical even when fsize % 8 != 0. */
    if (DigestLevel & CERT_PE_IMAGE_DIGEST_NON_PE_INFO_) {
        if (highest_end < fsize) {
            if (!stream_fd_excluding(fd, highest_end, fsize, excl, DigestFunction, DigestHandle, scratch, STREAM_CHUNK_BYTES))
                return FALSE;
        }
        if ((!pe.has_sec_dir || pe.sec_table_size == 0) && (fsize & 7u) != 0) {
            DWORD pad_len = (DWORD)(8u - (fsize & 7u));
            memset(scratch, 0, pad_len);
            BOOL pad_ok = FALSE;
            { tt::AppCall app; pad_ok = DigestFunction(DigestHandle, scratch, pad_len); }
            if (!pad_ok)
                return FALSE;
        }
    }

    return TRUE;
}

/* ---- MapAndLoad / UnMapAndLoad ---- */

static bool resolve_image_path(const char *image_name, const char *dll_path, bool dot_dll, std::string &out)
{
    out.clear();
    const char *search_path = (dll_path && *dll_path) ? dll_path : nullptr;
    const char *def_ext = dot_dll ? ".dll" : ".exe";
    auto try_search = [&](const char *ext) -> bool {
        char sbuf[512];
        DWORD n = k32_SearchPathA(search_path, image_name, ext, (DWORD)sizeof sbuf, sbuf, nullptr);
        if (n == 0) return false;
        if (n < sizeof sbuf) {
            out.assign(sbuf, n);
            return true;
        }
        if (n == UINT32_MAX || !tt::try_alloc_probe((size_t)n + 1u)) return false;
        std::string tmp((size_t)n, '\0');
        DWORD n2 = k32_SearchPathA(search_path, image_name, ext, n, tmp.data(), nullptr);
        if (n2 == 0 || n2 >= n) return false;
        tmp.resize(n2);
        out.swap(tmp);
        return true;
    };
    return try_search(def_ext) || try_search(nullptr);
}

static WINAPI BOOL tt_MapAndLoad(const char *ImageName, const char *DllPath,
                                 LOADED_IMAGE_ *LoadedImage, BOOL DotDll, BOOL ReadOnly)
{
    if (!LoadedImage || !tt_mem_writable(LoadedImage, sizeof(LOADED_IMAGE_)))
        return fail(ERROR_INVALID_PARAMETER);

    std::string img_name;
    if (!copy_guest_cstr(ImageName, img_name) || img_name.empty()) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
        return FALSE;
    }

    std::string dll_path;
    if (DllPath) {
        if (!copy_guest_cstr(DllPath, dll_path)) {
            tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
            return FALSE;
        }
    }

    LOADED_IMAGE_ init{};
    init.hFile = INVALID_HANDLE_VALUE;
    if (!tt_probe_poke_copy(LoadedImage, &init, sizeof init))
        return fail(ERROR_INVALID_PARAMETER);

    std::string resolved;
    if (!resolve_image_path(img_name.c_str(), DllPath ? dll_path.c_str() : nullptr, DotDll != FALSE, resolved)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Fu /* STATUS_NO_SUCH_FILE */);
        return FALSE;
    }

    DWORD access = ReadOnly ? GENERIC_READ_ : (GENERIC_READ_ | GENERIC_WRITE_);
    DWORD share = ReadOnly ? (FILE_SHARE_READ_ | FILE_SHARE_WRITE_) : FILE_SHARE_READ_;
    HANDLE hFile = k32_CreateFileA(resolved.c_str(), access, share, nullptr, OPEN_EXISTING_, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return FALSE;

    LONGLONG fsize64 = 0;
    if (!k32_GetFileSizeEx(hFile, &fsize64) || fsize64 < (LONGLONG)sizeof(IMAGE_DOS_HEADER_) ||
        (uint64_t)fsize64 > UINT32_MAX) {
        k32_CloseHandle(hFile);
        return fail(ERROR_BAD_FORMAT_);
    }
    uint64_t fsize = (uint64_t)fsize64;

    HANDLE hMap = k32_CreateFileMappingA(hFile, nullptr, ReadOnly ? PAGE_READONLY_ : PAGE_READWRITE_, 0, 0, nullptr);
    if (!hMap) {
        DWORD err = tt_get_last_error();
        k32_CloseHandle(hFile);
        return fail(err ? err : ERROR_BAD_FORMAT_);
    }

    BYTE *base = (BYTE *)k32_MapViewOfFile(hMap, ReadOnly ? FILE_MAP_READ_ : FILE_MAP_WRITE_, 0, 0, 0);
    DWORD map_err = tt_get_last_error();
    k32_CloseHandle(hMap);
    if (!base) {
        k32_CloseHandle(hFile);
        return fail(map_err ? map_err : ERROR_BAD_FORMAT_);
    }

    PeInfo pe;
    if (!parse_pe_mem(base, fsize, pe, false)) {
        /* Win11 26100: only pure 16-bit DOS MZ (e_lfanew == 0) or in-bounds NE/LE/LX OS/2 images
         * map as fDOSImage; out-of-bounds e_lfanew or truncated/corrupt PE headers fail ERROR_BAD_FORMAT. */
        uint8_t dos[64];
        bool is_dos = false;
        if (fsize >= sizeof(dos) && tt_peek_copy(dos, base, sizeof(dos)) && rd16(dos) == IMAGE_DOS_SIG_) {
            uint32_t lfanew = rd32(dos + 60);
            if (lfanew == 0) {
                is_dos = true;
            } else if (lfanew <= fsize - 2u) {
                uint16_t sig16 = 0;
                if (peek_rd16(base + lfanew, sig16) &&
                    (sig16 == 0x454Eu /* NE */ || sig16 == 0x454Cu /* LE */ || sig16 == 0x584Cu /* LX */)) {
                    is_dos = true;
                }
            }
        }
        if (is_dos) {
            char *mname = (char *)tt_heap_alloc(resolved.size() + 1, false);
            if (!mname) {
                k32_UnmapViewOfFile(base);
                k32_CloseHandle(hFile);
                return fail(ERROR_NOT_ENOUGH_MEMORY);
            }
            memcpy(mname, resolved.c_str(), resolved.size() + 1);
            LOADED_IMAGE_ out{};
            out.ModuleName = mname;
            out.hFile = ReadOnly ? INVALID_HANDLE_VALUE : hFile;
            out.MappedAddress = base;
            out.fDOSImage = TRUE;
            out.fReadOnly = ReadOnly ? TRUE : FALSE;
            out.Version = 1;
            out.Links.Flink = &LoadedImage->Links;
            out.Links.Blink = &LoadedImage->Links;
            out.SizeOfImage = (ULONG)fsize;
            if (!tt_probe_poke_copy(LoadedImage, &out, sizeof out)) {
                tt_heap_free(mname);
                k32_UnmapViewOfFile(base);
                k32_CloseHandle(hFile);
                return fail(ERROR_INVALID_PARAMETER);
            }
            if (ReadOnly) k32_CloseHandle(hFile);
            return TRUE;
        }
        k32_UnmapViewOfFile(base);
        k32_CloseHandle(hFile);
        return fail(ERROR_BAD_FORMAT_);
    }

    char *mname = (char *)tt_heap_alloc(resolved.size() + 1, false);
    if (!mname) {
        k32_UnmapViewOfFile(base);
        k32_CloseHandle(hFile);
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    memcpy(mname, resolved.c_str(), resolved.size() + 1);

    LOADED_IMAGE_ out{};
    out.ModuleName = mname;
    out.hFile = ReadOnly ? INVALID_HANDLE_VALUE : hFile;
    out.MappedAddress = base;
    out.FileHeader = base + pe.e_lfanew;
    out.NumberOfSections = pe.num_sections;
    out.Sections = (IMAGE_SECTION_HEADER_ *)(base + pe.sections_off);
    out.LastRvaSection = out.Sections;
    out.Characteristics = pe.characteristics;
    out.fSystemImage = (pe.subsystem == IMAGE_SUBSYS_NATIVE_) ? TRUE : FALSE;
    out.fDOSImage = FALSE;
    out.fReadOnly = ReadOnly ? TRUE : FALSE;
    out.Version = 1;
    out.Links.Flink = &LoadedImage->Links;
    out.Links.Blink = &LoadedImage->Links;
    out.SizeOfImage = (ULONG)fsize;
    if (!tt_probe_poke_copy(LoadedImage, &out, sizeof out)) {
        tt_heap_free(mname);
        k32_UnmapViewOfFile(base);
        k32_CloseHandle(hFile);
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (ReadOnly) k32_CloseHandle(hFile);
    return TRUE;
}

static WINAPI BOOL tt_UnMapAndLoad(LOADED_IMAGE_ *LoadedImage)
{
    LOADED_IMAGE_ snap{};
    if (!LoadedImage || !tt_mem_writable(LoadedImage, sizeof(LOADED_IMAGE_)) ||
        !tt_probe_peek_copy(&snap, LoadedImage, sizeof(snap)))
        return fail(ERROR_INVALID_PARAMETER);

    if (snap.MappedAddress) {
        if (!snap.fReadOnly && !snap.fDOSImage && snap.SizeOfImage >= sizeof(IMAGE_DOS_HEADER_)) {
            if (tt_mem_writable(snap.MappedAddress, snap.SizeOfImage)) {
                PeInfo pe;
                if (parse_pe_mem(snap.MappedAddress, snap.SizeOfImage, pe, false) &&
                    (uint64_t)pe.checksum_off + 4u <= snap.SizeOfImage) {
                    uint32_t cks = 0;
                    if (compute_pe_checksum_mem(snap.MappedAddress, snap.SizeOfImage, pe.checksum_off, cks))
                        poke_wr32(snap.MappedAddress + pe.checksum_off, cks);
                }
            }
            k32_FlushViewOfFile(snap.MappedAddress, 0);
        }
        k32_UnmapViewOfFile(snap.MappedAddress);
        snap.MappedAddress = nullptr;
    } else {
        tt_set_last_nt_error((NTSTATUS)0xC0000019u /* STATUS_NOT_MAPPED_VIEW */);
    }

    if (snap.hFile && snap.hFile != INVALID_HANDLE_VALUE) {
        k32_CloseHandle(snap.hFile);
        snap.hFile = INVALID_HANDLE_VALUE;
    }

    if (snap.ModuleName) {
        tt_heap_free(snap.ModuleName);
        snap.ModuleName = nullptr;
    }

    snap.FileHeader = nullptr;
    snap.Sections = nullptr;
    snap.LastRvaSection = nullptr;
    snap.NumberOfSections = 0;
    snap.SizeOfImage = 0;
    (void)tt_probe_poke_copy(LoadedImage, &snap, sizeof(snap));
    return TRUE;
}

/* ---- ImageLoad / ImageUnload (thread-safe refcounted cache) ---- */

struct CachedLoadedImage {
    std::string key;
    LOADED_IMAGE_ *img;
    uint64_t refs;
};

static pthread_mutex_t g_image_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<CachedLoadedImage> g_image_cache;

static std::string canonical_path_key(const std::string &s)
{
    std::string k = s;
    for (char &c : k) {
        if (c == '/') c = '\\';
        else c = (char)tolower((unsigned char)c);
    }
    return k;
}

static WINAPI LOADED_IMAGE_ *tt_ImageLoad(const char *DllName, const char *DllPath)
{
    std::string name_s;
    if (!copy_guest_cstr(DllName, name_s) || name_s.empty()) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
        return nullptr;
    }
    std::string path_s;
    if (DllPath && !copy_guest_cstr(DllPath, path_s)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
        return nullptr;
    }

    std::string resolved;
    if (!resolve_image_path(name_s.c_str(), DllPath ? path_s.c_str() : nullptr, true, resolved)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Fu /* STATUS_NO_SUCH_FILE */);
        return nullptr;
    }
    std::string key = canonical_path_key(resolved);

    {
        tt::SysvScopedLock lock(g_image_cache_lock);
        for (auto &e : g_image_cache) {
            if (e.key == key) {
                if (e.refs == UINT64_MAX) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return nullptr;
                }
                e.refs++;
                return e.img;
            }
        }
    }

    LOADED_IMAGE_ *li = (LOADED_IMAGE_ *)tt_heap_alloc(sizeof(LOADED_IMAGE_), true);
    if (!li) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (!tt_MapAndLoad(resolved.c_str(), nullptr, li, TRUE, TRUE)) {
        DWORD err = tt_get_last_error();
        tt_heap_free(li);
        tt_set_last_error(err);
        return nullptr;
    }

    LOADED_IMAGE_ *existing = nullptr;
    bool ref_overflow = false;
    bool oom = false;
    {
        tt::SysvScopedLock lock(g_image_cache_lock);
        for (auto &e : g_image_cache) {
            if (e.key == key) {
                if (e.refs == UINT64_MAX) {
                    ref_overflow = true;
                } else {
                    e.refs++;
                    existing = e.img;
                }
                break;
            }
        }
        if (!existing && !ref_overflow) {
            if (!tt::try_vec_grow(g_image_cache, g_image_cache.size() + 1u)) {
                oom = true;
            } else {
                g_image_cache.push_back(CachedLoadedImage{ std::move(key), li, 1 });
            }
        }
    }

    if (ref_overflow || oom) {
        tt_UnMapAndLoad(li);
        tt_heap_free(li);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }

    if (existing) {
        tt_UnMapAndLoad(li);
        tt_heap_free(li);
        return existing;
    }
    return li;
}

static WINAPI BOOL tt_ImageUnload(LOADED_IMAGE_ *LoadedImage)
{
    if (!LoadedImage) return fail(ERROR_INVALID_PARAMETER);

    bool release_now = false;
    {
        tt::SysvScopedLock lock(g_image_cache_lock);
        auto it = std::find_if(g_image_cache.begin(), g_image_cache.end(), [&](const CachedLoadedImage &e) {
            return e.img == LoadedImage;
        });
        if (it == g_image_cache.end())
            return fail(ERROR_INVALID_PARAMETER);
        if (it->refs > 1) {
            it->refs--;
            return TRUE;
        }
        g_image_cache.erase(it);
        release_now = true;
    }

    if (release_now) {
        tt_UnMapAndLoad(LoadedImage);
        tt_heap_free(LoadedImage);
    }
    return TRUE;
}

/* ---- Loaded-Image inspection helpers ---- */

static bool validate_loaded_image(const LOADED_IMAGE_ *li, LOADED_IMAGE_ &snap, PeInfo &pe, bool load_sections)
{
    if (!li || !tt_probe_peek_copy(&snap, li, sizeof(LOADED_IMAGE_))) return false;
    if (!snap.MappedAddress || snap.SizeOfImage < sizeof(IMAGE_DOS_HEADER_)) return false;
    if (!tt_mem_readable(snap.MappedAddress, snap.SizeOfImage)) return false;
    return parse_pe_mem(snap.MappedAddress, snap.SizeOfImage, pe, load_sections);
}

static WINAPI DWORD tt_GetImageUnusedHeaderBytes(LOADED_IMAGE_ *LoadedImage, DWORD *SizeUnusedHeaderBytes)
{
    DWORD zero = 0;
    if (!SizeUnusedHeaderBytes || !tt_mem_writable(SizeUnusedHeaderBytes, sizeof(DWORD)) ||
        !tt_probe_poke_copy(SizeUnusedHeaderBytes, &zero, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    LOADED_IMAGE_ snap{};
    PeInfo pe;
    if (!validate_loaded_image(LoadedImage, snap, pe, true)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    const uint64_t sections_end = (uint64_t)pe.sections_off + (uint64_t)pe.num_sections * sizeof(IMAGE_SECTION_HEADER_);
    uint64_t first_free = sections_end;
    uint64_t limit = std::min<uint64_t>(pe.size_of_headers, snap.SizeOfImage);
    for (const auto &s : pe.sections) {
        if (s.PointerToRawData > 0 && s.PointerToRawData < limit)
            limit = s.PointerToRawData;
    }

    /* Advance past any data directory (such as BOUND_IMPORT) stored inside the header area */
    for (uint32_t i = 0; i < pe.num_rva; i++) {
        if (i == DIR_SECURITY_) continue;
        uint32_t va = pe.dirs[i].VirtualAddress;
        uint32_t sz = pe.dirs[i].Size;
        if (!va || !sz) continue;
        uint64_t end = (uint64_t)va + sz;
        if (va >= sections_end && end <= limit && end > first_free)
            first_free = end;
    }

    if (first_free > limit) {
        (void)tt_probe_poke_copy(SizeUnusedHeaderBytes, &zero, sizeof(DWORD));
        return (DWORD)limit;
    }
    DWORD unused = (DWORD)(limit - first_free);
    (void)tt_probe_poke_copy(SizeUnusedHeaderBytes, &unused, sizeof(DWORD));
    return (DWORD)first_free;
}

static WINAPI BOOL tt_GetImageConfigInformation(LOADED_IMAGE_ *LoadedImage,
                                                IMAGE_LOAD_CONFIG_DIRECTORY_ *ImageConfigInformation)
{
    if (!ImageConfigInformation) return fail(ERROR_INVALID_PARAMETER);

    LOADED_IMAGE_ snap{};
    PeInfo pe;
    if (!validate_loaded_image(LoadedImage, snap, pe, true))
        return fail(ERROR_INVALID_PARAMETER);

    /* Host arch struct must match image PE32/PE32+ bitness */
    if (pe.is_pe64 != (TT_64 != 0))
        return fail(ERROR_BAD_FORMAT_);

    if (pe.num_rva <= DIR_LOAD_CONFIG_ || !pe.dirs[DIR_LOAD_CONFIG_].VirtualAddress ||
        !pe.dirs[DIR_LOAD_CONFIG_].Size)
        return fail(ERROR_INVALID_DATA);

    uint64_t file_off = 0, sec_end = 0;
    if (!rva_to_file_offset(pe.sections, snap.SizeOfImage,
                            pe.dirs[DIR_LOAD_CONFIG_].VirtualAddress, file_off, &sec_end))
        return fail(ERROR_INVALID_DATA);

    if (sec_end - file_off < 4u) return fail(ERROR_INVALID_DATA);

    uint32_t stored_sz = 0;
    if (!peek_rd32(snap.MappedAddress + file_off, stored_sz))
        return fail(ERROR_INVALID_DATA);
    uint32_t avail_sz = (uint32_t)std::min<uint64_t>(sec_end - file_off, sizeof(IMAGE_LOAD_CONFIG_DIRECTORY_));
    uint32_t src_sz = stored_sz >= 4u ? std::min<uint32_t>(stored_sz, avail_sz)
                                      : std::min<uint32_t>(pe.dirs[DIR_LOAD_CONFIG_].Size, avail_sz);
    if (src_sz < 4u) return fail(ERROR_INVALID_DATA);

    /* Read caller-supplied Size first so smaller legacy SDK structs are never overwritten past their end */
    DWORD caller_sz = 0;
    if (!tt_probe_peek_copy(&caller_sz, ImageConfigInformation, 4))
        return fail(ERROR_INVALID_PARAMETER);
    size_t dst_sz = sizeof(IMAGE_LOAD_CONFIG_DIRECTORY_);
    if (caller_sz != 0) {
        if (caller_sz < 4u || caller_sz > sizeof(IMAGE_LOAD_CONFIG_DIRECTORY_))
            return fail(ERROR_INVALID_PARAMETER);
        dst_sz = caller_sz;
    }
    if (!tt_mem_writable(ImageConfigInformation, dst_sz))
        return fail(ERROR_INVALID_PARAMETER);

    size_t copy_sz = std::min<size_t>(src_sz, dst_sz);
    IMAGE_LOAD_CONFIG_DIRECTORY_ cfg = {};
    if (!tt_probe_peek_copy(&cfg, snap.MappedAddress + file_off, copy_sz))
        return fail(ERROR_INVALID_DATA);
    if (cfg.Size > dst_sz)
        cfg.Size = (DWORD)copy_sz;
    if (!tt_probe_poke_copy(ImageConfigInformation, &cfg, dst_sz))
        return fail(ERROR_INVALID_PARAMETER);
    return TRUE;
}

static WINAPI BOOL tt_SetImageConfigInformation(LOADED_IMAGE_ *LoadedImage,
                                                IMAGE_LOAD_CONFIG_DIRECTORY_ *ImageConfigInformation)
{
    if (!ImageConfigInformation || !tt_mem_readable(ImageConfigInformation, 4))
        return fail(ERROR_INVALID_PARAMETER);

    LOADED_IMAGE_ snap{};
    PeInfo pe;
    if (!validate_loaded_image(LoadedImage, snap, pe, true))
        return fail(ERROR_INVALID_PARAMETER);
    if (snap.fReadOnly)
        return fail(ERROR_ACCESS_DENIED);
    if (pe.is_pe64 != (TT_64 != 0))
        return fail(ERROR_BAD_FORMAT_);

    if (pe.num_rva <= DIR_LOAD_CONFIG_ || !pe.dirs[DIR_LOAD_CONFIG_].VirtualAddress ||
        !pe.dirs[DIR_LOAD_CONFIG_].Size)
        return fail(ERROR_INVALID_DATA);

    uint64_t file_off = 0, sec_end = 0;
    if (!rva_to_file_offset(pe.sections, snap.SizeOfImage,
                            pe.dirs[DIR_LOAD_CONFIG_].VirtualAddress, file_off, &sec_end))
        return fail(ERROR_INVALID_DATA);
    if (sec_end - file_off < 4u) return fail(ERROR_INVALID_DATA);

    uint32_t stored_sz = 0;
    if (!peek_rd32(snap.MappedAddress + file_off, stored_sz))
        return fail(ERROR_INVALID_DATA);
    uint32_t slot_sz = std::max<uint32_t>(pe.dirs[DIR_LOAD_CONFIG_].Size, stored_sz);
    slot_sz = (uint32_t)std::min<uint64_t>(slot_sz, sec_end - file_off);

    DWORD write_sz = 0;
    if (!tt_probe_peek_copy(&write_sz, ImageConfigInformation, 4))
        return fail(ERROR_INVALID_PARAMETER);
    if (write_sz == 0) write_sz = sizeof(IMAGE_LOAD_CONFIG_DIRECTORY_);
    if (write_sz < 4u || write_sz > sizeof(IMAGE_LOAD_CONFIG_DIRECTORY_))
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_readable(ImageConfigInformation, write_sz))
        return fail(ERROR_INVALID_PARAMETER);
    if (write_sz > slot_sz)
        return fail(ERROR_INSUFFICIENT_BUFFER);
    if (!tt_mem_writable(snap.MappedAddress + file_off, write_sz))
        return fail(ERROR_ACCESS_DENIED);

    IMAGE_LOAD_CONFIG_DIRECTORY_ cfg = {};
    if (!tt_probe_peek_copy(&cfg, ImageConfigInformation, write_sz))
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_probe_poke_copy(snap.MappedAddress + file_off, &cfg, write_sz))
        return fail(ERROR_ACCESS_DENIED);
    /* Update directory size if the config grew within its allocated slot */
    uint32_t dir_entry_off = pe.dir_off + DIR_LOAD_CONFIG_ * 8u;
    if (pe.dirs[DIR_LOAD_CONFIG_].Size < write_sz &&
        (uint64_t)dir_entry_off + 8u <= snap.SizeOfImage &&
        tt_mem_writable(snap.MappedAddress + dir_entry_off + 4u, 4)) {
        poke_wr32(snap.MappedAddress + dir_entry_off + 4u, write_sz);
    }
    return TRUE;
}

/* ---- TouchFileTimes ---- */

static WINAPI BOOL tt_TouchFileTimes(HANDLE FileHandle, SYSTEMTIME_ *lpSystemTime)
{
    FILETIME_ ft = {};
    if (!lpSystemTime) {
        k32_GetSystemTimeAsFileTime(&ft);
    } else {
        if (!tt_mem_readable(lpSystemTime, sizeof(SYSTEMTIME_))) {
            tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
            return FALSE;
        }
        if (!k32_SystemTimeToFileTime(lpSystemTime, &ft)) {
            tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
            return FALSE;
        }
    }
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE) {
        tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */);
        return FALSE;
    }
    return k32_SetFileTime(FileHandle, nullptr, nullptr, &ft);
}

/* ---- BindImage / BindImageEx ---- */

static bool read_bounded_cstr(const uint8_t *base, uint64_t limit, uint64_t off, std::string &out)
{
    out.clear();
    if (off >= limit) return false;
    uint64_t max_len = std::min<uint64_t>(limit - off, 1024u);
    char buf[1024];
    for (uint64_t i = 0; i < max_len; i++) {
        uint8_t ch = 0;
        if (!tt_peek_u8(base + off + i, &ch)) return false;
        if (ch == 0) {
            out.assign(buf, (size_t)i);
            return true;
        }
        buf[i] = (char)ch;
    }
    return false;
}

struct BindImageState {
    std::string img_name, dll_path, dll_name, resolved_dll, func_name;
    LOADED_IMAGE_ li = {};
    bool mapped = false;
    HMODULE dep_mod = nullptr;
    bool dep_loaded = false;
    PeInfo pe;
    char *g_dll = nullptr;
    size_t g_dll_cap = 0;
    char *g_sym = nullptr;
    size_t g_sym_cap = 0;
    static char *stage(char *&buf, size_t &cap, const char *s) {
        size_t n = strlen(s) + 1;
        if (n > cap) {
            char *np = (char *)tt_heap_alloc(n, false);
            if (!np) return nullptr;
            tt_heap_free(buf);
            buf = np;
            cap = n;
        }
        memcpy(buf, s, n);
        return buf;
    }
    static void cleanup(void *p) {
        auto *bs = static_cast<BindImageState *>(p);
        if (!bs) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(bs, cleanup);
            if (bs->dep_loaded && bs->dep_mod) {
                HMODULE m = bs->dep_mod;
                bs->dep_mod = nullptr;
                bs->dep_loaded = false;
                if (auto fl = (BOOL (WINAPI *)(HMODULE))IMGHLP_BUILTIN("kernel32", "FreeLibrary"))
                    fl(m);
            }
            if (bs->mapped) {
                bs->mapped = false;
                tt_UnMapAndLoad(&bs->li);
            }
            if (char *gd = bs->g_dll) { bs->g_dll = nullptr; bs->g_dll_cap = 0; tt_heap_free(gd); }
            if (char *gs = bs->g_sym) { bs->g_sym = nullptr; bs->g_sym_cap = 0; tt_heap_free(gs); }
            rearm.end();
        }
        delete bs;
    }
    ~BindImageState() = default;
};

static BOOL tt_bind_image_ex_body(BindImageState *bs, DWORD Flags, const char *ImageName,
                                  const char *DllPath, PIMAGEHLP_STATUS_ROUTINE_ StatusRoutine)
{

    if (!copy_guest_cstr(ImageName, bs->img_name) || bs->img_name.empty()) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
        return FALSE;
    }
    const char *dll_path_c = nullptr;
    if (DllPath) {
        if (!copy_guest_cstr(DllPath, bs->dll_path)) {
            tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
            return FALSE;
        }
        dll_path_c = bs->dll_path.c_str();
    }

    bool read_only = (Flags & BIND_NO_UPDATE_) != 0;
    if (!tt_MapAndLoad(bs->img_name.c_str(), dll_path_c, &bs->li, TRUE, read_only ? TRUE : FALSE))
        return FALSE;
    bs->mapped = true;

    LOADED_IMAGE_ &li = bs->li;
    PeInfo &pe = bs->pe;
    bool ok = parse_pe_mem(li.MappedAddress, li.SizeOfImage, pe, true);
    if (!ok) {
        return fail(ERROR_BAD_FORMAT_);
    }

    /* Walk import table and invoke StatusRoutine (unlocked) if supplied */
    if (StatusRoutine && pe.num_rva > DIR_IMPORT_ && pe.dirs[DIR_IMPORT_].VirtualAddress) {
        uint64_t imp_off = 0, imp_sec_end = 0;
        if (rva_to_file_offset(pe.sections, li.SizeOfImage, pe.dirs[DIR_IMPORT_].VirtualAddress, imp_off, &imp_sec_end)) {
            uint64_t max_descs = (imp_sec_end - imp_off) / sizeof(IMAGE_IMPORT_DESCRIPTOR_);
            const uint32_t thunk_size = pe.is_pe64 ? 8u : 4u;
            const uint64_t ord_flag = pe.is_pe64 ? (1ull << 63) : (1ull << 31);

            for (uint64_t i = 0; i < max_descs; i++) {
                IMAGE_IMPORT_DESCRIPTOR_ d;
                if (!tt_peek_copy(&d, li.MappedAddress + imp_off + i * sizeof(IMAGE_IMPORT_DESCRIPTOR_), sizeof d)) {
                    li.fReadOnly = TRUE;
                    return fail(ERROR_BAD_FORMAT_);
                }
                if (!d.OriginalFirstThunk && !d.TimeDateStamp && !d.ForwarderChain && !d.Name && !d.FirstThunk)
                    break;
                uint64_t name_off = 0, name_end = 0;
                bs->dll_name.clear();
                if (!d.Name ||
                    !rva_to_file_offset(pe.sections, li.SizeOfImage, d.Name, name_off, &name_end) ||
                    !read_bounded_cstr(li.MappedAddress, name_end, name_off, bs->dll_name))
                    continue;

                /* BindImportModule = 5 */
                const char *g_dll_name = BindImageState::stage(bs->g_dll, bs->g_dll_cap, bs->dll_name.c_str());
                if (!g_dll_name) return fail(ERROR_NOT_ENOUGH_MEMORY);
                { tt::AppCall app; StatusRoutine(5, li.ModuleName, g_dll_name, 0, 0); }

                bs->resolved_dll.clear();
                if (!resolve_image_path(bs->dll_name.c_str(), dll_path_c, true, bs->resolved_dll))
                    bs->resolved_dll = bs->dll_name;

                auto k32_gmh  = (HMODULE (WINAPI *)(const char *))IMGHLP_BUILTIN("kernel32", "GetModuleHandleA");
                auto k32_llex = (HMODULE (WINAPI *)(const char *, HANDLE, DWORD))IMGHLP_BUILTIN("kernel32", "LoadLibraryExA");
                auto k32_fl   = (BOOL (WINAPI *)(HMODULE))IMGHLP_BUILTIN("kernel32", "FreeLibrary");
                auto k32_gpa  = (void *(WINAPI *)(HMODULE, const char *))IMGHLP_BUILTIN("kernel32", "GetProcAddress");
                HMODULE dep_mod = k32_gmh ? k32_gmh(bs->resolved_dll.c_str()) : nullptr;
                if (!dep_mod && k32_gmh && bs->resolved_dll != bs->dll_name) dep_mod = k32_gmh(bs->dll_name.c_str());
                bs->dep_mod = dep_mod;
                bs->dep_loaded = false;
                if (!dep_mod && k32_llex) {
                    dep_mod = k32_llex(bs->resolved_dll.c_str(), nullptr, 0x1u /* DONT_RESOLVE_DLL_REFERENCES */);
                    if (!dep_mod && bs->resolved_dll != bs->dll_name)
                        dep_mod = k32_llex(bs->dll_name.c_str(), nullptr, 0x1u /* DONT_RESOLVE_DLL_REFERENCES */);
                    bs->dep_mod = dep_mod;
                    bs->dep_loaded = (dep_mod != nullptr);
                }
                DWORD exp_base = 1;
                if (dep_mod) {
                    const uint8_t *nt_dep = (const uint8_t *)tt_pe_probe_nt((const void *)dep_mod);
                    uint32_t exp_rva = 0, exp_sz = 0;
                    uintptr_t mod_addr = (uintptr_t)dep_mod;
                    uintptr_t user_max = tt_probe_user_max();
                    if (nt_dep && tt_pe_probe_dir(nt_dep, 0 /* EXPORT */, &exp_rva, &exp_sz) &&
                        exp_rva && exp_sz >= 20u &&
                        mod_addr < user_max &&
                        (uintptr_t)exp_rva <= user_max - mod_addr &&
                        user_max - (mod_addr + (uintptr_t)exp_rva) >= 20u) {
                        const uint8_t *exp_dir = (const uint8_t *)(mod_addr + (uintptr_t)exp_rva);
                        if (tt_mem_readable(exp_dir + 16, 4))
                            (void)peek_rd32(exp_dir + 16, exp_base);
                    }
                }

                uint32_t thunk_rva = d.OriginalFirstThunk ? d.OriginalFirstThunk : d.FirstThunk;
                uint64_t thunk_off = 0, thunk_end = 0;
                if (thunk_rva && rva_to_file_offset(pe.sections, li.SizeOfImage, thunk_rva, thunk_off, &thunk_end)) {
                    uint64_t cur = thunk_off;
                    uint64_t limit = thunk_end;
                    uint64_t idx = 0;
                    while (cur + thunk_size <= limit) {
                        uint64_t tv = 0;
                        bool ok_tv = false;
                        if (pe.is_pe64) ok_tv = peek_rd64(li.MappedAddress + cur, tv);
                        else { uint32_t v32 = 0; ok_tv = peek_rd32(li.MappedAddress + cur, v32); tv = v32; }
                        if (!ok_tv) {
                            if (bs->dep_loaded && bs->dep_mod && k32_fl) {
                                HMODULE to_free = bs->dep_mod;
                                bs->dep_mod = nullptr;
                                bs->dep_loaded = false;
                                k32_fl(to_free);
                            }
                            li.fReadOnly = TRUE;
                            return fail(ERROR_BAD_FORMAT_);
                        }
                        cur += thunk_size;
                        if (tv == 0) break;
                        char ord_buf[32];
                        bs->func_name.clear();
                        const char *sym_name = nullptr;
                        ULONG_PTR bound_va = 0;
                        if (tv & ord_flag) {
                            unsigned ord = (unsigned)(tv & 0xFFFFu);
                            unsigned ord_idx = (ord >= exp_base) ? (ord - exp_base) : ord;
                            snprintf(ord_buf, sizeof ord_buf, "Ordinal%x", ord_idx);
                            sym_name = ord_buf;
                            if (dep_mod && k32_gpa) bound_va = (ULONG_PTR)k32_gpa(dep_mod, (const char *)(uintptr_t)ord);
                        } else {
                            uint64_t ibn_off = 0, ibn_end = 0;
                            if (tv <= UINT32_MAX &&
                                rva_to_file_offset(pe.sections, li.SizeOfImage, (uint32_t)tv, ibn_off, &ibn_end) &&
                                ibn_off + 2u < ibn_end &&
                                read_bounded_cstr(li.MappedAddress, ibn_end, ibn_off + 2u, bs->func_name)) {
                                sym_name = bs->func_name.c_str();
                                if (dep_mod && k32_gpa) bound_va = (ULONG_PTR)k32_gpa(dep_mod, sym_name);
                            }
                        }
                        if (sym_name) {
                            if (!bound_va) bound_va = (ULONG_PTR)(pe.image_base + (d.FirstThunk ? d.FirstThunk : thunk_rva) + idx * thunk_size);
                            /* BindImportProcedure = 6 */
                            const char *g_res = BindImageState::stage(bs->g_dll, bs->g_dll_cap, bs->resolved_dll.c_str());
                            const char *g_sym = BindImageState::stage(bs->g_sym, bs->g_sym_cap, sym_name);
                            if (!g_res || !g_sym) return fail(ERROR_NOT_ENOUGH_MEMORY);
                            { tt::AppCall app; StatusRoutine(6, li.ModuleName, g_res, bound_va, (ULONG_PTR)g_sym); }
                        }
                        idx++;
                    }
                }
                if (bs->dep_loaded && bs->dep_mod) {
                    HMODULE to_free = bs->dep_mod;
                    bs->dep_mod = nullptr;
                    bs->dep_loaded = false;
                    if (k32_fl) k32_fl(to_free);
                }
            }
        }
    }

    return TRUE;
}

static WINAPI BOOL tt_BindImageEx(DWORD Flags, const char *ImageName, const char *DllPath,
                                  const char *SymbolPath, PIMAGEHLP_STATUS_ROUTINE_ StatusRoutine)
{
    (void)SymbolPath;
    if (!ImageName) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
        return FALSE;
    }
    if (StatusRoutine && !tt_code_callable((const void *)StatusRoutine))
        return fail(ERROR_INVALID_PARAMETER);
    if (!tt_mem_readable(ImageName, 1)) return FALSE;
    auto *bs = new (std::nothrow) BindImageState();
    if (!bs) return fail(ERROR_NOT_ENOUGH_MEMORY);
    tt::UnwindUndo bs_undo(bs, BindImageState::cleanup);
    BOOL ok = tt_bind_image_ex_body(bs, Flags, ImageName, DllPath, StatusRoutine);
    bs_undo.end();
    BindImageState::cleanup(bs);
    return ok;
}

static WINAPI BOOL tt_BindImage(const char *ImageName, const char *DllPath, const char *SymbolPath)
{
    return tt_BindImageEx(BIND_NO_BOUND_IMPORTS_ | BIND_NO_UPDATE_, ImageName, DllPath, SymbolPath, nullptr);
}

/* ---- ReBaseImage / ReBaseImage64 ---- */

/* Two-pass base relocation helper: pass 0 validates every block/entry without mutating
 * the mapping; pass 1 applies unsigned modular deltas in-place. */
static bool process_pe_relocations(uint8_t *base, uint64_t fsize, const PeInfo &pe, uint64_t delta, bool apply)
{
    if (pe.num_rva <= DIR_BASERELOC_) return true;
    uint32_t rel_rva = pe.dirs[DIR_BASERELOC_].VirtualAddress;
    uint32_t rel_size = pe.dirs[DIR_BASERELOC_].Size;
    if (!rel_rva || !rel_size) return true;

    uint64_t rel_off = 0, rel_sec_end = 0;
    if (!rva_to_file_offset(pe.sections, fsize, rel_rva, rel_off, &rel_sec_end))
        return false;
    if ((uint64_t)rel_size > rel_sec_end - rel_off)
        return false;

    uint64_t pos = 0;
    while (pos + sizeof(IMAGE_BASE_RELOCATION_) <= rel_size) {
        IMAGE_BASE_RELOCATION_ blk;
        if (!tt_peek_copy(&blk, base + rel_off + pos, sizeof blk)) return false;
        if (blk.SizeOfBlock == 0) break;
        if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION_) || blk.SizeOfBlock > rel_size - pos)
            return false;

        uint32_t count = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION_)) / 2u;
        uint64_t entries_off = rel_off + pos + sizeof(IMAGE_BASE_RELOCATION_);
        for (uint32_t i = 0; i < count; i++) {
            uint16_t entry = 0;
            if (!peek_rd16(base + entries_off + i * 2u, entry)) return false;
            uint16_t type = entry >> 12;
            uint32_t off = entry & 0x0FFFu;
            if (type == 0 /* IMAGE_REL_BASED_ABSOLUTE */) continue;

            uint32_t target_rva = 0;
            if (!tt::checked_add(blk.VirtualAddress, off, &target_rva)) return false;

            uint64_t target_off = 0, target_sec_end = 0;
            if (!rva_to_file_offset(pe.sections, fsize, target_rva, target_off, &target_sec_end))
                return false;

            if (type == 3 /* IMAGE_REL_BASED_HIGHLOW */) {
                if (target_sec_end - target_off < 4u) return false;
                if (apply) {
                    uint32_t v = 0;
                    if (!peek_rd32(base + target_off, v) || !poke_wr32(base + target_off, (uint32_t)(v + (uint32_t)delta)))
                        return false;
                }
            } else if (type == 10 /* IMAGE_REL_BASED_DIR64 */) {
                if (target_sec_end - target_off < 8u) return false;
                if (apply) {
                    uint64_t v = 0;
                    if (!peek_rd64(base + target_off, v) || !poke_wr64(base + target_off, v + delta))
                        return false;
                }
            } else {
                return false;
            }
        }
        pos += blk.SizeOfBlock;
    }
    return true;
}

static bool apply_pe_relocations(uint8_t *base, uint64_t fsize, const PeInfo &pe, uint64_t delta)
{
    if (!process_pe_relocations(base, fsize, pe, delta, false)) return false;
    return process_pe_relocations(base, fsize, pe, delta, true);
}

static BOOL rebase_image_impl(const char *CurrentImageName, const char *SymbolPath,
                              BOOL fReBase, BOOL fRebaseSysfileOk, BOOL fGoingDown,
                              ULONG CheckImageSize, ULONG *OldImageSize, ULONG64 *OldImageBase,
                              ULONG *NewImageSize, ULONG64 *NewImageBase, ULONG TimeStamp,
                              bool require_32bit)
{
    (void)SymbolPath;
    if (NewImageBase && tt_mem_readable(NewImageBase, sizeof(ULONG64))) {
        ULONG64 req_base = *NewImageBase;
        if (req_base > 0xFFFFFFFFFFFF0000ull) return fail(ERROR_INVALID_PARAMETER);
        if ((req_base & 0xFFFFull) != 0) return fail(487 /* ERROR_INVALID_ADDRESS */);
    }
    std::string img_name;
    if (!copy_guest_cstr(CurrentImageName, img_name) || img_name.empty()) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
        return FALSE;
    }
    if (!OldImageSize || !tt_mem_writable(OldImageSize, sizeof(ULONG)) ||
        !OldImageBase || !tt_mem_writable(OldImageBase, sizeof(ULONG64)) ||
        !NewImageSize || !tt_mem_writable(NewImageSize, sizeof(ULONG)) ||
        !NewImageBase || !tt_mem_writable(NewImageBase, sizeof(ULONG64)))
        return fail(ERROR_INVALID_PARAMETER);

    LOADED_IMAGE_ li = {};
    if (!tt_MapAndLoad(img_name.c_str(), nullptr, &li, TRUE, fReBase ? FALSE : TRUE))
        return FALSE;

    auto abort_unmodified = [&](DWORD err) -> BOOL {
        li.fReadOnly = TRUE; /* never rewrite checksum or flush on failed call */
        tt_UnMapAndLoad(&li);
        return fail(err);
    };

    PeInfo pe;
    if (!parse_pe_mem(li.MappedAddress, li.SizeOfImage, pe, true))
        return abort_unmodified(ERROR_BAD_FORMAT_);
    if (!fRebaseSysfileOk && li.fSystemImage)
        return abort_unmodified(ERROR_ACCESS_DENIED);
    if (CheckImageSize && pe.size_of_image > CheckImageSize)
        return abort_unmodified(ERROR_INVALID_DATA);

    uint64_t aligned_img_sz = ((uint64_t)pe.size_of_image + 0xFFFFull) & ~0xFFFFull;
    uint64_t requested = *NewImageBase;
    uint64_t target_base = pe.image_base;
    if (requested != 0) {
        if (fGoingDown) {
            if (requested < aligned_img_sz)
                return abort_unmodified(ERROR_INVALID_PARAMETER);
            target_base = (requested - aligned_img_sz) & ~0xFFFFull;
        } else {
            if (requested > UINT64_MAX - 0xFFFFull)
                return abort_unmodified(ERROR_INVALID_PARAMETER);
            target_base = (requested + 0xFFFFull) & ~0xFFFFull;
        }
    }

    if (require_32bit && (pe.image_base > UINT32_MAX || target_base > UINT32_MAX))
        return abort_unmodified(ERROR_INVALID_DATA);

    if (fReBase && target_base != pe.image_base) {
        if (!pe.is_pe64 && target_base > UINT32_MAX)
            return abort_unmodified(ERROR_INVALID_PARAMETER);
        if (pe.characteristics & IMAGE_FILE_RELOCS_STRIPPED_)
            return abort_unmodified(ERROR_BAD_EXE_FORMAT_);
        uint64_t delta = target_base - pe.image_base;
        if (!apply_pe_relocations(li.MappedAddress, li.SizeOfImage, pe, delta))
            return abort_unmodified(ERROR_INVALID_DATA);
        bool wr_ok = pe.is_pe64 ? poke_wr64(li.MappedAddress + pe.opt_off + 24u, target_base)
                                : poke_wr32(li.MappedAddress + pe.opt_off + 28u, (uint32_t)target_base);
        if (wr_ok && TimeStamp != 0)
            wr_ok = poke_wr32(li.MappedAddress + pe.e_lfanew + 8u, TimeStamp);
        if (!wr_ok) return abort_unmodified(ERROR_INVALID_DATA);
    }

    *OldImageSize = pe.size_of_image;
    *OldImageBase = pe.image_base;
    *NewImageSize = pe.size_of_image;
    *NewImageBase = target_base;

    tt_UnMapAndLoad(&li);
    return TRUE;
}

static WINAPI BOOL tt_ReBaseImage64(const char *CurrentImageName, const char *SymbolPath,
                                    BOOL fReBase, BOOL fRebaseSysfileOk, BOOL fGoingDown,
                                    ULONG CheckImageSize, ULONG *OldImageSize, ULONG64 *OldImageBase,
                                    ULONG *NewImageSize, ULONG64 *NewImageBase, ULONG TimeStamp)
{
    return rebase_image_impl(CurrentImageName, SymbolPath, fReBase, fRebaseSysfileOk, fGoingDown,
                             CheckImageSize, OldImageSize, OldImageBase, NewImageSize, NewImageBase,
                             TimeStamp, false);
}

static WINAPI BOOL tt_ReBaseImage(const char *CurrentImageName, const char *SymbolPath,
                                  BOOL fReBase, BOOL fRebaseSysfileOk, BOOL fGoingDown,
                                  ULONG CheckImageSize, ULONG *OldImageSize, ULONG_PTR *OldImageBase,
                                  ULONG *NewImageSize, ULONG_PTR *NewImageBase, ULONG TimeStamp)
{
    if (!OldImageBase || !tt_mem_writable(OldImageBase, sizeof(ULONG_PTR)) ||
        !NewImageBase || !tt_mem_writable(NewImageBase, sizeof(ULONG_PTR)))
        return fail(ERROR_INVALID_PARAMETER);

    ULONG64 old_base64 = 0;
    ULONG64 new_base64 = (ULONG64)(*NewImageBase);
    if (!rebase_image_impl(CurrentImageName, SymbolPath, fReBase, fRebaseSysfileOk, fGoingDown,
                           CheckImageSize, OldImageSize, &old_base64, NewImageSize, &new_base64,
                           TimeStamp, TT_64 == 0))
        return FALSE;

    *OldImageBase = (ULONG_PTR)old_base64;
    *NewImageBase = (ULONG_PTR)new_base64;
    return TRUE;
}

/* ---- RemoveRelocations / RemovePrivateCvSymbolic / SplitSymbols / UpdateDebugInfoFile(Ex) ---- */

struct IMAGE_SEPARATE_DEBUG_HEADER_ {
    WORD  Signature;
    WORD  Flags;
    WORD  Machine;
    WORD  Characteristics;
    DWORD TimeDateStamp;
    DWORD CheckSum;
    DWORD ImageBase;
    DWORD SizeOfImage;
    DWORD NumberOfSections;
    DWORD ExportedNamesSize;
    DWORD DebugDirectorySize;
    DWORD SectionAlignment;
    DWORD Reserved[2];
};
static_assert(sizeof(IMAGE_SEPARATE_DEBUG_HEADER_) == 48, "IMAGE_SEPARATE_DEBUG_HEADER ABI size");

constexpr WORD  IMAGE_SEPARATE_DEBUG_SIG_   = 0x4944u; /* "DI" */
constexpr WORD  IMAGE_FILE_DEBUG_STRIPPED_  = 0x0200u;
constexpr DWORD SPLITSYM_REMOVE_PRIVATE_    = 0x00000001u;
constexpr DWORD SPLITSYM_EXTRACT_ALL_       = 0x00000002u;
constexpr DWORD SPLITSYM_SYMBOLPATH_IS_SRC_ = 0x00000004u;

static WINAPI void tt_RemoveRelocations(char *ImageName)
{
    DWORD saved_gle = tt_get_last_error();
    std::string img_name;
    if (!copy_guest_cstr(ImageName, img_name) || img_name.empty()) {
        tt_set_last_error(saved_gle);
        return;
    }
    LOADED_IMAGE_ li = {};
    if (!tt_MapAndLoad(img_name.c_str(), nullptr, &li, TRUE, FALSE)) {
        tt_set_last_error(saved_gle);
        return;
    }
    PeInfo pe;
    if (!parse_pe_mem(li.MappedAddress, li.SizeOfImage, pe, true)) {
        li.fReadOnly = TRUE;
        tt_UnMapAndLoad(&li);
        tt_set_last_error(saved_gle);
        return;
    }
    /* Clear base relocation data directory entry and mark IMAGE_FILE_RELOCS_STRIPPED */
    bool ok = true;
    if (pe.num_rva > DIR_BASERELOC_) {
        uint64_t dd_off = pe.opt_off + (pe.is_pe64 ? 112u : 96u) + DIR_BASERELOC_ * 8u;
        if (dd_off + 8u <= li.SizeOfImage) {
            ok = poke_wr32(li.MappedAddress + dd_off, 0) &&
                 poke_wr32(li.MappedAddress + dd_off + 4u, 0);
        }
    }
    uint16_t chars = 0;
    if (ok && peek_rd16(li.MappedAddress + pe.e_lfanew + 22u, chars)) {
        chars |= IMAGE_FILE_RELOCS_STRIPPED_;
        ok = poke_wr16(li.MappedAddress + pe.e_lfanew + 22u, chars);
    } else {
        ok = false;
    }
    if (!ok) li.fReadOnly = TRUE;
    tt_UnMapAndLoad(&li);
    tt_set_last_error(saved_gle);
}

static bool is_private_cv_subsection(uint16_t sst)
{
    /* Private CodeView OMF subsection types stripped when creating public symbols:
     * sstSrcModule (0x127), sstLibraries (0x128), sstAlignSym (0x125), sstStaticSym (0x134),
     * sstFileIndex (0x133), sstGlobalTypes (0x12B), sstPreComp (0x12F) */
    switch (sst) {
    case 0x125: case 0x127: case 0x128: case 0x12B: case 0x12F: case 0x133: case 0x134:
        return true;
    default:
        return false;
    }
}

static BOOL remove_private_cv_impl(char *DebugData, bool has_size, ULONG DebugSize,
                                   char **NewDebugData, ULONG *NewDebugSize)
{
    if (!DebugData || !NewDebugData || !NewDebugSize ||
        !tt_mem_writable(NewDebugData, sizeof(char *)) || !tt_mem_writable(NewDebugSize, sizeof(ULONG))) {
        return FALSE;
    }
    *NewDebugData = nullptr;
    *NewDebugSize = 0;
    if ((has_size && DebugSize < 8u) || !tt_mem_readable(DebugData, 8))
        return FALSE;

    const uint8_t *base = (const uint8_t *)DebugData;
    uint8_t sig_hdr[8];
    if (!tt_peek_copy(sig_hdr, base, 8)) return FALSE;
    /* Recognize NB09 / NB11 CodeView OMF directory blobs */
    if (memcmp(sig_hdr, "NB09", 4) != 0 && memcmp(sig_hdr, "NB11", 4) != 0)
        return FALSE;

    auto cv_range_readable = [&](uint64_t off, uint64_t len) -> bool {
        if (off > UINT32_MAX || len > UINT32_MAX || off > SIZE_MAX || len > SIZE_MAX) return false;
        if (has_size && (off > (uint64_t)DebugSize || len > (uint64_t)DebugSize - off)) return false;
        uintptr_t addr = 0, end = 0;
        if (!tt::checked_add<uintptr_t>((uintptr_t)base, (uintptr_t)off, &addr)) return false;
        if (!tt::checked_add<uintptr_t>(addr, (uintptr_t)len, &end)) return false;
        return len == 0 || tt_mem_readable((const void *)addr, (size_t)len);
    };

    uint32_t lfo_dir = rd32(sig_hdr + 4);
    if (lfo_dir < 8 || !cv_range_readable(lfo_dir, 16)) return fail(ERROR_INVALID_DATA);

    uint8_t dir_hdr[16];
    if (!tt_peek_copy(dir_hdr, base + lfo_dir, 16)) return fail(ERROR_INVALID_DATA);
    uint16_t cb_dir_hdr = rd16(dir_hdr);
    uint16_t cb_dir_entry = rd16(dir_hdr + 2);
    uint32_t c_dir = rd32(dir_hdr + 4);
    if (cb_dir_hdr < 16 || cb_dir_entry < 12)
        return fail(ERROR_INVALID_DATA);

    uint64_t dir_entries_off = 0, entries_bytes = 0;
    if (!tt::checked_add((uint64_t)lfo_dir, (uint64_t)cb_dir_hdr, &dir_entries_off) ||
        !tt::checked_mul((uint64_t)c_dir, (uint64_t)cb_dir_entry, &entries_bytes) ||
        !cv_range_readable(dir_entries_off, entries_bytes))
        return fail(ERROR_INVALID_DATA);

    struct SubEntry { uint16_t sst, imod; uint32_t lfo, cb; };
    std::vector<SubEntry> kept;
    size_t kept_cap_bytes = 0;
    if (c_dir && (!tt::checked_mul<size_t>(c_dir, sizeof(SubEntry), &kept_cap_bytes) ||
                  !tt::try_alloc_probe(kept_cap_bytes)))
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    kept.reserve(c_dir);
    uint64_t payload_total = 0;
    for (uint32_t i = 0; i < c_dir; i++) {
        uint8_t eb[12];
        if (!tt_peek_copy(eb, base + (size_t)dir_entries_off + (size_t)i * cb_dir_entry, 12))
            return fail(ERROR_INVALID_DATA);
        SubEntry e = { rd16(eb), rd16(eb + 2), rd32(eb + 4), rd32(eb + 8) };
        if (is_private_cv_subsection(e.sst)) continue;
        if (!cv_range_readable(e.lfo, e.cb))
            return fail(ERROR_INVALID_DATA);
        uint64_t padded = ((uint64_t)e.cb + 3ull) & ~3ull;
        if (!tt::checked_add(payload_total, padded, &payload_total) || payload_total > UINT32_MAX)
            return fail(ERROR_INVALID_DATA);
        kept.push_back(e);
    }

    uint64_t new_dir_off = 0, kept_bytes = 0, dir_total = 0, new_total = 0;
    if (!tt::checked_add<uint64_t>(8u, payload_total, &new_dir_off) ||
        !tt::checked_mul<uint64_t>((uint64_t)kept.size(), 12u, &kept_bytes) ||
        !tt::checked_add<uint64_t>(16u, kept_bytes, &dir_total) ||
        !tt::checked_add<uint64_t>(new_dir_off, dir_total, &new_total) ||
        new_total > UINT32_MAX || new_total > SIZE_MAX)
        return fail(ERROR_INVALID_DATA);

    typedef void *(WINAPI *valloc_t)(void *, SIZE_T, DWORD, DWORD);
    typedef BOOL  (WINAPI *vfree_t)(void *, SIZE_T, DWORD);
    auto pVAlloc = (valloc_t)IMGHLP_BUILTIN("kernel32", "VirtualAlloc");
    auto pVFree  = (vfree_t)IMGHLP_BUILTIN("kernel32", "VirtualFree");
    uint8_t *out = pVAlloc ? (uint8_t *)pVAlloc(nullptr, (SIZE_T)new_total, 0x3000 /* MEM_COMMIT|MEM_RESERVE */, 0x04 /* PAGE_READWRITE */) : nullptr;
    if (!out) return fail(ERROR_NOT_ENOUGH_MEMORY);

    memcpy(out, sig_hdr, 4);
    wr32(out + 4, (uint32_t)new_dir_off);
    uint32_t cur = 8;
    std::vector<uint32_t> new_lfos;
    size_t lfos_bytes = 0;
    if (!kept.empty() && (!tt::checked_mul<size_t>(kept.size(), sizeof(uint32_t), &lfos_bytes) ||
                          !tt::try_alloc_probe(lfos_bytes))) {
        if (pVFree) pVFree(out, 0, 0x8000 /* MEM_RELEASE */);
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    new_lfos.reserve(kept.size());
    for (const auto &e : kept) {
        new_lfos.push_back(cur);
        if (e.cb && !tt_peek_copy(out + cur, base + e.lfo, e.cb)) {
            if (pVFree) pVFree(out, 0, 0x8000 /* MEM_RELEASE */);
            return fail(ERROR_INVALID_DATA);
        }
        cur = (cur + e.cb + 3u) & ~3u;
    }
    wr16(out + new_dir_off + 0, 16);
    wr16(out + new_dir_off + 2, 12);
    wr32(out + new_dir_off + 4, (uint32_t)kept.size());
    wr32(out + new_dir_off + 8, 0);
    wr32(out + new_dir_off + 12, 0);
    for (size_t i = 0; i < kept.size(); i++) {
        uint8_t *dp = out + new_dir_off + 16u + i * 12u;
        wr16(dp + 0, kept[i].sst);
        wr16(dp + 2, kept[i].imod);
        wr32(dp + 4, new_lfos[i]);
        wr32(dp + 8, kept[i].cb);
    }
    *NewDebugData = (char *)out;
    *NewDebugSize = (ULONG)new_total;
    return TRUE;
}

static WINAPI BOOL tt_RemovePrivateCvSymbolic(char *DebugData, char **NewDebugData, ULONG *NewDebugSize)
{
    return remove_private_cv_impl(DebugData, false, 0, NewDebugData, NewDebugSize);
}

static std::string base_filename_a(const std::string &path)
{
    size_t s = path.find_last_of("\\/");
    return (s == std::string::npos) ? path : path.substr(s + 1);
}

static std::string replace_ext_dbg(const std::string &fname)
{
    size_t dot = fname.rfind('.');
    if (dot == std::string::npos) return fname + ".dbg";
    return fname.substr(0, dot) + ".dbg";
}

static WINAPI BOOL tt_SplitSymbols(char *ImageName, const char *SymbolsPath, char *SymbolFilePath, ULONG Flags)
{
    (void)SPLITSYM_REMOVE_PRIVATE_;
    (void)SPLITSYM_EXTRACT_ALL_;
    if (ImageName && !tt_mem_readable(ImageName, 1))
        return fail(0xC0000005u);
    std::string img_name, sym_path;
    if (!copy_guest_cstr(ImageName, img_name))
        return fail(ERROR_INVALID_PARAMETER);
    if (img_name.empty()) {
        tt_set_last_nt_error((NTSTATUS)0xC0000034u /* STATUS_OBJECT_NAME_NOT_FOUND */);
        return FALSE;
    }
    if (SymbolsPath && !copy_guest_cstr(SymbolsPath, sym_path))
        return fail(ERROR_INVALID_PARAMETER);
    if (SymbolFilePath && !tt_mem_writable(SymbolFilePath, 1))
        return fail(ERROR_INVALID_PARAMETER);

    LOADED_IMAGE_ li = {};
    if (!tt_MapAndLoad(img_name.c_str(), nullptr, &li, TRUE, FALSE))
        return FALSE;

    auto abort_unmod = [&](DWORD err) -> BOOL {
        li.fReadOnly = TRUE;
        tt_UnMapAndLoad(&li);
        return fail(err);
    };

    PeInfo pe;
    if (!parse_pe_mem(li.MappedAddress, li.SizeOfImage, pe, true))
        return abort_unmod(ERROR_BAD_FORMAT_);

    if (pe.characteristics & IMAGE_FILE_DEBUG_STRIPPED_)
        return abort_unmod(ERROR_ALREADY_EXISTS);

    /* Collect debug directory entries from the PE (bounded by PE section/image size) */
    struct DbgSpan { uint32_t off, size; };
    std::vector<IMAGE_DEBUG_DIRECTORY_> dbg_dirs;
    std::vector<DbgSpan> dbg_spans;
    if (pe.num_rva > DIR_DEBUG_ && pe.dirs[DIR_DEBUG_].VirtualAddress && pe.dirs[DIR_DEBUG_].Size >= sizeof(IMAGE_DEBUG_DIRECTORY_)) {
        uint64_t dbg_off = 0, dbg_end = 0;
        if (rva_to_file_offset(pe.sections, li.SizeOfImage, pe.dirs[DIR_DEBUG_].VirtualAddress, dbg_off, &dbg_end)) {
            uint64_t avail = std::min<uint64_t>(pe.dirs[DIR_DEBUG_].Size, dbg_end - dbg_off);
            uint32_t cnt = (uint32_t)(avail / sizeof(IMAGE_DEBUG_DIRECTORY_));
            size_t dirs_bytes = 0, spans_bytes = 0, meta_bytes = 0;
            if (cnt && (!tt::checked_mul<size_t>(cnt, sizeof(IMAGE_DEBUG_DIRECTORY_), &dirs_bytes) ||
                        !tt::checked_mul<size_t>(cnt, sizeof(DbgSpan), &spans_bytes) ||
                        !tt::checked_add<size_t>(dirs_bytes, spans_bytes, &meta_bytes) ||
                        !tt::try_alloc_probe(meta_bytes)))
                return abort_unmod(ERROR_NOT_ENOUGH_MEMORY);
            dbg_dirs.reserve(cnt);
            if (cnt && !tt::try_alloc_probe(spans_bytes))
                return abort_unmod(ERROR_NOT_ENOUGH_MEMORY);
            dbg_spans.reserve(cnt);
            for (uint32_t i = 0; i < cnt; i++) {
                IMAGE_DEBUG_DIRECTORY_ d;
                if (!tt_peek_copy(&d, li.MappedAddress + dbg_off + (size_t)i * sizeof(d), sizeof d))
                    return abort_unmod(ERROR_BAD_FORMAT_);
                DbgSpan sp = { 0, 0 };
                if (d.SizeOfData && d.PointerToRawData &&
                    (uint64_t)d.PointerToRawData <= li.SizeOfImage &&
                    (uint64_t)d.SizeOfData <= li.SizeOfImage - (uint64_t)d.PointerToRawData) {
                    sp.off = d.PointerToRawData;
                    sp.size = d.SizeOfData;
                }
                dbg_dirs.push_back(d);
                dbg_spans.push_back(sp);
            }
        }
    }

    /* Build destination .dbg Windows path */
    std::string base_fn = base_filename_a(img_name);
    std::string dbg_fn = replace_ext_dbg(base_fn);
    std::string out_win;
    if (sym_path.empty()) {
        size_t s = img_name.find_last_of("\\/");
        out_win = (s == std::string::npos) ? dbg_fn : (img_name.substr(0, s + 1) + dbg_fn);
    } else {
        out_win = sym_path;
        if (out_win.back() != '\\' && out_win.back() != '/') out_win.push_back('\\');
        out_win += dbg_fn;
    }

    /* Construct IMAGE_SEPARATE_DEBUG_HEADER + section headers + debug dirs + payloads */
    IMAGE_SEPARATE_DEBUG_HEADER_ hdr = {};
    hdr.Signature = IMAGE_SEPARATE_DEBUG_SIG_;
    hdr.Flags = 0;
    uint16_t machine = 0, opt_hdr_sz = 0;
    uint32_t ts = 0, cks = 0, sec_align = 0;
    if (!peek_rd16(li.MappedAddress + pe.e_lfanew + 4u, machine) ||
        !peek_rd32(li.MappedAddress + pe.e_lfanew + 8u, ts) ||
        !peek_rd32(li.MappedAddress + pe.opt_off + 64u, cks) ||
        !peek_rd32(li.MappedAddress + pe.opt_off + 32u, sec_align) ||
        !peek_rd16(li.MappedAddress + pe.e_lfanew + 20u, opt_hdr_sz))
        return abort_unmod(ERROR_BAD_FORMAT_);
    hdr.Machine = machine;
    hdr.Characteristics = pe.characteristics;
    hdr.TimeDateStamp = ts;
    hdr.CheckSum = cks;
    hdr.ImageBase = (DWORD)pe.image_base;
    hdr.SizeOfImage = pe.size_of_image;
    hdr.NumberOfSections = (DWORD)pe.sections.size();
    hdr.ExportedNamesSize = 0;
    hdr.DebugDirectorySize = (DWORD)(dbg_dirs.size() * sizeof(IMAGE_DEBUG_DIRECTORY_));
    hdr.SectionAlignment = sec_align;

    uint64_t sec_table_off = pe.opt_off + opt_hdr_sz;
    uint32_t sec_bytes = 0;
    if (!tt::checked_mul<uint32_t>((uint32_t)pe.sections.size(), 40u, &sec_bytes) ||
        sec_table_off > li.SizeOfImage || sec_bytes > li.SizeOfImage - sec_table_off)
        return abort_unmod(ERROR_BAD_FORMAT_);

    uint32_t data_off = 0;
    if (!tt::checked_add<uint32_t>((uint32_t)sizeof(hdr), sec_bytes, &data_off) ||
        !tt::checked_add<uint32_t>(data_off, hdr.DebugDirectorySize, &data_off))
        return abort_unmod(ERROR_INVALID_DATA);
    for (size_t i = 0; i < dbg_dirs.size(); i++) {
        if (dbg_spans[i].size) {
            uint32_t next_off = 0;
            if (!tt::checked_add<uint32_t>(data_off, dbg_spans[i].size, &next_off))
                return abort_unmod(ERROR_INVALID_DATA);
            dbg_dirs[i].PointerToRawData = data_off;
            dbg_dirs[i].SizeOfData = dbg_spans[i].size;
            data_off = next_off;
        } else {
            dbg_dirs[i].PointerToRawData = 0;
            dbg_dirs[i].SizeOfData = 0;
        }
    }

    tt::TryBuf dbg_blob;
    auto append_mapped = [&](uint64_t src_off, uint32_t len) -> DWORD {
        uint8_t chunk[2048];
        uint32_t pos = 0;
        while (pos < len) {
            uint32_t n = std::min<uint32_t>(len - pos, (uint32_t)sizeof chunk);
            if (!tt_peek_copy(chunk, li.MappedAddress + src_off + pos, n))
                return ERROR_BAD_FORMAT_;
            if (!dbg_blob.append(chunk, n))
                return ERROR_NOT_ENOUGH_MEMORY;
            pos += n;
        }
        return 0;
    };
    if (!dbg_blob.append(&hdr, sizeof hdr))
        return abort_unmod(ERROR_NOT_ENOUGH_MEMORY);
    if (sec_bytes) {
        if (DWORD e = append_mapped(sec_table_off, sec_bytes))
            return abort_unmod(e);
    }
    if (!dbg_dirs.empty() && !dbg_blob.append(dbg_dirs.data(), dbg_dirs.size() * sizeof(IMAGE_DEBUG_DIRECTORY_)))
        return abort_unmod(ERROR_NOT_ENOUGH_MEMORY);
    for (const auto &sp : dbg_spans) {
        if (sp.size) {
            if (DWORD e = append_mapped(sp.off, sp.size))
                return abort_unmod(e);
        }
    }

    tt::A16 out_w(out_win.c_str(), -1, tt_file_cp());
    if (!out_w.c_str()) return abort_unmod(ERROR_NOT_ENOUGH_MEMORY);
    if (DWORD e = tt_save_file(out_w.c_str(), dbg_blob.data(), dbg_blob.size()))
        return abort_unmod(e == ERROR_FILE_NOT_FOUND ? ERROR_PATH_NOT_FOUND : e);   /* (inferred) */

    if (!(Flags & SPLITSYM_SYMBOLPATH_IS_SRC_)) {
        uint16_t chars = 0;
        if (!peek_rd16(li.MappedAddress + pe.e_lfanew + 22u, chars) ||
            !poke_wr16(li.MappedAddress + pe.e_lfanew + 22u, (uint16_t)(chars | IMAGE_FILE_DEBUG_STRIPPED_)))
            return abort_unmod(ERROR_BAD_FORMAT_);
    } else {
        li.fReadOnly = TRUE;
    }

    tt_UnMapAndLoad(&li);
    if (SymbolFilePath) {
        if (!tt_mem_writable(SymbolFilePath, out_win.size() + 1)) return fail(ERROR_INSUFFICIENT_BUFFER);
        memcpy(SymbolFilePath, out_win.c_str(), out_win.size() + 1);
    }
    return TRUE;
}

static BOOL update_debug_info_file_impl(const char *ImageFileName, const char *SymbolPath,
                                        char *DebugFilePath, const void *NtHeaders,
                                        bool check_old_csum, DWORD OldChecksum)
{
    std::string img_name, sym_path;
    if (!copy_guest_cstr(ImageFileName, img_name) || !NtHeaders ||
        !tt_mem_readable(NtHeaders, 4 + sizeof(IMAGE_FILE_HEADER_) + 80)) {
        return fail(ERROR_INVALID_PARAMETER);
    }
    if (img_name.empty()) return FALSE;
    if (SymbolPath && !copy_guest_cstr(SymbolPath, sym_path))
        return fail(ERROR_INVALID_PARAMETER);
    if (DebugFilePath && !tt_mem_writable(DebugFilePath, 1))
        return fail(ERROR_INVALID_PARAMETER);

    std::string base_fn = base_filename_a(img_name);
    std::string dbg_fn = replace_ext_dbg(base_fn);
    std::vector<std::string> candidates;
    if (!sym_path.empty()) {
        size_t pos = 0;
        while (pos <= sym_path.size()) {
            size_t semi = sym_path.find(';', pos);
            std::string dir = (semi == std::string::npos) ? sym_path.substr(pos) : sym_path.substr(pos, semi - pos);
            if (!dir.empty()) {
                if (dir.back() != '\\' && dir.back() != '/') dir.push_back('\\');
                candidates.push_back(dir + dbg_fn);
            }
            if (semi == std::string::npos) break;
            pos = semi + 1;
        }
    }
    size_t slash = img_name.find_last_of("\\/");
    candidates.push_back((slash == std::string::npos) ? dbg_fn : (img_name.substr(0, slash + 1) + dbg_fn));

    std::string found_win, found_unix;
    for (const auto &c : candidates) {
        tt::AU cu(c.c_str(), tt_file_cp());
        char *u = cu.c_str() ? tt_win_to_unix(cu.c_str()) : nullptr;
        if (!u) continue;
        struct stat st;
        if (stat(u, &st) == 0 && S_ISREG(st.st_mode)) {
            found_win = c;
            found_unix = u;
            free(u);
            break;
        }
        free(u);
    }
    if (found_unix.empty()) {
        tt_set_last_nt_error((NTSTATUS)0xC000003Au /* STATUS_OBJECT_PATH_NOT_FOUND */);
        return FALSE;
    }

    const uint8_t *nt = (const uint8_t *)NtHeaders;
    if (rd32(nt) != IMAGE_NT_SIG_) return fail(ERROR_BAD_FORMAT_);
    WORD opt_magic = rd16(nt + 24);
    if (opt_magic != IMAGE_OPT32_MAGIC_ && opt_magic != IMAGE_OPT64_MAGIC_)
        return fail(ERROR_BAD_FORMAT_);

    DWORD new_ts = rd32(nt + 8);
    DWORD new_imgbase = (opt_magic == IMAGE_OPT64_MAGIC_) ? (DWORD)rd64(nt + 24 + 24) : rd32(nt + 24 + 28);
    DWORD new_imgsz = rd32(nt + 24 + 56);
    DWORD new_csum = rd32(nt + 24 + 64);

    int fd;
    do { fd = open(found_unix.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return fail(ERROR_ACCESS_DENIED);
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return fail(ERROR_ACCESS_DENIED);
    }

    IMAGE_SEPARATE_DEBUG_HEADER_ hdr = {};
    if (!tt_pread_all(fd, &hdr, sizeof hdr, 0) || hdr.Signature != IMAGE_SEPARATE_DEBUG_SIG_) {
        close(fd);
        return fail(ERROR_BAD_FORMAT_);
    }
    if (check_old_csum && OldChecksum != 0 && hdr.CheckSum != OldChecksum) {
        close(fd);
        return fail(ERROR_INVALID_DATA);
    }

    hdr.TimeDateStamp = new_ts;
    hdr.CheckSum = new_csum;
    hdr.ImageBase = new_imgbase;
    hdr.SizeOfImage = new_imgsz;

    bool wrote_hdr = tt_pwrite_all(fd, &hdr, sizeof hdr, 0);
    close(fd);
    if (!wrote_hdr) return fail(29 /* ERROR_WRITE_FAULT */);

    if (DebugFilePath) {
        if (!tt_mem_writable(DebugFilePath, found_win.size() + 1)) return fail(ERROR_INSUFFICIENT_BUFFER);
        memcpy(DebugFilePath, found_win.c_str(), found_win.size() + 1);
    }
    return TRUE;
}

static WINAPI BOOL tt_UpdateDebugInfoFile(const char *ImageFileName, const char *SymbolPath,
                                          char *DebugFilePath, void *NtHeaders)
{
    return update_debug_info_file_impl(ImageFileName, SymbolPath, DebugFilePath, NtHeaders, false, 0);
}

static WINAPI BOOL tt_UpdateDebugInfoFileEx(const char *ImageFileName, const char *SymbolPath,
                                            char *DebugFilePath, void *NtHeaders, DWORD OldChecksum)
{
    return update_debug_info_file_impl(ImageFileName, SymbolPath, DebugFilePath, NtHeaders, true, OldChecksum);
}

static WINAPI BOOL tt_ImageGetCertificateDataEx(HANDLE FileHandle, DWORD CertificateIndex,
                                                WIN_CERTIFICATE_ *Certificate, DWORD *RequiredLength, DWORD *Flags)
{
    if (Flags && tt_mem_writable(Flags, sizeof(DWORD))) *Flags = 0;
    return tt_ImageGetCertificateData(FileHandle, CertificateIndex, Certificate, RequiredLength);
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI BOOL tt_IsBufferCleanOfInvalidMarkers(const void *buf, DWORD size, DWORD *out_invalid_marker)
{
    if (!out_invalid_marker || !tt_mem_writable(out_invalid_marker, sizeof(DWORD))) {
        ULONG_PTR info[2] = { 1, (ULONG_PTR)out_invalid_marker };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return FALSE;
    }
    if (size && (!buf || !tt_mem_readable(buf, size))) {
        ULONG_PTR info[2] = { 0, (ULONG_PTR)buf };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return FALSE;
    }
    *out_invalid_marker = 0;
    return TRUE;
}
static WINAPI BOOL tt_RemovePrivateCvSymbolicEx(char *DebugData, ULONG DebugSize, char **NewDebugData, ULONG *NewDebugSize)
{
    return remove_private_cv_impl(DebugData, true, DebugSize, NewDebugData, NewDebugSize);
}

} /* namespace */

TT_EXPORTS("imagehlp", imagehlp_ext,
    TT_X(ImageEnumerateCertificates),
    TT_X(ImageGetCertificateHeader),
    TT_X(ImageGetCertificateData),
    TT_X(ImageGetCertificateDataEx),
    TT_X(ImageGetDigestStream),
    TT_X(ImageAddCertificate),
    TT_X(ImageRemoveCertificate),
    TT_X(IsBufferCleanOfInvalidMarkers),
    TT_X(MapAndLoad),
    TT_X(UnMapAndLoad),
    TT_X(ImageLoad),
    TT_X(ImageUnload),
    TT_X(GetImageConfigInformation),
    TT_X(SetImageConfigInformation),
    TT_X(GetImageUnusedHeaderBytes),
    TT_X(TouchFileTimes),
    TT_X(BindImage),
    TT_X(BindImageEx),
    TT_X(ReBaseImage),
    TT_X(ReBaseImage64),
    TT_X(RemoveRelocations),
    TT_X(RemovePrivateCvSymbolic),
    TT_X(RemovePrivateCvSymbolicEx),
    TT_X(SplitSymbols),
    TT_X(UpdateDebugInfoFile),
    TT_X(UpdateDebugInfoFileEx))
