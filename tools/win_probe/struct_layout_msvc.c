/*
 * Automated MSVC Windows SDK struct layout oracle (x64 & x86).
 *
 * Output format (TSV to stdout):
 *   # arch=x64|x86 compiler=msvc|mingw ptr=8|4
 *   <struct_name>\t<sizeof>\t<field1>:<off1>,<field2>:<off2>,...
 *
 * Build on Windows (MSVC x64/x86, C++ mode enables d2d1.h/dwrite.h):
 *   cl /nologo /O2 /TP /Fe:layout.exe tools\win_probe\struct_layout_msvc.c
 *   cl /nologo /O2 /TP /DPROBE_WINHTTP_ONLY /Fe:layout_wh.exe tools\win_probe\struct_layout_msvc.c
 *
 * Also valid C11 for quick local cross-compiler syntax verification:
 *   x86_64-w64-mingw32-gcc -O2 -Wall -Wextra -o /tmp/l64.exe tools/win_probe/struct_layout_msvc.c
 *   i686-w64-mingw32-gcc   -O2 -Wall -Wextra -o /tmp/l32.exe tools/win_probe/struct_layout_msvc.c
 */

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#ifndef DIRECTINPUT_VERSION
#define DIRECTINPUT_VERSION 0x0800
#endif
#ifndef CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#endif

#include <stddef.h>
#include <stdio.h>

#ifdef PROBE_WINHTTP_ONLY
/* winhttp.h and wininet.h collide on HTTP_VERSION_INFO / INTERNET_SCHEME;
 * build with -DPROBE_WINHTTP_ONLY as a second tiny pass and append stdout. */
#include <windows.h>
#include <winhttp.h>
#else
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <dinput.h>
#include <xinput.h>
#include <winternl.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <shlobj.h>
#include <ole2.h>
#include <oleauto.h>
#include <ocidl.h>
#include <propsys.h>
#include <rpc.h>
#include <rpcndr.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <sspi.h>
#include <wintrust.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <dsound.h>
#include <dshow.h>
#include <mfobjects.h>
#include <mftransform.h>
#include <mfidl.h>
#include <wincodec.h>
#if defined(__cplusplus) || !defined(_MSC_VER)
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#endif
#include <setupapi.h>
#include <iphlpapi.h>
#include <wininet.h>
#include <dbghelp.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <richedit.h>
#include <uxtheme.h>
#include <winsvc.h>
#include <audioclient.h>
#endif

#define S_BEGIN(T) do { \
    typedef T _cur_t; \
    int _f = 0; \
    printf("%s\t%lu\t", #T, (unsigned long)sizeof(_cur_t));

#define F(m) do { \
    if (_f++) putchar(','); \
    printf("%s:%lu", #m, (unsigned long)offsetof(_cur_t, m)); \
} while (0)

#define FN(label, expr) do { \
    if (_f++) putchar(','); \
    printf("%s:%lu", label, (unsigned long)offsetof(_cur_t, expr)); \
} while (0)

#define S_END() \
    (void)_f; \
    putchar('\n'); \
} while (0)

#ifdef PROBE_WINHTTP_ONLY

static void probe_winhttp(void) {
    S_BEGIN(WINHTTP_CURRENT_USER_IE_PROXY_CONFIG)
        F(fAutoDetect); F(lpszAutoConfigUrl); F(lpszProxy); F(lpszProxyBypass);
    S_END();
    S_BEGIN(WINHTTP_PROXY_INFO)
        F(dwAccessType); F(lpszProxy); F(lpszProxyBypass);
    S_END();
    S_BEGIN(WINHTTP_AUTOPROXY_OPTIONS)
        F(dwFlags); F(dwAutoDetectFlags); F(lpszAutoConfigUrl); F(lpvReserved); F(dwReserved); F(fAutoLogonIfChallenged);
    S_END();
    S_BEGIN(WINHTTP_ASYNC_RESULT)
        F(dwResult); F(dwError);
    S_END();
    S_BEGIN(WINHTTP_CERTIFICATE_INFO)
        F(ftExpiry); F(ftStart); F(lpszSubjectInfo); F(lpszIssuerInfo); F(lpszProtocolName);
        F(lpszSignatureAlgName); F(lpszEncryptionAlgName); F(dwKeySize);
    S_END();
    S_BEGIN(URL_COMPONENTSW)
        F(dwStructSize); F(lpszScheme); F(dwSchemeLength); F(nScheme); F(lpszHostName); F(dwHostNameLength);
        F(nPort); F(lpszUserName); F(dwUserNameLength); F(lpszPassword); F(dwPasswordLength);
        F(lpszUrlPath); F(dwUrlPathLength); F(lpszExtraInfo); F(dwExtraInfoLength);
    S_END();
}

int main(void) {
    probe_winhttp();
    return 0;
}

#else

static void probe_nt_and_kernel(void) {
    /* NT core structures from <winternl.h> & <winnt.h> */
    S_BEGIN(UNICODE_STRING)
        F(Length); F(MaximumLength); F(Buffer);
    S_END();
    S_BEGIN(ANSI_STRING)
        F(Length); F(MaximumLength); F(Buffer);
    S_END();
    S_BEGIN(LIST_ENTRY)
        F(Flink); F(Blink);
    S_END();
    S_BEGIN(SLIST_ENTRY)
        F(Next);
    S_END();
    S_BEGIN(SLIST_HEADER)
        F(Alignment);
    S_END();
    S_BEGIN(NT_TIB)
        F(ExceptionList); F(StackBase); F(StackLimit); F(SubSystemTib); F(FiberData); F(ArbitraryUserPointer); F(Self);
    S_END();
    S_BEGIN(OBJECT_ATTRIBUTES)
        F(Length); F(RootDirectory); F(ObjectName); F(Attributes); F(SecurityDescriptor); F(SecurityQualityOfService);
    S_END();
    S_BEGIN(IO_STATUS_BLOCK)
        F(Status); F(Pointer); F(Information);
    S_END();
    S_BEGIN(CLIENT_ID)
        F(UniqueProcess); F(UniqueThread);
    S_END();
    S_BEGIN(PEB_LDR_DATA)
        F(Reserved1); F(Reserved2); F(InMemoryOrderModuleList);
    S_END();
    S_BEGIN(LDR_DATA_TABLE_ENTRY)
        F(InMemoryOrderLinks); F(DllBase); F(FullDllName); F(CheckSum); F(TimeDateStamp);
    S_END();
    S_BEGIN(RTL_USER_PROCESS_PARAMETERS)
        F(Reserved1); F(Reserved2); F(ImagePathName); F(CommandLine);
    S_END();
    S_BEGIN(PEB)
        F(BeingDebugged); F(Ldr); F(ProcessParameters); F(PostProcessInitRoutine); F(SessionId);
    S_END();
    S_BEGIN(TEB)
        F(ProcessEnvironmentBlock); F(TlsSlots); F(ReservedForOle); F(TlsExpansionSlots);
    S_END();
    S_BEGIN(PROCESS_BASIC_INFORMATION)
#ifdef _MSC_VER
        FN("ExitStatus", Reserved1); F(PebBaseAddress); FN("AffinityMask", Reserved2[0]);
        FN("BasePriority", Reserved2[1]); F(UniqueProcessId); FN("InheritedFromUniqueProcessId", Reserved3);
#else
        F(ExitStatus); F(PebBaseAddress); F(AffinityMask); F(BasePriority); F(UniqueProcessId); F(InheritedFromUniqueProcessId);
#endif
    S_END();
    S_BEGIN(SYSTEM_BASIC_INFORMATION)
        F(Reserved1); F(NumberOfProcessors);
    S_END();
    S_BEGIN(SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION)
        F(IdleTime); F(KernelTime); F(UserTime); F(Reserved1); F(Reserved2);
    S_END();
    S_BEGIN(SYSTEM_PROCESS_INFORMATION)
        F(NextEntryOffset); F(NumberOfThreads);
        F(ImageName); F(BasePriority); F(UniqueProcessId); F(HandleCount); F(SessionId);
        F(PrivatePageCount);
    S_END();
    S_BEGIN(SYSTEM_TIMEOFDAY_INFORMATION)
        F(Reserved1);
    S_END();
    S_BEGIN(SYSTEM_PERFORMANCE_INFORMATION)
#ifdef _MSC_VER
        F(Reserved1);
#endif
    S_END();
    S_BEGIN(SYSTEM_REGISTRY_QUOTA_INFORMATION)
        F(RegistryQuotaAllowed); F(RegistryQuotaUsed); F(Reserved1);
    S_END();
    S_BEGIN(PUBLIC_OBJECT_BASIC_INFORMATION)
        F(Attributes); F(GrantedAccess); F(HandleCount); F(PointerCount); F(Reserved);
    S_END();
    S_BEGIN(PUBLIC_OBJECT_TYPE_INFORMATION)
        F(TypeName); F(Reserved);
    S_END();

    /* Exceptions, context, memory, sync, PE headers */
    S_BEGIN(EXCEPTION_RECORD)
        F(ExceptionCode); F(ExceptionFlags); F(ExceptionRecord); F(ExceptionAddress);
        F(NumberParameters); F(ExceptionInformation);
    S_END();
    S_BEGIN(EXCEPTION_POINTERS)
        F(ExceptionRecord); F(ContextRecord);
    S_END();
    S_BEGIN(CONTEXT)
#ifdef _WIN64
        F(P1Home); F(ContextFlags); F(MxCsr); F(SegCs); F(EFlags); F(Dr0);
        F(Rax); F(Rcx); F(Rdx); F(Rbx); F(Rsp); F(Rbp); F(Rsi); F(Rdi);
        F(R8); F(R15); F(Rip); F(FltSave); F(VectorRegister); F(LastBranchToRip);
#else
        F(ContextFlags); F(Dr0); F(FloatSave); F(SegGs); F(Edi); F(Esi);
        F(Ebx); F(Edx); F(Ecx); F(Eax); F(Ebp); F(Eip); F(SegCs); F(EFlags);
        F(Esp); F(SegSs); F(ExtendedRegisters);
#endif
    S_END();
#ifdef _WIN64
    S_BEGIN(WOW64_CONTEXT)
        F(ContextFlags); F(Dr0); F(FloatSave); F(SegGs); F(Edi); F(Esi);
        F(Ebx); F(Edx); F(Ecx); F(Eax); F(Ebp); F(Eip); F(SegCs); F(EFlags);
        F(Esp); F(SegSs); F(ExtendedRegisters);
    S_END();
    S_BEGIN(RUNTIME_FUNCTION)
        F(BeginAddress); F(EndAddress); F(UnwindData);
    S_END();
    S_BEGIN(DISPATCHER_CONTEXT)
        F(ControlPc); F(ImageBase); F(FunctionEntry); F(EstablisherFrame);
        F(TargetIp); F(ContextRecord); F(LanguageHandler); F(HandlerData);
        F(HistoryTable); F(ScopeIndex);
    S_END();
#else
    S_BEGIN(FLOATING_SAVE_AREA)
        F(ControlWord); F(StatusWord); F(TagWord); F(ErrorOffset); F(ErrorSelector);
        F(DataOffset); F(DataSelector); F(RegisterArea);
#ifdef _MSC_VER
        FN("Cr0NpxState", Spare0);
#else
        F(Cr0NpxState);
#endif
    S_END();
#endif
    S_BEGIN(MEMORY_BASIC_INFORMATION)
        F(BaseAddress); F(AllocationBase); F(AllocationProtect);
#ifdef _WIN64
        F(PartitionId);
#endif
        F(RegionSize); F(State); F(Protect); F(Type);
    S_END();
    S_BEGIN(MEMORY_BASIC_INFORMATION32)
        F(BaseAddress); F(AllocationBase); F(AllocationProtect); F(RegionSize); F(State); F(Protect); F(Type);
    S_END();
    S_BEGIN(MEMORY_BASIC_INFORMATION64)
        F(BaseAddress); F(AllocationBase); F(AllocationProtect); F(RegionSize); F(State); F(Protect); F(Type);
    S_END();
    S_BEGIN(RTL_CRITICAL_SECTION)
        F(DebugInfo); F(LockCount); F(RecursionCount); F(OwningThread); F(LockSemaphore); F(SpinCount);
    S_END();
    S_BEGIN(RTL_CRITICAL_SECTION_DEBUG)
        F(Type); F(CreatorBackTraceIndex); F(CriticalSection); F(ProcessLocksList);
        F(EntryCount); F(ContentionCount); F(Flags);
    S_END();
    S_BEGIN(IMAGE_DOS_HEADER)
        F(e_magic); F(e_cblp); F(e_lfarlc); F(e_lfanew);
    S_END();
    S_BEGIN(IMAGE_FILE_HEADER)
        F(Machine); F(NumberOfSections); F(TimeDateStamp); F(PointerToSymbolTable);
        F(NumberOfSymbols); F(SizeOfOptionalHeader); F(Characteristics);
    S_END();
    S_BEGIN(IMAGE_OPTIONAL_HEADER32)
        F(Magic); F(AddressOfEntryPoint); F(ImageBase); F(SectionAlignment); F(FileAlignment);
        F(SizeOfImage); F(SizeOfHeaders); F(CheckSum); F(Subsystem); F(DllCharacteristics);
        F(SizeOfStackReserve); F(NumberOfRvaAndSizes); F(DataDirectory);
    S_END();
    S_BEGIN(IMAGE_OPTIONAL_HEADER64)
        F(Magic); F(AddressOfEntryPoint); F(ImageBase); F(SectionAlignment); F(FileAlignment);
        F(SizeOfImage); F(SizeOfHeaders); F(CheckSum); F(Subsystem); F(DllCharacteristics);
        F(SizeOfStackReserve); F(NumberOfRvaAndSizes); F(DataDirectory);
    S_END();
    S_BEGIN(IMAGE_NT_HEADERS)
        F(Signature); F(FileHeader); F(OptionalHeader);
    S_END();
    S_BEGIN(IMAGE_SECTION_HEADER)
        F(Name); F(Misc); F(VirtualAddress); F(SizeOfRawData); F(PointerToRawData); F(Characteristics);
    S_END();
    S_BEGIN(IMAGE_EXPORT_DIRECTORY)
        F(Characteristics); F(TimeDateStamp); F(Name); F(Base); F(NumberOfFunctions);
        F(NumberOfNames); F(AddressOfFunctions); F(AddressOfNames); F(AddressOfNameOrdinals);
    S_END();
    S_BEGIN(IMAGE_IMPORT_DESCRIPTOR)
        F(OriginalFirstThunk); F(TimeDateStamp); F(ForwarderChain); F(Name); F(FirstThunk);
    S_END();
    S_BEGIN(IMAGE_TLS_DIRECTORY)
        F(StartAddressOfRawData); F(EndAddressOfRawData); F(AddressOfIndex);
        F(AddressOfCallBacks); F(SizeOfZeroFill); F(Characteristics);
    S_END();
    S_BEGIN(IMAGE_LOAD_CONFIG_DIRECTORY)
        F(Size); F(TimeDateStamp); F(SecurityCookie); F(SEHandlerTable); F(GuardCFCheckFunctionPointer);
    S_END();

    /* Win32 Core / File / Process / Sync / Console / Security / Service */
    S_BEGIN(OVERLAPPED)
        F(Internal); F(InternalHigh); F(Offset); F(OffsetHigh); F(Pointer); F(hEvent);
    S_END();
    S_BEGIN(OVERLAPPED_ENTRY)
        F(lpCompletionKey); F(lpOverlapped); F(Internal); F(dwNumberOfBytesTransferred);
    S_END();
    S_BEGIN(FILETIME)
        F(dwLowDateTime); F(dwHighDateTime);
    S_END();
    S_BEGIN(SYSTEMTIME)
        F(wYear); F(wMonth); F(wDayOfWeek); F(wDay); F(wHour); F(wMinute); F(wSecond); F(wMilliseconds);
    S_END();
    S_BEGIN(TIME_ZONE_INFORMATION)
        F(Bias); F(StandardName); F(StandardDate); F(StandardBias);
        F(DaylightName); F(DaylightDate); F(DaylightBias);
    S_END();
    S_BEGIN(DYNAMIC_TIME_ZONE_INFORMATION)
        F(Bias); F(StandardName); F(StandardDate); F(StandardBias);
        F(DaylightName); F(DaylightDate); F(DaylightBias);
        F(TimeZoneKeyName); F(DynamicDaylightTimeDisabled);
    S_END();
    S_BEGIN(LARGE_INTEGER)
        F(QuadPart); FN("LowPart", u.LowPart); FN("HighPart", u.HighPart);
    S_END();
    S_BEGIN(WIN32_FIND_DATAW)
        F(dwFileAttributes); F(ftCreationTime); F(ftLastAccessTime); F(ftLastWriteTime);
        F(nFileSizeHigh); F(nFileSizeLow); F(dwReserved0); F(dwReserved1);
        F(cFileName); F(cAlternateFileName);
    S_END();
    S_BEGIN(WIN32_FIND_DATAA)
        F(dwFileAttributes); F(ftCreationTime); F(ftLastAccessTime); F(ftLastWriteTime);
        F(nFileSizeHigh); F(nFileSizeLow); F(dwReserved0); F(dwReserved1);
        F(cFileName); F(cAlternateFileName);
    S_END();
    S_BEGIN(BY_HANDLE_FILE_INFORMATION)
        F(dwFileAttributes); F(ftCreationTime); F(ftLastAccessTime); F(ftLastWriteTime);
        F(dwVolumeSerialNumber); F(nFileSizeHigh); F(nFileSizeLow);
        F(nNumberOfLinks); F(nFileIndexHigh); F(nFileIndexLow);
    S_END();
    S_BEGIN(WIN32_FILE_ATTRIBUTE_DATA)
        F(dwFileAttributes); F(ftCreationTime); F(ftLastAccessTime); F(ftLastWriteTime);
        F(nFileSizeHigh); F(nFileSizeLow);
    S_END();
    S_BEGIN(WIN32_STREAM_ID)
        F(dwStreamId); F(dwStreamAttributes); F(Size); F(dwStreamNameSize); F(cStreamName);
    S_END();
    S_BEGIN(FILE_NOTIFY_INFORMATION)
        F(NextEntryOffset); F(Action); F(FileNameLength); F(FileName);
    S_END();
    S_BEGIN(FILE_BASIC_INFO)
        F(CreationTime); F(LastAccessTime); F(LastWriteTime); F(ChangeTime); F(FileAttributes);
    S_END();
    S_BEGIN(FILE_STANDARD_INFO)
        F(AllocationSize); F(EndOfFile); F(NumberOfLinks); F(DeletePending); F(Directory);
    S_END();
    S_BEGIN(FILE_NAME_INFO)
        F(FileNameLength); F(FileName);
    S_END();
    S_BEGIN(FILE_RENAME_INFO)
        F(ReplaceIfExists); F(RootDirectory); F(FileNameLength); F(FileName);
    S_END();
    S_BEGIN(FILE_DISPOSITION_INFO)
        F(DeleteFile);
    S_END();
    S_BEGIN(FILE_ALLOCATION_INFO)
        F(AllocationSize);
    S_END();
    S_BEGIN(FILE_END_OF_FILE_INFO)
        F(EndOfFile);
    S_END();
    S_BEGIN(FILE_STREAM_INFO)
        F(NextEntryOffset); F(StreamNameLength); F(StreamSize); F(StreamAllocationSize); F(StreamName);
    S_END();
    S_BEGIN(FILE_COMPRESSION_INFO)
        F(CompressedFileSize); F(CompressionFormat); F(CompressionUnitShift);
        F(ChunkShift); F(ClusterShift); F(Reserved);
    S_END();
    S_BEGIN(FILE_ATTRIBUTE_TAG_INFO)
        F(FileAttributes); F(ReparseTag);
    S_END();
    S_BEGIN(FILE_ID_BOTH_DIR_INFO)
        F(NextEntryOffset); F(FileIndex); F(CreationTime); F(LastAccessTime); F(LastWriteTime);
        F(ChangeTime); F(EndOfFile); F(AllocationSize); F(FileAttributes); F(FileNameLength);
        F(EaSize); F(ShortNameLength); F(ShortName); F(FileId); F(FileName);
    S_END();
    S_BEGIN(FILE_FULL_DIR_INFO)
        F(NextEntryOffset); F(FileIndex); F(CreationTime); F(LastAccessTime); F(LastWriteTime);
        F(ChangeTime); F(EndOfFile); F(AllocationSize); F(FileAttributes); F(FileNameLength);
        F(EaSize); F(FileName);
    S_END();
    S_BEGIN(FILE_ALIGNMENT_INFO)
        F(AlignmentRequirement);
    S_END();
    S_BEGIN(FILE_ID_INFO)
        F(VolumeSerialNumber); F(FileId);
    S_END();
    S_BEGIN(STARTUPINFOW)
        F(cb); F(lpReserved); F(lpDesktop); F(lpTitle); F(dwX); F(dwY); F(dwXSize); F(dwYSize);
        F(dwXCountChars); F(dwYCountChars); F(dwFillAttribute); F(dwFlags); F(wShowWindow);
        F(cbReserved2); F(lpReserved2); F(hStdInput); F(hStdOutput); F(hStdError);
    S_END();
    S_BEGIN(STARTUPINFOA)
        F(cb); F(lpReserved); F(lpDesktop); F(lpTitle); F(dwX); F(dwY); F(dwXSize); F(dwYSize);
        F(dwFlags); F(wShowWindow); F(cbReserved2); F(lpReserved2); F(hStdInput); F(hStdOutput); F(hStdError);
    S_END();
    S_BEGIN(STARTUPINFOEXW)
        F(StartupInfo); F(lpAttributeList);
    S_END();
    S_BEGIN(PROCESS_INFORMATION)
        F(hProcess); F(hThread); F(dwProcessId); F(dwThreadId);
    S_END();
    S_BEGIN(SECURITY_ATTRIBUTES)
        F(nLength); F(lpSecurityDescriptor); F(bInheritHandle);
    S_END();
    S_BEGIN(SYSTEM_INFO)
        F(wProcessorArchitecture); F(dwPageSize); F(lpMinimumApplicationAddress);
        F(lpMaximumApplicationAddress); F(dwActiveProcessorMask); F(dwNumberOfProcessors);
        F(dwProcessorType); F(dwAllocationGranularity); F(wProcessorLevel); F(wProcessorRevision);
    S_END();
    S_BEGIN(MEMORYSTATUSEX)
        F(dwLength); F(dwMemoryLoad); F(ullTotalPhys); F(ullAvailPhys); F(ullTotalPageFile);
        F(ullAvailPageFile); F(ullTotalVirtual); F(ullAvailVirtual); F(ullAvailExtendedVirtual);
    S_END();
    S_BEGIN(OSVERSIONINFOW)
        F(dwOSVersionInfoSize); F(dwMajorVersion); F(dwMinorVersion); F(dwBuildNumber);
        F(dwPlatformId); F(szCSDVersion);
    S_END();
    S_BEGIN(OSVERSIONINFOA)
        F(dwOSVersionInfoSize); F(dwMajorVersion); F(dwMinorVersion); F(dwBuildNumber);
        F(dwPlatformId); F(szCSDVersion);
    S_END();
    S_BEGIN(OSVERSIONINFOEXW)
        F(dwOSVersionInfoSize); F(dwMajorVersion); F(dwMinorVersion); F(dwBuildNumber);
        F(dwPlatformId); F(szCSDVersion); F(wServicePackMajor); F(wServicePackMinor);
        F(wSuiteMask); F(wProductType); F(wReserved);
    S_END();
    S_BEGIN(OSVERSIONINFOEXA)
        F(dwOSVersionInfoSize); F(dwMajorVersion); F(dwMinorVersion); F(dwBuildNumber);
        F(dwPlatformId); F(szCSDVersion); F(wServicePackMajor); F(wServicePackMinor);
        F(wSuiteMask); F(wProductType); F(wReserved);
    S_END();
    S_BEGIN(IO_COUNTERS)
        F(ReadOperationCount); F(WriteOperationCount); F(OtherOperationCount);
        F(ReadTransferCount); F(WriteTransferCount); F(OtherTransferCount);
    S_END();
    S_BEGIN(JOBOBJECT_BASIC_LIMIT_INFORMATION)
        F(PerProcessUserTimeLimit); F(PerJobUserTimeLimit); F(LimitFlags);
        F(MinimumWorkingSetSize); F(MaximumWorkingSetSize); F(ActiveProcessLimit);
        F(Affinity); F(PriorityClass); F(SchedulingClass);
    S_END();
    S_BEGIN(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)
        F(BasicLimitInformation); F(IoInfo); F(ProcessMemoryLimit); F(JobMemoryLimit);
        F(PeakProcessMemoryUsed); F(PeakJobMemoryUsed);
    S_END();
    S_BEGIN(SYSTEM_LOGICAL_PROCESSOR_INFORMATION)
        F(ProcessorMask); F(Relationship); F(ProcessorCore); F(NumaNode); F(Cache); F(Reserved);
    S_END();
    S_BEGIN(PROCESSOR_NUMBER)
        F(Group); F(Number); F(Reserved);
    S_END();
    S_BEGIN(GROUP_AFFINITY)
        F(Mask); F(Group); F(Reserved);
    S_END();
    S_BEGIN(DCB)
        F(DCBlength); F(BaudRate); F(wReserved); F(XonLim); F(XoffLim);
        F(ByteSize); F(Parity); F(StopBits); F(XonChar); F(XoffChar);
        F(ErrorChar); F(EofChar); F(EvtChar); F(wReserved1);
    S_END();
    S_BEGIN(COMMTIMEOUTS)
        F(ReadIntervalTimeout); F(ReadTotalTimeoutMultiplier); F(ReadTotalTimeoutConstant);
        F(WriteTotalTimeoutMultiplier); F(WriteTotalTimeoutConstant);
    S_END();
    S_BEGIN(COMSTAT)
        F(cbInQue); F(cbOutQue);
    S_END();
    S_BEGIN(CONSOLE_SCREEN_BUFFER_INFO)
        F(dwSize); F(dwCursorPosition); F(wAttributes); F(srWindow); F(dwMaximumWindowSize);
    S_END();
    S_BEGIN(INPUT_RECORD)
        F(EventType); F(Event);
    S_END();
    S_BEGIN(KEY_EVENT_RECORD)
        F(bKeyDown); F(wRepeatCount); F(wVirtualKeyCode); F(wVirtualScanCode); F(uChar); F(dwControlKeyState);
    S_END();
    S_BEGIN(MOUSE_EVENT_RECORD)
        F(dwMousePosition); F(dwButtonState); F(dwControlKeyState); F(dwEventFlags);
    S_END();
    S_BEGIN(DEBUG_EVENT)
        F(dwDebugEventCode); F(dwProcessId); F(dwThreadId); F(u);
    S_END();
    S_BEGIN(SECURITY_DESCRIPTOR)
        F(Revision); F(Sbz1); F(Control); F(Owner); F(Group); F(Sacl); F(Dacl);
    S_END();
    S_BEGIN(SECURITY_DESCRIPTOR_RELATIVE)
        F(Revision); F(Sbz1); F(Control); F(Owner); F(Group); F(Sacl); F(Dacl);
    S_END();
    S_BEGIN(ACL)
        F(AclRevision); F(Sbz1); F(AclSize); F(AceCount); F(Sbz2);
    S_END();
    S_BEGIN(ACCESS_ALLOWED_ACE)
        F(Header); F(Mask); F(SidStart);
    S_END();
    S_BEGIN(SID_AND_ATTRIBUTES)
        F(Sid); F(Attributes);
    S_END();
    S_BEGIN(LUID_AND_ATTRIBUTES)
        F(Luid); F(Attributes);
    S_END();
    S_BEGIN(TOKEN_PRIVILEGES)
        F(PrivilegeCount); F(Privileges);
    S_END();
    S_BEGIN(TOKEN_GROUPS)
        F(GroupCount); F(Groups);
    S_END();
    S_BEGIN(TOKEN_STATISTICS)
        F(TokenId); F(AuthenticationId); F(ExpirationTime); F(TokenType);
        F(ImpersonationLevel); F(DynamicCharged); F(DynamicAvailable);
        F(GroupCount); F(PrivilegeCount); F(ModifiedId);
    S_END();
    S_BEGIN(SERVICE_STATUS)
        F(dwServiceType); F(dwCurrentState); F(dwControlsAccepted); F(dwWin32ExitCode);
        F(dwServiceSpecificExitCode); F(dwCheckPoint); F(dwWaitHint);
    S_END();
    S_BEGIN(SERVICE_STATUS_PROCESS)
        F(dwServiceType); F(dwCurrentState); F(dwControlsAccepted); F(dwWin32ExitCode);
        F(dwServiceSpecificExitCode); F(dwCheckPoint); F(dwWaitHint); F(dwProcessId); F(dwServiceFlags);
    S_END();
    S_BEGIN(QUERY_SERVICE_CONFIGW)
        F(dwServiceType); F(dwStartType); F(dwErrorControl); F(lpBinaryPathName);
        F(lpLoadOrderGroup); F(dwTagId); F(lpDependencies); F(lpServiceStartName); F(lpDisplayName);
    S_END();
    S_BEGIN(ENUM_SERVICE_STATUSW)
        F(lpServiceName); F(lpDisplayName); F(ServiceStatus);
    S_END();
    S_BEGIN(ENUM_SERVICE_STATUS_PROCESSW)
        F(lpServiceName); F(lpDisplayName); F(ServiceStatusProcess);
    S_END();
}

static void probe_com_ole_rpc(void) {
    S_BEGIN(GUID)
        F(Data1); F(Data2); F(Data3); F(Data4);
    S_END();
    S_BEGIN(PROPERTYKEY)
        F(fmtid); F(pid);
    S_END();
    S_BEGIN(STATSTG)
        F(pwcsName); F(type); F(cbSize); F(mtime); F(ctime); F(atime);
        F(grfMode); F(grfLocksSupported); F(clsid); F(grfStateBits); F(reserved);
    S_END();
    S_BEGIN(VARIANT)
        F(vt); F(wReserved1); F(wReserved2); F(wReserved3); F(llVal); F(dblVal); F(bstrVal); F(pdispVal); F(parray);
    S_END();
    S_BEGIN(PROPVARIANT)
        F(vt); F(wReserved1); F(wReserved2); F(wReserved3); F(hVal); F(dblVal); F(pwszVal); F(blob); F(calpwstr);
    S_END();
    S_BEGIN(DECIMAL)
        F(wReserved); F(scale); F(sign); F(Hi32); F(Lo64);
    S_END();
    S_BEGIN(CY)
        F(int64); F(Lo); F(Hi);
    S_END();
    S_BEGIN(SAFEARRAYBOUND)
        F(cElements); F(lLbound);
    S_END();
    S_BEGIN(SAFEARRAY)
        F(cDims); F(fFeatures); F(cbElements); F(cLocks); F(pvData); F(rgsabound);
    S_END();
    S_BEGIN(DISPPARAMS)
        F(rgvarg); F(rgdispidNamedArgs); F(cArgs); F(cNamedArgs);
    S_END();
    S_BEGIN(EXCEPINFO)
        F(wCode); F(wReserved); F(bstrSource); F(bstrDescription); F(bstrHelpFile);
        F(dwHelpContext); F(pvReserved); F(pfnDeferredFillIn); F(scode);
    S_END();
    S_BEGIN(FORMATETC)
        F(cfFormat); F(ptd); F(dwAspect); F(lindex); F(tymed);
    S_END();
    S_BEGIN(STGMEDIUM)
        F(tymed); F(hGlobal); F(pUnkForRelease);
    S_END();
    S_BEGIN(BIND_OPTS)
        F(cbStruct); F(grfFlags); F(grfMode); F(dwTickCountDeadline);
    S_END();
    S_BEGIN(BIND_OPTS2)
        F(cbStruct); F(grfFlags); F(grfMode); F(dwTickCountDeadline);
        F(dwTrackFlags); F(dwClassContext); F(locale); F(pServerInfo);
    S_END();
    S_BEGIN(BIND_OPTS3)
        F(cbStruct); F(grfFlags); F(grfMode); F(dwTickCountDeadline);
        F(dwTrackFlags); F(dwClassContext); F(locale); F(pServerInfo); F(hwnd);
    S_END();
    S_BEGIN(COSERVERINFO)
        F(dwReserved1); F(pwszName); F(pAuthInfo); F(dwReserved2);
    S_END();
    S_BEGIN(MULTI_QI)
        F(pIID); F(pItf); F(hr);
    S_END();
    S_BEGIN(CONNECTDATA)
        F(pUnk); F(dwCookie);
    S_END();
    S_BEGIN(TYPEDESC)
        F(lptdesc); F(vt);
    S_END();
    S_BEGIN(ARRAYDESC)
        F(tdescElem); F(cDims); F(rgbounds);
    S_END();
    S_BEGIN(IDLDESC)
        F(dwReserved); F(wIDLFlags);
    S_END();
    S_BEGIN(PARAMDESCEX)
        F(cBytes); F(varDefaultValue);
    S_END();
    S_BEGIN(PARAMDESC)
        F(pparamdescex); F(wParamFlags);
    S_END();
    S_BEGIN(ELEMDESC)
        F(tdesc); F(idldesc); F(paramdesc);
    S_END();
    S_BEGIN(TYPEATTR)
        F(guid); F(lcid); F(dwReserved); F(memidConstructor); F(memidDestructor);
        F(lpstrSchema); F(cbSizeInstance); F(typekind); F(cFuncs); F(cVars);
        F(cImplTypes); F(cbSizeVft); F(cbAlignment); F(wTypeFlags);
        F(wMajorVerNum); F(wMinorVerNum); F(tdescAlias); F(idldescType);
    S_END();
    S_BEGIN(FUNCDESC)
        F(memid); F(lprgscode); F(lprgelemdescParam); F(funckind); F(invkind);
        F(callconv); F(cParams); F(cParamsOpt); F(oVft); F(cScodes);
        F(elemdescFunc); F(wFuncFlags);
    S_END();
    S_BEGIN(VARDESC)
        F(memid); F(lpstrSchema); F(oInst); F(elemdescVar); F(wVarFlags); F(varkind);
    S_END();
    S_BEGIN(TLIBATTR)
        F(guid); F(lcid); F(syskind); F(wMajorVerNum); F(wMinorVerNum); F(wLibFlags);
    S_END();
    S_BEGIN(CUSTDATAITEM)
        F(guid); F(varValue);
    S_END();
    S_BEGIN(CUSTDATA)
        F(cCustData); F(prgCustData);
    S_END();
    S_BEGIN(PROPSPEC)
        F(ulKind); F(propid); F(lpwstr);
    S_END();
    S_BEGIN(PROPBAG2)
        F(dwType); F(vt); F(cfType); F(dwHint); F(pstrName); F(clsid);
    S_END();
    S_BEGIN(CAUUID)
        F(cElems); F(pElems);
    S_END();
    /* RPC / NDR */
    S_BEGIN(RPC_VERSION)
        F(MajorVersion); F(MinorVersion);
    S_END();
    S_BEGIN(RPC_SYNTAX_IDENTIFIER)
        F(SyntaxGUID); F(SyntaxVersion);
    S_END();
    S_BEGIN(RPC_MESSAGE)
        F(Handle); F(DataRepresentation); F(Buffer); F(BufferLength); F(ProcNum);
        F(TransferSyntax); F(RpcInterfaceInformation); F(ReservedForRuntime);
        F(ManagerEpv); F(ImportContext); F(RpcFlags);
    S_END();
    S_BEGIN(RPC_DISPATCH_TABLE)
        F(DispatchTableCount); F(DispatchTable); F(Reserved);
    S_END();
    S_BEGIN(MIDL_STUB_DESC)
        F(RpcInterfaceInformation); F(pfnAllocate); F(pfnFree); F(IMPLICIT_HANDLE_INFO);
        F(apfnNdrRundownRoutines); F(aGenericBindingRoutinePairs); F(apfnExprEval);
        F(aXmitQuintuple); F(pFormatTypes); F(fCheckBounds); F(Version);
        F(pMallocFreeStruct); F(MIDLVersion); F(CommFaultOffsets); F(aUserMarshalQuadruple);
    S_END();
    S_BEGIN(MIDL_STUB_MESSAGE)
        F(RpcMsg); F(Buffer); F(BufferStart); F(BufferEnd); F(BufferMark); F(BufferLength);
        F(MemorySize); F(Memory); F(IsClient); F(Pad); F(uFlags2); F(ReuseBuffer);
        F(StackTop); F(StubDesc); F(dwDestContext); F(pvDestContext);
    S_END();
    S_BEGIN(MIDL_SERVER_INFO)
        F(pStubDesc); F(DispatchTable); F(ProcString); F(FmtStringOffset);
        F(ThunkTable); F(pTransferSyntax); F(nCount); F(pSyntaxInfo);
    S_END();
    S_BEGIN(MIDL_STUBLESS_PROXY_INFO)
        F(pStubDesc); F(ProcFormatString); F(FormatStringOffset);
        F(pTransferSyntax); F(nCount); F(pSyntaxInfo);
    S_END();
    S_BEGIN(MIDL_SYNTAX_INFO)
        F(TransferSyntax); F(DispatchTable); F(ProcString); F(FmtStringOffset);
        F(TypeString); F(aUserMarshalQuadruple);
    S_END();
}

static void probe_user_and_gdi(void) {
    /* User32 / Windowing / Input / Hooks / Menus */
    S_BEGIN(POINT) F(x); F(y); S_END();
    S_BEGIN(RECT) F(left); F(top); F(right); F(bottom); S_END();
    S_BEGIN(SIZE) F(cx); F(cy); S_END();
    S_BEGIN(MSG)
        F(hwnd); F(message); F(wParam); F(lParam); F(time); F(pt);
    S_END();
    S_BEGIN(WNDCLASSEXW)
        F(cbSize); F(style); F(lpfnWndProc); F(cbClsExtra); F(cbWndExtra); F(hInstance);
        F(hIcon); F(hCursor); F(hbrBackground); F(lpszMenuName); F(lpszClassName); F(hIconSm);
    S_END();
    S_BEGIN(WNDCLASSEXA)
        F(cbSize); F(style); F(lpfnWndProc); F(cbClsExtra); F(cbWndExtra); F(hInstance);
        F(hIcon); F(hCursor); F(hbrBackground); F(lpszMenuName); F(lpszClassName); F(hIconSm);
    S_END();
    S_BEGIN(WNDCLASSW)
        F(style); F(lpfnWndProc); F(cbClsExtra); F(cbWndExtra); F(hInstance);
        F(hIcon); F(hCursor); F(hbrBackground); F(lpszMenuName); F(lpszClassName);
    S_END();
    S_BEGIN(CREATESTRUCTW)
        F(lpCreateParams); F(hInstance); F(hMenu); F(hwndParent); F(cy); F(cx);
        F(y); F(x); F(style); F(lpszName); F(lpszClass); F(dwExStyle);
    S_END();
    S_BEGIN(CREATESTRUCTA)
        F(lpCreateParams); F(hInstance); F(hMenu); F(hwndParent); F(cy); F(cx);
        F(y); F(x); F(style); F(lpszName); F(lpszClass); F(dwExStyle);
    S_END();
    S_BEGIN(PAINTSTRUCT)
        F(hdc); F(fErase); F(rcPaint); F(fRestore); F(fIncUpdate); F(rgbReserved);
    S_END();
    S_BEGIN(WINDOWPLACEMENT)
        F(length); F(flags); F(showCmd); F(ptMinPosition); F(ptMaxPosition); F(rcNormalPosition);
    S_END();
    S_BEGIN(WINDOWINFO)
        F(cbSize); F(rcWindow); F(rcClient); F(dwStyle); F(dwExStyle); F(dwWindowStatus);
        F(cxWindowBorders); F(cyWindowBorders); F(atomWindowType); F(wCreatorVersion);
    S_END();
    S_BEGIN(WINDOWPOS)
        F(hwnd); F(hwndInsertAfter); F(x); F(y); F(cx); F(cy); F(flags);
    S_END();
    S_BEGIN(MINMAXINFO)
        F(ptReserved); F(ptMaxSize); F(ptMaxPosition); F(ptMinTrackSize); F(ptMaxTrackSize);
    S_END();
    S_BEGIN(NCCALCSIZE_PARAMS)
        F(rgrc); F(lppos);
    S_END();
    S_BEGIN(COPYDATASTRUCT)
        F(dwData); F(cbData); F(lpData);
    S_END();
    S_BEGIN(NONCLIENTMETRICSW)
        F(cbSize); F(iBorderWidth); F(iScrollWidth); F(iScrollHeight); F(iCaptionWidth);
        F(iCaptionHeight); F(lfCaptionFont); F(iSmCaptionWidth); F(iSmCaptionHeight);
        F(lfSmCaptionFont); F(iMenuWidth); F(iMenuHeight); F(lfMenuFont);
        F(lfStatusFont); F(lfMessageFont); F(iPaddedBorderWidth);
    S_END();
    S_BEGIN(NONCLIENTMETRICSA)
        F(cbSize); F(iBorderWidth); F(iCaptionHeight); F(lfCaptionFont);
        F(lfMenuFont); F(lfStatusFont); F(lfMessageFont); F(iPaddedBorderWidth);
    S_END();
    S_BEGIN(MONITORINFO)
        F(cbSize); F(rcMonitor); F(rcWork); F(dwFlags);
    S_END();
    S_BEGIN(MONITORINFOEXW)
        F(cbSize); F(rcMonitor); F(rcWork); F(dwFlags); F(szDevice);
    S_END();
    S_BEGIN(MONITORINFOEXA)
        F(cbSize); F(rcMonitor); F(rcWork); F(dwFlags); F(szDevice);
    S_END();
    S_BEGIN(DISPLAY_DEVICEW)
        F(cb); F(DeviceName); F(DeviceString); F(StateFlags); F(DeviceID); F(DeviceKey);
    S_END();
    S_BEGIN(DISPLAY_DEVICEA)
        F(cb); F(DeviceName); F(DeviceString); F(StateFlags); F(DeviceID); F(DeviceKey);
    S_END();
    S_BEGIN(MOUSEINPUT)
        F(dx); F(dy); F(mouseData); F(dwFlags); F(time); F(dwExtraInfo);
    S_END();
    S_BEGIN(KEYBDINPUT)
        F(wVk); F(wScan); F(dwFlags); F(time); F(dwExtraInfo);
    S_END();
    S_BEGIN(HARDWAREINPUT)
        F(uMsg); F(wParamL); F(wParamH);
    S_END();
    S_BEGIN(INPUT)
        F(type); F(mi); F(ki); F(hi);
    S_END();
    S_BEGIN(RAWINPUTHEADER)
        F(dwType); F(dwSize); F(hDevice); F(wParam);
    S_END();
    S_BEGIN(RAWMOUSE)
        F(usFlags); F(ulButtons); F(usButtonFlags); F(usButtonData);
        F(ulRawButtons); F(lLastX); F(lLastY); F(ulExtraInformation);
    S_END();
    S_BEGIN(RAWKEYBOARD)
        F(MakeCode); F(Flags); F(Reserved); F(VKey); F(Message); F(ExtraInformation);
    S_END();
    S_BEGIN(RAWHID)
        F(dwSizeHid); F(dwCount); F(bRawData);
    S_END();
    S_BEGIN(RAWINPUT)
        F(header); F(data);
    S_END();
    S_BEGIN(RAWINPUTDEVICE)
        F(usUsagePage); F(usUsage); F(dwFlags); F(hwndTarget);
    S_END();
    S_BEGIN(RAWINPUTDEVICELIST)
        F(hDevice); F(dwType);
    S_END();
    S_BEGIN(RID_DEVICE_INFO)
        F(cbSize); F(dwType); F(mouse); F(keyboard); F(hid);
    S_END();
    S_BEGIN(SCROLLINFO)
        F(cbSize); F(fMask); F(nMin); F(nMax); F(nPage); F(nPos); F(nTrackPos);
    S_END();
    S_BEGIN(MENUITEMINFOW)
        F(cbSize); F(fMask); F(fType); F(fState); F(wID); F(hSubMenu);
        F(hbmpChecked); F(hbmpUnchecked); F(dwItemData); F(dwTypeData); F(cch); F(hbmpItem);
    S_END();
    S_BEGIN(MENUITEMINFOA)
        F(cbSize); F(fMask); F(fType); F(fState); F(wID); F(hSubMenu);
        F(hbmpChecked); F(hbmpUnchecked); F(dwItemData); F(dwTypeData); F(cch); F(hbmpItem);
    S_END();
    S_BEGIN(MEASUREITEMSTRUCT)
        F(CtlType); F(CtlID); F(itemID); F(itemWidth); F(itemHeight); F(itemData);
    S_END();
    S_BEGIN(DRAWITEMSTRUCT)
        F(CtlType); F(CtlID); F(itemID); F(itemAction); F(itemState);
        F(hwndItem); F(hDC); F(rcItem); F(itemData);
    S_END();
    S_BEGIN(COMPAREITEMSTRUCT)
        F(CtlType); F(CtlID); F(hwndItem); F(itemID1); F(itemData1); F(itemID2); F(itemData2); F(dwLocaleId);
    S_END();
    S_BEGIN(DELETEITEMSTRUCT)
        F(CtlType); F(CtlID); F(itemID); F(hwndItem); F(itemData);
    S_END();
    S_BEGIN(ICONINFO)
        F(fIcon); F(xHotspot); F(yHotspot); F(hbmMask); F(hbmColor);
    S_END();
    S_BEGIN(ICONINFOEXW)
        F(cbSize); F(fIcon); F(xHotspot); F(yHotspot); F(hbmMask); F(hbmColor);
        F(wResID); F(szModName); F(szResName);
    S_END();
    S_BEGIN(CURSORINFO)
        F(cbSize); F(flags); F(hCursor); F(ptScreenPos);
    S_END();
    S_BEGIN(GUITHREADINFO)
        F(cbSize); F(flags); F(hwndActive); F(hwndFocus); F(hwndCapture);
        F(hwndMenuOwner); F(hwndMoveSize); F(hwndCaret); F(rcCaret);
    S_END();
    S_BEGIN(TRACKMOUSEEVENT)
        F(cbSize); F(dwFlags); F(hwndTrack); F(dwHoverTime);
    S_END();
    S_BEGIN(FLASHWINFO)
        F(cbSize); F(hwnd); F(dwFlags); F(uCount); F(dwTimeout);
    S_END();
    S_BEGIN(LASTINPUTINFO)
        F(cbSize); F(dwTime);
    S_END();
    S_BEGIN(MOUSEMOVEPOINT)
        F(x); F(y); F(time); F(dwExtraInfo);
    S_END();
    S_BEGIN(KBDLLHOOKSTRUCT)
        F(vkCode); F(scanCode); F(flags); F(time); F(dwExtraInfo);
    S_END();
    S_BEGIN(MSLLHOOKSTRUCT)
        F(pt); F(mouseData); F(flags); F(time); F(dwExtraInfo);
    S_END();
    S_BEGIN(CWPSTRUCT)
        F(lParam); F(wParam); F(message); F(hwnd);
    S_END();
    S_BEGIN(CWPRETSTRUCT)
        F(lResult); F(lParam); F(wParam); F(message); F(hwnd);
    S_END();
    S_BEGIN(CBT_CREATEWNDW)
        F(lpcs); F(hwndInsertAfter);
    S_END();
    S_BEGIN(MDICREATESTRUCTW)
        F(szClass); F(szTitle); F(hOwner); F(x); F(y); F(cx); F(cy); F(style); F(lParam);
    S_END();
    S_BEGIN(ACCEL)
        F(fVirt); F(key); F(cmd);
    S_END();
    S_BEGIN(DLGTEMPLATE)
        F(style); F(dwExtendedStyle); F(cdit); F(x); F(y); F(cx); F(cy);
    S_END();
    S_BEGIN(DLGITEMTEMPLATE)
        F(style); F(dwExtendedStyle); F(x); F(y); F(cx); F(cy); F(id);
    S_END();
    S_BEGIN(MSGBOXPARAMSW)
        F(cbSize); F(hwndOwner); F(hInstance); F(lpszText); F(lpszCaption);
        F(dwStyle); F(lpszIcon); F(dwContextHelpId); F(lpfnMsgBoxCallback); F(dwLanguageId);
    S_END();

    /* GDI / Fonts / Bitmaps / Print */
    S_BEGIN(LOGFONTW)
        F(lfHeight); F(lfWidth); F(lfEscapement); F(lfOrientation); F(lfWeight);
        F(lfItalic); F(lfUnderline); F(lfStrikeOut); F(lfCharSet); F(lfOutPrecision);
        F(lfClipPrecision); F(lfQuality); F(lfPitchAndFamily); F(lfFaceName);
    S_END();
    S_BEGIN(LOGFONTA)
        F(lfHeight); F(lfWidth); F(lfEscapement); F(lfOrientation); F(lfWeight);
        F(lfItalic); F(lfUnderline); F(lfStrikeOut); F(lfCharSet); F(lfOutPrecision);
        F(lfClipPrecision); F(lfQuality); F(lfPitchAndFamily); F(lfFaceName);
    S_END();
    S_BEGIN(TEXTMETRICW)
        F(tmHeight); F(tmAscent); F(tmDescent); F(tmInternalLeading); F(tmExternalLeading);
        F(tmAveCharWidth); F(tmMaxCharWidth); F(tmWeight); F(tmOverhang);
        F(tmDigitizedAspectX); F(tmDigitizedAspectY); F(tmFirstChar); F(tmLastChar);
        F(tmDefaultChar); F(tmBreakChar); F(tmItalic); F(tmUnderlined);
        F(tmStruckOut); F(tmPitchAndFamily); F(tmCharSet);
    S_END();
    S_BEGIN(TEXTMETRICA)
        F(tmHeight); F(tmAscent); F(tmDescent); F(tmWeight); F(tmDigitizedAspectY);
        F(tmFirstChar); F(tmLastChar); F(tmDefaultChar); F(tmBreakChar);
        F(tmItalic); F(tmUnderlined); F(tmStruckOut); F(tmPitchAndFamily); F(tmCharSet);
    S_END();
    S_BEGIN(NEWTEXTMETRICW)
        F(tmHeight); F(tmCharSet); F(ntmFlags); F(ntmSizeEM); F(ntmCellHeight); F(ntmAvgWidth);
    S_END();
    S_BEGIN(OUTLINETEXTMETRICW)
        F(otmSize); F(otmTextMetrics); F(otmFiller); F(otmPanoseNumber); F(otmfsSelection);
        F(otmfsType); F(otmEMSquare); F(otmAscent); F(otmDescent); F(otmpFamilyName); F(otmpStyleName);
    S_END();
    S_BEGIN(BITMAP)
        F(bmType); F(bmWidth); F(bmHeight); F(bmWidthBytes); F(bmPlanes); F(bmBitsPixel); F(bmBits);
    S_END();
    S_BEGIN(BITMAPINFOHEADER)
        F(biSize); F(biWidth); F(biHeight); F(biPlanes); F(biBitCount); F(biCompression);
        F(biSizeImage); F(biXPelsPerMeter); F(biYPelsPerMeter); F(biClrUsed); F(biClrImportant);
    S_END();
    S_BEGIN(BITMAPINFO)
        F(bmiHeader); F(bmiColors);
    S_END();
    S_BEGIN(BITMAPV4HEADER)
        F(bV4Size); F(bV4Width); F(bV4RedMask); F(bV4CSType); F(bV4Endpoints); F(bV4GammaBlue);
    S_END();
    S_BEGIN(BITMAPV5HEADER)
        F(bV5Size); F(bV5Width); F(bV5RedMask); F(bV5CSType); F(bV5Intent);
        F(bV5ProfileData); F(bV5ProfileSize); F(bV5Reserved);
    S_END();
    S_BEGIN(DIBSECTION)
        F(dsBm); F(dsBmih); F(dsBitfields); F(dshSection); F(dsOffset);
    S_END();
    S_BEGIN(DEVMODEW)
        F(dmDeviceName); F(dmSpecVersion); F(dmDriverVersion); F(dmSize); F(dmDriverExtra);
        F(dmFields); F(dmOrientation); F(dmColor); F(dmDuplex); F(dmYResolution);
        F(dmTTOption); F(dmCollate); F(dmFormName); F(dmLogPixels); F(dmBitsPerPel);
        F(dmPelsWidth); F(dmPelsHeight); F(dmDisplayFlags); F(dmDisplayFrequency);
    S_END();
    S_BEGIN(DEVMODEA)
        F(dmDeviceName); F(dmSpecVersion); F(dmDriverVersion); F(dmSize); F(dmDriverExtra);
        F(dmFields); F(dmOrientation); F(dmColor); F(dmFormName); F(dmLogPixels);
        F(dmBitsPerPel); F(dmPelsWidth); F(dmPelsHeight); F(dmDisplayFlags); F(dmDisplayFrequency);
    S_END();
    S_BEGIN(LOGBRUSH) F(lbStyle); F(lbColor); F(lbHatch); S_END();
    S_BEGIN(LOGPEN) F(lopnStyle); F(lopnWidth); F(lopnColor); S_END();
    S_BEGIN(EXTLOGPEN)
        F(elpPenStyle); F(elpWidth); F(elpBrushStyle); F(elpColor);
        F(elpHatch); F(elpNumEntries); F(elpStyleEntry);
    S_END();
    S_BEGIN(ABC) F(abcA); F(abcB); F(abcC); S_END();
    S_BEGIN(ABCFLOAT) F(abcfA); F(abcfB); F(abcfC); S_END();
    S_BEGIN(GLYPHMETRICS)
        F(gmBlackBoxX); F(gmBlackBoxY); F(gmptGlyphOrigin); F(gmCellIncX); F(gmCellIncY);
    S_END();
    S_BEGIN(KERNINGPAIR) F(wFirst); F(wSecond); F(iKernAmount); S_END();
    S_BEGIN(PIXELFORMATDESCRIPTOR)
        F(nSize); F(nVersion); F(dwFlags); F(iPixelType); F(cColorBits);
        F(cAlphaBits); F(cDepthBits); F(cStencilBits); F(iLayerType); F(dwDamageMask);
    S_END();
    S_BEGIN(ENHMETAHEADER)
        F(iType); F(nSize); F(rclBounds); F(rclFrame); F(dSignature); F(nVersion);
        F(nBytes); F(nRecords); F(nHandles); F(nDescription); F(offDescription);
        F(nPalEntries); F(szlDevice); F(szlMillimeters); F(cbPixelFormat); F(offPixelFormat);
        F(bOpenGL); F(szlMicrometers);
    S_END();
    S_BEGIN(BLENDFUNCTION)
        F(BlendOp); F(BlendFlags); F(SourceConstantAlpha); F(AlphaFormat);
    S_END();
    S_BEGIN(TRIVERTEX)
        F(x); F(y); F(Red); F(Green); F(Blue); F(Alpha);
    S_END();
    S_BEGIN(DOCINFOW)
        F(cbSize); F(lpszDocName); F(lpszOutput); F(lpszDatatype); F(fwType);
    S_END();
    S_BEGIN(FONTSIGNATURE) F(fsUsb); F(fsCsb); S_END();
    S_BEGIN(XFORM) F(eM11); F(eM12); F(eM21); F(eM22); F(eDx); F(eDy); S_END();
}

static void probe_controls_shell(void) {
    /* ComCtl32 */
    S_BEGIN(NMHDR) F(hwndFrom); F(idFrom); F(code); S_END();
    S_BEGIN(INITCOMMONCONTROLSEX) F(dwSize); F(dwICC); S_END();
    S_BEGIN(LVITEMW)
        F(mask); F(iItem); F(iSubItem); F(state); F(stateMask); F(pszText); F(cchTextMax);
        F(iImage); F(lParam); F(iIndent); F(iGroupId); F(cColumns); F(puColumns); F(piColFmt); F(iGroup);
    S_END();
    S_BEGIN(LVITEMA)
        F(mask); F(iItem); F(iSubItem); F(state); F(stateMask); F(pszText); F(cchTextMax);
        F(iImage); F(lParam); F(iIndent); F(iGroupId); F(cColumns); F(puColumns);
    S_END();
    S_BEGIN(LVCOLUMNW)
        F(mask); F(fmt); F(cx); F(pszText); F(cchTextMax); F(iSubItem); F(iImage); F(iOrder);
        F(cxMin); F(cxDefault); F(cxIdeal);
    S_END();
    S_BEGIN(TVITEMW)
        F(mask); F(hItem); F(state); F(stateMask); F(pszText); F(cchTextMax);
        F(iImage); F(iSelectedImage); F(cChildren); F(lParam);
    S_END();
    S_BEGIN(TVITEMA)
        F(mask); F(hItem); F(state); F(stateMask); F(pszText); F(cchTextMax);
        F(iImage); F(iSelectedImage); F(cChildren); F(lParam);
    S_END();
    S_BEGIN(TVINSERTSTRUCTW)
        F(hParent); F(hInsertAfter); F(item);
    S_END();
    S_BEGIN(TCITEMW)
        F(mask); F(dwState); F(dwStateMask); F(pszText); F(cchTextMax); F(iImage); F(lParam);
    S_END();
    S_BEGIN(HDITEMW)
        F(mask); F(cxy); F(pszText); F(hbm); F(cchTextMax); F(fmt); F(lParam);
        F(iImage); F(iOrder); F(type); F(pvFilter); F(state);
    S_END();
    S_BEGIN(TTTOOLINFOW)
        F(cbSize); F(uFlags); F(hwnd); F(uId); F(rect); F(hinst); F(lpszText); F(lParam); F(lpReserved);
    S_END();
    S_BEGIN(COMBOBOXEXITEMW)
        F(mask); F(iItem); F(pszText); F(cchTextMax); F(iImage); F(iSelectedImage);
        F(iOverlay); F(iIndent); F(lParam);
    S_END();
    S_BEGIN(NMCUSTOMDRAW)
        F(hdr); F(dwDrawStage); F(hdc); F(rc); F(dwItemSpec); F(uItemState); F(lItemlParam);
    S_END();
    S_BEGIN(NMLISTVIEW)
        F(hdr); F(iItem); F(iSubItem); F(uNewState); F(uOldState); F(uChanged); F(ptAction); F(lParam);
    S_END();
    S_BEGIN(NMTREEVIEWW)
        F(hdr); F(action); F(itemOld); F(itemNew); F(ptDrag);
    S_END();
    S_BEGIN(TASKDIALOGCONFIG)
        F(cbSize); F(hwndParent); F(hInstance); F(dwFlags); F(dwCommonButtons);
        F(pszWindowTitle); F(hMainIcon); F(pszMainInstruction); F(pszContent);
        F(cButtons); F(pButtons); F(nDefaultButton); F(pfCallback); F(lpCallbackData); F(cxWidth);
    S_END();
    /* ComDlg32 (note: #pragma pack(1) on x86!) */
    S_BEGIN(OPENFILENAMEW)
        F(lStructSize); F(hwndOwner); F(hInstance); F(lpstrFilter); F(lpstrCustomFilter);
        F(nMaxCustFilter); F(nFilterIndex); F(lpstrFile); F(nMaxFile); F(lpstrFileTitle);
        F(nMaxFileTitle); F(lpstrInitialDir); F(lpstrTitle); F(Flags); F(nFileOffset);
        F(nFileExtension); F(lpstrDefExt); F(lCustData); F(lpfnHook); F(lpTemplateName);
        F(pvReserved); F(dwReserved); F(FlagsEx);
    S_END();
    S_BEGIN(OPENFILENAMEA)
        F(lStructSize); F(hwndOwner); F(hInstance); F(lpstrFilter); F(lpstrFile); F(nMaxFile);
        F(Flags); F(nFileOffset); F(nFileExtension); F(lpstrDefExt); F(lCustData);
        F(lpfnHook); F(lpTemplateName); F(FlagsEx);
    S_END();
    S_BEGIN(CHOOSEFONTW)
        F(lStructSize); F(hwndOwner); F(hDC); F(lpLogFont); F(iPointSize); F(Flags);
        F(rgbColors); F(lCustData); F(lpfnHook); F(lpTemplateName); F(hInstance);
        F(lpszStyle); F(nFontType); F(nSizeMin); F(nSizeMax);
    S_END();
    S_BEGIN(CHOOSECOLORW)
        F(lStructSize); F(hwndOwner); F(hInstance); F(rgbResult); F(lpCustColors);
        F(Flags); F(lCustData); F(lpfnHook); F(lpTemplateName);
    S_END();
    S_BEGIN(PRINTDLGW)
        F(lStructSize); F(hwndOwner); F(hDevMode); F(hDevNames); F(hDC); F(Flags);
        F(nFromPage); F(nToPage); F(nMinPage); F(nMaxPage); F(nCopies); F(hInstance);
        F(lCustData); F(lpfnPrintHook); F(lpfnSetupHook); F(hPrintTemplate); F(hSetupTemplate);
    S_END();
    /* RichEdit (#pragma pack(4)!) */
    S_BEGIN(CHARFORMATA)
        F(cbSize); F(dwMask); F(dwEffects); F(yHeight); F(yOffset); F(crTextColor);
        F(bCharSet); F(bPitchAndFamily); F(szFaceName);
    S_END();
    S_BEGIN(CHARFORMATW)
        F(cbSize); F(dwMask); F(dwEffects); F(yHeight); F(yOffset); F(crTextColor);
        F(bCharSet); F(bPitchAndFamily); F(szFaceName);
    S_END();
    S_BEGIN(CHARFORMAT2A)
        F(cbSize); F(dwMask); F(dwEffects); F(yHeight); F(szFaceName);
        F(wWeight); F(sSpacing); F(crBackColor); F(lcid); F(sStyle); F(wKerning); F(bUnderlineType);
    S_END();
    S_BEGIN(CHARFORMAT2W)
        F(cbSize); F(dwMask); F(dwEffects); F(yHeight); F(szFaceName);
        F(wWeight); F(sSpacing); F(crBackColor); F(lcid); F(sStyle); F(wKerning); F(bUnderlineType);
    S_END();
    S_BEGIN(PARAFORMAT)
        F(cbSize); F(dwMask); F(wNumbering); F(dxStartIndent); F(dxRightIndent);
        F(dxOffset); F(wAlignment); F(cTabCount); F(rgxTabs);
    S_END();
    S_BEGIN(PARAFORMAT2)
        F(cbSize); F(dwMask); F(wNumbering); F(dxStartIndent); F(cTabCount); F(rgxTabs);
        F(dySpaceBefore); F(dySpaceAfter); F(dyLineSpacing); F(sStyle); F(bLineSpacingRule);
        F(wShadingWeight); F(wShadingStyle); F(wNumberingStart); F(wBorderWidth);
    S_END();
    /* Shell32 (note: #pragma pack(1) on x86 for shellapi.h!) */
    S_BEGIN(NOTIFYICONDATAW)
        F(cbSize); F(hWnd); F(uID); F(uFlags); F(uCallbackMessage); F(hIcon);
        F(szTip); F(dwState); F(dwStateMask); F(szInfo); F(uTimeout); F(szInfoTitle);
        F(dwInfoFlags); F(guidItem); F(hBalloonIcon);
    S_END();
    S_BEGIN(NOTIFYICONDATAA)
        F(cbSize); F(hWnd); F(uID); F(uFlags); F(uCallbackMessage); F(hIcon);
        F(szTip); F(dwState); F(dwStateMask); F(szInfo); F(uTimeout); F(szInfoTitle);
        F(dwInfoFlags); F(guidItem); F(hBalloonIcon);
    S_END();
    S_BEGIN(SHFILEINFOW)
        F(hIcon); F(iIcon); F(dwAttributes); F(szDisplayName); F(szTypeName);
    S_END();
    S_BEGIN(SHFILEINFOA)
        F(hIcon); F(iIcon); F(dwAttributes); F(szDisplayName); F(szTypeName);
    S_END();
    S_BEGIN(SHELLEXECUTEINFOW)
        F(cbSize); F(fMask); F(hwnd); F(lpVerb); F(lpFile); F(lpParameters); F(lpDirectory);
        F(nShow); F(hInstApp); F(lpIDList); F(lpClass); F(hkeyClass); F(dwHotKey); F(hIcon); F(hProcess);
    S_END();
    S_BEGIN(SHELLEXECUTEINFOA)
        F(cbSize); F(fMask); F(hwnd); F(lpVerb); F(lpFile); F(lpParameters); F(lpDirectory);
        F(nShow); F(hInstApp); F(lpIDList); F(lpClass); F(hkeyClass); F(dwHotKey); F(hIcon); F(hProcess);
    S_END();
    S_BEGIN(SHFILEOPSTRUCTW)
        F(hwnd); F(wFunc); F(pFrom); F(pTo); F(fFlags); F(fAnyOperationsAborted);
        F(hNameMappings); F(lpszProgressTitle);
    S_END();
    S_BEGIN(SHQUERYRBINFO)
        F(cbSize); F(i64Size); F(i64NumItems);
    S_END();
    S_BEGIN(APPBARDATA)
        F(cbSize); F(hWnd); F(uCallbackMessage); F(uEdge); F(rc); F(lParam);
    S_END();
    S_BEGIN(BROWSEINFOW)
        F(hwndOwner); F(pidlRoot); F(pszDisplayName); F(lpszTitle); F(ulFlags);
        F(lpfn); F(lParam); F(iImage);
    S_END();
    S_BEGIN(STRRET)
        F(uType); F(pOleStr); F(uOffset); F(cStr);
    S_END();
    S_BEGIN(SHELLDETAILS)
        F(fmt); F(cxChar); F(str);
    S_END();
    S_BEGIN(DROPFILES)
        F(pFiles); F(pt); F(fNC); F(fWide);
    S_END();
    S_BEGIN(FILEDESCRIPTORW)
        F(dwFlags); F(clsid); F(sizel); F(pointl); F(dwFileAttributes);
        F(ftCreationTime); F(ftLastAccessTime); F(ftLastWriteTime);
        F(nFileSizeHigh); F(nFileSizeLow); F(cFileName);
    S_END();
    S_BEGIN(DTTOPTS)
        F(dwSize); F(dwFlags); F(crText); F(crBorder); F(crShadow); F(iTextShadowType);
        F(ptShadowOffset); F(iBorderSize); F(iFontPropId); F(iColorPropId); F(iStateId);
        F(fApplyOverlay); F(iGlowSize); F(pfnDrawTextCallback); F(lParam);
    S_END();
}

static void probe_network_crypto(void) {
    /* Winsock2 / IPHelper / WinINet */
    S_BEGIN(WSADATA)
        F(wVersion); F(wHighVersion); F(iMaxSockets); F(iMaxUdpDg);
        F(lpVendorInfo); F(szDescription); F(szSystemStatus);
    S_END();
    S_BEGIN(WSABUF) F(len); F(buf); S_END();
    S_BEGIN(WSAMSG)
        F(name); F(namelen); F(lpBuffers); F(dwBufferCount); F(Control); F(dwFlags);
    S_END();
    S_BEGIN(WSACMSGHDR)
        F(cmsg_len); F(cmsg_level); F(cmsg_type);
    S_END();
    S_BEGIN(WSAPROTOCOL_INFOW)
        F(dwServiceFlags1); F(dwProviderFlags); F(ProviderId); F(dwCatalogEntryId);
        F(ProtocolChain); F(iVersion); F(iAddressFamily); F(iMaxSockAddr); F(iMinSockAddr);
        F(iSocketType); F(iProtocol); F(iNetworkByteOrder); F(iSecurityScheme);
        F(dwMessageSize); F(szProtocol);
    S_END();
    S_BEGIN(WSAPROTOCOL_INFOA)
        F(dwServiceFlags1); F(ProviderId); F(dwCatalogEntryId); F(ProtocolChain);
        F(iAddressFamily); F(iSocketType); F(iProtocol); F(szProtocol);
    S_END();
    S_BEGIN(WSANETWORKEVENTS) F(lNetworkEvents); F(iErrorCode); S_END();
    S_BEGIN(ADDRINFOA)
        F(ai_flags); F(ai_family); F(ai_socktype); F(ai_protocol);
        F(ai_addrlen); F(ai_canonname); F(ai_addr); F(ai_next);
    S_END();
    S_BEGIN(ADDRINFOW)
        F(ai_flags); F(ai_family); F(ai_socktype); F(ai_protocol);
        F(ai_addrlen); F(ai_canonname); F(ai_addr); F(ai_next);
    S_END();
    S_BEGIN(ADDRINFOEXW)
        F(ai_flags); F(ai_family); F(ai_socktype); F(ai_protocol);
        F(ai_addrlen); F(ai_canonname); F(ai_addr); F(ai_blob); F(ai_bloblen);
        F(ai_provider); F(ai_next);
    S_END();
    S_BEGIN(SOCKADDR) F(sa_family); F(sa_data); S_END();
    S_BEGIN(SOCKADDR_IN) F(sin_family); F(sin_port); F(sin_addr); F(sin_zero); S_END();
    S_BEGIN(SOCKADDR_IN6) F(sin6_family); F(sin6_port); F(sin6_flowinfo); F(sin6_addr); F(sin6_scope_id); S_END();
    S_BEGIN(SOCKADDR_STORAGE) F(ss_family); F(__ss_pad1); F(__ss_align); F(__ss_pad2); S_END();
    S_BEGIN(LINGER) F(l_onoff); F(l_linger); S_END();
    S_BEGIN(TIMEVAL) F(tv_sec); F(tv_usec); S_END();
    S_BEGIN(HOSTENT) F(h_name); F(h_aliases); F(h_addrtype); F(h_length); F(h_addr_list); S_END();
    S_BEGIN(SERVENT) F(s_name); F(s_aliases); F(s_port); F(s_proto); S_END();
    S_BEGIN(PROTOENT) F(p_name); F(p_aliases); F(p_proto); S_END();
    S_BEGIN(TRANSMIT_FILE_BUFFERS) F(Head); F(HeadLength); F(Tail); F(TailLength); S_END();
    S_BEGIN(IP_ADAPTER_INFO)
        F(Next); F(ComboIndex); F(AdapterName); F(Description); F(AddressLength); F(Address);
        F(Index); F(Type); F(DhcpEnabled); F(CurrentIpAddress); F(IpAddressList);
        F(GatewayList); F(DhcpServer); F(HaveWins); F(LeaseObtained); F(LeaseExpires);
    S_END();
    S_BEGIN(IP_ADAPTER_ADDRESSES)
        F(Length); F(IfIndex); F(Next); F(AdapterName); F(FirstUnicastAddress);
        F(FirstAnycastAddress); F(FirstMulticastAddress); F(FirstDnsServerAddress);
        F(DnsSuffix); F(Description); F(FriendlyName); F(PhysicalAddress);
        F(PhysicalAddressLength); F(Flags); F(Mtu); F(IfType); F(OperStatus);
        F(Ipv6IfIndex); F(ZoneIndices); F(FirstPrefix); F(TransmitLinkSpeed);
        F(ReceiveLinkSpeed); F(FirstWinsServerAddress); F(FirstGatewayAddress);
        F(Ipv4Metric); F(Ipv6Metric); F(Luid); F(Dhcpv4Server); F(CompartmentId);
        F(NetworkGuid); F(ConnectionType); F(TunnelType);
    S_END();
    S_BEGIN(MIB_IFROW)
        F(wszName); F(dwIndex); F(dwType); F(dwMtu); F(dwSpeed); F(dwPhysAddrLen);
        F(bPhysAddr); F(dwAdminStatus); F(dwOperStatus); F(dwLastChange);
        F(dwInOctets); F(dwOutOctets); F(dwDescrLen); F(bDescr);
    S_END();
    S_BEGIN(MIB_TCPROW)
        F(dwState); F(dwLocalAddr); F(dwLocalPort); F(dwRemoteAddr); F(dwRemotePort);
    S_END();
    S_BEGIN(MIB_UDPROW) F(dwLocalAddr); F(dwLocalPort); S_END();
    S_BEGIN(MIB_IPFORWARDROW)
        F(dwForwardDest); F(dwForwardMask); F(dwForwardPolicy); F(dwForwardNextHop);
        F(dwForwardIfIndex); F(dwForwardType); F(dwForwardProto); F(dwForwardAge);
        F(dwForwardNextHopAS); F(dwForwardMetric1);
    S_END();
    S_BEGIN(INTERNET_BUFFERSW)
        F(dwStructSize); F(Next); F(lpcszHeader); F(dwHeadersLength); F(dwHeadersTotal);
        F(lpvBuffer); F(dwBufferLength); F(dwBufferTotal); F(dwOffsetLow); F(dwOffsetHigh);
    S_END();
    S_BEGIN(URL_COMPONENTSA)
        F(dwStructSize); F(lpszScheme); F(dwSchemeLength); F(nScheme); F(lpszHostName); F(dwHostNameLength);
        F(nPort); F(lpszUserName); F(dwUserNameLength); F(lpszPassword); F(dwPasswordLength);
        F(lpszUrlPath); F(dwUrlPathLength); F(lpszExtraInfo); F(dwExtraInfoLength);
    S_END();

    /* Crypt32 / BCrypt / SSPI / WinTrust */
    S_BEGIN(CRYPT_DATA_BLOB) F(cbData); F(pbData); S_END();
    S_BEGIN(CRYPT_BIT_BLOB) F(cbData); F(pbData); F(cUnusedBits); S_END();
    S_BEGIN(CRYPT_ALGORITHM_IDENTIFIER) F(pszObjId); F(Parameters); S_END();
    S_BEGIN(CERT_PUBLIC_KEY_INFO) F(Algorithm); F(PublicKey); S_END();
    S_BEGIN(CERT_EXTENSION) F(pszObjId); F(fCritical); F(Value); S_END();
    S_BEGIN(CERT_INFO)
        F(dwVersion); F(SerialNumber); F(SignatureAlgorithm); F(Issuer);
        F(NotBefore); F(NotAfter); F(Subject); F(SubjectPublicKeyInfo);
        F(IssuerUniqueId); F(SubjectUniqueId); F(cExtension); F(rgExtension);
    S_END();
    S_BEGIN(CERT_CONTEXT)
        F(dwCertEncodingType); F(pbCertEncoded); F(cbCertEncoded); F(pCertInfo); F(hCertStore);
    S_END();
    S_BEGIN(CRL_ENTRY) F(SerialNumber); F(RevocationDate); F(cExtension); F(rgExtension); S_END();
    S_BEGIN(CRL_INFO)
        F(dwVersion); F(SignatureAlgorithm); F(Issuer); F(ThisUpdate); F(NextUpdate);
        F(cCRLEntry); F(rgCRLEntry); F(cExtension); F(rgExtension);
    S_END();
    S_BEGIN(CRL_CONTEXT)
        F(dwCertEncodingType); F(pbCrlEncoded); F(cbCrlEncoded); F(pCrlInfo); F(hCertStore);
    S_END();
    S_BEGIN(CTL_ENTRY) F(SubjectIdentifier); F(cAttribute); F(rgAttribute); S_END();
    S_BEGIN(CTL_INFO)
        F(dwVersion); F(SubjectUsage); F(ListIdentifier); F(SequenceNumber);
        F(ThisUpdate); F(NextUpdate); F(SubjectAlgorithm); F(cCTLEntry); F(rgCTLEntry);
        F(cExtension); F(rgExtension);
    S_END();
    S_BEGIN(CTL_CONTEXT)
        F(dwMsgAndCertEncodingType); F(pbCtlEncoded); F(cbCtlEncoded); F(pCtlInfo);
        F(hCertStore); F(hCryptMsg); F(pbCtlContent); F(cbCtlContent);
    S_END();
    S_BEGIN(CRYPT_KEY_PROV_INFO)
        F(pwszContainerName); F(pwszProvName); F(dwProvType); F(dwFlags);
        F(cProvParam); F(rgProvParam); F(dwKeySpec);
    S_END();
    S_BEGIN(CERT_CHAIN_PARA)
        F(cbSize); F(RequestedUsage); F(RequestedIssuancePolicy);
        F(dwUrlRetrievalTimeout); F(fCheckRevocationFreshnessTime);
        F(dwRevocationFreshnessTime); F(pftCacheResync);
    S_END();
    S_BEGIN(CERT_CHAIN_CONTEXT)
        F(cbSize); F(TrustStatus); F(cChain); F(rgpChain);
        F(cLowerQualityChainContext); F(rgpLowerQualityChainContext); F(fHasRevocationFreshnessTime);
    S_END();
    S_BEGIN(BCRYPT_KEY_DATA_BLOB_HEADER) F(dwMagic); F(dwVersion); F(cbKeyData); S_END();
    S_BEGIN(BCRYPT_RSAKEY_BLOB)
        F(Magic); F(BitLength); F(cbPublicExp); F(cbModulus); F(cbPrime1); F(cbPrime2);
    S_END();
    S_BEGIN(BCRYPT_ECCKEY_BLOB) F(dwMagic); F(cbKey); S_END();
    S_BEGIN(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
        F(cbSize); F(dwInfoVersion); F(pbNonce); F(cbNonce); F(pbAuthData); F(cbAuthData);
        F(pbTag); F(cbTag); F(pbMacContext); F(cbMacContext); F(cbAAD); F(cbData); F(dwFlags);
    S_END();
    S_BEGIN(BCRYPT_OAEP_PADDING_INFO) F(pszAlgId); F(pbLabel); F(cbLabel); S_END();
    S_BEGIN(BCRYPT_PSS_PADDING_INFO) F(pszAlgId); F(cbSalt); S_END();
    S_BEGIN(BCRYPT_PKCS1_PADDING_INFO) F(pszAlgId); S_END();
    S_BEGIN(SecBuffer) F(cbBuffer); F(BufferType); F(pvBuffer); S_END();
    S_BEGIN(SecBufferDesc) F(ulVersion); F(cBuffers); F(pBuffers); S_END();
    S_BEGIN(SecPkgInfoW)
        F(fCapabilities); F(wVersion); F(wRPCID); F(cbMaxToken); F(Name); F(Comment);
    S_END();
    S_BEGIN(SecPkgInfoA)
        F(fCapabilities); F(wVersion); F(wRPCID); F(cbMaxToken); F(Name); F(Comment);
    S_END();
    S_BEGIN(WINTRUST_FILE_INFO)
        F(cbStruct); F(pcwszFilePath); F(hFile); F(pgKnownSubject);
    S_END();
    S_BEGIN(WINTRUST_DATA)
        F(cbStruct); F(pPolicyCallbackData); F(pSIPClientData); F(dwUIChoice);
        F(fdwRevocationChecks); F(dwUnionChoice); F(pFile); F(dwStateAction);
        F(hWVTStateData); F(pwszURLReference); F(dwProvFlags); F(dwUIContext);
    S_END();
}

static void probe_media_graphics_misc(void) {
    /* Audio / Multimedia (note: #pragma pack(1) in mmreg.h / mmsystem.h!) */
    S_BEGIN(WAVEFORMATEX)
        F(wFormatTag); F(nChannels); F(nSamplesPerSec); F(nAvgBytesPerSec);
        F(nBlockAlign); F(wBitsPerSample); F(cbSize);
    S_END();
    S_BEGIN(WAVEFORMATEXTENSIBLE)
        F(Format); F(Samples); F(dwChannelMask); F(SubFormat);
    S_END();
    S_BEGIN(WAVEHDR)
        F(lpData); F(dwBufferLength); F(dwBytesRecorded); F(dwUser);
        F(dwFlags); F(dwLoops); F(lpNext); F(reserved);
    S_END();
    S_BEGIN(WAVEOUTCAPSW)
        F(wMid); F(wPid); F(vDriverVersion); F(szPname); F(dwFormats); F(wChannels); F(wReserved1); F(dwSupport);
    S_END();
    S_BEGIN(WAVEOUTCAPSA)
        F(wMid); F(wPid); F(vDriverVersion); F(szPname); F(dwFormats); F(wChannels); F(wReserved1); F(dwSupport);
    S_END();
    S_BEGIN(WAVEINCAPSW)
        F(wMid); F(wPid); F(vDriverVersion); F(szPname); F(dwFormats); F(wChannels); F(wReserved1);
    S_END();
    S_BEGIN(MIDIOUTCAPSW)
        F(wMid); F(wPid); F(vDriverVersion); F(szPname); F(wTechnology); F(wVoices);
        F(wNotes); F(wChannelMask); F(dwSupport);
    S_END();
    S_BEGIN(MIDIHDR)
        F(lpData); F(dwBufferLength); F(dwBytesRecorded); F(dwUser); F(dwFlags);
        F(lpNext); F(reserved); F(dwOffset); F(dwReserved);
    S_END();
    S_BEGIN(JOYCAPSW)
        F(wMid); F(wPid); F(szPname); F(wXmin); F(wXmax); F(wNumButtons); F(wMaxButtons);
        F(wNumAxes); F(wMaxAxes); F(wCaps); F(szRegKey); F(szOEMVxD);
    S_END();
    S_BEGIN(JOYINFOEX)
        F(dwSize); F(dwFlags); F(dwXpos); F(dwYpos); F(dwZpos); F(dwRpos);
        F(dwUpos); F(dwVpos); F(dwButtons); F(dwButtonNumber); F(dwPOV); F(dwReserved1); F(dwReserved2);
    S_END();
    S_BEGIN(MIXERCAPSW)
        F(wMid); F(wPid); F(vDriverVersion); F(szPname); F(fdwSupport); F(cDestinations);
    S_END();
    S_BEGIN(MIXERLINEW)
        F(cbStruct); F(dwDestination); F(dwSource); F(dwLineID); F(fdwLine);
        F(dwUser); F(dwComponentType); F(cChannels); F(cConnections); F(cControls);
        F(szShortName); F(szName); F(Target);
    S_END();
    S_BEGIN(MIXERCONTROLW)
        F(cbStruct); F(dwControlID); F(dwControlType); F(fdwControl); F(cMultipleItems);
        F(szShortName); F(szName); F(Bounds); F(Metrics);
    S_END();
    S_BEGIN(DSBUFFERDESC)
        F(dwSize); F(dwFlags); F(dwBufferBytes); F(dwReserved); F(lpwfxFormat); F(guid3DAlgorithm);
    S_END();
    S_BEGIN(DSCAPS)
        F(dwSize); F(dwFlags); F(dwMinSecondarySampleRate); F(dwMaxSecondarySampleRate);
        F(dwPrimaryBuffers); F(dwMaxHwMixingAllBuffers); F(dwTotalHwMemBytes); F(dwFreeHwMemBytes);
    S_END();
    S_BEGIN(DSBCAPS)
        F(dwSize); F(dwFlags); F(dwBufferBytes); F(dwUnlockTransferRate); F(dwPlayCpuOverhead);
    S_END();
    S_BEGIN(AudioClientProperties)
        F(cbSize); F(bIsOffload); F(eCategory); F(Options);
    S_END();

    /* DirectShow / Media Foundation / WIC */
    S_BEGIN(AM_MEDIA_TYPE)
        F(majortype); F(subtype); F(bFixedSizeSamples); F(bTemporalCompression);
        F(lSampleSize); F(formattype); F(pUnk); F(cbFormat); F(pbFormat);
    S_END();
    S_BEGIN(VIDEOINFOHEADER)
        F(rcSource); F(rcTarget); F(dwBitRate); F(dwBitErrorRate); F(AvgTimePerFrame); F(bmiHeader);
    S_END();
    S_BEGIN(ALLOCATOR_PROPERTIES)
        F(cBuffers); F(cbBuffer); F(cbAlign); F(cbPrefix);
    S_END();
    S_BEGIN(PIN_INFO) F(pFilter); F(dir); F(achName); S_END();
    S_BEGIN(FILTER_INFO) F(achName); F(pGraph); S_END();
    S_BEGIN(AM_SAMPLE2_PROPERTIES)
        F(cbData); F(dwTypeSpecificFlags); F(dwSampleFlags); F(lActual);
        F(tStart); F(tStop); F(dwStreamId); F(pMediaType); F(pbBuffer); F(cbBuffer);
    S_END();
    S_BEGIN(MFT_INPUT_STREAM_INFO)
        F(hnsMaxLatency); F(dwFlags); F(cbSize); F(cbMaxLookahead); F(cbAlignment);
    S_END();
    S_BEGIN(MFT_OUTPUT_STREAM_INFO)
        F(dwFlags); F(cbSize); F(cbAlignment);
    S_END();
    S_BEGIN(MFT_OUTPUT_DATA_BUFFER)
        F(dwStreamID); F(pSample); F(dwStatus); F(pEvents);
    S_END();
    S_BEGIN(MFCLOCK_PROPERTIES)
        F(qwCorrelationRate); F(guidClockId); F(dwClockFlags);
        F(qwClockFrequency); F(dwClockTolerance); F(dwClockJitter);
    S_END();
    S_BEGIN(WICRect) F(X); F(Y); F(Width); F(Height); S_END();
    S_BEGIN(WICBitmapPattern) F(Position); F(Length); F(Pattern); F(Mask); F(EndOfStream); S_END();

    /* Direct2D / DirectWrite (compiled under C++ on MSVC, and both C/C++ on MinGW) */
#if defined(__cplusplus) || !defined(_MSC_VER)
    S_BEGIN(D2D1_COLOR_F) F(r); F(g); F(b); F(a); S_END();
    S_BEGIN(D2D1_POINT_2F) F(x); F(y); S_END();
    S_BEGIN(D2D1_RECT_F) F(left); F(top); F(right); F(bottom); S_END();
    S_BEGIN(D2D1_SIZE_F) F(width); F(height); S_END();
    S_BEGIN(D2D1_MATRIX_3X2_F) F(_11); F(_12); F(_21); F(_22); F(_31); F(_32); S_END();
    S_BEGIN(D2D1_PIXEL_FORMAT) F(format); F(alphaMode); S_END();
    S_BEGIN(D2D1_RENDER_TARGET_PROPERTIES)
        F(type); F(pixelFormat); F(dpiX); F(dpiY); F(usage); F(minLevel);
    S_END();
    S_BEGIN(D2D1_HWND_RENDER_TARGET_PROPERTIES)
        F(hwnd); F(pixelSize); F(presentOptions);
    S_END();
    S_BEGIN(D2D1_BITMAP_PROPERTIES) F(pixelFormat); F(dpiX); F(dpiY); S_END();
    S_BEGIN(D2D1_BITMAP_PROPERTIES1)
        F(pixelFormat); F(dpiX); F(dpiY); F(bitmapOptions); F(colorContext);
    S_END();
    S_BEGIN(D2D1_BRUSH_PROPERTIES) F(opacity); F(transform); S_END();
    S_BEGIN(D2D1_STROKE_STYLE_PROPERTIES)
        F(startCap); F(endCap); F(dashCap); F(lineJoin); F(miterLimit); F(dashStyle); F(dashOffset);
    S_END();
    S_BEGIN(D2D1_DRAWING_STATE_DESCRIPTION)
        F(antialiasMode); F(textAntialiasMode); F(tag1); F(tag2); F(transform);
    S_END();
    S_BEGIN(D2D1_LAYER_PARAMETERS)
        F(contentBounds); F(geometricMask); F(maskAntialiasMode); F(maskTransform);
        F(opacity); F(opacityBrush); F(layerOptions);
    S_END();
    S_BEGIN(D2D1_ELLIPSE) F(point); F(radiusX); F(radiusY); S_END();
    S_BEGIN(D2D1_ROUNDED_RECT) F(rect); F(radiusX); F(radiusY); S_END();
    S_BEGIN(D2D1_BEZIER_SEGMENT) F(point1); F(point2); F(point3); S_END();
    S_BEGIN(D2D1_ARC_SEGMENT)
        F(point); F(size); F(rotationAngle); F(sweepDirection); F(arcSize);
    S_END();
    S_BEGIN(D2D1_GRADIENT_STOP) F(position); F(color); S_END();

    S_BEGIN(DWRITE_FONT_METRICS)
        F(designUnitsPerEm); F(ascent); F(descent); F(lineGap); F(capHeight);
        F(xHeight); F(underlinePosition); F(underlineThickness);
        F(strikethroughPosition); F(strikethroughThickness);
    S_END();
    S_BEGIN(DWRITE_GLYPH_METRICS)
        F(leftSideBearing); F(advanceWidth); F(rightSideBearing);
        F(topSideBearing); F(advanceHeight); F(bottomSideBearing); F(verticalOriginY);
    S_END();
    S_BEGIN(DWRITE_GLYPH_OFFSET) F(advanceOffset); F(ascenderOffset); S_END();
    S_BEGIN(DWRITE_GLYPH_RUN)
        F(fontFace); F(fontEmSize); F(glyphCount); F(glyphIndices); F(glyphAdvances);
        F(glyphOffsets); F(isSideways); F(bidiLevel);
    S_END();
    S_BEGIN(DWRITE_GLYPH_RUN_DESCRIPTION)
        F(localeName); F(string); F(stringLength); F(clusterMap); F(textPosition);
    S_END();
    S_BEGIN(DWRITE_TEXT_METRICS)
        F(left); F(top); F(width); F(widthIncludingTrailingWhitespace);
        F(height); F(layoutWidth); F(layoutHeight); F(maxBidiReorderingDepth); F(lineCount);
    S_END();
    S_BEGIN(DWRITE_LINE_METRICS)
        F(length); F(trailingWhitespaceLength); F(newlineLength); F(height);
        F(baseline); F(isTrimmed);
    S_END();
    S_BEGIN(DWRITE_CLUSTER_METRICS) F(width); F(length); S_END();
    S_BEGIN(DWRITE_HIT_TEST_METRICS)
        F(textPosition); F(length); F(left); F(top); F(width); F(height);
        F(bidiLevel); F(isText); F(isTrimmed);
    S_END();
    S_BEGIN(DWRITE_OVERHANG_METRICS) F(left); F(top); F(right); F(bottom); S_END();
    S_BEGIN(DWRITE_TRIMMING) F(granularity); F(delimiter); F(delimiterCount); S_END();
    S_BEGIN(DWRITE_UNDERLINE)
        F(width); F(thickness); F(offset); F(runHeight); F(readingDirection);
        F(flowDirection); F(localeName); F(measuringMode);
    S_END();
    S_BEGIN(DWRITE_STRIKETHROUGH)
        F(width); F(thickness); F(offset); F(readingDirection);
        F(flowDirection); F(localeName); F(measuringMode);
    S_END();
    S_BEGIN(DWRITE_MATRIX) F(m11); F(m12); F(m21); F(m22); F(dx); F(dy); S_END();
    S_BEGIN(DWRITE_TEXT_RANGE) F(startPosition); F(length); S_END();
#endif

    /* Toolhelp / PSAPI / DbgHelp / SetupAPI / DirectInput / XInput */
    S_BEGIN(PROCESSENTRY32W)
        F(dwSize); F(cntUsage); F(th32ProcessID); F(th32DefaultHeapID); F(th32ModuleID);
        F(cntThreads); F(th32ParentProcessID); F(pcPriClassBase); F(dwFlags); F(szExeFile);
    S_END();
    S_BEGIN(PROCESSENTRY32)
        F(dwSize); F(cntUsage); F(th32ProcessID); F(th32DefaultHeapID); F(th32ModuleID);
        F(cntThreads); F(th32ParentProcessID); F(pcPriClassBase); F(dwFlags); F(szExeFile);
    S_END();
    S_BEGIN(MODULEENTRY32W)
        F(dwSize); F(th32ModuleID); F(th32ProcessID); F(GlblcntUsage); F(ProccntUsage);
        F(modBaseAddr); F(modBaseSize); F(hModule); F(szModule); F(szExePath);
    S_END();
    S_BEGIN(THREADENTRY32)
        F(dwSize); F(cntUsage); F(th32ThreadID); F(th32OwnerProcessID);
        F(tpBasePri); F(tpDeltaPri); F(dwFlags);
    S_END();
    S_BEGIN(HEAPENTRY32)
        F(dwSize); F(hHandle); F(dwAddress); F(dwBlockSize); F(dwFlags);
        F(dwLockCount); F(dwResvd); F(th32ProcessID); F(th32HeapID);
    S_END();
    S_BEGIN(HEAPLIST32) F(dwSize); F(th32ProcessID); F(th32HeapID); F(dwFlags); S_END();
    S_BEGIN(PROCESS_MEMORY_COUNTERS)
        F(cb); F(PageFaultCount); F(PeakWorkingSetSize); F(WorkingSetSize);
        F(QuotaPeakPagedPoolUsage); F(QuotaPagedPoolUsage); F(QuotaPeakNonPagedPoolUsage);
        F(QuotaNonPagedPoolUsage); F(PagefileUsage); F(PeakPagefileUsage);
    S_END();
    S_BEGIN(PROCESS_MEMORY_COUNTERS_EX)
        F(cb); F(PageFaultCount); F(WorkingSetSize); F(PagefileUsage); F(PrivateUsage);
    S_END();
    S_BEGIN(MODULEINFO) F(lpBaseOfDll); F(SizeOfImage); F(EntryPoint); S_END();
    S_BEGIN(PERFORMANCE_INFORMATION)
        F(cb); F(CommitTotal); F(CommitLimit); F(CommitPeak); F(PhysicalTotal);
        F(PhysicalAvailable); F(SystemCache); F(KernelTotal); F(KernelPaged);
        F(KernelNonpaged); F(PageSize); F(HandleCount); F(ProcessCount); F(ThreadCount);
    S_END();
    S_BEGIN(SYMBOL_INFO)
        F(SizeOfStruct); F(TypeIndex); F(Reserved);
#ifdef _MSC_VER
        F(Index);
#else
        FN("Index", info);
#endif
        F(Size); F(ModBase); F(Flags); F(Value); F(Address); F(Register); F(Scope); F(Tag);
        F(NameLen); F(MaxNameLen); F(Name);
    S_END();
    S_BEGIN(SYMBOL_INFOW)
        F(SizeOfStruct); F(TypeIndex); F(Reserved);
#ifdef _MSC_VER
        F(Index);
#else
        FN("Index", info);
#endif
        F(Size); F(ModBase); F(Flags); F(Value); F(Address); F(Register); F(Scope); F(Tag);
        F(NameLen); F(MaxNameLen); F(Name);
    S_END();
    S_BEGIN(STACKFRAME64)
        F(AddrPC); F(AddrReturn); F(AddrFrame); F(AddrStack); F(AddrBStore);
        F(FuncTableEntry); F(Params); F(Far); F(Virtual); F(Reserved); F(KdHelp);
    S_END();
    S_BEGIN(IMAGEHLP_LINE64)
        F(SizeOfStruct); F(Key); F(LineNumber); F(FileName); F(Address);
    S_END();
    S_BEGIN(SP_DEVINFO_DATA)
        F(cbSize); F(ClassGuid); F(DevInst); F(Reserved);
    S_END();
    S_BEGIN(SP_DEVICE_INTERFACE_DATA)
        F(cbSize); F(InterfaceClassGuid); F(Flags); F(Reserved);
    S_END();
    S_BEGIN(XINPUT_GAMEPAD)
        F(wButtons); F(bLeftTrigger); F(bRightTrigger);
        F(sThumbLX); F(sThumbLY); F(sThumbRX); F(sThumbRY);
    S_END();
    S_BEGIN(XINPUT_STATE) F(dwPacketNumber); F(Gamepad); S_END();
    S_BEGIN(XINPUT_VIBRATION) F(wLeftMotorSpeed); F(wRightMotorSpeed); S_END();
    S_BEGIN(XINPUT_CAPABILITIES) F(Type); F(SubType); F(Flags); F(Gamepad); F(Vibration); S_END();
    S_BEGIN(XINPUT_BATTERY_INFORMATION) F(BatteryType); F(BatteryLevel); S_END();
    S_BEGIN(XINPUT_KEYSTROKE)
        F(VirtualKey); F(Unicode); F(Flags); F(UserIndex); F(HidCode);
    S_END();
    S_BEGIN(DIOBJECTDATAFORMAT)
        F(pguid); F(dwOfs); F(dwType); F(dwFlags);
    S_END();
    S_BEGIN(DIDATAFORMAT)
        F(dwSize); F(dwObjSize); F(dwFlags); F(dwDataSize); F(dwNumObjs); F(rgodf);
    S_END();
    S_BEGIN(DIJOYSTATE)
        F(lX); F(lY); F(lZ); F(lRx); F(lRy); F(lRz); F(rglSlider); F(rgdwPOV); F(rgbButtons);
    S_END();
    S_BEGIN(DIJOYSTATE2)
        F(lX); F(lY); F(lZ); F(rglSlider); F(rgdwPOV); F(rgbButtons);
        F(lVX); F(lAX); F(lFX); F(rglFSlider);
    S_END();
    S_BEGIN(DIMOUSESTATE) F(lX); F(lY); F(lZ); F(rgbButtons); S_END();
    S_BEGIN(DIMOUSESTATE2) F(lX); F(lY); F(lZ); F(rgbButtons); S_END();
}

int main(void) {
    printf("# arch=%s compiler=%s ptr=%lu\n",
#ifdef _WIN64
           "x64",
#else
           "x86",
#endif
#ifdef _MSC_VER
           "msvc",
#else
           "mingw",
#endif
           (unsigned long)sizeof(void *));
    probe_nt_and_kernel();
    probe_com_ole_rpc();
    probe_user_and_gdi();
    probe_controls_shell();
    probe_network_crypto();
    probe_media_graphics_misc();
    return 0;
}

#endif
