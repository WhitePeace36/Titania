#!/usr/bin/env python3
"""Generate src/messages.inc: the system message tables behind FormatMessage(FROM_SYSTEM) (Win32
errors and HRESULTs) and ntdll's (NTSTATUS).

usage: gen/gen_messages.py WINE/dlls/kernelbase/winerror.mc > src/messages.inc

The base is Wine's winerror.mc (787 messages, often abbreviated wording); the tables below
override or add the Windows 10 English text of the messages programs show most. Texts end with
CRLF like the real message tables; inserts (%1) and escapes (%n) are FormatMessage syntax."""
import re
import sys

WINDOWS = {
    0: "The operation completed successfully.",
    1: "Incorrect function.",
    2: "The system cannot find the file specified.",
    3: "The system cannot find the path specified.",
    4: "The system cannot open the file.",
    5: "Access is denied.",
    6: "The handle is invalid.",
    7: "The storage control blocks were destroyed.",
    8: "Not enough memory resources are available to process this command.",
    9: "The storage control block address is invalid.",
    10: "The environment is incorrect.",
    11: "An attempt was made to load a program with an incorrect format.",
    12: "The access code is invalid.",
    13: "The data is invalid.",
    14: "Not enough memory resources are available to complete this operation.",
    15: "The system cannot find the drive specified.",
    16: "The directory cannot be removed.",
    17: "The system cannot move the file to a different disk drive.",
    18: "There are no more files.",
    19: "The media is write protected.",
    20: "The system cannot find the device specified.",
    21: "The device is not ready.",
    22: "The device does not recognize the command.",
    23: "Data error (cyclic redundancy check).",
    24: "The program issued a command but the command length is incorrect.",
    25: "The drive cannot locate a specific area or track on the disk.",
    26: "The specified disk or diskette cannot be accessed.",
    27: "The drive cannot find the sector requested.",
    28: "The printer is out of paper.",
    29: "The system cannot write to the specified device.",
    30: "The system cannot read from the specified device.",
    31: "A device attached to the system is not functioning.",
    32: "The process cannot access the file because it is being used by another process.",
    33: "The process cannot access the file because another process has locked a portion of the file.",
    36: "Too many files opened for sharing.",
    38: "Reached the end of the file.",
    39: "The disk is full.",
    50: "The request is not supported.",
    53: "The network path was not found.",
    55: "The specified network resource or device is no longer available.",
    64: "The specified network name is no longer available.",
    65: "Network access is denied.",
    67: "The network name cannot be found.",
    80: "The file exists.",
    82: "The directory or file cannot be created.",
    87: "The parameter is incorrect.",
    89: "The system cannot start another process at this time.",
    109: "The pipe has been ended.",
    110: "The system cannot open the device or file specified.",
    111: "The file name is too long.",
    112: "There is not enough space on the disk.",
    120: "This function is not supported on this system.",
    121: "The semaphore timeout period has expired.",
    122: "The data area passed to a system call is too small.",
    123: "The filename, directory name, or volume label syntax is incorrect.",
    124: "The system call level is not correct.",
    126: "The specified module could not be found.",
    127: "The specified procedure could not be found.",
    128: "There are no child processes to wait for.",
    131: "An attempt was made to move the file pointer before the beginning of the file.",
    132: "The file pointer cannot be set on the specified device or file.",
    145: "The directory is not empty.",
    148: "The path specified cannot be used at this time.",
    158: "The segment is already unlocked.",
    161: "The specified path is invalid.",
    164: "No more threads can be created in the system.",
    170: "The requested resource is in use.",
    183: "Cannot create a file when that file already exists.",
    186: "The flag passed is not correct.",
    187: "The specified system semaphore name was not found.",
    193: "%1 is not a valid Win32 application.",
    203: "The system could not find the environment option that was entered.",
    206: "The filename or extension is too long.",
    230: "The pipe state is invalid.",
    231: "All pipe instances are busy.",
    232: "The pipe is being closed.",
    233: "No process is on the other end of the pipe.",
    234: "More data is available.",
    258: "The wait operation timed out.",
    259: "No more data is available.",
    267: "The directory name is invalid.",
    288: "Attempt to release mutex not owned by caller.",
    298: "Too many posts were made to a semaphore.",
    299: "Only part of a ReadProcessMemory or WriteProcessMemory request was completed.",
    317: "The system cannot find message text for message number 0x%1 in the message file for %2.",
    487: "Attempt to access invalid address.",
    534: "Arithmetic result exceeded 32 bits.",
    535: "There is a process on other end of the pipe.",
    536: "Waiting for a process to open the other end of the pipe.",
    995: "The I/O operation has been aborted because of either a thread exit or an application request.",
    996: "Overlapped I/O event is not in a signaled state.",
    997: "Overlapped I/O operation is in progress.",
    998: "Invalid access to memory location.",
    1004: "Invalid flags.",
    1008: "An attempt was made to reference a token that does not exist.",
    1009: "The configuration registry database is corrupt.",
    1010: "The configuration registry key is invalid.",
    1011: "The configuration registry key could not be opened.",
    1012: "The configuration registry key could not be read.",
    1013: "The configuration registry key could not be written.",
    1018: "Illegal operation attempted on a registry key that has been marked for deletion.",
    1060: "The specified service does not exist as an installed service.",
    1062: "The service has not been started.",
    1114: "A dynamic link library (DLL) initialization routine failed.",
    1117: "The request could not be performed because of an I/O device error.",
    1155: "No application is associated with the specified file for this operation.",
    1168: "Element not found.",
    1223: "The operation was canceled by the user.",
    1300: "Not all privileges or groups referenced are assigned to the caller.",
    1314: "A required privilege is not held by the client.",
    1326: "The user name or password is incorrect.",
    1400: "Invalid window handle.",
    1401: "Invalid menu handle.",
    1402: "Invalid cursor handle.",
    1407: "Cannot find window class.",
    1410: "Class already exists.",
    1411: "Class does not exist.",
    1412: "Class still has open windows.",
    1413: "Invalid index.",
    1414: "Invalid icon handle.",
    1418: "Thread does not have a clipboard open.",
    1444: "Invalid thread identifier.",
    1460: "This operation returned because the timeout period expired.",
    1813: "The specified resource type cannot be found in the image file.",
    1814: "The specified resource name cannot be found in the image file.",
    1815: "The specified resource language ID cannot be found in the image file.",
    10004: "A blocking operation was interrupted by a call to WSACancelBlockingCall.",
    10013: "An attempt was made to access a socket in a way forbidden by its access permissions.",
    10014: "The system detected an invalid pointer address in attempting to use a pointer argument in a call.",
    10022: "An invalid argument was supplied.",
    10035: "A non-blocking socket operation could not be completed immediately.",
    10038: "An operation was attempted on something that is not a socket.",
    10048: "Only one usage of each socket address (protocol/network address/port) is normally permitted.",
    10049: "The requested address is not valid in its context.",
    10053: "An established connection was aborted by the software in your host machine.",
    10054: "An existing connection was forcibly closed by the remote host.",
    10055: "An operation on a socket could not be performed because the system lacked sufficient buffer space or because a queue was full.",
    10060: "A connection attempt failed because the connected party did not properly respond after a period of time, "
           "or established connection failed because connected host has failed to respond.",
    10061: "No connection could be made because the target machine actively refused it.",
    11001: "No such host is known.",
    # HRESULTs (FACILITY_WIN32 ones come from the Win32 table)
    0x80004001: "Not implemented",
    0x80004002: "No such interface supported",
    0x80004003: "Invalid pointer",
    0x80004004: "Operation aborted",
    0x80004005: "Unspecified error",
    0x8000FFFF: "Catastrophic failure",
    0x80010106: "Cannot change thread mode after it is set.",
    0x80040110: "Class does not support aggregation (or class object is remote)",
    0x80040111: "ClassFactory cannot supply requested class",
    0x80040154: "Class not registered",
    0x800401F0: "CoInitialize has not been called.",
}

# ntdll's message table (FormatMessage(FROM_HMODULE, ntdll, NTSTATUS))
NTSTATUS = {
    0x00000000: "STATUS_SUCCESS",
    0x80000003: "{EXCEPTION}\nBreakpoint\nA breakpoint has been reached.",
    0x80000005: "{Buffer Overflow}\nThe data was too large to fit into the specified buffer.",
    0xC0000001: "{Operation Failed}\nThe requested operation was unsuccessful.",
    0xC0000002: "{Not Implemented}\nThe requested operation is not implemented.",
    0xC0000005: "The instruction at 0x%08lx referenced memory at 0x%08lx. The memory could not be %s.",
    0xC0000008: "An invalid HANDLE was specified.",
    0xC000000D: "An invalid parameter was passed to a service or function.",
    0xC000000F: "{File Not Found}\nThe file %hs does not exist.",
    0xC0000010: "The specified request is not a valid operation for the target device.",
    0xC0000017: "{Not Enough Quota}\nNot enough virtual memory or paging file quota is available to complete the specified operation.",
    0xC000001D: "{EXCEPTION}\nIllegal Instruction\nAn attempt was made to execute an illegal instruction.",
    0xC0000022: "{Access Denied}\nA process has requested access to an object, but has not been granted those access rights.",
    0xC0000023: "{Buffer Too Small}\nThe buffer is too small to contain the entry. No information has been written to the buffer.",
    0xC0000034: "Object Name not found.",
    0xC0000035: "Object Name already exists.",
    0xC000003A: "{Path Not Found}\nThe path %hs does not exist.",
    0xC0000043: "A file cannot be opened because the share access flags are incompatible.",
    0xC0000089: "Indicates the specified image file did not contain a resource section.",
    0xC000008A: "Indicates the specified resource type cannot be found in the image file.",
    0xC000008B: "Indicates the specified resource name cannot be found in the image file.",
    0xC000008C: "{EXCEPTION}\nArray bounds exceeded.",
    0xC0000094: "{EXCEPTION}\nInteger division by zero.",
    0xC000009A: "Insufficient system resources exist to complete the API.",
    0xC00000FD: "A new guard page for the stack cannot be created.",
    0xC0000109: "The system cannot find message text for message number 0x%1 in the message file for %2.",
    0xC0000120: "The I/O request was canceled.",
    0xC0000135: "{Unable To Locate Component}\nThis application has failed to start because %hs was not found. "
                "Re-installing the application may fix this problem.",
    0xC0000139: "{Entry Point Not Found}\nThe procedure entry point %hs could not be located in the dynamic link library %hs.",
    0xC0000204: "Indicates the specified resource language ID cannot be found in the image file.",
    0xC0000409: "The system detected an overrun of a stack-based buffer in this application. This overrun could "
                "potentially allow a malicious user to gain control of this application.",
}

SEVERITY = {"CoError": 0x2, "Error": 0x3, "Warning": 0x2, "Success": 0x0, "Informational": 0x1}
FACILITY = {"Null": 0x0, "Security": 0x9, "Trust": 0xB, "Dxgi": 0x87A}


def parse_mc(path):
    msgs = {}
    cur, sev, fac, text, in_text = None, None, None, [], False
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n").rstrip("\r")
        if in_text:
            if line == ".":
                in_text = False
                mid = cur
                if sev is not None or fac is not None:
                    mid = ((SEVERITY.get(sev, 0) << 30) | (FACILITY.get(fac, 0) << 16) | (cur & 0xFFFF))
                msgs[mid] = "\n".join(text)
                cur, sev, fac, text = None, None, None, []
            else:
                text.append(line)
            continue
        if line.startswith(";"):
            continue
        m = re.match(r"MessageId=(\S+)", line)
        if m:
            cur = int(m.group(1), 0)
            continue
        m = re.match(r"Severity=(\S+)", line)
        if m:
            sev = m.group(1)
            continue
        m = re.match(r"Facility=(\S+)", line)
        if m:
            fac = m.group(1)
            continue
        if line.startswith("Language=") and cur is not None:
            in_text = True
    return msgs


def c_string(s):
    s = s.replace("\r\n", "\n").replace("\n", "\r\n")
    if not s.endswith("\r\n"):
        s += "\r\n"
    out = '"'
    for ch in s:
        if ch == '"': out += '\\"'
        elif ch == "\\": out += "\\\\"
        elif ch == "\r": out += "\\r"
        elif ch == "\n": out += "\\n"
        elif ord(ch) < 0x20 or ord(ch) > 0x7E: out += "\\x%02x\" \"" % ord(ch)
        else: out += ch
    return out + '"'


def main():
    msgs = parse_mc(sys.argv[1])
    msgs.update(WINDOWS)
    print("/* generated by gen/gen_messages.py from Wine's winerror.mc and the Windows wording tables in")
    print(" * the script: do not edit */")
    print("static const tt_message system_messages[] = {")
    for mid in sorted(msgs):
        print("    { 0x%08X, %s }," % (mid, c_string(msgs[mid])))
    print("};")
    print("static const tt_message ntdll_messages[] = {")
    for mid in sorted(NTSTATUS):
        print("    { 0x%08X, %s }," % (mid, c_string(NTSTATUS[mid])))
    print("};")


if __name__ == "__main__":
    main()
