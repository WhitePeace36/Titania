/* ovl27.c - the program of sweep430: Internal, InternalHigh, the event and GetOverlappedResult of overlapped calls that are refused. Lines "name=..." */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <mswsock.h>
#include <ws2tcpip.h>
#include <winternl.h>
#include <stdio.h>
#ifndef FSCTL_X
#define FSCTL_X 0x00094003
#endif
static OVERLAPPED pool[200]; static int np; static OVERLAPPED *ov; static HANDLE ev; static DWORD n; static char buf[8192], *pg;
static OVERLAPPED *arm(void){ ov=&pool[np++]; memset(ov,0,sizeof *ov); ov->Internal=0; ov->InternalHigh=77; ov->hEvent=ev=CreateEventA(0,1,1,0); n=99; SetLastError(1234); return ov; }
static void show(const char*w,HANDLE h,int r,DWORD e){ unsigned I=(unsigned)ov->Internal,H=(unsigned)ov->InternalHigh; int s=WaitForSingleObject(ev,0)==0; DWORD m=55; SetLastError(4321); int g=GetOverlappedResult(h,ov,&m,FALSE); DWORD ge=GetLastError();
 printf("%s=%d/%-5lu n=%-3lu I=%08X H=%-4u ev=%d | GOR %d/%lu m=%lu\n",w,r,e,n,I,H,s,g,ge,m); }
#define T(w,h,call) do{ arm(); int r_=(int)(call); DWORD e_=GetLastError(); show(w,(HANDLE)(h),r_,e_); }while(0)
#define TW(w,h,call) do{ arm(); int r_=(int)(call); DWORD e_=WSAGetLastError(); show(w,(HANDLE)(h),r_,e_); }while(0)
static VOID CALLBACK rt(DWORD e,DWORD b,OVERLAPPED*o){ printf("  the_routine=e:%lu b=%lu I=%08X\n",e,b,(unsigned)o->Internal); }
typedef NTSTATUS (NTAPI*rw_t)(HANDLE,HANDLE,void*,void*,void*,void*,ULONG,LARGE_INTEGER*,ULONG*);
int main(void){
 setvbuf(stdout,0,_IONBF,0);
 WSADATA wd; WSAStartup(0x202,&wd);
 pg=VirtualAlloc(0,65536,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE); DWORD old;
 char*na=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);
 CreateDirectoryA("ovl",0);
 HANDLE f=CreateFileA("ovl\\a.bin",GENERIC_READ|GENERIC_WRITE,3,0,CREATE_ALWAYS,FILE_FLAG_OVERLAPPED,0);
 T("WriteFile ok",f,WriteFile(f,pg,8192,&n,ov)); GetOverlappedResult(f,ov,&n,TRUE);
 HANDLE fr=CreateFileA("ovl\\a.bin",GENERIC_READ,3,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,0);
 HANDLE fw=CreateFileA("ovl\\a.bin",GENERIC_WRITE,3,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,0);
 HANDLE fu=CreateFileA("ovl\\a.bin",GENERIC_READ|GENERIC_WRITE,3,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED|FILE_FLAG_NO_BUFFERING,0);
 HANDLE d=CreateFileA("ovl",GENERIC_READ,7,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED|FILE_FLAG_BACKUP_SEMANTICS,0);
 HANDLE bad=(HANDLE)(ULONG_PTR)0x7777770;
 T("file Read bad handle",bad,ReadFile(bad,buf,16,&n,ov));
 T("file Read no right",fw,ReadFile(fw,buf,16,&n,ov));
 T("file Read bad buffer",f,ReadFile(f,na,16,&n,ov));
 T("file Read unaligned",fu,ReadFile(fu,buf,100,&n,ov));
 T("file Write bad handle",bad,WriteFile(bad,buf,16,&n,ov));
 T("file Write no right",fr,WriteFile(fr,buf,16,&n,ov));
 T("file Write bad buffer",f,WriteFile(f,na,16,&n,ov));
 T("file Write unaligned",fu,WriteFile(fu,buf,100,&n,ov));
 T("folder Write",d,WriteFile(d,buf,16,&n,ov));
 OVERLAPPED lk={0}; lk.Offset=0; LockFileEx(fr,LOCKFILE_EXCLUSIVE_LOCK,0,100,0,&lk);
 T("file Write locked",f,WriteFile(f,buf,16,&n,ov));
 T("LockFileEx taken",f,LockFileEx(f,3,0,10,0,ov));
 T("LockFileEx bad handle",bad,LockFileEx(bad,3,0,10,0,ov));
 T("LockFileEx reserved",f,LockFileEx(f,3,1,10,0,ov));
 T("UnlockFileEx not locked",f,UnlockFileEx(f,0,10,0,ov));
 T("LockFileEx pends",f,LockFileEx(f,2,0,10,0,ov)); CancelIoEx(f,ov); 
 FILE_SEGMENT_ELEMENT se[3]; memset(se,0,sizeof se); se[0].Buffer=pg;
 T("Scatter bad handle",bad,ReadFileScatter(bad,se,4096,0,ov));
 T("Scatter no unbuffered",f,ReadFileScatter(f,se,4096,0,ov));
 T("Gather length",fu,WriteFileGather(fu,se,100,0,ov));
 T("DevIoctl bad handle",bad,DeviceIoControl(bad,FSCTL_X,0,0,buf,16,&n,ov));
 T("DevIoctl unknown",f,DeviceIoControl(f,0x222000,0,0,buf,16,&n,ov));
 T("DevIoctl bad out",f,DeviceIoControl(f,0x900a8,0,0,na,16,&n,ov));
 T("RDCW bad handle",bad,ReadDirectoryChangesW(bad,pg,4096,0,1,&n,ov,0));
 T("RDCW filter 0",d,ReadDirectoryChangesW(d,pg,4096,0,0,&n,ov,0));
 T("RDCW a file",f,ReadDirectoryChangesW(f,pg,4096,0,1,&n,ov,0));
 T("RDCW bad buffer",d,ReadDirectoryChangesW(d,na,4096,0,1,&n,ov,0));
 /* overflow with a routine */
 arm(); { int r=ReadDirectoryChangesW(d,pg,16,0,1,&n,ov,rt); printf("RDCW routine=%d/%lu\n",r,GetLastError()); 
   for(int i=0;i<3;i++){ char nm[80]; sprintf(nm,"ovl\\a_rather_long_name_of_a_file_%d",i); CloseHandle(CreateFileA(nm,GENERIC_WRITE,3,0,CREATE_ALWAYS,0,0)); } SleepEx(300,TRUE); }
 { HANDLE dn=CreateFileA("ovl",FILE_READ_ATTRIBUTES|SYNCHRONIZE,7,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED|FILE_FLAG_BACKUP_SEMANTICS,0); T("RDCW no right",dn,ReadDirectoryChangesW(dn,pg,4096,0,1,&n,ov,0)); }
 { HANDLE d5=CreateFileA("ovl",GENERIC_READ,7,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED|FILE_FLAG_BACKUP_SEMANTICS,0); T("RDCW pends",d5,ReadDirectoryChangesW(d5,pg,4096,0,1,&n,ov,0)); CancelIoEx(d5,ov); }
 T("Scatter at the end",fu,(ov->Offset=1<<20,ReadFileScatter(fu,se,4096,0,ov)));
 { HANDLE fp=CreateFileA("ovl\\a.bin",GENERIC_READ,3,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED|FILE_FLAG_NO_BUFFERING,0),po=CreateIoCompletionPort(fp,0,7,1); DWORD b=0; ULONG_PTR key=0; OVERLAPPED*pp=0; T("Scatter at the end port",fp,(ov->Offset=1<<20,ReadFileScatter(fp,se,4096,0,ov))); int r=GetQueuedCompletionStatus(po,&b,&key,&pp,100); printf("Scatter at the end packet=%d/%lu b=%lu the_block=%d\n",r,GetLastError(),b,pp==ov); }
 /* pipes */
 { HANDLE s3=CreateNamedPipeA("\\\\.\\pipe\\ovl536",PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,0,1,4096,4096,0,0); CloseHandle(CreateFileA("\\\\.\\pipe\\ovl536",GENERIC_READ|GENERIC_WRITE,0,0,OPEN_EXISTING,0,0)); T("ConnectNP client gone 232",s3,ConnectNamedPipe(s3,ov)); T("pipe Read never connected",s3,(DisconnectNamedPipe(s3),ReadFile(s3,buf,16,&n,ov))); }
 HANDLE s=CreateNamedPipeA("\\\\.\\pipe\\ovlq",PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE,1,4096,4096,0,0);
 T("ConnectNP bad handle",bad,ConnectNamedPipe(bad,ov));
 T("ConnectNP pends",s,ConnectNamedPipe(s,ov));
 HANDLE c=CreateFileA("\\\\.\\pipe\\ovlq",GENERIC_READ|GENERIC_WRITE,0,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,0); DWORD md=PIPE_READMODE_MESSAGE; SetNamedPipeHandleState(c,&md,0,0); Sleep(20);
 T("ConnectNP connected 535",s,ConnectNamedPipe(s,ov));
 T("ConnectNP client end",c,ConnectNamedPipe(c,ov));
 T("pipe Read bad buffer",c,ReadFile(c,na,16,&n,ov));
 T("pipe Write bad buffer",c,WriteFile(c,na,16,&n,ov));
 T("Transact bad handle",bad,TransactNamedPipe(bad,buf,4,buf+100,16,&n,ov));
 T("Transact bad in",c,TransactNamedPipe(c,na,4,buf+100,16,&n,ov));
 T("Transact bad out",c,TransactNamedPipe(c,buf,4,na,16,&n,ov)); CancelIoEx(c,ov); Sleep(20);
 { HANDLE s2=CreateNamedPipeA("\\\\.\\pipe\\ovlr",PIPE_ACCESS_DUPLEX|FILE_FLAG_OVERLAPPED,PIPE_TYPE_MESSAGE|PIPE_READMODE_MESSAGE,1,4096,4096,0,0);
   HANDLE c2=CreateFileA("\\\\.\\pipe\\ovlr",GENERIC_READ|GENERIC_WRITE,0,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED,0); SetNamedPipeHandleState(c2,&md,0,0);
   DWORD w; OVERLAPPED x={0}; x.hEvent=CreateEventA(0,1,0,0); WriteFile(s2,"abcdefgh",8,&w,&x);
   arm(); int r=ReadFileEx(c2,buf,4,ov,rt); printf("ReadFileEx partial=%d/%lu\n",r,GetLastError()); SleepEx(200,TRUE);
   T("pipe Read rest",c2,ReadFile(c2,buf,16,&n,ov));
   /* reused OVERLAPPED: a finished read, then a refused one */
   WriteFile(s2,"abcdefgh",8,&w,&x); arm(); ReadFile(c2,buf,16,&n,ov); GetOverlappedResult(c2,ov,&w,TRUE); 
   ov->Offset=0; int r2=ReadFile(c2,na,16,&n,ov); DWORD e2=GetLastError(); show("REUSED: read 8, then refused",c2,r2,e2);
   CloseHandle(s2); T("pipe Read closed",c2,ReadFile(c2,buf,16,&n,ov)); T("pipe Write closed",c2,WriteFile(c2,buf,16,&n,ov)); }
 /* sockets */
 SOCKET u=socket(AF_INET,SOCK_STREAM,0); WSABUF wb={16,buf}; WSABUF wbad={16,na}; DWORD fl=0;
 TW("WSARecv not connected",u,WSARecv(u,&wb,1,&n,&fl,ov,0));
 TW("WSASend not connected",u,WSASend(u,&wb,1,&n,0,ov,0));
 TW("WSASend bad handle",u,WSASend((SOCKET)bad,&wb,1,&n,0,ov,0));
 TW("WSASendTo not connected",u,WSASendTo(u,&wb,1,&n,0,0,0,ov,0));
 GUID g1=WSAID_CONNECTEX,g2=WSAID_DISCONNECTEX,g3=WSAID_WSARECVMSG,g4=WSAID_TRANSMITPACKETS; LPFN_CONNECTEX cx; LPFN_DISCONNECTEX dx; LPFN_WSARECVMSG rm; LPFN_TRANSMITPACKETS tp; DWORD z;
 WSAIoctl(u,SIO_GET_EXTENSION_FUNCTION_POINTER,&g1,16,&cx,sizeof cx,&z,0,0); WSAIoctl(u,SIO_GET_EXTENSION_FUNCTION_POINTER,&g2,16,&dx,sizeof dx,&z,0,0);
 WSAIoctl(u,SIO_GET_EXTENSION_FUNCTION_POINTER,&g4,16,&tp,sizeof tp,&z,0,0);
 SOCKET ud=socket(AF_INET,SOCK_DGRAM,0); WSAIoctl(ud,SIO_GET_EXTENSION_FUNCTION_POINTER,&g3,16,&rm,sizeof rm,&z,0,0);
 struct sockaddr_in a={0}; a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK); a.sin_port=htons(9);
 TW("ConnectEx unbound",u,cx(u,(void*)&a,sizeof a,0,0,&n,ov));
 TW("DisconnectEx not connected",u,dx(u,ov,0,0));
 TW("TransmitFile not connected",u,TransmitFile(u,f,0,0,ov,0,0));
 TW("TransmitPackets not connected",u,tp(u,0,0,0,ov,0));
 WSAMSG mm={0}; mm.lpBuffers=&wb; mm.dwBufferCount=1;
 TW("WSARecvMsg unbound",ud,rm(ud,&mm,&n,ov,0));
 TW("WSASendTo no address",ud,WSASendTo(ud,&wb,1,&n,0,0,0,ov,0));
 TW("WSASendMsg no address",ud,WSASendMsg(ud,&mm,0,&n,ov,0));
 TW("WSASendTo reserved port 0",ud,(a.sin_port=0,WSASendTo(ud,&wb,1,&n,0,(void*)&a,sizeof a,ov,0)));
 SOCKET l=socket(AF_INET,SOCK_STREAM,0),k=socket(AF_INET,SOCK_STREAM,0); int al=sizeof a; bind(l,(void*)&a,sizeof a); listen(l,4); getsockname(l,(void*)&a,&al); connect(k,(void*)&a,sizeof a); SOCKET ac=accept(l,0,0);
 TW("AcceptEx used socket",l,AcceptEx(l,ac,buf,0,32,32,&n,ov));
 TW("WSASend bad buffer",k,WSASend(k,&wbad,1,&n,0,ov,0));
 TW("WSARecv bad buffer",k,WSARecv(k,&wbad,1,&n,&fl,ov,0));
 TW("WSASend ok",k,WSASend(k,&wb,1,&n,0,ov,0));
 TW("sock WriteFile bad buffer",k,WriteFile((HANDLE)k,na,16,&n,ov));
 shutdown(k,SD_SEND); TW("WSASend after shutdown",k,WSASend(k,&wb,1,&n,0,ov,0));
 TW("WSAIoctl bad guid",k,WSAIoctl(k,SIO_GET_EXTENSION_FUNCTION_POINTER,buf,16,&z,sizeof z,&n,ov,0));
 TW("WSAIoctl keepalive short",k,WSAIoctl(k,0x98000004,buf,4,0,0,&n,ov,0));
 /* Nt on synchronous handles */
 HMODULE nt=GetModuleHandleA("ntdll"); rw_t R=(rw_t)GetProcAddress(nt,"NtReadFile"),W=(rw_t)GetProcAddress(nt,"NtWriteFile"),Q=(void*)GetProcAddress(nt,"NtQueryDirectoryFile");
 HANDLE sy=CreateFileA("ovl\\a.bin",GENERIC_READ|GENERIC_WRITE,3,0,OPEN_EXISTING,0,0); HANDLE sr=CreateFileA("ovl\\a.bin",GENERIC_READ,3,0,OPEN_EXISTING,0,0);
 struct { ULONG_PTR s,i; } io; LARGE_INTEGER o0; o0.QuadPart=0;
#define N(w,call) do{ io.s=0x5555; io.i=0x6666; NTSTATUS st=(call); printf("%s=%08lX io=%lX/%lX\n",w,(unsigned long)st,(unsigned long)io.s,(unsigned long)io.i);}while(0)
 N("Nt read sync locked",R(sy,0,0,0,&io,buf,16,&o0,0)); N("Nt write sync locked",W(sy,0,0,0,&io,buf,16,&o0,0));
 N("Nt write sync no right",W(sr,0,0,0,&io,buf,16,&o0,0)); o0.QuadPart=1<<20; N("Nt read sync eof",R(sy,0,0,0,&io,buf,16,&o0,0));
 o0.QuadPart=0; N("Nt read sync bad buffer",R(sy,0,0,0,&io,na,16,&o0,0));
 { HANDLE p1,p2; CreatePipe(&p1,&p2,0,0); CloseHandle(p2); N("Nt read closed pipe",R(p1,0,0,0,&io,buf,16,0,0)); CreatePipe(&p1,&p2,0,0); CloseHandle(p1); N("Nt write closed pipe",W(p2,0,0,0,&io,buf,16,0,0)); }
 { LONG (NTAPI*Fl)(HANDLE,void*)=(void*)GetProcAddress(nt,"NtFlushBuffersFile"); N("Nt flush no right",Fl(sr,&io)); N("Nt flush bad handle",Fl(bad,&io)); N("Nt flush ok",Fl(sy,&io)); }
 { HANDLE e3=CreateEventA(0,1,1,0); N("Nt write sync no right event",W(sr,e3,0,0,&io,buf,16,&o0,0)); printf("  that_event=%d\n",WaitForSingleObject(e3,0)==0); N("Nt read sync eof event",R(sy,e3,0,0,&io,buf,16,(o0.QuadPart=1<<20,&o0),0)); printf("  that_event=%d\n",WaitForSingleObject(e3,0)==0); o0.QuadPart=0; }
 /* directory query on a handle bound to a port */
 { typedef NTSTATUS (NTAPI*qd_t)(HANDLE,HANDLE,void*,void*,void*,void*,ULONG,int,BOOLEAN,void*,BOOLEAN); qd_t q=(qd_t)(void*)Q;
   HANDLE dd=CreateFileA("ovl",GENERIC_READ,7,0,OPEN_EXISTING,FILE_FLAG_OVERLAPPED|FILE_FLAG_BACKUP_SEMANTICS,0); HANDLE po=CreateIoCompletionPort(dd,0,7,1);
   N("NtQueryDirectoryFile port",q(dd,0,0,(void*)0x1234,&io,pg,4096,1,0,0,1)); DWORD b=0; ULONG_PTR key=0; OVERLAPPED*pp=0; int r=GetQueuedCompletionStatus(po,&b,&key,&pp,100); printf("  the_packet=%d/%lu b=%lu ctx=%p\n",r,GetLastError(),b,(void*)pp);
   HANDLE e1=CreateEventA(0,1,1,0); int k2=0; NTSTATUS st; do st=q(dd,e1,0,0,&io,pg,4096,1,0,0,0); while(!st&&++k2<9); printf("  the_end=%08lX event=%d io=%lX\n",(unsigned long)st,WaitForSingleObject(e1,0)==0,(unsigned long)io.s); }
 /* event set, Internal 103, with wait */
 arm(); ov->Internal=0x103; ov->InternalHigh=5; { DWORD m=0; SetLastError(0); int g=GetOverlappedResult(f,ov,&m,TRUE); printf("GOR wait, event set, 103=%d/%lu m=%lu\n",g,GetLastError(),m); }
 (void)old; return 0; }
