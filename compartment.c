// compartment_isolate_msedge.c
// Create a network compartment and move msedge.exe processes into it.
// Dynamically resolves functions to be tolerant of older Windows builds.
//
// Compile (x64 recommended):
// cl /W3 /Ox compartment_isolate_msedge.c /link iphlpapi.lib advapi32.lib
//
// Run as Administrator.

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <tlhelp32.h>

#pragma comment(lib, "advapi32.lib")

// Minimal types we need (avoid including netioapi.h to prevent header/config issues)
typedef ULONG NET_IF_COMPARTMENT_ID;
typedef USHORT NET_LUID_INDEX;

typedef struct _NET_LUID {
    union {
        struct {
            NET_LUID_INDEX InfoLevel;
            NET_IF_COMPARTMENT_ID Value;
        } s;
        unsigned long long Value;
    } u;
} NET_LUID, *PNET_LUID;

// function pointer types for iphlpapi exports we need
typedef DWORD (WINAPI *PFN_CreateNetworkCompartment)(
    _In_opt_ PVOID reserved,
    _Out_ PULONG pCompartmentId,
    _Out_ PNET_LUID pCompartmentLuid
);

typedef DWORD (WINAPI *PFN_DeleteNetworkCompartment)(
    _In_ ULONG compartmentId
);

typedef DWORD (WINAPI *PFN_GetProcessCompartmentId)(
    _In_ HANDLE hProcess,
    _Out_ PULONG pCompartmentId
);

typedef DWORD (WINAPI *PFN_GetCurrentThreadCompartmentId)(
    _Out_ PULONG pCompartmentId
);

// NtSetInformationProcess typedefs (undocumented use)
typedef enum _PROCESSINFOCLASS {
    ProcessNetworkCompartmentInformation = 100
    // we only need this value
} PROCESSINFOCLASS;

typedef NTSTATUS (NTAPI *PFN_NtSetInformationProcess)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength
);

// Undocumented structure used to set process compartment (very small)
typedef struct _PROCESS_NETWORK_COMPARTMENT_INFO {
    ULONG CompartmentId;
    ULONG Reserved;
} PROCESS_NETWORK_COMPARTMENT_INFO, *PPROCESS_NETWORK_COMPARTMENT_INFO;


// Globals for dynamically loaded functions
static PFN_CreateNetworkCompartment pCreateNetworkCompartment = NULL;
static PFN_DeleteNetworkCompartment pDeleteNetworkCompartment = NULL;
static PFN_GetProcessCompartmentId pGetProcessCompartmentId = NULL;
static PFN_GetCurrentThreadCompartmentId pGetCurrentThreadCompartmentId = NULL;
static PFN_NtSetInformationProcess pNtSetInformationProcess = NULL;

// Helper: print last error
void print_last_error(const char* label) {
    DWORD e = GetLastError();
    char buf[256];
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, e, 0, buf, sizeof(buf), NULL);
    printf("[%s] error %u: %s\n", label, (unsigned)e, buf);
}

// Try to dynamically load required functions
BOOL load_functions(void) {
    HMODULE hIpHlp = LoadLibraryA("iphlpapi.dll");
    if (!hIpHlp) {
        print_last_error("LoadLibrary iphlpapi.dll");
        return FALSE;
    }

    pCreateNetworkCompartment = (PFN_CreateNetworkCompartment)GetProcAddress(hIpHlp, "CreateNetworkCompartment");
    pDeleteNetworkCompartment = (PFN_DeleteNetworkCompartment)GetProcAddress(hIpHlp, "DeleteNetworkCompartment");
    pGetProcessCompartmentId = (PFN_GetProcessCompartmentId)GetProcAddress(hIpHlp, "GetProcessCompartmentId");
    pGetCurrentThreadCompartmentId = (PFN_GetCurrentThreadCompartmentId)GetProcAddress(hIpHlp, "GetCurrentThreadCompartmentId");

    // load NtSetInformationProcess from ntdll
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        print_last_error("GetModuleHandle ntdll.dll");
        return FALSE;
    }
    pNtSetInformationProcess = (PFN_NtSetInformationProcess)GetProcAddress(hNtdll, "NtSetInformationProcess");

    // check presence
    if (!pCreateNetworkCompartment || !pDeleteNetworkCompartment || !pGetProcessCompartmentId || !pGetCurrentThreadCompartmentId) {
        printf("[!] One or more iphlpapi functions are missing in this OS runtime.\n");
        printf("    CreateNetworkCompartment  %s\n", pCreateNetworkCompartment ? "OK" : "MISSING");
        printf("    DeleteNetworkCompartment  %s\n", pDeleteNetworkCompartment ? "OK" : "MISSING");
        printf("    GetProcessCompartmentId   %s\n", pGetProcessCompartmentId ? "OK" : "MISSING");
        printf("    GetCurrentThreadCompartmentId %s\n", pGetCurrentThreadCompartmentId ? "OK" : "MISSING");
        return FALSE;
    }
    if (!pNtSetInformationProcess) {
        printf("[!] NtSetInformationProcess not found in ntdll.dll - cannot assign process compartments.\n");
        return FALSE;
    }

    return TRUE;
}

// Enumerate processes named "msedge.exe" and call provided callback for each PID
typedef void (*PID_CALLBACK)(DWORD pid, void *ctx);

void enum_processes_by_name(const char* targetName, PID_CALLBACK cb, void *ctx) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(pe);
    if (!Process32First(snap, &pe)) { CloseHandle(snap); return; }
    do {
        if (_stricmp(pe.szExeFile, targetName) == 0) {
            cb(pe.th32ProcessID, ctx);
        }
    } while (Process32Next(snap, &pe));
    CloseHandle(snap);
}

// Callback context for assigning
typedef struct { ULONG compartmentId; int successCount; } ASSIGN_CTX;

void assign_callback(DWORD pid, void *ctx) {
    ASSIGN_CTX *a = (ASSIGN_CTX*)ctx;
    HANDLE hProc = OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) {
        printf("  [!] OpenProcess(%u) failed: %u\n", pid, GetLastError());
        return;
    }
    PROCESS_NETWORK_COMPARTMENT_INFO info;
    info.CompartmentId = a->compartmentId;
    info.Reserved = 0;

    NTSTATUS st = pNtSetInformationProcess(hProc, (PROCESSINFOCLASS)100, &info, sizeof(info));
    CloseHandle(hProc);

    if (st == 0) {
        printf("  [+] Assigned PID %u to compartment %lu\n", pid, a->compartmentId);
        a->successCount++;
    } else {
        printf("  [!] NtSetInformationProcess for PID %u failed: 0x%08X\n", pid, (unsigned)st);
    }
}

// Verify callback: prints current compartment
void verify_callback(DWORD pid, void *ctx) {
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) {
        printf("  [!] OpenProcess(%u) failed: %u\n", pid, GetLastError());
        return;
    }
    ULONG cur = 0;
    DWORD res = pGetProcessCompartmentId(hProc, &cur);
    CloseHandle(hProc);
    if (res == NO_ERROR) {
        printf("  [i] PID %u current compartment = %lu\n", pid, cur);
    } else {
        printf("  [!] GetProcessCompartmentId(%u) failed: %u\n", pid, res);
    }
}


int main(void) {
    printf("=== Network Compartment Isolation Tool (msedge) ===\n");

    // Must be admin
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    PSID Admins = NULL;
    if (AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0,0,0,0,0,0, &Admins)) {
        CheckTokenMembership(NULL, Admins, &isAdmin);
        FreeSid(Admins);
    }
    if (!isAdmin) {
        printf("[!] You must run as Administrator.\n");
        return 1;
    }

    if (!load_functions()) {
        printf("[!] Required OS APIs not available. Ensure Windows 10 1703+ or Windows 11 and matching iphlpapi.dll.\n");
        return 1;
    }

    // Show current thread compartment
    ULONG threadComp = 0;
    if (pGetCurrentThreadCompartmentId(&threadComp) == NO_ERROR) {
        printf("[i] Current thread compartment: %lu\n", threadComp);
    }

    // Create compartment
    ULONG newComp = 0;
    NET_LUID luid = {0};
    DWORD rc = pCreateNetworkCompartment(NULL, &newComp, &luid);
    if (rc != NO_ERROR) {
        printf("[!] CreateNetworkCompartment failed: %u\n", rc);
        print_last_error("CreateNetworkCompartment");
        return 1;
    }
    printf("[+] Created compartment ID: %lu (LUID: 0x%llx)\n", newComp, (unsigned long long)luid.u.Value);

    // Assign msedge processes
    ASSIGN_CTX ctx = { .compartmentId = newComp, .successCount = 0 };
    printf("[i] Enumerating msedge.exe processes and assigning to compartment...\n");
    enum_processes_by_name("msedge.exe", assign_callback, &ctx);

    printf("[i] Assigned %d process(es)\n", ctx.successCount);

    // Verify
    printf("[i] Verifying assignments:\n");
    enum_processes_by_name("msedge.exe", verify_callback, NULL);

    printf("\nPress ENTER to restore processes to default (1) and delete compartment...\n");
    getchar();

    // Move processes back to default compartment (1)
    ASSIGN_CTX restoreCtx = { .compartmentId = 1, .successCount = 0 };
    enum_processes_by_name("msedge.exe", assign_callback, &restoreCtx);
    printf("[i] Restored %d msedge process(es) to default compartment\n", restoreCtx.successCount);

    // Delete compartment
    rc = pDeleteNetworkCompartment(newComp);
    if (rc == NO_ERROR) {
        printf("[+] Deleted compartment %lu\n", newComp);
    } else {
        printf("[!] DeleteNetworkCompartment failed: %u\n", rc);
        print_last_error("DeleteNetworkCompartment");
    }

    printf("[+] Done. Exiting.\n");
    return 0;
}
