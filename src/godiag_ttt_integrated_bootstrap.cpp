// TTT in-process GoDiag/J2534 bridge prototype (x86 only).
// This is a COFF object intended for a protector-aware insertion into TTT,
// not a side-by-side proxy DLL. STATIC PROTOTYPE ONLY: not runtime validated.
// IMPORTANT: PassThruWriteMsgs, PassThruIoctl and SetProgrammingVoltage are
// forwarded unchanged; this bridge is NOT a read-only ECU safety interlock.

using U8 = unsigned char;
using U16 = unsigned short;
using U32 = unsigned long;
using S32 = long;
using WCHAR16 = unsigned short;
using HMODULE32 = void*;
using HKEY32 = void*;
using FARPROC32 = void*;

#define WINAPI __stdcall
#define THISCALL __thiscall
#define NOINLINE __declspec(noinline)


// Tiny freestanding memory primitives. The bridge is linked without the C
// runtime so no CRT import or startup is introduced into the TTT image.
extern "C" NOINLINE void* __cdecl memset(void* dst, int value, unsigned int count);
extern "C" NOINLINE void* __cdecl memcpy(void* dst, const void* src, unsigned int count);
extern "C" NOINLINE void* __cdecl memset(void* dst, int value, unsigned int count) {
    volatile U8* d = (volatile U8*)dst;
    for (unsigned int i = 0; i < count; ++i) d[i] = (U8)value;
    return dst;
}
extern "C" NOINLINE void* __cdecl memcpy(void* dst, const void* src, unsigned int count) {
    volatile U8* d = (volatile U8*)dst;
    const volatile U8* s = (const volatile U8*)src;
    for (unsigned int i = 0; i < count; ++i) d[i] = s[i];
    return dst;
}

static constexpr U32 J2534_STATUS_NOERROR = 0x00;
static constexpr U32 J2534_ERR_FAILED = 0x07;
static constexpr U32 J2534_ERR_DEVICE_NOT_CONNECTED = 0x08;
static constexpr U32 J2534_ERR_DEVICE_IN_USE = 0x0E;

// J2534 04.04 PASSTHRU_MSG: 24-byte header + 4,128-byte data area.
#pragma pack(push, 4)
struct PASSTHRU_MSG {
    U32 ProtocolID;
    U32 RxStatus;
    U32 TxFlags;
    U32 Timestamp;
    U32 DataSize;
    U32 ExtraDataIndex;
    U8  Data[4128];
};
#pragma pack(pop)
static_assert(sizeof(PASSTHRU_MSG) == 0x1038, "PASSTHRU_MSG size must match TTT's 0x1038 stride");

// Exact J2534 stdcall signatures exported by GODIAG_PT32.dll.
using PFN_Open = U32 (WINAPI *)(const void*, U32*);
using PFN_Close = U32 (WINAPI *)(U32);
using PFN_Connect = U32 (WINAPI *)(U32, U32, U32, U32, U32*);
using PFN_Disconnect = U32 (WINAPI *)(U32);
using PFN_ReadMsgs = U32 (WINAPI *)(U32, PASSTHRU_MSG*, U32*, U32);
using PFN_WriteMsgs = U32 (WINAPI *)(U32, PASSTHRU_MSG*, U32*, U32);
using PFN_StartPeriodic = U32 (WINAPI *)(U32, PASSTHRU_MSG*, U32*, U32);
using PFN_StopPeriodic = U32 (WINAPI *)(U32, U32);
using PFN_StartFilter = U32 (WINAPI *)(U32, U32, PASSTHRU_MSG*, PASSTHRU_MSG*, PASSTHRU_MSG*, U32*);
using PFN_StopFilter = U32 (WINAPI *)(U32, U32);
using PFN_SetProgrammingVoltage = U32 (WINAPI *)(U32, U32, U32);
using PFN_ReadVersion = U32 (WINAPI *)(U32, char*, char*, char*);
using PFN_Ioctl = U32 (WINAPI *)(U32, U32, void*, void*);
using PFN_GetLastError = U32 (WINAPI *)(char*);

struct J2534Api {
    PFN_Open Open;
    PFN_Close Close;
    PFN_Connect Connect;
    PFN_Disconnect Disconnect;
    PFN_ReadMsgs ReadMsgs;
    PFN_WriteMsgs WriteMsgs;
    PFN_StartPeriodic StartPeriodic;
    PFN_StopPeriodic StopPeriodic;
    PFN_StartFilter StartFilter;
    PFN_StopFilter StopFilter;
    PFN_SetProgrammingVoltage SetProgrammingVoltage;
    PFN_ReadVersion ReadVersion;
    PFN_Ioctl Ioctl;
    PFN_GetLastError GetLastError;
};

struct LIST_ENTRY32 { LIST_ENTRY32* Flink; LIST_ENTRY32* Blink; };
struct UNICODE_STRING32 { U16 Length; U16 MaximumLength; WCHAR16* Buffer; };

using PFN_LoadLibraryW = HMODULE32 (WINAPI *)(const WCHAR16*);
using PFN_FreeLibrary = int (WINAPI *)(HMODULE32);
using PFN_GetProcAddress = FARPROC32 (WINAPI *)(HMODULE32, const char*);
using PFN_RegOpenKeyExW = S32 (WINAPI *)(HKEY32, const WCHAR16*, U32, U32, HKEY32*);
using PFN_RegQueryValueExW = S32 (WINAPI *)(HKEY32, const WCHAR16*, U32*, U32*, U8*, U32*);
using PFN_RegCloseKey = S32 (WINAPI *)(HKEY32);
using PFN_ExpandEnvironmentStringsW = U32 (WINAPI *)(const WCHAR16*, WCHAR16*, U32);
using PFN_VirtualProtect = int (WINAPI *)(void*, U32, U32, U32*);
using PFN_FlushInstructionCache = int (WINAPI *)(void*, const void*, U32);

struct BridgeState {
    volatile S32 InitState;       // 0=uninitialized, 1=initializing, 2=ready, -1=failed
    volatile S32 ActiveDeviceCount;
    U32 LastWin32Error;
    HMODULE32 AdvapiModule;
    HMODULE32 ProviderModule;
    J2534Api Api;
    WCHAR16 ProviderPath[1024];
};

static BridgeState g_state = {};
static volatile U32 g_CallbackInstallCount = 0;
static PFN_LoadLibraryW g_LoadLibraryW = nullptr;
static PFN_FreeLibrary g_FreeLibrary = nullptr;
static PFN_GetProcAddress g_GetProcAddress = nullptr;
static PFN_RegOpenKeyExW g_RegOpenKeyExW = nullptr;
static PFN_RegQueryValueExW g_RegQueryValueExW = nullptr;
static PFN_RegCloseKey g_RegCloseKey = nullptr;
static PFN_ExpandEnvironmentStringsW g_ExpandEnvironmentStringsW = nullptr;
static PFN_VirtualProtect g_VirtualProtect = nullptr;
static PFN_FlushInstructionCache g_FlushInstructionCache = nullptr;

static __forceinline void CpuPause() {
#if defined(_M_IX86) || defined(__i386__)
    __asm { pause }
#endif
}

static __forceinline void* ReadPeb() {
    void* p;
#if defined(_M_IX86) || defined(__i386__)
    __asm {
        mov eax, fs:[0x30]
        mov p, eax
    }
#else
    p = nullptr;
#endif
    return p;
}

static bool AsciiEqInsensitiveW(const WCHAR16* w, U16 wBytes, const char* a) {
    if (!w || !a || (wBytes & 1)) return false;
    U32 chars = wBytes / 2;
    U32 i = 0;
    for (; a[i] && i < chars; ++i) {
        U16 c = w[i];
        char d = a[i];
        if (c >= 'A' && c <= 'Z') c = (U16)(c + ('a' - 'A'));
        if (d >= 'A' && d <= 'Z') d = (char)(d + ('a' - 'A'));
        if (c != (U16)(U8)d) return false;
    }
    return i == chars && a[i] == 0;
}

static HMODULE32 FindLoadedModule(const char* baseName) {
    U8* peb = (U8*)ReadPeb();
    if (!peb) return nullptr;
    U8* ldr = *(U8**)(peb + 0x0C);
    if (!ldr) return nullptr;
    LIST_ENTRY32* head = (LIST_ENTRY32*)(ldr + 0x0C); // InLoadOrderModuleList
    for (LIST_ENTRY32* node = head->Flink; node && node != head; node = node->Flink) {
        U8* entry = (U8*)node;
        HMODULE32 imageBase = *(HMODULE32*)(entry + 0x18);
        UNICODE_STRING32* baseNameW = (UNICODE_STRING32*)(entry + 0x2C);
        if (imageBase && AsciiEqInsensitiveW(baseNameW->Buffer, baseNameW->Length, baseName))
            return imageBase;
    }
    return nullptr;
}

static FARPROC32 FindPeExport(HMODULE32 module, const char* name) {
    if (!module || !name) return nullptr;
    U8* base = (U8*)module;
    if (*(U16*)base != 0x5A4D) return nullptr;
    U32 peOff = *(U32*)(base + 0x3C);
    U8* nt = base + peOff;
    if (*(U32*)nt != 0x00004550) return nullptr;
    U8* opt = nt + 24;
    if (*(U16*)opt != 0x10B) return nullptr; // PE32 only
    U32 exportRva = *(U32*)(opt + 96);
    U32 exportSize = *(U32*)(opt + 100);
    if (!exportRva || !exportSize) return nullptr;
    U8* exp = base + exportRva;
    U32 nameCount = *(U32*)(exp + 24);
    U32 funcsRva = *(U32*)(exp + 28);
    U32 namesRva = *(U32*)(exp + 32);
    U32 ordsRva = *(U32*)(exp + 36);
    U32* funcs = (U32*)(base + funcsRva);
    U32* names = (U32*)(base + namesRva);
    U16* ords = (U16*)(base + ordsRva);
    for (U32 i = 0; i < nameCount; ++i) {
        const char* candidate = (const char*)(base + names[i]);
        U32 j = 0;
        while (candidate[j] && name[j] && candidate[j] == name[j]) ++j;
        if (candidate[j] == 0 && name[j] == 0) {
            U32 rva = funcs[ords[i]];
            // A forwarder is an ASCII string stored inside the export directory.
            if (rva >= exportRva && rva < exportRva + exportSize) return nullptr;
            return (FARPROC32)(base + rva);
        }
    }
    return nullptr;
}

static void* ResolveKernelApi(const char* name) {
    HMODULE32 h = FindLoadedModule("kernelbase.dll");
    FARPROC32 p = FindPeExport(h, name);
    if (p) return p;
    h = FindLoadedModule("kernel32.dll");
    p = FindPeExport(h, name);
    return p;
}

static bool ResolveWindowsApi() {
    g_LoadLibraryW = (PFN_LoadLibraryW)ResolveKernelApi("LoadLibraryW");
    g_FreeLibrary = (PFN_FreeLibrary)ResolveKernelApi("FreeLibrary");
    g_GetProcAddress = (PFN_GetProcAddress)ResolveKernelApi("GetProcAddress");
    if (!g_LoadLibraryW || !g_FreeLibrary || !g_GetProcAddress) return false;

    HMODULE32 advapi = FindLoadedModule("advapi32.dll");
    if (!advapi) advapi = g_LoadLibraryW((const WCHAR16[]){'a','d','v','a','p','i','3','2','.','d','l','l',0});
    if (!advapi) return false;
    g_state.AdvapiModule = advapi;
    g_RegOpenKeyExW = (PFN_RegOpenKeyExW)g_GetProcAddress(advapi, "RegOpenKeyExW");
    g_RegQueryValueExW = (PFN_RegQueryValueExW)g_GetProcAddress(advapi, "RegQueryValueExW");
    g_RegCloseKey = (PFN_RegCloseKey)g_GetProcAddress(advapi, "RegCloseKey");
    g_ExpandEnvironmentStringsW = (PFN_ExpandEnvironmentStringsW)ResolveKernelApi("ExpandEnvironmentStringsW");
    g_VirtualProtect = (PFN_VirtualProtect)ResolveKernelApi("VirtualProtect");
    g_FlushInstructionCache = (PFN_FlushInstructionCache)ResolveKernelApi("FlushInstructionCache");
    return g_RegOpenKeyExW && g_RegQueryValueExW && g_RegCloseKey &&
        g_VirtualProtect && g_FlushInstructionCache;
}

static bool LoadProviderPathFromRegistry() {
    // HKLM\SOFTWARE\PassThruSupport.04.04\GODIAG - J2534, 32-bit view.
    static const WCHAR16 subkey[] = {
        'S','O','F','T','W','A','R','E','\\',
        'P','a','s','s','T','h','r','u','S','u','p','p','o','r','t','.','0','4','.','0','4','\\',
        'G','O','D','I','A','G',' ','-',' ','J','2','5','3','4',0
    };
    static const WCHAR16 valueName[] = {'F','u','n','c','t','i','o','n','L','i','b','r','a','r','y',0};
    HKEY32 key = nullptr;
    S32 rc = g_RegOpenKeyExW((HKEY32)(U32)0x80000002u, subkey, 0, 0x0201u, &key); // KEY_QUERY_VALUE | KEY_WOW64_32KEY
    if (rc == 0 && key) {
        U32 type = 0;
        U32 bytes = sizeof(g_state.ProviderPath);
        rc = g_RegQueryValueExW(key, valueName, nullptr, &type, (U8*)g_state.ProviderPath, &bytes);
        g_RegCloseKey(key);
        if (rc == 0 && (type == 1 || type == 2) &&
            bytes >= sizeof(WCHAR16) && bytes <= sizeof(g_state.ProviderPath) &&
            g_state.ProviderPath[0]) {
            // Ensure termination even if a vendor registry value omitted it.
            g_state.ProviderPath[1023] = 0;
            if (type == 2) {
                if (!g_ExpandEnvironmentStringsW) return false;
                WCHAR16 expanded[1024] = {};
                U32 n = g_ExpandEnvironmentStringsW(g_state.ProviderPath, expanded, 1024);
                if (n == 0 || n > 1024) return false;
                for (U32 i = 0; i < n; ++i) g_state.ProviderPath[i] = expanded[i];
            }
            return true;
        }
    }
    // Fail closed when the official 32-bit provider registration or its
    // FunctionLibrary path is absent; do not DLL-search a bare filename.
    return false;
}

static void ClearApi() {
    g_state.Api.Open = nullptr;
    g_state.Api.Close = nullptr;
    g_state.Api.Connect = nullptr;
    g_state.Api.Disconnect = nullptr;
    g_state.Api.ReadMsgs = nullptr;
    g_state.Api.WriteMsgs = nullptr;
    g_state.Api.StartPeriodic = nullptr;
    g_state.Api.StopPeriodic = nullptr;
    g_state.Api.StartFilter = nullptr;
    g_state.Api.StopFilter = nullptr;
    g_state.Api.SetProgrammingVoltage = nullptr;
    g_state.Api.ReadVersion = nullptr;
    g_state.Api.Ioctl = nullptr;
    g_state.Api.GetLastError = nullptr;
}

static FARPROC32 GetProviderExport(const char* plain, const char* decorated) {
    FARPROC32 p = g_GetProcAddress(g_state.ProviderModule, plain);
    if (!p && decorated) p = g_GetProcAddress(g_state.ProviderModule, decorated);
    return p;
}

static bool LoadGoDiag() {
    if (!ResolveWindowsApi()) return false;
    if (!LoadProviderPathFromRegistry()) return false;
    g_state.ProviderModule = g_LoadLibraryW(g_state.ProviderPath);
    if (!g_state.ProviderModule) {
        g_state.LastWin32Error = 126; // ERROR_MOD_NOT_FOUND (best available diagnostic)
        return false;
    }

    g_state.Api.Open = (PFN_Open)GetProviderExport("PassThruOpen", "_PassThruOpen@8");
    g_state.Api.Close = (PFN_Close)GetProviderExport("PassThruClose", "_PassThruClose@4");
    g_state.Api.Connect = (PFN_Connect)GetProviderExport("PassThruConnect", "_PassThruConnect@20");
    g_state.Api.Disconnect = (PFN_Disconnect)GetProviderExport("PassThruDisconnect", "_PassThruDisconnect@4");
    g_state.Api.ReadMsgs = (PFN_ReadMsgs)GetProviderExport("PassThruReadMsgs", "_PassThruReadMsgs@16");
    g_state.Api.WriteMsgs = (PFN_WriteMsgs)GetProviderExport("PassThruWriteMsgs", "_PassThruWriteMsgs@16");
    g_state.Api.StartPeriodic = (PFN_StartPeriodic)GetProviderExport("PassThruStartPeriodicMsg", "_PassThruStartPeriodicMsg@16");
    g_state.Api.StopPeriodic = (PFN_StopPeriodic)GetProviderExport("PassThruStopPeriodicMsg", "_PassThruStopPeriodicMsg@8");
    g_state.Api.StartFilter = (PFN_StartFilter)GetProviderExport("PassThruStartMsgFilter", "_PassThruStartMsgFilter@24");
    g_state.Api.StopFilter = (PFN_StopFilter)GetProviderExport("PassThruStopMsgFilter", "_PassThruStopMsgFilter@8");
    g_state.Api.SetProgrammingVoltage = (PFN_SetProgrammingVoltage)GetProviderExport("PassThruSetProgrammingVoltage", "_PassThruSetProgrammingVoltage@12");
    g_state.Api.ReadVersion = (PFN_ReadVersion)GetProviderExport("PassThruReadVersion", "_PassThruReadVersion@16");
    g_state.Api.Ioctl = (PFN_Ioctl)GetProviderExport("PassThruIoctl", "_PassThruIoctl@16");
    g_state.Api.GetLastError = (PFN_GetLastError)GetProviderExport("PassThruGetLastError", "_PassThruGetLastError@4");

    bool complete = g_state.Api.Open && g_state.Api.Close && g_state.Api.Connect &&
        g_state.Api.Disconnect && g_state.Api.ReadMsgs && g_state.Api.WriteMsgs &&
        g_state.Api.StartPeriodic && g_state.Api.StopPeriodic && g_state.Api.StartFilter &&
        g_state.Api.StopFilter && g_state.Api.SetProgrammingVoltage && g_state.Api.ReadVersion &&
        g_state.Api.Ioctl && g_state.Api.GetLastError;
    if (!complete) {
        ClearApi();
        g_FreeLibrary(g_state.ProviderModule);
        g_state.ProviderModule = nullptr;
        g_state.LastWin32Error = 127; // ERROR_PROC_NOT_FOUND
        return false;
    }
    return true;
}

static bool EnsureGoDiag() {
    S32 state = __atomic_load_n(&g_state.InitState, __ATOMIC_ACQUIRE);
    if (state == 2) return true;
    if (state == -1) return false;
    S32 expected = 0;
    if (__atomic_compare_exchange_n(&g_state.InitState, &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        bool ok = LoadGoDiag();
        __atomic_store_n(&g_state.InitState, ok ? 2 : -1, __ATOMIC_RELEASE);
        return ok;
    }
    for (U32 i = 0; i < 2000000; ++i) {
        CpuPause();
        state = __atomic_load_n(&g_state.InitState, __ATOMIC_ACQUIRE);
        if (state == 2) return true;
        if (state == -1) return false;
    }
    return false;
}

extern "C" NOINLINE U32 __cdecl TTT_GD_Init() {
    return EnsureGoDiag() ? J2534_STATUS_NOERROR : J2534_ERR_FAILED;
}

extern "C" NOINLINE U32 __cdecl TTT_GD_Shutdown() {
    // Do not unload a J2534 provider in the middle of a process: vendor drivers
    // may own timers/worker threads. PassThruClose is forwarded normally and
    // the operating system reclaims the module at TTT process exit.
    if (__atomic_load_n(&g_state.ActiveDeviceCount, __ATOMIC_ACQUIRE) != 0)
        return J2534_ERR_DEVICE_IN_USE;
    return J2534_STATUS_NOERROR;
}

// In-process callbacks installed into the VIJ2534 object. Dump disassembly
// shows these table entries are cdecl (plain RET; caller cleans arguments).
// Each wrapper copies its arguments to a stdcall GoDiag call, then returns
// with the original caller stack untouched.
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruOpen(const void* pName, U32* pDeviceID) {
    if (!EnsureGoDiag()) return J2534_ERR_FAILED;
    U32 rc = g_state.Api.Open(pName, pDeviceID);
    if (rc == J2534_STATUS_NOERROR) __atomic_add_fetch(&g_state.ActiveDeviceCount, 1, __ATOMIC_ACQ_REL);
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruClose(U32 deviceID) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    U32 rc = g_state.Api.Close(deviceID);
    if (rc == J2534_STATUS_NOERROR) {
        S32 n = __atomic_load_n(&g_state.ActiveDeviceCount, __ATOMIC_ACQUIRE);
        while (n > 0 && !__atomic_compare_exchange_n(&g_state.ActiveDeviceCount, &n, n - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruConnect(U32 deviceID, U32 protocolID, U32 flags, U32 baudRate, U32* pChannelID) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.Connect(deviceID, protocolID, flags, baudRate, pChannelID);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruDisconnect(U32 channelID) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.Disconnect(channelID);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruReadMsgs(U32 channelID, PASSTHRU_MSG* pMsg, U32* pNumMsgs, U32 timeout) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.ReadMsgs(channelID, pMsg, pNumMsgs, timeout);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruWriteMsgs(U32 channelID, PASSTHRU_MSG* pMsg, U32* pNumMsgs, U32 timeout) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.WriteMsgs(channelID, pMsg, pNumMsgs, timeout);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruStartPeriodicMsg(U32 channelID, PASSTHRU_MSG* pMsg, U32* pMsgID, U32 timeInterval) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.StartPeriodic(channelID, pMsg, pMsgID, timeInterval);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruStopPeriodicMsg(U32 channelID, U32 msgID) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.StopPeriodic(channelID, msgID);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruStartMsgFilter(U32 channelID, U32 filterType, PASSTHRU_MSG* pMaskMsg, PASSTHRU_MSG* pPatternMsg, PASSTHRU_MSG* pFlowControlMsg, U32* pFilterID) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.StartFilter(channelID, filterType, pMaskMsg, pPatternMsg, pFlowControlMsg, pFilterID);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruStopMsgFilter(U32 channelID, U32 filterID) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.StopFilter(channelID, filterID);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruSetProgrammingVoltage(U32 deviceID, U32 pin, U32 voltage) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.SetProgrammingVoltage(deviceID, pin, voltage);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruReadVersion(U32 deviceID, char* firmware, char* dllVersion, char* apiVersion) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.ReadVersion(deviceID, firmware, dllVersion, apiVersion);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruIoctl(U32 channelID, U32 ioctlID, void* input, void* output) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.Ioctl(channelID, ioctlID, input, output);
    __asm { nop }
    return rc;
}
extern "C" NOINLINE U32 __cdecl TTT_GD_PassThruGetLastError(char* errorDescription) {
    if (!EnsureGoDiag()) return J2534_ERR_DEVICE_NOT_CONNECTED;
    volatile U32 rc = g_state.Api.GetLastError(errorDescription);
    __asm { nop }
    return rc;
}

// Early TLS bootstrap: create a bounded polling worker only. No provider load,
// registry access, waits, or packed-code patching occurs under the loader lock.
extern "C" NOINLINE U32 __cdecl TTT_GD_ArmPostUnpackHook();
using PFN_CreateThread = HMODULE32 (WINAPI *)(void*, U32, U32 (WINAPI *)(void*), void*, U32, U32*);
using PFN_Sleep = void (WINAPI *)(U32);
using PFN_CloseHandle = int (WINAPI *)(HMODULE32);
static PFN_CreateThread g_CreateThread = nullptr;
static PFN_Sleep g_Sleep = nullptr;
static PFN_CloseHandle g_CloseHandle = nullptr;
static volatile S32 g_BootstrapState = 0; // 0=pending, 1=worker, 2=armed, -1=unavailable

static U32 WINAPI TTT_GD_PostUnpackWorker(void*) {
    for (U32 attempt = 0; attempt < 600000u; ++attempt) {
        U8* base = (U8*)FindLoadedModule("ttt.exe");
        if (base && TTT_GD_ArmPostUnpackHook()) {
            __atomic_store_n(&g_BootstrapState, 2, __ATOMIC_RELEASE);
            return 0;
        }
        if (!g_Sleep) break;
        g_Sleep(1u);
    }
    __atomic_store_n(&g_BootstrapState, -1, __ATOMIC_RELEASE);
    return 0;
}

extern "C" NOINLINE void WINAPI TTT_GD_TlsBootstrap(void*, U32 reason, void*) {
    if (reason != 1u) return; // DLL_PROCESS_ATTACH only
    S32 expected = 0;
    if (!__atomic_compare_exchange_n(&g_BootstrapState, &expected, 1, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    g_CreateThread = (PFN_CreateThread)ResolveKernelApi("CreateThread");
    g_Sleep = (PFN_Sleep)ResolveKernelApi("Sleep");
    g_CloseHandle = (PFN_CloseHandle)ResolveKernelApi("CloseHandle");
    if (!g_CreateThread || !g_Sleep || !g_CloseHandle) {
        __atomic_store_n(&g_BootstrapState, -1, __ATOMIC_RELEASE);
        return;
    }
    U32 threadId = 0;
    HMODULE32 thread = g_CreateThread(nullptr, 0, TTT_GD_PostUnpackWorker,
                                      nullptr, 0, &threadId);
    if (!thread) {
        __atomic_store_n(&g_BootstrapState, -1, __ATOMIC_RELEASE);
        return;
    }
    g_CloseHandle(thread);
}

// Fresh dump findings for this exact ttt.exe:
// - The native installer is at RVA 0x3A360.
// - All 15 direct CALL rel32 sites target that single RVA.
// - Its first instruction is a 7-byte CMP [ECX+0x204], 0.
// - The native body only sets AL and fills [this+0x208..+0x23C].
//
// This design uses a post-unpack in-memory detour of the COMMON INSTALLER.
// It does not rewrite the 15 callers. The runtime detour is armed by
// TTT_GD_ArmPostUnpackHook(), which must be called from a separately verified
// post-unpack bootstrap before the first caller can reach the installer.
// The appended TLS callback starts a bounded worker that waits for the exact
// unpacked installer and all 15 callsites before arming the common-entry detour.
// This bootstrap remains subject to Windows validation against the protected EXE.

static constexpr U32 TTT_IMAGE_SIZE = 0x011DC000u;
static constexpr U32 TTT_EXPECTED_TIMESTAMP = 0x589584C2u;
static constexpr U32 TTT_INSTALLER_RVA = 0x0003A360u;
static constexpr U32 TTT_INSTALLER_PATCH_SIZE = 7u;
static constexpr U32 TTT_CALLSITE_COUNT = 15u;

static const U32 g_InstallerCallsiteRvas[TTT_CALLSITE_COUNT] = {
    0x00038CEDu, 0x00038D6Du, 0x00038E1Du, 0x00038E9Du, 0x00038F65u,
    0x000393BDu, 0x0003944Du, 0x000394EDu, 0x0003958Du, 0x0003961Du,
    0x0003975Du, 0x0003980Du, 0x0003989Du, 0x0003992Du, 0x00039A3Du
};

// Native callbacks in the NEW process base, expressed as RVAs. The last two
// slots are deliberately in the corrected order: +0x238 GetLastError,
// +0x23C Ioctl. This is verified by caller argument count and log strings.
static const U32 g_NativeCallbackRvas[14] = {
    0x001233E0u, // +208 PassThruOpen
    0x00122AF0u, // +20C PassThruClose
    0x00122B40u, // +210 PassThruConnect
    0x00122BB0u, // +214 PassThruDisconnect
    0x00123430u, // +218 PassThruReadMsgs
    0x00123A50u, // +21C PassThruWriteMsgs
    0x001238B0u, // +220 PassThruStartPeriodicMsg
    0x001239E0u, // +224 PassThruStopPeriodicMsg
    0x00123730u, // +228 PassThruStartMsgFilter
    0x00123970u, // +22C PassThruStopMsgFilter
    0x001236B0u, // +230 PassThruSetProgrammingVoltage
    0x00123550u, // +234 PassThruReadVersion
    0x00122C00u, // +238 PassThruGetLastError
    0x00122CE0u  // +23C PassThruIoctl
};

static bool BytesEqual(const U8* a, const U8* b, U32 n) {
    if (!a || !b) return false;
    for (U32 i = 0; i < n; ++i) if (a[i] != b[i]) return false;
    return true;
}

static bool ValidateTttModule(U8* base) {
    if (!base || *(U16*)base != 0x5A4D) return false;
    U32 peOff = *(U32*)(base + 0x3C);
    if (peOff < 0x40 || peOff > 0x1000) return false;
    U8* nt = base + peOff;
    if (*(U32*)nt != 0x00004550u) return false;
    U8* fh = nt + 4;
    U16 machine = *(U16*)(fh + 0);
    U16 sections = *(U16*)(fh + 2);
    U32 timestamp = *(U32*)(fh + 4);
    U8* opt = fh + 20;
    U16 magic = *(U16*)opt;
    U32 imageBase = *(U32*)(opt + 28);
    U32 imageSize = *(U32*)(opt + 56);
    // Depending on when the header snapshot was taken, ImageBase may still
    // hold the PE preferred base or may have been rewritten by the protector
    // to the actual relocated base. Accept only those two exact possibilities.
    bool imageBaseKnown = imageBase == 0x00400000u || imageBase == (U32)base;
    if (machine != 0x014Cu || sections != 7u || timestamp != TTT_EXPECTED_TIMESTAMP ||
        magic != 0x010Bu || !imageBaseKnown || imageSize != TTT_IMAGE_SIZE) return false;

    // Exact original installer prologue captured from the fully unpacked dump.
    static const U8 expectedInstaller[12] = {
        0x83,0xB9,0x04,0x02,0x00,0x00,0x00,0x75,0x03,0x32,0xC0,0xC3
    };
    if (!BytesEqual(base + TTT_INSTALLER_RVA, expectedInstaller, sizeof(expectedInstaller)))
        return false;

    // Fail closed unless every one of the 15 known CALL rel32 instructions
    // still resolves to this exact common installer in the current image.
    for (U32 i = 0; i < TTT_CALLSITE_COUNT; ++i) {
        U8* call = base + g_InstallerCallsiteRvas[i];
        if (call[0] != 0xE8) return false;
        S32 rel = *(S32*)(call + 1);
        U32 dest = (U32)(call + 5) + (U32)rel;
        if (dest != (U32)(base + TTT_INSTALLER_RVA)) return false;
    }
    return true;
}

// This is a COMPLETE replacement for the original native function, not a
// wrapper that calls it. Calling the original here would recurse after detour.
// ABI: ECX=this, plain RET, AL=0/1, matching the original cdecl/thiscall body.
extern "C" NOINLINE U32 THISCALL TTT_GD_HookedInstallCallbacks(void* self) {
    __atomic_add_fetch(&g_CallbackInstallCount, 1u, __ATOMIC_RELAXED);
    if (!self) return 0;
    U8* tttBase = (U8*)FindLoadedModule("ttt.exe");
    if (!tttBase) return 0;
    if (*(U32*)((U8*)self + 0x204) == 0) return 0;

    U32* table = (U32*)((U8*)self + 0x208);
    for (U32 i = 0; i < 14; ++i) table[i] = (U32)(tttBase + g_NativeCallbackRvas[i]);

    // If GoDiag is absent/unregistered or any export fails, all native
    // OpenPort callbacks remain in place exactly as the original initializer
    // would have set them. The separate FT232R/D2XX object is not touched.
    if (EnsureGoDiag()) {
        table[0]  = (U32)&TTT_GD_PassThruOpen;
        table[1]  = (U32)&TTT_GD_PassThruClose;
        table[2]  = (U32)&TTT_GD_PassThruConnect;
        table[3]  = (U32)&TTT_GD_PassThruDisconnect;
        table[4]  = (U32)&TTT_GD_PassThruReadMsgs;
        table[5]  = (U32)&TTT_GD_PassThruWriteMsgs;
        table[6]  = (U32)&TTT_GD_PassThruStartPeriodicMsg;
        table[7]  = (U32)&TTT_GD_PassThruStopPeriodicMsg;
        table[8]  = (U32)&TTT_GD_PassThruStartMsgFilter;
        table[9]  = (U32)&TTT_GD_PassThruStopMsgFilter;
        table[10] = (U32)&TTT_GD_PassThruSetProgrammingVoltage;
        table[11] = (U32)&TTT_GD_PassThruReadVersion;
        table[12] = (U32)&TTT_GD_PassThruGetLastError; // +238
        table[13] = (U32)&TTT_GD_PassThruIoctl;         // +23C
    }
    return 1;
}

// Runtime post-unpack arming entry. The helper must itself be linked into the
// loaded TTT image (for example, a verified protector-aware .brtext section).
// The caller MUST run this only after the protector restored RVA 0x3A360 and
// before any of the 15 direct callers can execute. No such trigger has yet
// been found in the supplied startup trace, so this is an arming primitive,
// not a completed standalone insertion.
extern "C" NOINLINE U32 __cdecl TTT_GD_ArmPostUnpackHook() {
    U8* base = (U8*)FindLoadedModule("ttt.exe");
    if (!ValidateTttModule(base)) return 0;

    U32 handler = (U32)&TTT_GD_HookedInstallCallbacks;
    U32 baseValue = (U32)base;
    if (handler < baseValue || handler >= baseValue + TTT_IMAGE_SIZE) return 0;

    U8* target = base + TTT_INSTALLER_RVA;
    U8 current[7];
    for (U32 i = 0; i < 7; ++i) current[i] = target[i];

    // Idempotent: return success when the exact detour already targets handler.
    if (current[0] == 0xE9 && current[5] == 0x90 && current[6] == 0x90) {
        U32 oldDisp = *(U32*)(current + 1);
        if ((U32)(target + 5) + oldDisp == handler) return 1;
        return 0;
    }

    // The 7-byte CMP is a whole instruction. We replace exactly that
    // instruction with E9 rel32 + two NOPs; the handler reimplements the
    // original entire installer, so no displaced instruction/trampoline is
    // required. Never patch if the unpacked prologue is not exact.
    static const U8 expectedCmp[7] = {0x83,0xB9,0x04,0x02,0x00,0x00,0x00};
    if (!BytesEqual(target, expectedCmp, sizeof(expectedCmp))) return 0;
    if (!ResolveWindowsApi()) return 0;

    U32 oldProtect = 0;
    if (!g_VirtualProtect(target, TTT_INSTALLER_PATCH_SIZE, 0x40u, &oldProtect)) return 0; // PAGE_EXECUTE_READWRITE

    U8 patch[7];
    patch[0] = 0xE9;
    U32 rel32 = handler - (U32)(target + 5);
    *(U32*)(patch + 1) = rel32;
    patch[5] = 0x90;
    patch[6] = 0x90;
    for (U32 i = 0; i < sizeof(patch); ++i) ((volatile U8*)target)[i] = patch[i];

    int flushed = g_FlushInstructionCache((void*)0xFFFFFFFFu, target, TTT_INSTALLER_PATCH_SIZE);
    U32 ignoredProtect = 0;
    int restored = g_VirtualProtect(target, TTT_INSTALLER_PATCH_SIZE, oldProtect, &ignoredProtect);
    if (!flushed || !restored) return 0;

    // Verify what was actually installed before reporting success.
    if (target[0] != 0xE9 || target[5] != 0x90 || target[6] != 0x90) return 0;
    return ((U32)(target + 5) + *(U32*)(target + 1) == handler) ? 1u : 0u;
}