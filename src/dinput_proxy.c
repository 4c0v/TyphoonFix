/* Yes this is shit I wrote it in my free time*/
#define WIN32_LEAN_AND_MEAN 
#define WINVER 0x0501
#define _WIN32_WINNT 0x0501
#include <windows.h>  
#include <objbase.h>
#include <string.h>
static HMODULE g_exe; 
static char gameDir[MAX_PATH];
static int skipVideo; 
static BOOL FileExists(const char *path) {
    DWORD a = GetFileAttributesA(path);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}
/* fatal error handler in the exe which is +0x12D070 calls a function pointer at +0x157240
   that's still NULL if things fuck up during startup so it crashes before showing
   the real error nop that one call out*/
static void PatchFatalHandler(void) {
    BYTE *p = (BYTE*)g_exe + 0x12D0A0;
    DWORD old;
    if (IsBadReadPtr(p, 5) || p[0] != 0xE8) return;
    if ((DWORD)p + 5 + *(DWORD*)(p+1) != (DWORD)g_exe + 0x157240) return;   /* not the call I expect*/
    if (!VirtualProtect(p, 5, PAGE_EXECUTE_READWRITE, &old)) return;
    memset(p, 0x90, 5);
    VirtualProtect(p, 5, old, &old);
    FlushInstructionCache(GetCurrentProcess(), p, 5);
}
static BOOL PatchIAT(const char *dll, const char *fn, void *hook, void **orig)
{
    BYTE *base = (BYTE*)g_exe;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    IMAGE_IMPORT_DESCRIPTOR *d;
    if (!rva) return FALSE;
    for (d = (IMAGE_IMPORT_DESCRIPTOR*)(base + rva); d->Name; d++)
    {
        IMAGE_THUNK_DATA *oft, *ft;
        if (lstrcmpiA((char*)(base + d->Name), dll)) continue;
        oft = (IMAGE_THUNK_DATA*)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        ft = (IMAGE_THUNK_DATA*)(base + d->FirstThunk);
        for (; oft->u1.AddressOfData; oft++, ft++) {
            IMAGE_IMPORT_BY_NAME *ibn; DWORD old;
            if (oft->u1.Ordinal & IMAGE_ORDINAL_FLAG) continue;
            ibn = (IMAGE_IMPORT_BY_NAME*)(base + oft->u1.AddressOfData);
            if (strcmp((char*)ibn->Name, fn)) continue;
            if (!VirtualProtect(&ft->u1.Function, 4, PAGE_READWRITE, &old)) return FALSE;
            *orig = (void*)ft->u1.Function;
            ft->u1.Function = (DWORD)hook;
            VirtualProtect(&ft->u1.Function, 4, old, &old);
            return TRUE;
        }
    }
    return FALSE;  
}
/* game opens something then crashes inside winmmbase thus skip it if it's a video file*/
static int looksLikeVideo(const char *n) {
    static const char *ext[] = { ".avi", ".asf", ".wmv", ".mpg", ".mpeg", ".mov", ".mp4", ".bik", ".smk", ".m1v", NULL };
    size_t l, e; int i;
    if (!n || (ULONG_PTR)n < 0x10000 || IsBadStringPtrA(n, 400)) return 0;   /* micro atoms?*/
    l = strlen(n);
    for (i = 0; ext[i]; i++) {
        e = strlen(ext[i]);
        if (l > e && !lstrcmpiA(n + l - e, ext[i])) return 1;
    }
    return 0;
}
static HANDLE (WINAPI *o_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static HANDLE WINAPI h_CreateFileA(LPCSTR name, DWORD acc, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD fl, HANDLE tmpl)
{
    if (skipVideo && (acc & GENERIC_READ) && disp == OPEN_EXISTING && looksLikeVideo(name)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return o_CreateFileA(name, acc, share, sa, disp, fl, tmpl);
}
static HMODULE realDi;
static FARPROC DiProc(const char *name)
{
    if (!realDi) {
        char p[MAX_PATH];
        GetSystemDirectoryA(p, MAX_PATH);
        strcat(p, "\\dinput.dll");
        realDi = LoadLibraryA(p);
    }
    return realDi ? GetProcAddress(realDi, name) : NULL;
}
HRESULT WINAPI DirectInputCreateA(HINSTANCE h, DWORD v, LPVOID *pp, LPUNKNOWN u) {
    typedef HRESULT (WINAPI *F)(HINSTANCE, DWORD, LPVOID*, LPUNKNOWN);
    F f = (F)DiProc("DirectInputCreateA");
    return f ? f(h, v, pp, u) : E_FAIL;
}
HRESULT WINAPI DirectInputCreateW(HINSTANCE h, DWORD v, LPVOID *pp, LPUNKNOWN u)
{
    typedef HRESULT (WINAPI *F)(HINSTANCE, DWORD, LPVOID*, LPUNKNOWN);
    F f = (F)DiProc("DirectInputCreateW");
    return f ? f(h,v,pp,u) : E_FAIL;
}
HRESULT WINAPI DirectInputCreateEx(HINSTANCE h, DWORD v, REFIID i, LPVOID *pp, LPUNKNOWN u) {
    typedef HRESULT (WINAPI *F)(HINSTANCE, DWORD, REFIID, LPVOID*, LPUNKNOWN);
    F f = (F)DiProc("DirectInputCreateEx");
    return f ? f(h, v, i, pp, u) : E_FAIL;
}
/* not really used by the game but the.def exports it ??? so it need to exist*/
HRESULT WINAPI DllCanUnloadNow(void) { return S_FALSE; }
HRESULT WINAPI DllGetClassObject(REFCLSID c, REFIID i, LPVOID *pp) {
    typedef HRESULT (WINAPI *F)(REFCLSID, REFIID, LPVOID*);
    F f = (F)DiProc("DllGetClassObject");
    return f ? f(c, i, pp) : CLASS_E_CLASSNOTAVAILABLE;
}
HRESULT WINAPI DllRegisterServer(void) { return E_FAIL; }
HRESULT WINAPI DllUnregisterServer(void) { return E_FAIL; }
BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    char exePath[MAX_PATH], *s;
    const char *leaf;
    if (reason != DLL_PROCESS_ATTACH) return TRUE;
    DisableThreadLibraryCalls(inst);
    g_exe = GetModuleHandleA(NULL);
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    lstrcpynA(gameDir, exePath, MAX_PATH);
    s = strrchr(gameDir, '\\');
    if (s) *s = 0;
    /* only do anything inside the game itself and not the config that's what made me think I was stupid and not hooking correctly*/
    leaf = strrchr(exePath, '\\');
    leaf = leaf ? leaf+1 : exePath;
    if (lstrcmpiA(leaf, "typhoon.exe")) return TRUE;
    /*  something valueable*/
    {
        char p[MAX_PATH];
        lstrcpynA(p, gameDir, MAX_PATH);
        lstrcatA(p, "\\typhoon_fix_video.on");
        skipVideo = !FileExists(p);
    }
    PatchIAT("KERNEL32.dll", "CreateFileA", h_CreateFileA, (void**)&o_CreateFileA);
    PatchFatalHandler();
    return TRUE;
}