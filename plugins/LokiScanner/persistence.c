/*
 * Copyright (c) 2022 Winsider Seminars & Solutions, Inc.  All rights reserved.
 *
 * This file is part of System Informer.
 *
 * Authors:
 *
 *     LokiScanner Integration
 *
 */

#define COBJMACROS
#include "lokiscanner.h"
#include <stdlib.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <taskschd.h>
#include <wbemidl.h>
#include <shellapi.h>

#define PER_COL_CATEGORY 0
#define PER_COL_NAME 1
#define PER_COL_RISK 2
#define PER_COL_SIGNER 3
#define PER_COL_PATH 4
#define PER_COL_COMMAND 5
#define PER_COL_SHA256 6

typedef enum _LOKI_PER_CATEGORY
{
    LokiPerCatAll = 0,
    LokiPerCatRegRun = 1,
    LokiPerCatWinlogonIfeo = 2,
    LokiPerCatStartupFolder = 3,
    LokiPerCatServices = 4,
    LokiPerCatTasks = 5,
    LokiPerCatWmi = 6
} LOKI_PER_CATEGORY;

typedef struct _LOKI_PERSISTENCE_ENTRY
{
    LOKI_PER_CATEGORY Category;
    PPH_STRING CategoryName;
    PPH_STRING EntryName;
    PPH_STRING LocationPath; // Registry key or folder/task path
    HKEY RegRoot;
    PPH_STRING RegSubKey;
    PPH_STRING RegValueName;
    ULONG RegSam;
    PPH_STRING CommandLine;
    PPH_STRING ImagePath;
    PPH_STRING SignerText;
    PPH_STRING RiskText;
    PPH_STRING Sha256Text;
    VERIFY_RESULT VerifyResult;
    BOOLEAN IsSignedTrusted;
    BOOLEAN IsMicrosoftSigned;
    BOOLEAN IsSuspicious;
    BOOLEAN FileMissing;
} LOKI_PERSISTENCE_ENTRY, *PLOKI_PERSISTENCE_ENTRY;

typedef struct _LOKI_PER_CACHE_ITEM
{
    PPH_STRING PathLower;
    VERIFY_RESULT VerifyResult;
    BOOLEAN IsSignedTrusted;
    BOOLEAN IsMicrosoftSigned;
    BOOLEAN Exists;
    PPH_STRING SignerText;
    PPH_STRING Sha256Text;
} LOKI_PER_CACHE_ITEM, *PLOKI_PER_CACHE_ITEM;

typedef struct _LOKI_PERSISTENCE_CTX
{
    HWND WindowHandle;
    HWND ParentWindowHandle;
    HWND ListViewHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_LIST AllEntries;
    PPH_LIST VisibleEntries;
    ULONG CategoryFilter;
    BOOLEAN HideMicrosoft;
    BOOLEAN Loading;
    PPH_STRING FilterText;
    LONG SortColumn;
    BOOLEAN SortDescending;
} LOKI_PERSISTENCE_CTX, *PLOKI_PERSISTENCE_CTX;

static HWND LokiPerDialogHandle = NULL;
static HANDLE LokiPerThreadHandle = NULL;
static PH_EVENT LokiPerInitEvent = PH_EVENT_INIT;

static VOID LokipFreePersistenceEntry(
    _In_ PLOKI_PERSISTENCE_ENTRY Entry
    )
{
    PhClearReference(&Entry->CategoryName);
    PhClearReference(&Entry->EntryName);
    PhClearReference(&Entry->LocationPath);
    PhClearReference(&Entry->RegSubKey);
    PhClearReference(&Entry->RegValueName);
    PhClearReference(&Entry->CommandLine);
    PhClearReference(&Entry->ImagePath);
    PhClearReference(&Entry->SignerText);
    PhClearReference(&Entry->RiskText);
    PhClearReference(&Entry->Sha256Text);
    PhFree(Entry);
}

static VOID LokipFreePersistenceList(
    _In_opt_ PPH_LIST List
    )
{
    if (!List)
        return;
    for (ULONG i = 0; i < List->Count; i++)
        LokipFreePersistenceEntry(List->Items[i]);
    PhDereferenceObject(List);
}

static PPH_STRING LokipExtractExeFromCommand(
    _In_ PCWSTR RawCmd
    )
{
    WCHAR expanded[1024];
    WCHAR foundPath[MAX_PATH];
    int argc = 0;
    LPWSTR *argv;
    PPH_STRING result = NULL;

    if (!RawCmd || !RawCmd[0])
        return NULL;

    while (*RawCmd == L' ' || *RawCmd == L'\t')
        RawCmd++;

    if (!*RawCmd)
        return NULL;

    if (ExpandEnvironmentStringsW(RawCmd, expanded, RTL_NUMBER_OF(expanded)) == 0)
        wcscpy_s(expanded, RTL_NUMBER_OF(expanded), RawCmd);

    if (_wcsnicmp(expanded, L"\\SystemRoot\\", 12) == 0)
    {
        WCHAR winDir[MAX_PATH];
        if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0)
        {
            PPH_STRING fixed = PhFormatString(L"%s\\%s", winDir, expanded + 12);
            wcscpy_s(expanded, RTL_NUMBER_OF(expanded), fixed->Buffer);
            PhDereferenceObject(fixed);
        }
    }
    else if (_wcsnicmp(expanded, L"system32\\", 9) == 0)
    {
        WCHAR winDir[MAX_PATH];
        if (GetWindowsDirectoryW(winDir, MAX_PATH) > 0)
        {
            PPH_STRING fixed = PhFormatString(L"%s\\%s", winDir, expanded);
            wcscpy_s(expanded, RTL_NUMBER_OF(expanded), fixed->Buffer);
            PhDereferenceObject(fixed);
        }
    }

    if (PhDoesFileExistWin32(expanded))
        return PhCreateString(expanded);

    argv = CommandLineToArgvW(expanded, &argc);
    if (argv && argc > 0 && argv[0] && argv[0][0])
    {
        if (PhDoesFileExistWin32(argv[0]))
        {
            result = PhCreateString(argv[0]);
        }
        else if (SearchPathW(NULL, argv[0], L".exe", MAX_PATH, foundPath, NULL) > 0)
        {
            result = PhCreateString(foundPath);
        }
        else
        {
            result = PhCreateString(argv[0]);
        }
    }

    if (argv)
        LocalFree(argv);

    return result;
}

static VOID LokipInspectBinaryCached(
    _Inout_ PPH_LIST Cache,
    _In_opt_ PPH_STRING ImagePath,
    _Out_ VERIFY_RESULT *VerifyResult,
    _Out_ PBOOLEAN IsSignedTrusted,
    _Out_ PBOOLEAN IsMicrosoftSigned,
    _Out_ PBOOLEAN FileExists,
    _Out_ PPH_STRING *SignerText,
    _Out_ PPH_STRING *Sha256Text
    )
{
    *VerifyResult = VrUnknown;
    *IsSignedTrusted = FALSE;
    *IsMicrosoftSigned = FALSE;
    *FileExists = FALSE;
    *SignerText = NULL;
    *Sha256Text = NULL;

    if (PhIsNullOrEmptyString(ImagePath))
    {
        *SignerText = PhCreateString(L"N/A");
        *Sha256Text = PhCreateString(L"");
        return;
    }

    for (ULONG i = 0; i < Cache->Count; i++)
    {
        PLOKI_PER_CACHE_ITEM c = Cache->Items[i];
        if (PhEqualString(c->PathLower, ImagePath, TRUE))
        {
            *VerifyResult = c->VerifyResult;
            *IsSignedTrusted = c->IsSignedTrusted;
            *IsMicrosoftSigned = c->IsMicrosoftSigned;
            *FileExists = c->Exists;
            *SignerText = c->SignerText ? PhReferenceObject(c->SignerText) : PhCreateString(L"Unknown");
            *Sha256Text = c->Sha256Text ? PhReferenceObject(c->Sha256Text) : PhCreateString(L"");
            return;
        }
    }

    {
        PLOKI_PER_CACHE_ITEM item = PhAllocateZero(sizeof(LOKI_PER_CACHE_ITEM));
        PH_STRINGREF msRef = PH_STRINGREF_INIT(L"Microsoft");

        item->PathLower = PhReferenceObject(ImagePath);
        item->Exists = PhDoesFileExistWin32(ImagePath->Buffer);

        if (item->Exists)
        {
            PPH_STRING sha = NULL;
            LokiResolvePathSignature(ImagePath->Buffer, &item->VerifyResult, &item->IsSignedTrusted, &item->SignerText);
            if (item->IsSignedTrusted && item->SignerText &&
                PhFindStringInStringRef(&item->SignerText->sr, &msRef, TRUE) != SIZE_MAX)
            {
                item->IsMicrosoftSigned = TRUE;
            }
            if (NT_SUCCESS(LokiComputeFileSha256(ImagePath->Buffer, &sha)) && sha)
                item->Sha256Text = sha;
            else
                item->Sha256Text = PhCreateString(L"");
        }
        else
        {
            item->VerifyResult = VrNoSignature;
            item->SignerText = PhCreateString(L"File Missing");
            item->Sha256Text = PhCreateString(L"");
        }

        PhAddItemList(Cache, item);

        *VerifyResult = item->VerifyResult;
        *IsSignedTrusted = item->IsSignedTrusted;
        *IsMicrosoftSigned = item->IsMicrosoftSigned;
        *FileExists = item->Exists;
        *SignerText = PhReferenceObject(item->SignerText);
        *Sha256Text = PhReferenceObject(item->Sha256Text);
    }
}

static BOOLEAN LokipIsLolbinCommand(
    _In_opt_ PPH_STRING Cmd
    )
{
    static CONST PCWSTR lolbins[] =
    {
        L"powershell", L"pwsh", L"cmd.exe", L"wscript", L"cscript",
        L"mshta", L"rundll32", L"regsvr32", L"certutil", L"bitsadmin"
    };

    if (PhIsNullOrEmptyString(Cmd))
        return FALSE;

    for (ULONG i = 0; i < RTL_NUMBER_OF(lolbins); i++)
    {
        PH_STRINGREF ref;
        PhInitializeStringRefLongHint(&ref, lolbins[i]);
        if (PhFindStringInStringRef(&Cmd->sr, &ref, TRUE) != SIZE_MAX)
            return TRUE;
    }

    return FALSE;
}

static VOID LokipAddPersistenceItem(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache,
    _In_ LOKI_PER_CATEGORY Category,
    _In_ PCWSTR CategoryName,
    _In_ PCWSTR EntryName,
    _In_ PCWSTR LocationPath,
    _In_opt_ HKEY RegRoot,
    _In_opt_ PCWSTR RegSubKey,
    _In_opt_ PCWSTR RegValueName,
    _In_ ULONG RegSam,
    _In_ PCWSTR CommandLine,
    _In_opt_ PCWSTR ExplicitImagePath
    )
{
    PLOKI_PERSISTENCE_ENTRY entry = PhAllocateZero(sizeof(LOKI_PERSISTENCE_ENTRY));
    BOOLEAN exists = FALSE;

    entry->Category = Category;
    entry->CategoryName = PhCreateString(CategoryName);
    entry->EntryName = PhCreateString(EntryName ? EntryName : L"(default)");
    entry->LocationPath = PhCreateString(LocationPath ? LocationPath : L"");
    entry->RegRoot = RegRoot;
    entry->RegSubKey = RegSubKey ? PhCreateString(RegSubKey) : NULL;
    entry->RegValueName = RegValueName ? PhCreateString(RegValueName) : NULL;
    entry->RegSam = RegSam;
    entry->CommandLine = PhCreateString(CommandLine ? CommandLine : L"");
    entry->ImagePath = ExplicitImagePath ? PhCreateString(ExplicitImagePath) : LokipExtractExeFromCommand(CommandLine);

    LokipInspectBinaryCached(
        Cache,
        entry->ImagePath,
        &entry->VerifyResult,
        &entry->IsSignedTrusted,
        &entry->IsMicrosoftSigned,
        &exists,
        &entry->SignerText,
        &entry->Sha256Text
        );

    entry->FileMissing = (entry->ImagePath && !exists);

    if (entry->FileMissing)
    {
        entry->IsSuspicious = TRUE;
        entry->RiskText = PhCreateString(L"WARNING: Missing Target");
    }
    else if (LokipIsLolbinCommand(entry->CommandLine))
    {
        entry->IsSuspicious = TRUE;
        entry->RiskText = PhCreateString(L"WARNING: Script/LOLBin");
    }
    else if (!entry->IsSignedTrusted && entry->ImagePath)
    {
        PH_STRINGREF t1 = PH_STRINGREF_INIT(L"\\Temp\\");
        PH_STRINGREF t2 = PH_STRINGREF_INIT(L"\\AppData\\");
        PH_STRINGREF t3 = PH_STRINGREF_INIT(L"\\ProgramData\\");
        PH_STRINGREF t4 = PH_STRINGREF_INIT(L"\\Users\\Public\\");

        if (PhFindStringInStringRef(&entry->ImagePath->sr, &t1, TRUE) != SIZE_MAX ||
            PhFindStringInStringRef(&entry->ImagePath->sr, &t2, TRUE) != SIZE_MAX ||
            PhFindStringInStringRef(&entry->ImagePath->sr, &t3, TRUE) != SIZE_MAX ||
            PhFindStringInStringRef(&entry->ImagePath->sr, &t4, TRUE) != SIZE_MAX)
        {
            entry->IsSuspicious = TRUE;
            entry->RiskText = PhCreateString(L"ALERT: Unsigned User/Temp");
        }
        else
        {
            entry->RiskText = PhCreateString(L"Unsigned");
        }
    }
    else if (entry->IsMicrosoftSigned)
    {
        entry->RiskText = PhCreateString(L"Microsoft Signed");
    }
    else if (entry->IsSignedTrusted)
    {
        entry->RiskText = PhCreateString(L"Signed");
    }
    else
    {
        entry->RiskText = PhCreateString(L"Check");
    }

    PhAddItemList(Results, entry);
}

static VOID LokipEnumRegistryValues(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache,
    _In_ LOKI_PER_CATEGORY Category,
    _In_ PCWSTR CategoryName,
    _In_ HKEY RootKey,
    _In_ PCWSTR RootLabel,
    _In_ PCWSTR SubKey,
    _In_ ULONG SamDesired
    )
{
    HKEY keyHandle = NULL;
    DWORD idx = 0;
    WCHAR valName[512];
    BYTE data[4096];

    if (RegOpenKeyExW(RootKey, SubKey, 0, KEY_READ | SamDesired, &keyHandle) != ERROR_SUCCESS)
        return;

    while (TRUE)
    {
        DWORD nameLen = RTL_NUMBER_OF(valName);
        DWORD dataLen = sizeof(data) - sizeof(WCHAR);
        DWORD type = 0;
        LSTATUS st;

        st = RegEnumValueW(keyHandle, idx++, valName, &nameLen, NULL, &type, data, &dataLen);
        if (st == ERROR_NO_MORE_ITEMS)
            break;
        if (st != ERROR_SUCCESS)
            continue;

        if (type == REG_SZ || type == REG_EXPAND_SZ)
        {
            PWSTR str = (PWSTR)data;
            str[dataLen / sizeof(WCHAR)] = L'\0';
            if (str[0])
            {
                PPH_STRING loc = PhFormatString(L"%s\\%s", RootLabel, SubKey);
                LokipAddPersistenceItem(
                    Results, Cache, Category, CategoryName,
                    valName[0] ? valName : L"(Default)",
                    loc->Buffer,
                    RootKey, SubKey, valName, SamDesired,
                    str, NULL
                    );
                PhDereferenceObject(loc);
            }
        }
    }

    RegCloseKey(keyHandle);
}

static VOID LokipEnumIfeo(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache
    )
{
    static CONST PCWSTR ifeoBase = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    HKEY keyHandle = NULL;
    DWORD idx = 0;
    WCHAR subName[256];

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ifeoBase, 0, KEY_READ | KEY_WOW64_64KEY, &keyHandle) != ERROR_SUCCESS)
        return;

    while (TRUE)
    {
        DWORD subLen = RTL_NUMBER_OF(subName);
        HKEY subHandle = NULL;
        WCHAR dbg[1024];
        DWORD dbgSize = sizeof(dbg);
        DWORD type = 0;

        if (RegEnumKeyExW(keyHandle, idx++, subName, &subLen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;

        if (RegOpenKeyExW(keyHandle, subName, 0, KEY_READ | KEY_WOW64_64KEY, &subHandle) == ERROR_SUCCESS)
        {
            if (RegQueryValueExW(subHandle, L"Debugger", NULL, &type, (LPBYTE)dbg, &dbgSize) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ) && dbg[0])
            {
                PPH_STRING subKeyPath = PhFormatString(L"%s\\%s", ifeoBase, subName);
                PPH_STRING loc = PhFormatString(L"HKLM\\%s", subKeyPath->Buffer);
                LokipAddPersistenceItem(
                    Results, Cache, LokiPerCatWinlogonIfeo, L"IFEO Debugger",
                    subName, loc->Buffer,
                    HKEY_LOCAL_MACHINE, subKeyPath->Buffer, L"Debugger", KEY_WOW64_64KEY,
                    dbg, NULL
                    );
                PhDereferenceObject(loc);
                PhDereferenceObject(subKeyPath);
            }
            RegCloseKey(subHandle);
        }
    }

    RegCloseKey(keyHandle);
}

static VOID LokipEnumStartupFolder(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache,
    _In_ int Csidl,
    _In_ PCWSTR Label
    )
{
    WCHAR folderPath[MAX_PATH];
    PPH_STRING pattern;
    WIN32_FIND_DATAW fd;
    HANDLE findHandle;

    if (FAILED(SHGetFolderPathW(NULL, Csidl, NULL, SHGFP_TYPE_CURRENT, folderPath)) || !folderPath[0])
        return;

    pattern = PhFormatString(L"%s\\*", folderPath);
    findHandle = FindFirstFileW(pattern->Buffer, &fd);

    if (findHandle != INVALID_HANDLE_VALUE)
    {
        do
        {
            PPH_STRING fullFile;
            PPH_STRING target = NULL;
            PPH_STRING cmd = NULL;
            size_t len;

            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;
            if (_wcsicmp(fd.cFileName, L"desktop.ini") == 0)
                continue;

            fullFile = PhFormatString(L"%s\\%s", folderPath, fd.cFileName);
            len = wcslen(fd.cFileName);

            if (len > 4 && _wcsicmp(fd.cFileName + len - 4, L".lnk") == 0)
            {
                IShellLinkW *shellLink = NULL;
                if (SUCCEEDED(CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (PVOID *)&shellLink)))
                {
                    IPersistFile *persist = NULL;
                    if (SUCCEEDED(IShellLinkW_QueryInterface(shellLink, &IID_IPersistFile, (PVOID *)&persist)))
                    {
                        if (SUCCEEDED(IPersistFile_Load(persist, fullFile->Buffer, STGM_READ)))
                        {
                            WCHAR resolved[MAX_PATH] = L"";
                            WCHAR args[512] = L"";
                            if (SUCCEEDED(IShellLinkW_GetPath(shellLink, resolved, MAX_PATH, NULL, SLGP_RAWPATH)) && resolved[0])
                            {
                                target = PhCreateString(resolved);
                                IShellLinkW_GetArguments(shellLink, args, RTL_NUMBER_OF(args));
                                cmd = args[0] ? PhFormatString(L"\"%s\" %s", resolved, args) : PhReferenceObject(target);
                            }
                        }
                        IPersistFile_Release(persist);
                    }
                    IShellLinkW_Release(shellLink);
                }
            }

            LokipAddPersistenceItem(
                Results, Cache, LokiPerCatStartupFolder, Label,
                fd.cFileName, folderPath,
                NULL, NULL, NULL, 0,
                cmd ? cmd->Buffer : fullFile->Buffer,
                target ? target->Buffer : fullFile->Buffer
                );

            PhClearReference(&target);
            PhClearReference(&cmd);
            PhDereferenceObject(fullFile);
        } while (FindNextFileW(findHandle, &fd));

        FindClose(findHandle);
    }

    PhDereferenceObject(pattern);
}

static VOID LokipEnumAutoServices(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache
    )
{
    static CONST PCWSTR svcRoot = L"SYSTEM\\CurrentControlSet\\Services";
    HKEY rootHandle = NULL;
    DWORD idx = 0;
    WCHAR svcName[256];

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, svcRoot, 0, KEY_READ, &rootHandle) != ERROR_SUCCESS)
        return;

    while (TRUE)
    {
        DWORD len = RTL_NUMBER_OF(svcName);
        HKEY svcKey = NULL;
        DWORD startType = 99;
        DWORD svcType = 0;
        DWORD sz = sizeof(DWORD);
        WCHAR imgBuf[1024];
        DWORD imgSize = sizeof(imgBuf);
        DWORD type = 0;

        if (RegEnumKeyExW(rootHandle, idx++, svcName, &len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;

        if (RegOpenKeyExW(rootHandle, svcName, 0, KEY_READ, &svcKey) != ERROR_SUCCESS)
            continue;

        sz = sizeof(DWORD);
        if (RegQueryValueExW(svcKey, L"Start", NULL, NULL, (LPBYTE)&startType, &sz) == ERROR_SUCCESS &&
            startType <= SERVICE_AUTO_START)
        {
            sz = sizeof(DWORD);
            RegQueryValueExW(svcKey, L"Type", NULL, NULL, (LPBYTE)&svcType, &sz);

            imgBuf[0] = L'\0';
            if (RegQueryValueExW(svcKey, L"ImagePath", NULL, &type, (LPBYTE)imgBuf, &imgSize) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ) && imgBuf[0])
            {
                WCHAR svcDll[1024] = L"";
                DWORD dllSz = sizeof(svcDll);
                HKEY paramKey = NULL;
                PPH_STRING explicitImg = NULL;
                PPH_STRING fullSubKey = PhFormatString(L"%s\\%s", svcRoot, svcName);
                PPH_STRING loc = PhFormatString(L"HKLM\\%s", fullSubKey->Buffer);

                if (RegOpenKeyExW(svcKey, L"Parameters", 0, KEY_READ, &paramKey) == ERROR_SUCCESS)
                {
                    if (RegQueryValueExW(paramKey, L"ServiceDll", NULL, &type, (LPBYTE)svcDll, &dllSz) == ERROR_SUCCESS && svcDll[0])
                        explicitImg = LokipExtractExeFromCommand(svcDll);
                    RegCloseKey(paramKey);
                }

                LokipAddPersistenceItem(
                    Results, Cache, LokiPerCatServices, L"Auto-Start Service",
                    svcName, loc->Buffer,
                    HKEY_LOCAL_MACHINE, fullSubKey->Buffer, NULL, 0,
                    imgBuf,
                    explicitImg ? explicitImg->Buffer : NULL
                    );

                PhClearReference(&explicitImg);
                PhDereferenceObject(loc);
                PhDereferenceObject(fullSubKey);
            }
        }

        RegCloseKey(svcKey);
    }

    RegCloseKey(rootHandle);
}

static VOID LokipWalkTaskFolder(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache,
    _In_ ITaskFolder *Folder
    )
{
    IRegisteredTaskCollection *tasks = NULL;
    ITaskFolderCollection *subFolders = NULL;
    LONG count = 0;

    if (SUCCEEDED(ITaskFolder_GetTasks(Folder, TASK_ENUM_HIDDEN, &tasks)) && tasks)
    {
        if (SUCCEEDED(IRegisteredTaskCollection_get_Count(tasks, &count)))
        {
            for (LONG i = 1; i <= count; i++)
            {
                VARIANT vIdx;
                IRegisteredTask *task = NULL;

                VariantInit(&vIdx);
                vIdx.vt = VT_I4;
                vIdx.lVal = i;

                if (SUCCEEDED(IRegisteredTaskCollection_get_Item(tasks, vIdx, &task)) && task)
                {
                    BSTR taskPath = NULL;
                    BSTR taskName = NULL;
                    VARIANT_BOOL enabled = VARIANT_FALSE;
                    ITaskDefinition *def = NULL;

                    IRegisteredTask_get_Enabled(task, &enabled);
                    if (enabled == VARIANT_TRUE &&
                        SUCCEEDED(IRegisteredTask_get_Definition(task, &def)) && def)
                    {
                        IActionCollection *actions = NULL;
                        IRegisteredTask_get_Path(task, &taskPath);
                        IRegisteredTask_get_Name(task, &taskName);

                        if (SUCCEEDED(ITaskDefinition_get_Actions(def, &actions)) && actions)
                        {
                            LONG actCount = 0;
                            if (SUCCEEDED(IActionCollection_get_Count(actions, &actCount)))
                            {
                                for (LONG a = 1; a <= actCount; a++)
                                {
                                    IAction *act = NULL;
                                    TASK_ACTION_TYPE actType;

                                    if (SUCCEEDED(IActionCollection_get_Item(actions, a, &act)) && act)
                                    {
                                        if (SUCCEEDED(IAction_get_Type(act, &actType)) && actType == TASK_ACTION_EXEC)
                                        {
                                            IExecAction *execAct = NULL;
                                            if (SUCCEEDED(IAction_QueryInterface(act, &IID_IExecAction, (PVOID *)&execAct)))
                                            {
                                                BSTR path = NULL;
                                                BSTR args = NULL;
                                                IExecAction_get_Path(execAct, &path);
                                                IExecAction_get_Arguments(execAct, &args);

                                                if (path && path[0])
                                                {
                                                    PPH_STRING cmd = (args && args[0]) ?
                                                        PhFormatString(L"\"%s\" %s", path, args) :
                                                        PhCreateString(path);
                                                    LokipAddPersistenceItem(
                                                        Results, Cache, LokiPerCatTasks, L"Scheduled Task",
                                                        taskName ? taskName : L"(task)",
                                                        taskPath ? taskPath : L"\\",
                                                        NULL, NULL, NULL, 0,
                                                        cmd->Buffer, NULL
                                                        );
                                                    PhDereferenceObject(cmd);
                                                }

                                                if (path) SysFreeString(path);
                                                if (args) SysFreeString(args);
                                                IExecAction_Release(execAct);
                                            }
                                        }
                                        IAction_Release(act);
                                    }
                                }
                            }
                            IActionCollection_Release(actions);
                        }

                        if (taskPath) SysFreeString(taskPath);
                        if (taskName) SysFreeString(taskName);
                        ITaskDefinition_Release(def);
                    }

                    IRegisteredTask_Release(task);
                }
            }
        }
        IRegisteredTaskCollection_Release(tasks);
    }

    if (SUCCEEDED(ITaskFolder_GetFolders(Folder, 0, &subFolders)) && subFolders)
    {
        LONG fCount = 0;
        if (SUCCEEDED(ITaskFolderCollection_get_Count(subFolders, &fCount)))
        {
            for (LONG i = 1; i <= fCount; i++)
            {
                VARIANT vIdx;
                ITaskFolder *sub = NULL;
                VariantInit(&vIdx);
                vIdx.vt = VT_I4;
                vIdx.lVal = i;
                if (SUCCEEDED(ITaskFolderCollection_get_Item(subFolders, vIdx, &sub)) && sub)
                {
                    LokipWalkTaskFolder(Results, Cache, sub);
                    ITaskFolder_Release(sub);
                }
            }
        }
        ITaskFolderCollection_Release(subFolders);
    }
}

static VOID LokipEnumScheduledTasks(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache
    )
{
    ITaskService *svc = NULL;
    VARIANT vEmpty;

    VariantInit(&vEmpty);

    if (FAILED(CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (PVOID *)&svc)))
        return;

    if (SUCCEEDED(ITaskService_Connect(svc, vEmpty, vEmpty, vEmpty, vEmpty)))
    {
        BSTR rootStr = SysAllocString(L"\\");
        ITaskFolder *rootFolder = NULL;
        if (rootStr && SUCCEEDED(ITaskService_GetFolder(svc, rootStr, &rootFolder)) && rootFolder)
        {
            LokipWalkTaskFolder(Results, Cache, rootFolder);
            ITaskFolder_Release(rootFolder);
        }
        if (rootStr) SysFreeString(rootStr);
    }

    ITaskService_Release(svc);
}

static VOID LokipEnumWmiSubscriptions(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache
    )
{
    IWbemLocator *locator = NULL;
    IWbemServices *services = NULL;
    BSTR ns = NULL;
    BSTR lang = NULL;
    BSTR q1 = NULL;
    BSTR q2 = NULL;

    if (FAILED(CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (PVOID *)&locator)))
        return;

    ns = SysAllocString(L"ROOT\\subscription");
    lang = SysAllocString(L"WQL");
    q1 = SysAllocString(L"SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer");
    q2 = SysAllocString(L"SELECT Name, ScriptingEngine, ScriptText FROM ActiveScriptEventConsumer");

    if (ns && SUCCEEDED(IWbemLocator_ConnectServer(locator, ns, NULL, NULL, NULL, 0, NULL, NULL, &services)) && services)
    {
        IEnumWbemClassObject *enm = NULL;

        CoSetProxyBlanket((IUnknown *)services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
            RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

        if (q1 && SUCCEEDED(IWbemServices_ExecQuery(services, lang, q1, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &enm)) && enm)
        {
            IWbemClassObject *obj = NULL;
            ULONG ret = 0;

            while (enm && SUCCEEDED(IEnumWbemClassObject_Next(enm, WBEM_INFINITE, 1, &obj, &ret)) && ret > 0)
            {
                VARIANT vName, vCmd, vExe;
                VariantInit(&vName);
                VariantInit(&vCmd);
                VariantInit(&vExe);

                IWbemClassObject_Get(obj, L"Name", 0, &vName, NULL, NULL);
                IWbemClassObject_Get(obj, L"CommandLineTemplate", 0, &vCmd, NULL, NULL);
                IWbemClassObject_Get(obj, L"ExecutablePath", 0, &vExe, NULL, NULL);

                LokipAddPersistenceItem(
                    Results, Cache, LokiPerCatWmi, L"WMI CommandConsumer",
                    (vName.vt == VT_BSTR && vName.bstrVal) ? vName.bstrVal : L"(WMI)",
                    L"ROOT\\subscription:CommandLineEventConsumer",
                    NULL, NULL, NULL, 0,
                    (vCmd.vt == VT_BSTR && vCmd.bstrVal) ? vCmd.bstrVal :
                        ((vExe.vt == VT_BSTR && vExe.bstrVal) ? vExe.bstrVal : L""),
                    (vExe.vt == VT_BSTR && vExe.bstrVal) ? vExe.bstrVal : NULL
                    );

                VariantClear(&vName);
                VariantClear(&vCmd);
                VariantClear(&vExe);
                IWbemClassObject_Release(obj);
            }

            IEnumWbemClassObject_Release(enm);
        }

        enm = NULL;
        if (q2 && SUCCEEDED(IWbemServices_ExecQuery(services, lang, q2, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &enm)) && enm)
        {
            IWbemClassObject *obj = NULL;
            ULONG ret = 0;

            while (SUCCEEDED(IEnumWbemClassObject_Next(enm, WBEM_INFINITE, 1, &obj, &ret)) && ret > 0)
            {
                VARIANT vName, vEng, vTxt;
                VariantInit(&vName);
                VariantInit(&vEng);
                VariantInit(&vTxt);

                IWbemClassObject_Get(obj, L"Name", 0, &vName, NULL, NULL);
                IWbemClassObject_Get(obj, L"ScriptingEngine", 0, &vEng, NULL, NULL);
                IWbemClassObject_Get(obj, L"ScriptText", 0, &vTxt, NULL, NULL);

                {
                    PPH_STRING cmd = PhFormatString(
                        L"[%s] %s",
                        (vEng.vt == VT_BSTR && vEng.bstrVal) ? vEng.bstrVal : L"Script",
                        (vTxt.vt == VT_BSTR && vTxt.bstrVal) ? vTxt.bstrVal : L"(empty)"
                        );
                    LokipAddPersistenceItem(
                        Results, Cache, LokiPerCatWmi, L"WMI ActiveScript",
                        (vName.vt == VT_BSTR && vName.bstrVal) ? vName.bstrVal : L"(WMI Script)",
                        L"ROOT\\subscription:ActiveScriptEventConsumer",
                        NULL, NULL, NULL, 0,
                        cmd->Buffer, NULL
                        );
                    PhDereferenceObject(cmd);
                }

                VariantClear(&vName);
                VariantClear(&vEng);
                VariantClear(&vTxt);
                IWbemClassObject_Release(obj);
            }

            IEnumWbemClassObject_Release(enm);
        }

        IWbemServices_Release(services);
    }

    if (ns) SysFreeString(ns);
    if (lang) SysFreeString(lang);
    if (q1) SysFreeString(q1);
    if (q2) SysFreeString(q2);
    IWbemLocator_Release(locator);
}

static NTSTATUS NTAPI LokipPersistenceScanWorker(
    _In_ PVOID Parameter
    )
{
    HWND notifyHwnd = (HWND)Parameter;
    PPH_LIST results;
    PPH_LIST cache;
    HRESULT hrCom;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);
    results = PhCreateList(128);
    cache = PhCreateList(128);
    hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

    // 1. Registry Run / RunOnce / Policies
    LokipEnumRegistryValues(results, cache, LokiPerCatRegRun, L"HKLM Run (64)",
        HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_64KEY);
    LokipEnumRegistryValues(results, cache, LokiPerCatRegRun, L"HKLM RunOnce (64)",
        HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_WOW64_64KEY);
    LokipEnumRegistryValues(results, cache, LokiPerCatRegRun, L"HKLM Run (32)",
        HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_32KEY);
    LokipEnumRegistryValues(results, cache, LokiPerCatRegRun, L"HKLM Policy Run",
        HKEY_LOCAL_MACHINE, L"HKLM", L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", KEY_WOW64_64KEY);
    LokipEnumRegistryValues(results, cache, LokiPerCatRegRun, L"HKCU Run",
        HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0);
    LokipEnumRegistryValues(results, cache, LokiPerCatRegRun, L"HKCU RunOnce",
        HKEY_CURRENT_USER, L"HKCU", L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", 0);

    // 2. Winlogon & IFEO
    {
        static CONST PCWSTR winlogonSub = L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
        HKEY wlKey = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, winlogonSub, 0, KEY_READ | KEY_WOW64_64KEY, &wlKey) == ERROR_SUCCESS)
        {
            static CONST PCWSTR wlVals[] = { L"Shell", L"Userinit", L"Taskman" };
            for (ULONG i = 0; i < RTL_NUMBER_OF(wlVals); i++)
            {
                WCHAR buf[1024] = L"";
                DWORD sz = sizeof(buf);
                DWORD type = 0;
                if (RegQueryValueExW(wlKey, wlVals[i], NULL, &type, (LPBYTE)buf, &sz) == ERROR_SUCCESS && buf[0])
                {
                    LokipAddPersistenceItem(
                        results, cache, LokiPerCatWinlogonIfeo, L"Winlogon",
                        wlVals[i],
                        L"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                        HKEY_LOCAL_MACHINE, winlogonSub, wlVals[i], KEY_WOW64_64KEY,
                        buf, NULL
                        );
                }
            }
            RegCloseKey(wlKey);
        }
        LokipEnumIfeo(results, cache);
    }

    // 3. Startup Folders
    LokipEnumStartupFolder(results, cache, CSIDL_COMMON_STARTUP, L"Common Startup");
    LokipEnumStartupFolder(results, cache, CSIDL_STARTUP, L"User Startup");

    // 4. Auto-Start Services
    LokipEnumAutoServices(results, cache);

    // 5. Scheduled Tasks & 6. WMI Subscriptions
    LokipEnumScheduledTasks(results, cache);
    LokipEnumWmiSubscriptions(results, cache);

    for (ULONG i = 0; i < cache->Count; i++)
    {
        PLOKI_PER_CACHE_ITEM c = cache->Items[i];
        PhClearReference(&c->PathLower);
        PhClearReference(&c->SignerText);
        PhClearReference(&c->Sha256Text);
        PhFree(c);
    }
    PhDereferenceObject(cache);

    if (SUCCEEDED(hrCom))
        CoUninitialize();

    if (IsWindow(notifyHwnd))
        PostMessageW(notifyHwnd, WM_LOKI_PERSISTENCE_DONE, 0, (LPARAM)results);
    else
        LokipFreePersistenceList(results);

    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

static PCWSTR LokipPerColText(
    _In_ PLOKI_PERSISTENCE_ENTRY Entry,
    _In_ ULONG Column
    )
{
    switch (Column)
    {
    case PER_COL_CATEGORY: return PhGetStringOrEmpty(Entry->CategoryName);
    case PER_COL_NAME: return PhGetStringOrEmpty(Entry->EntryName);
    case PER_COL_RISK: return PhGetStringOrEmpty(Entry->RiskText);
    case PER_COL_SIGNER: return PhGetStringOrEmpty(Entry->SignerText);
    case PER_COL_PATH: return Entry->ImagePath ? Entry->ImagePath->Buffer : L"-";
    case PER_COL_COMMAND: return PhGetStringOrEmpty(Entry->CommandLine);
    case PER_COL_SHA256: return PhGetStringOrEmpty(Entry->Sha256Text);
    default: return L"";
    }
}

static BOOLEAN LokipPerTextContainsI(
    _In_opt_ PCWSTR Haystack,
    _In_ PCPH_STRINGREF Needle
    )
{
    PH_STRINGREF hayRef;
    if (!Haystack || !Haystack[0] || !Needle || Needle->Length == 0)
        return FALSE;
    PhInitializeStringRefLongHint(&hayRef, Haystack);
    return PhFindStringInStringRef(&hayRef, (PPH_STRINGREF)Needle, TRUE) != SIZE_MAX;
}

static BOOLEAN LokipPerMatchesToken(
    _In_ PLOKI_PERSISTENCE_ENTRY Entry,
    _In_ PCPH_STRINGREF Token
    )
{
    PH_STRINGREF prefix;
    PH_STRINGREF value;

    if (!Token || Token->Length == 0)
        return TRUE;

    if (PhSplitStringRefAtChar(Token, L':', &prefix, &value) && value.Length > 0)
    {
        LONG targetCol = -1;
        if (PhEqualStringRef2(&prefix, L"cat", TRUE) || PhEqualStringRef2(&prefix, L"category", TRUE))
            targetCol = PER_COL_CATEGORY;
        else if (PhEqualStringRef2(&prefix, L"name", TRUE) || PhEqualStringRef2(&prefix, L"entry", TRUE))
            targetCol = PER_COL_NAME;
        else if (PhEqualStringRef2(&prefix, L"risk", TRUE) || PhEqualStringRef2(&prefix, L"status", TRUE))
            targetCol = PER_COL_RISK;
        else if (PhEqualStringRef2(&prefix, L"signer", TRUE))
            targetCol = PER_COL_SIGNER;
        else if (PhEqualStringRef2(&prefix, L"path", TRUE))
            targetCol = PER_COL_PATH;
        else if (PhEqualStringRef2(&prefix, L"cmd", TRUE) || PhEqualStringRef2(&prefix, L"command", TRUE))
            targetCol = PER_COL_COMMAND;
        else if (PhEqualStringRef2(&prefix, L"hash", TRUE) || PhEqualStringRef2(&prefix, L"sha256", TRUE))
            targetCol = PER_COL_SHA256;

        if (targetCol >= 0)
            return LokipPerTextContainsI(LokipPerColText(Entry, (ULONG)targetCol), &value);
    }

    return (Entry->CategoryName && PhFindStringInStringRef(&Entry->CategoryName->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Entry->EntryName && PhFindStringInStringRef(&Entry->EntryName->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Entry->CommandLine && PhFindStringInStringRef(&Entry->CommandLine->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Entry->ImagePath && PhFindStringInStringRef(&Entry->ImagePath->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Entry->SignerText && PhFindStringInStringRef(&Entry->SignerText->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Entry->RiskText && PhFindStringInStringRef(&Entry->RiskText->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Entry->Sha256Text && PhFindStringInStringRef(&Entry->Sha256Text->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX);
}

static BOOLEAN LokipPerMatchesFilter(
    _In_ PLOKI_PERSISTENCE_ENTRY Entry,
    _In_opt_ PPH_STRING FilterText
    )
{
    if (PhIsNullOrEmptyString(FilterText))
        return TRUE;

    {
        PH_STRINGREF remaining = FilterText->sr;
        PH_STRINGREF token;

        while (remaining.Length != 0)
        {
            PhSplitStringRefAtChar(&remaining, L' ', &token, &remaining);
            if (token.Length == 0)
                continue;

            if (token.Buffer[0] == L'!' && token.Length > sizeof(WCHAR))
            {
                PH_STRINGREF neg = { token.Length - sizeof(WCHAR), token.Buffer + 1 };
                if (LokipPerMatchesToken(Entry, &neg))
                    return FALSE;
            }
            else
            {
                if (!LokipPerMatchesToken(Entry, &token))
                    return FALSE;
            }
        }
    }

    return TRUE;
}

static int __cdecl LokipPerCompareEntries(
    void *ContextPtr,
    const void *Elem1,
    const void *Elem2
    )
{
    PLOKI_PERSISTENCE_CTX ctx = ContextPtr;
    PLOKI_PERSISTENCE_ENTRY a = *(PLOKI_PERSISTENCE_ENTRY *)Elem1;
    PLOKI_PERSISTENCE_ENTRY b = *(PLOKI_PERSISTENCE_ENTRY *)Elem2;
    int cmp = 0;

    if (ctx->SortColumn == PER_COL_RISK)
    {
        int rA = a->IsSuspicious ? 2 : (!a->IsSignedTrusted ? 1 : 0);
        int rB = b->IsSuspicious ? 2 : (!b->IsSignedTrusted ? 1 : 0);
        cmp = (rA < rB) ? -1 : (rA > rB ? 1 : 0);
    }

    if (cmp == 0)
    {
        cmp = _wcsicmp(
            LokipPerColText(a, (ULONG)ctx->SortColumn),
            LokipPerColText(b, (ULONG)ctx->SortColumn)
            );
    }

    return ctx->SortDescending ? -cmp : cmp;
}

static VOID LokipPerUpdateSortArrow(
    _In_ PLOKI_PERSISTENCE_CTX Context
    )
{
    HWND header = ListView_GetHeader(Context->ListViewHandle);
    int count;

    if (!header)
        return;

    count = Header_GetItemCount(header);
    for (int i = 0; i < count; i++)
    {
        HDITEMW hdi = { 0 };
        hdi.mask = HDI_FORMAT;
        if (Header_GetItem(header, i, &hdi))
        {
            hdi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
            if (i == Context->SortColumn)
                hdi.fmt |= Context->SortDescending ? HDF_SORTDOWN : HDF_SORTUP;
            Header_SetItem(header, i, &hdi);
        }
    }
}

static VOID LokipPopulatePersistenceList(
    _In_ PLOKI_PERSISTENCE_CTX Context
    )
{
    ULONG suspCount = 0;

    PhClearReference(&Context->VisibleEntries);
    Context->VisibleEntries = PhCreateList(128);

    if (Context->AllEntries)
    {
        for (ULONG i = 0; i < Context->AllEntries->Count; i++)
        {
            PLOKI_PERSISTENCE_ENTRY e = Context->AllEntries->Items[i];

            if (Context->CategoryFilter != LokiPerCatAll && (ULONG)e->Category != Context->CategoryFilter)
                continue;
            if (Context->HideMicrosoft && e->IsMicrosoftSigned && !e->IsSuspicious)
                continue;
            if (!LokipPerMatchesFilter(e, Context->FilterText))
                continue;

            if (e->IsSuspicious)
                suspCount++;
            PhAddItemList(Context->VisibleEntries, e);
        }
    }

    if (Context->VisibleEntries->Count > 1 && Context->SortColumn >= 0)
        qsort_s(Context->VisibleEntries->Items, Context->VisibleEntries->Count, sizeof(PVOID), LokipPerCompareEntries, Context);

    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(Context->ListViewHandle);

    for (ULONG i = 0; i < Context->VisibleEntries->Count; i++)
    {
        PLOKI_PERSISTENCE_ENTRY e = Context->VisibleEntries->Items[i];
        INT idx = PhAddListViewItem(Context->ListViewHandle, MAXINT, PhGetStringOrEmpty(e->CategoryName), e);
        PhSetListViewSubItem(Context->ListViewHandle, idx, PER_COL_NAME, PhGetStringOrEmpty(e->EntryName));
        PhSetListViewSubItem(Context->ListViewHandle, idx, PER_COL_RISK, PhGetStringOrEmpty(e->RiskText));
        PhSetListViewSubItem(Context->ListViewHandle, idx, PER_COL_SIGNER, PhGetStringOrEmpty(e->SignerText));
        PhSetListViewSubItem(Context->ListViewHandle, idx, PER_COL_PATH, e->ImagePath ? e->ImagePath->Buffer : L"-");
        PhSetListViewSubItem(Context->ListViewHandle, idx, PER_COL_COMMAND, PhGetStringOrEmpty(e->CommandLine));
        PhSetListViewSubItem(Context->ListViewHandle, idx, PER_COL_SHA256, PhGetStringOrEmpty(e->Sha256Text));
    }

    LokipPerUpdateSortArrow(Context);
    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, TRUE, 0);

    {
        PPH_STRING status = PhFormatString(
            LOKI_STR(
                L"Showing %lu entries (%lu suspicious/unsigned-risk) out of %lu scanned.",
                L"Đang hiện %lu mục (%lu mục nghi ngờ/chưa ký) trên tổng %lu mục đã quét."
                ),
            Context->VisibleEntries->Count,
            suspCount,
            Context->AllEntries ? Context->AllEntries->Count : 0
            );
        PhSetDialogItemText(Context->WindowHandle, IDC_PER_STATUS, status->Buffer);
        PhDereferenceObject(status);
    }
}

static VOID LokipPerShowHeaderFilterMenu(
    _In_ PLOKI_PERSISTENCE_CTX Context,
    _In_ LONG Column,
    _In_ POINT ScreenPoint
    )
{
    static CONST PCWSTR colPrefixes[] = { L"cat:", L"name:", L"risk:", L"signer:", L"path:", L"cmd:", L"hash:" };
    HMENU menu;
    PPH_LIST distinct;
    int cmd;

    if (Column < 0 || Column >= RTL_NUMBER_OF(colPrefixes))
        return;

    menu = CreatePopupMenu();
    if (!menu)
        return;

    AppendMenuW(menu, MF_STRING, 1, LOKI_STR(L"Sort Ascending (A -> Z)", L"Sắp xếp tăng dần (A -> Z)"));
    AppendMenuW(menu, MF_STRING, 2, LOKI_STR(L"Sort Descending (Z -> A)", L"Sắp xếp giảm dần (Z -> A)"));
    AppendMenuW(menu, MF_STRING, 3, LOKI_STR(L"Clear Column Filter", L"Xóa bộ lọc hiện tại"));
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);

    distinct = PhCreateList(16);
    if (Context->AllEntries)
    {
        for (ULONG i = 0; i < Context->AllEntries->Count && distinct->Count < 14; i++)
        {
            PLOKI_PERSISTENCE_ENTRY e = Context->AllEntries->Items[i];
            PCWSTR val = LokipPerColText(e, (ULONG)Column);
            BOOLEAN dup = FALSE;

            if (!val || !val[0] || wcscmp(val, L"-") == 0)
                continue;
            for (ULONG j = 0; j < distinct->Count; j++)
            {
                if (PhEqualString2(distinct->Items[j], val, TRUE))
                {
                    dup = TRUE;
                    break;
                }
            }
            if (!dup)
                PhAddItemList(distinct, PhCreateString(val));
        }
    }

    for (ULONG i = 0; i < distinct->Count; i++)
    {
        PPH_STRING val = distinct->Items[i];
        PPH_STRING label = PhFormatString(L"Filter: %.56s", val->Buffer);
        AppendMenuW(menu, MF_STRING, 100 + i, label->Buffer);
        PhDereferenceObject(label);
    }

    cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, ScreenPoint.x, ScreenPoint.y, 0, Context->WindowHandle, NULL);
    DestroyMenu(menu);

    if (cmd == 1 || cmd == 2)
    {
        Context->SortColumn = Column;
        Context->SortDescending = (cmd == 2);
        LokipPopulatePersistenceList(Context);
    }
    else if (cmd == 3)
    {
        PhSetDialogItemText(Context->WindowHandle, IDC_PER_FILTER_TEXT, L"");
        PhClearReference(&Context->FilterText);
        LokipPopulatePersistenceList(Context);
    }
    else if (cmd >= 100 && (ULONG)(cmd - 100) < distinct->Count)
    {
        PPH_STRING val = distinct->Items[cmd - 100];
        PPH_STRING expr = PhFormatString(L"%s%s", colPrefixes[Column], val->Buffer);
        PhSetDialogItemText(Context->WindowHandle, IDC_PER_FILTER_TEXT, expr->Buffer);
        PhMoveReference(&Context->FilterText, expr);
        LokipPopulatePersistenceList(Context);
    }

    for (ULONG i = 0; i < distinct->Count; i++)
        PhDereferenceObject(distinct->Items[i]);
    PhDereferenceObject(distinct);
}

static PLOKI_PERSISTENCE_ENTRY LokipGetSelectedPersistence(
    _In_ PLOKI_PERSISTENCE_CTX Context
    )
{
    LONG idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED | LVNI_FOCUSED);
    PVOID param = NULL;

    if (idx == INT_ERROR)
        idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED);
    if (idx == INT_ERROR)
        return NULL;

    if (PhGetListViewItemParam(Context->ListViewHandle, idx, &param))
        return (PLOKI_PERSISTENCE_ENTRY)param;

    return NULL;
}

static VOID LokipStartPersistenceScan(
    _In_ PLOKI_PERSISTENCE_CTX Context
    )
{
    HANDLE threadHandle;

    if (Context->Loading)
        return;

    Context->Loading = TRUE;
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_PER_REFRESH), FALSE);
    PhSetDialogItemText(Context->WindowHandle, IDC_PER_STATUS,
        LOKI_STR(
            L"Enumerating Registry Run, Winlogon, Startup, Services, Scheduled Tasks & WMI (verifying signatures & SHA-256)...",
            L"Đang quét Registry Run, Winlogon, Startup, Services, Scheduled Tasks & WMI (kiểm tra chữ ký & SHA-256)..."
            ));

    threadHandle = PhCreateThread(0, LokipPersistenceScanWorker, Context->WindowHandle);
    if (threadHandle)
        NtClose(threadHandle);
}

static VOID LokipPersistenceExportCsv(
    _In_ PLOKI_PERSISTENCE_CTX Context
    )
{
    static PH_FILETYPE_FILTER filters[] =
    {
        { L"CSV files (*.csv)", L"*.csv" },
        { L"All files (*.*)", L"*.*" }
    };
    PVOID fileDialog;
    PPH_STRING fileName;
    PPH_FILE_STREAM fileStream = NULL;

    if (!Context->VisibleEntries || Context->VisibleEntries->Count == 0)
        return;

    fileDialog = PhCreateSaveFileDialog();
    PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));
    PhSetFileDialogFileName(fileDialog, L"LokiPersistence.csv");

    if (!PhShowFileDialog(Context->WindowHandle, fileDialog))
    {
        PhFreeFileDialog(fileDialog);
        return;
    }

    fileName = PhGetFileDialogFileName(fileDialog);
    PhFreeFileDialog(fileDialog);
    if (PhIsNullOrEmptyString(fileName))
    {
        PhClearReference(&fileName);
        return;
    }

    if (NT_SUCCESS(PhCreateFileStream(&fileStream, fileName->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
    {
        static const BYTE utf8Bom[] = { 0xEF, 0xBB, 0xBF };
        static const PH_STRINGREF header = PH_STRINGREF_INIT(L"Category,Name,Risk,Signer,ImagePath,Location,Command,SHA256\r\n");

        PhWriteFileStream(fileStream, (PVOID)utf8Bom, sizeof(utf8Bom));
        PhWriteStringAsUtf8FileStream(fileStream, (PPH_STRINGREF)&header);

        for (ULONG i = 0; i < Context->VisibleEntries->Count; i++)
        {
            PLOKI_PERSISTENCE_ENTRY e = Context->VisibleEntries->Items[i];
            PPH_STRING line = PhFormatString(
                L"\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"\r\n",
                PhGetStringOrEmpty(e->CategoryName),
                PhGetStringOrEmpty(e->EntryName),
                PhGetStringOrEmpty(e->RiskText),
                PhGetStringOrEmpty(e->SignerText),
                PhGetStringOrEmpty(e->ImagePath),
                PhGetStringOrEmpty(e->LocationPath),
                PhGetStringOrEmpty(e->CommandLine),
                PhGetStringOrEmpty(e->Sha256Text)
                );
            PhWriteStringAsUtf8FileStream(fileStream, &line->sr);
            PhDereferenceObject(line);
        }

        PhDereferenceObject(fileStream);
    }

    PhDereferenceObject(fileName);
}

static VOID LokipPersistenceApplyLanguage(
    _In_ HWND WindowHandle
    )
{
    SetWindowTextW(WindowHandle, LOKI_STR(L"Loki Scanner - Persistence & Autoruns Inspector", L"Loki Scanner - Kiểm tra Tự khởi động (Persistence / Autoruns)"));
    LokiApplyDialogText(WindowHandle, IDC_PER_HIDE_SIGNED_MS, L"Hide Microsoft signed", L"Ẩn file Microsoft đã ký");
    Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_PER_FILTER_TEXT),
        LOKI_STR(L"Filter by entry name, path, signer, command...", L"Lọc theo tên mục, đường dẫn, chữ ký, lệnh..."));
    LokiApplyDialogText(WindowHandle, IDC_PER_REFRESH, L"Refresh", L"Làm mới");
    LokiApplyDialogText(WindowHandle, IDC_PER_OPEN_LOC, L"Open Location", L"Mở thư mục");
    LokiApplyDialogText(WindowHandle, IDC_PER_REGEDIT, L"RegEdit", L"RegEdit");
    LokiApplyDialogText(WindowHandle, IDC_PER_CHECK_VT, L"VirusTotal", L"VirusTotal");
    LokiApplyDialogText(WindowHandle, IDC_PER_SCAN_LOKI, L"+ Scan Folder", L"+ Quét thư mục");
    LokiApplyDialogText(WindowHandle, IDC_PER_DISABLE_DELETE, L"Delete Entry...", L"Xóa mục...");
    LokiApplyDialogText(WindowHandle, IDC_PER_EXPORT, L"Export CSV...", L"Xuất CSV...");
    LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");
}

typedef struct _LOKI_PER_VT_WORK
{
    HWND NotifyWindow;
    PPH_STRING EntryName;
    PPH_STRING Sha256;
    PPH_STRING Summary;
    PPH_STRING ErrorMessage;
    BOOLEAN IsMalicious;
} LOKI_PER_VT_WORK, *PLOKI_PER_VT_WORK;

static NTSTATUS NTAPI LokipPerVtHashWorker(
    _In_ PVOID Parameter
    )
{
    PLOKI_PER_VT_WORK work = Parameter;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);
    LokiVtLookupFileHash(work->Sha256->Buffer, &work->Summary, &work->IsMalicious, &work->ErrorMessage);
    if (!PostMessageW(work->NotifyWindow, WM_LOKI_VT_HASH_DONE, 0, (LPARAM)work))
    {
        PhClearReference(&work->EntryName);
        PhClearReference(&work->Sha256);
        PhClearReference(&work->Summary);
        PhClearReference(&work->ErrorMessage);
        PhFree(work);
    }
    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

static INT_PTR CALLBACK LokipPersistenceDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_PERSISTENCE_CTX context;

    if (WindowMessage == WM_INITDIALOG)
    {
        context = PhAllocateZero(sizeof(LOKI_PERSISTENCE_CTX));
        context->WindowHandle = WindowHandle;
        context->ParentWindowHandle = (HWND)lParam;
        context->HideMicrosoft = TRUE;
        context->SortColumn = PER_COL_RISK;
        context->SortDescending = TRUE;
        PhSetWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT, context);
    }
    else
    {
        context = PhGetWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
    }

    if (!context)
        return FALSE;

    switch (WindowMessage)
    {
    case WM_INITDIALOG:
        {
            HWND combo = GetDlgItem(WindowHandle, IDC_PER_CATEGORY_COMBO);
            context->ListViewHandle = GetDlgItem(WindowHandle, IDC_PER_LIST);

            PhSetApplicationWindowIcon(WindowHandle);
            PhSetListViewStyle(context->ListViewHandle, FALSE, TRUE);
            PhSetControlTheme(context->ListViewHandle, L"explorer");

            PhAddListViewColumn(context->ListViewHandle, PER_COL_CATEGORY, PER_COL_CATEGORY, PER_COL_CATEGORY, LVCFMT_LEFT, 108, L"Category");
            PhAddListViewColumn(context->ListViewHandle, PER_COL_NAME, PER_COL_NAME, PER_COL_NAME, LVCFMT_LEFT, 130, L"Entry");
            PhAddListViewColumn(context->ListViewHandle, PER_COL_RISK, PER_COL_RISK, PER_COL_RISK, LVCFMT_LEFT, 115, L"Risk / Status");
            PhAddListViewColumn(context->ListViewHandle, PER_COL_SIGNER, PER_COL_SIGNER, PER_COL_SIGNER, LVCFMT_LEFT, 135, L"Signer");
            PhAddListViewColumn(context->ListViewHandle, PER_COL_PATH, PER_COL_PATH, PER_COL_PATH, LVCFMT_LEFT, 210, L"Image Path");
            PhAddListViewColumn(context->ListViewHandle, PER_COL_COMMAND, PER_COL_COMMAND, PER_COL_COMMAND, LVCFMT_LEFT, 230, L"Command Line");
            PhAddListViewColumn(context->ListViewHandle, PER_COL_SHA256, PER_COL_SHA256, PER_COL_SHA256, LVCFMT_LEFT, 120, L"SHA-256");
            PhSetExtendedListView(context->ListViewHandle);

            ComboBox_AddString(combo, LOKI_STR(L"All Categories", L"Tất cả danh mục"));
            ComboBox_AddString(combo, LOKI_STR(L"Registry Run/RunOnce", L"Registry Run/RunOnce"));
            ComboBox_AddString(combo, L"Winlogon / IFEO");
            ComboBox_AddString(combo, LOKI_STR(L"Startup Folders", L"Thư mục Startup"));
            ComboBox_AddString(combo, LOKI_STR(L"Auto-Start Services", L"Dịch vụ tự khởi động"));
            ComboBox_AddString(combo, L"Scheduled Tasks");
            ComboBox_AddString(combo, L"WMI Subscriptions");
            ComboBox_SetCurSel(combo, 0);

            Button_SetCheck(GetDlgItem(WindowHandle, IDC_PER_HIDE_SIGNED_MS), BST_CHECKED);
            Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_PER_FILTER_TEXT), L"Filter by entry name, path, signer, command...");

            PhInitializeLayoutManager(&context->LayoutManager, WindowHandle);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_FILTER_TEXT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_REFRESH), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, context->ListViewHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_DETAIL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_OPEN_LOC), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_REGEDIT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_CHECK_VT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_SCAN_LOKI), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_DISABLE_DELETE), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_EXPORT), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PER_STATUS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhCenterWindow(WindowHandle, context->ParentWindowHandle);
            LokipPersistenceApplyLanguage(WindowHandle);
            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
            LokipStartPersistenceScan(context);
        }
        break;
    case WM_DESTROY:
        {
            LokiPerDialogHandle = NULL;
            PhDeleteLayoutManager(&context->LayoutManager);
            PhClearReference(&context->VisibleEntries);
            LokipFreePersistenceList(context->AllEntries);
            PhClearReference(&context->FilterText);
            PhRemoveWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
            PhFree(context);
            PostQuitMessage(0);
        }
        break;
    case WM_CLOSE:
        DestroyWindow(WindowHandle);
        break;
    case WM_SIZE:
        PhLayoutManagerLayout(&context->LayoutManager);
        break;
    case WM_PH_SHOW_DIALOG:
        LokipPersistenceApplyLanguage(WindowHandle);
        if (IsMinimized(WindowHandle))
            ShowWindow(WindowHandle, SW_RESTORE);
        else
            ShowWindow(WindowHandle, SW_SHOW);
        SetForegroundWindow(WindowHandle);
        break;
    case WM_LOKI_PERSISTENCE_DONE:
        {
            context->Loading = FALSE;
            EnableWindow(GetDlgItem(WindowHandle, IDC_PER_REFRESH), TRUE);
            LokipFreePersistenceList(context->AllEntries);
            context->AllEntries = (PPH_LIST)lParam;
            LokipPopulatePersistenceList(context);
        }
        break;
    case WM_COMMAND:
        switch (GET_WM_COMMAND_ID(wParam, lParam))
        {
        case IDCANCEL:
        case IDOK:
            DestroyWindow(WindowHandle);
            break;
        case IDC_PER_REFRESH:
            LokipStartPersistenceScan(context);
            break;
        case IDC_PER_CATEGORY_COMBO:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                context->CategoryFilter = (ULONG)ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_PER_CATEGORY_COMBO));
                LokipPopulatePersistenceList(context);
            }
            break;
        case IDC_PER_HIDE_SIGNED_MS:
            context->HideMicrosoft = Button_GetCheck(GetDlgItem(WindowHandle, IDC_PER_HIDE_SIGNED_MS)) == BST_CHECKED;
            LokipPopulatePersistenceList(context);
            break;
        case IDC_PER_FILTER_TEXT:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == EN_CHANGE)
            {
                PhMoveReference(&context->FilterText, PhGetWindowText(GetDlgItem(WindowHandle, IDC_PER_FILTER_TEXT)));
                LokipPopulatePersistenceList(context);
            }
            break;
        case IDC_PER_OPEN_LOC:
            {
                PLOKI_PERSISTENCE_ENTRY e = LokipGetSelectedPersistence(context);
                if (e && e->ImagePath && PhDoesFileExistWin32(e->ImagePath->Buffer))
                    PhShellExploreFile(WindowHandle, e->ImagePath->Buffer);
            }
            break;
        case IDC_PER_REGEDIT:
            {
                PLOKI_PERSISTENCE_ENTRY e = LokipGetSelectedPersistence(context);
                if (e && !PhIsNullOrEmptyString(e->LocationPath) &&
                    (wcsncmp(e->LocationPath->Buffer, L"HKLM\\", 5) == 0 ||
                     wcsncmp(e->LocationPath->Buffer, L"HKCU\\", 5) == 0))
                {
                    HKEY regEditKey = NULL;
                    PCWSTR rootName = wcsncmp(e->LocationPath->Buffer, L"HKLM\\", 5) == 0 ?
                        L"HKEY_LOCAL_MACHINE\\" : L"HKEY_CURRENT_USER\\";
                    PPH_STRING lastKey = PhFormatString(L"%s%s", rootName, e->LocationPath->Buffer + 5);

                    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit",
                        0, NULL, 0, KEY_SET_VALUE, NULL, &regEditKey, NULL) == ERROR_SUCCESS)
                    {
                        RegSetValueExW(regEditKey, L"LastKey", 0, REG_SZ, (const BYTE *)lastKey->Buffer,
                            (DWORD)(lastKey->Length + sizeof(WCHAR)));
                        RegCloseKey(regEditKey);
                    }
                    PhDereferenceObject(lastKey);
                    PhShellExecute(WindowHandle, L"regedit.exe", NULL);
                }
            }
            break;
        case IDC_PER_CHECK_VT:
            {
                PLOKI_PERSISTENCE_ENTRY e = LokipGetSelectedPersistence(context);
                if (e && !PhIsNullOrEmptyString(e->Sha256Text))
                {
                    PPH_STRING vtKey = PhGetStringSetting(SETTING_NAME_VT_API_KEY);
                    if (!PhIsNullOrEmptyString(vtKey))
                    {
                        PLOKI_PER_VT_WORK work = PhAllocateZero(sizeof(LOKI_PER_VT_WORK));
                        work->NotifyWindow = WindowHandle;
                        work->EntryName = e->EntryName ? PhReferenceObject(e->EntryName) : PhCreateString(L"(entry)");
                        work->Sha256 = PhReferenceObject(e->Sha256Text);
                        PhCreateThread2(LokipPerVtHashWorker, work);
                    }
                    else
                    {
                        PPH_STRING url = PhFormatString(L"https://www.virustotal.com/gui/file/%s", e->Sha256Text->Buffer);
                        PhShellExecute(WindowHandle, url->Buffer, NULL);
                        PhDereferenceObject(url);
                    }
                    PhClearReference(&vtKey);
                }
            }
            break;
        case IDC_PER_SCAN_LOKI:
            {
                PLOKI_PERSISTENCE_ENTRY e = LokipGetSelectedPersistence(context);
                if (e && e->ImagePath)
                {
                    PPH_STRING dir = PhGetBaseDirectory(e->ImagePath);
                    if (dir)
                    {
                        LokiAddStringSettingItem(SETTING_NAME_SCAN_FOLDERS, dir->Buffer);
                        PhDereferenceObject(dir);
                        LokiShowScannerDialog(WindowHandle, TRUE, NULL);
                    }
                }
            }
            break;
        case IDC_PER_DISABLE_DELETE:
            {
                PLOKI_PERSISTENCE_ENTRY e = LokipGetSelectedPersistence(context);
                if (!e)
                    break;

                if (e->RegRoot && e->RegSubKey && e->RegValueName)
                {
                    if (PhShowConfirmMessage(
                        WindowHandle,
                        L"delete registry autorun value",
                        e->EntryName->Buffer,
                        L"This permanently deletes the registry autorun value (not the binary). Make sure you know what it is.",
                        TRUE
                        ))
                    {
                        HKEY hKey = NULL;
                        LSTATUS st = RegOpenKeyExW(e->RegRoot, e->RegSubKey->Buffer, 0, KEY_SET_VALUE | e->RegSam, &hKey);
                        if (st == ERROR_SUCCESS)
                        {
                            st = RegDeleteValueW(hKey, e->RegValueName->Buffer);
                            RegCloseKey(hKey);
                        }
                        if (st == ERROR_SUCCESS)
                            LokipStartPersistenceScan(context);
                        else
                            PhShowStatus(WindowHandle, L"Unable to delete registry value.", 0, st);
                    }
                }
                else
                {
                    PhShowInformation2(WindowHandle, L"Persistence Entry", L"%s",
                        L"Direct deletion is enabled for Registry Run/Winlogon/IFEO values. Use Open Location or Task Scheduler/Services for other types.");
                }
            }
            break;
        case IDC_PER_EXPORT:
            LokipPersistenceExportCsv(context);
            break;
        }
        break;
    case WM_LOKI_VT_HASH_DONE:
        {
            PLOKI_PER_VT_WORK work = (PLOKI_PER_VT_WORK)lParam;
            if (work)
            {
                if (work->ErrorMessage)
                {
                    PhShowError2(WindowHandle, L"VirusTotal API", L"%s\r\nSHA-256: %s",
                        work->ErrorMessage->Buffer, work->Sha256->Buffer);
                }
                else if (work->IsMalicious)
                {
                    PhShowWarning2(WindowHandle, L"VirusTotal API", L"Entry: %s\r\nSHA-256: %s\r\nResult: %s",
                        work->EntryName->Buffer, work->Sha256->Buffer, work->Summary ? work->Summary->Buffer : L"");
                }
                else
                {
                    PhShowInformation2(WindowHandle, L"VirusTotal API", L"Entry: %s\r\nSHA-256: %s\r\nResult: %s",
                        work->EntryName->Buffer, work->Sha256->Buffer, work->Summary ? work->Summary->Buffer : L"");
                }

                PhClearReference(&work->EntryName);
                PhClearReference(&work->Sha256);
                PhClearReference(&work->Summary);
                PhClearReference(&work->ErrorMessage);
                PhFree(work);
            }
        }
        break;
    case WM_CONTEXTMENU:
        {
            HWND headerHwnd = ListView_GetHeader(context->ListViewHandle);
            if (headerHwnd && (HWND)wParam == headerHwnd)
            {
                POINT pt = { GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam) };
                POINT clientPt = pt;
                HDHITTESTINFO hti = { 0 };
                ScreenToClient(headerHwnd, &clientPt);
                hti.pt = clientPt;
                if ((int)SendMessageW(headerHwnd, HDM_HITTEST, 0, (LPARAM)&hti) >= 0 && hti.iItem >= 0)
                {
                    LokipPerShowHeaderFilterMenu(context, hti.iItem, pt);
                    return TRUE;
                }
            }
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR hdr = (LPNMHDR)lParam;
            if (hdr->hwndFrom == context->ListViewHandle)
            {
                if (hdr->code == LVN_COLUMNCLICK)
                {
                    LPNMLISTVIEW nm = (LPNMLISTVIEW)lParam;
                    if (context->SortColumn == nm->iSubItem)
                        context->SortDescending = !context->SortDescending;
                    else
                    {
                        context->SortColumn = nm->iSubItem;
                        context->SortDescending = (nm->iSubItem == PER_COL_RISK);
                    }
                    LokipPopulatePersistenceList(context);
                }
                else if (hdr->code == LVN_ITEMCHANGED)
                {
                    PLOKI_PERSISTENCE_ENTRY e = LokipGetSelectedPersistence(context);
                    if (e)
                    {
                        PPH_STRING txt = PhFormatString(
                            L"Category: %s  |  Name: %s  |  Risk: %s\r\n"
                            L"Location: %s\r\n"
                            L"Signer: %s  |  SHA-256: %s\r\n"
                            L"Image: %s\r\n"
                            L"Command: %s",
                            PhGetStringOrEmpty(e->CategoryName),
                            PhGetStringOrEmpty(e->EntryName),
                            PhGetStringOrEmpty(e->RiskText),
                            PhGetStringOrEmpty(e->LocationPath),
                            PhGetStringOrEmpty(e->SignerText),
                            PhGetStringOrEmpty(e->Sha256Text),
                            e->ImagePath ? e->ImagePath->Buffer : L"-",
                            PhGetStringOrEmpty(e->CommandLine)
                            );
                        PhSetDialogItemText(WindowHandle, IDC_PER_DETAIL, txt->Buffer);
                        PhDereferenceObject(txt);
                    }
                    else
                    {
                        PhSetDialogItemText(WindowHandle, IDC_PER_DETAIL, L"");
                    }
                }
                else if (hdr->code == NM_CUSTOMDRAW)
                {
                    LPNMLVCUSTOMDRAW lvcd = (LPNMLVCUSTOMDRAW)lParam;
                    if (lvcd->nmcd.dwDrawStage == CDDS_PREPAINT)
                    {
                        SetWindowLongPtr(WindowHandle, DWLP_MSGRESULT, CDRF_NOTIFYITEMDRAW);
                        return TRUE;
                    }
                    if (lvcd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT)
                    {
                        PLOKI_PERSISTENCE_ENTRY e = (PLOKI_PERSISTENCE_ENTRY)lvcd->nmcd.lItemlParam;
                        if (e && e->IsSuspicious)
                        {
                            lvcd->clrTextBk = RGB(255, 232, 185);
                            lvcd->clrText = RGB(0, 0, 0);
                            SetWindowLongPtr(WindowHandle, DWLP_MSGRESULT, CDRF_NEWFONT);
                            return TRUE;
                        }
                    }
                }
            }
        }
        break;
    }

    return FALSE;
}

static NTSTATUS NTAPI LokipPersistenceDialogThread(
    _In_ PVOID Parameter
    )
{
    BOOL result;
    MSG message;
    HWND dlgHandle;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    dlgHandle = PhCreateDialog(
        PluginInstance->DllBase,
        MAKEINTRESOURCE(IDD_LOKIPERSISTENCE),
        NULL,
        LokipPersistenceDlgProc,
        Parameter
        );

    LokiPerDialogHandle = dlgHandle;
    PhSetEvent(&LokiPerInitEvent);
    PostMessageW(dlgHandle, WM_PH_SHOW_DIALOG, 0, 0);

    while ((result = GetMessageW(&message, NULL, 0, 0)) != 0)
    {
        if (result == -1)
            break;

        if (!IsDialogMessageW(dlgHandle, &message))
        {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }

        PhDrainAutoPool(&autoPool);
    }

    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

VOID LokiPersistenceShowDialog(
    _In_opt_ HWND ParentWindowHandle
    )
{
    if (!LokiPerDialogHandle)
    {
        if (LokiPerThreadHandle)
        {
            NtClose(LokiPerThreadHandle);
            LokiPerThreadHandle = NULL;
        }

        PhResetEvent(&LokiPerInitEvent);
        LokiPerThreadHandle = PhCreateThread(
            0,
            LokipPersistenceDialogThread,
            ParentWindowHandle ? ParentWindowHandle : SystemInformer_GetWindowHandle()
            );
        PhWaitForEvent(&LokiPerInitEvent, NULL);
    }
    else
    {
        PostMessageW(LokiPerDialogHandle, WM_PH_SHOW_DIALOG, 0, 0);
    }
}
