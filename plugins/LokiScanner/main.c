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

#include "lokiscanner.h"

#include <trace.h>

PPH_PLUGIN PluginInstance;
static PH_CALLBACK_REGISTRATION PluginLoadCallbackRegistration;
static PH_CALLBACK_REGISTRATION PluginUnloadCallbackRegistration;
static PH_CALLBACK_REGISTRATION OptionsWindowInitializingCallbackRegistration;
static PH_CALLBACK_REGISTRATION MenuItemCallbackRegistration;
static PH_CALLBACK_REGISTRATION MainMenuInitializingCallbackRegistration;
static PH_CALLBACK_REGISTRATION ProcessMenuInitializingCallbackRegistration;
static PH_CALLBACK_REGISTRATION ProcessTreeNewInitializingCallbackRegistration;
static PH_CALLBACK_REGISTRATION TreeNewMessageCallbackRegistration;
static PH_CALLBACK_REGISTRATION GetProcessHighlightingColorCallbackRegistration;
static PH_CALLBACK_REGISTRATION GetProcessTooltipTextCallbackRegistration;
static PH_CALLBACK_REGISTRATION MainWindowShowingCallbackRegistration;
static PH_CALLBACK_REGISTRATION ProcessesUpdatedCallbackRegistration;
static PH_CALLBACK_REGISTRATION ProcessProviderAddedCallbackRegistration;
static PH_CALLBACK_REGISTRATION ProcessProviderRemovedCallbackRegistration;
static PH_CALLBACK_REGISTRATION NetworkProviderAddedCallbackRegistration;
static PH_CALLBACK_REGISTRATION NetworkMenuInitializingCallbackRegistration;
static PH_CALLBACK_REGISTRATION NetworkTreeNewInitializingCallbackRegistration;
static PH_CALLBACK_REGISTRATION ToolStatusSearchChangedRegistration;

static PTOOLSTATUS_INTERFACE LokipToolStatusInterface = NULL;
static BOOLEAN LokipSearchCallbackRegistered = FALSE;
static HWND LokipSearchboxHandle = NULL;
static HWND LokipProcessTreeHandle = NULL;
static HWND LokipNetworkTreeHandle = NULL;
static PPH_TN_FILTER_ENTRY LokipWrappedFilterEntry = NULL;
static PPH_TN_FILTER_FUNCTION LokipOriginalToolStatusFilter = NULL;
static PVOID LokipOriginalToolStatusContext = NULL;
static BOOLEAN LokipFilterShowParentsEnabled = TRUE;
static BOOLEAN LokipLanguageVietnamese = TRUE;

#define LOKI_TOOLBAR_CLASS L"LokiScannerToolbarHost"
#define LOKI_TOOLBAR_BAND_ID 0x4C4B
#define LOKI_TB_CMD_OPEN 1

static HWND LokipToolbarHostHandle = NULL;
static HWND LokipToolbarHandle = NULL;
static HIMAGELIST LokipToolbarImageList = NULL;
static BOOLEAN LokipToolbarClassRegistered = FALSE;
static volatile LONG LokipToolbarEnsurePending = 0;

BOOLEAN LokiIsVietnamese(
    VOID
    )
{
    return LokipLanguageVietnamese;
}

VOID LokiRefreshLanguageCache(
    VOID
    )
{
    LokipLanguageVietnamese = (PhGetIntegerSetting(SETTING_NAME_LANGUAGE) == LOKI_LANG_VIETNAMESE);
}

VOID LokiApplyDialogText(
    _In_ HWND WindowHandle,
    _In_ INT ControlId,
    _In_ PCWSTR EnglishText,
    _In_ PCWSTR VietnameseText
    )
{
    HWND ctrl = GetDlgItem(WindowHandle, ControlId);
    if (ctrl)
        SetWindowTextW(ctrl, LokiIsVietnamese() ? VietnameseText : EnglishText);
}

static PVOID LokipVehHandle = NULL;
static HINSTANCE LokipDllInstance = NULL;
static volatile LONG LokipCrashLogged = 0;
static volatile PCSTR LokipLastCheckpoint = "init";

#define LOKI_TRACE(msg) InterlockedExchangePointer((PVOID volatile *)&LokipLastCheckpoint, (PVOID)(msg))

static LONG CALLBACK LokipVectoredExceptionHandler(
    _In_ PEXCEPTION_POINTERS ExceptionInfo
    )
{
    PEXCEPTION_RECORD er;
    HMODULE faultMod = NULL;
    WCHAR modPath[MAX_PATH] = L"(unknown)";
    WCHAR dllPath[MAX_PATH] = L"";
    WCHAR outPath[MAX_PATH] = L"";
    ULONG_PTR faultRva = 0;
    ULONG_PTR lokiRva = 0;
    HANDLE hFile;
    CHAR buf[1024];
    int len;
    DWORD written = 0;

    if (!ExceptionInfo || !ExceptionInfo->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;

    er = ExceptionInfo->ExceptionRecord;
    if (er->ExceptionCode != STATUS_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;

    if (InterlockedCompareExchange(&LokipCrashLogged, 1, 0) != 0)
        return EXCEPTION_CONTINUE_SEARCH;

    if (GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        (PCWSTR)er->ExceptionAddress,
        &faultMod
        ) && faultMod)
    {
        GetModuleFileNameW(faultMod, modPath, RTL_NUMBER_OF(modPath));
        faultRva = (ULONG_PTR)er->ExceptionAddress - (ULONG_PTR)faultMod;
    }

    if (LokipDllInstance)
    {
        lokiRva = (ULONG_PTR)er->ExceptionAddress - (ULONG_PTR)LokipDllInstance;
        GetModuleFileNameW(LokipDllInstance, dllPath, RTL_NUMBER_OF(dllPath));
    }

    len = _snprintf_s(
        buf,
        sizeof(buf),
        _TRUNCATE,
        "Code=0x%08lX Addr=0x%p TID=%lu Access=%llu Target=0x%p\r\n"
        "Checkpoint=%s\r\n"
        "FaultModule=%ls (Base=0x%p, RVA=0x%llX)\r\n"
        "LokiDllBase=0x%p (OffsetFromLoki=0x%llX)\r\n"
        "ProcTree=0x%p NetTree=0x%p ToolStatus=0x%p\r\n",
        er->ExceptionCode,
        er->ExceptionAddress,
        GetCurrentThreadId(),
        (unsigned long long)(er->NumberParameters > 0 ? er->ExceptionInformation[0] : 0),
        (PVOID)(er->NumberParameters > 1 ? er->ExceptionInformation[1] : 0),
        LokipLastCheckpoint ? LokipLastCheckpoint : "(null)",
        modPath,
        (PVOID)faultMod,
        (unsigned long long)faultRva,
        (PVOID)LokipDllInstance,
        (unsigned long long)lokiRva,
        (PVOID)LokipProcessTreeHandle,
        (PVOID)LokipNetworkTreeHandle,
        (PVOID)LokipToolStatusInterface
        );

    if (len > 0)
    {
        PVOID frames[16];
        USHORT frameCount = CaptureStackBackTrace(0, RTL_NUMBER_OF(frames), frames, NULL);
        CHAR stackBuf[2048];
        int stackLen = 0;

        stackBuf[0] = '\0';
        for (USHORT i = 0; i < frameCount && stackLen < (int)sizeof(stackBuf) - 128; i++)
        {
            HMODULE fMod = NULL;
            WCHAR fPath[MAX_PATH] = L"?";
            ULONG_PTR fRva = 0;
            PWSTR baseName = fPath;

            if (GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                (PCWSTR)frames[i],
                &fMod
                ) && fMod)
            {
                GetModuleFileNameW(fMod, fPath, RTL_NUMBER_OF(fPath));
                fRva = (ULONG_PTR)frames[i] - (ULONG_PTR)fMod;
                baseName = wcsrchr(fPath, L'\\');
                baseName = baseName ? (baseName + 1) : fPath;
            }

            stackLen += _snprintf_s(
                stackBuf + stackLen,
                sizeof(stackBuf) - stackLen,
                _TRUNCATE,
                "#%02u %ls+0x%llX (0x%p)\r\n",
                i,
                baseName,
                (unsigned long long)fRva,
                frames[i]
                );
        }

        if (GetTempPathW(RTL_NUMBER_OF(outPath), outPath) > 0)
        {
            wcscat_s(outPath, RTL_NUMBER_OF(outPath), L"LokiScanner_crash.txt");
            hFile = CreateFileW(outPath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hFile != INVALID_HANDLE_VALUE)
            {
                WriteFile(hFile, buf, (DWORD)len, &written, NULL);
                if (stackLen > 0)
                    WriteFile(hFile, stackBuf, (DWORD)stackLen, &written, NULL);
                CloseHandle(hFile);
            }
        }

        if (dllPath[0])
        {
            PWSTR slash = wcsrchr(dllPath, L'\\');
            if (slash)
            {
                slash[1] = L'\0';
                wcscat_s(dllPath, RTL_NUMBER_OF(dllPath), L"LokiScanner_crash.txt");
                hFile = CreateFileW(dllPath, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hFile != INVALID_HANDLE_VALUE)
                {
                    WriteFile(hFile, buf, (DWORD)len, &written, NULL);
                    if (stackLen > 0)
                        WriteFile(hFile, stackBuf, (DWORD)stackLen, &written, NULL);
                    CloseHandle(hFile);
                }
            }
        }
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOL CALLBACK LokipFindSearchEditProc(
    _In_ HWND WindowHandle,
    _In_ LPARAM LParam
    )
{
    WCHAR className[64];

    if (GetClassNameW(WindowHandle, className, RTL_NUMBER_OF(className)) > 0 &&
        _wcsicmp(className, L"Edit") == 0)
    {
        HWND parent = GetParent(WindowHandle);
        WCHAR parentClass[64];

        if (parent &&
            GetClassNameW(parent, parentClass, RTL_NUMBER_OF(parentClass)) > 0 &&
            _wcsicmp(parentClass, L"RebarWindow32") == 0)
        {
            *(HWND *)LParam = WindowHandle;
            return FALSE;
        }
    }

    return TRUE;
}

static VOID LokipSyncSearchQueryFromToolbar(
    VOID
    )
{
    HWND mainWnd = SystemInformer_GetWindowHandle();
    PPH_STRING txt = NULL;

    if (!mainWnd)
        return;

    if (!LokipSearchboxHandle || !IsWindow(LokipSearchboxHandle))
    {
        LokipSearchboxHandle = NULL;
        EnumChildWindows(mainWnd, LokipFindSearchEditProc, (LPARAM)&LokipSearchboxHandle);
    }

    if (LokipSearchboxHandle)
    {
        txt = PhGetWindowText(LokipSearchboxHandle);
        LokiNetIntelUpdateSearchString(txt ? txt->Buffer : NULL);
        PhClearReference(&txt);
    }
    else
    {
        LokiNetIntelUpdateSearchString(NULL);
    }
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI LokipToolStatusSearchChangedCallback(
    _In_opt_ PVOID Parameter,
    _In_opt_ PVOID Context
    )
{
    LokipSyncSearchQueryFromToolbar();
}

static BOOLEAN LokipNodeMatchesBaseFilter(
    _In_ PPH_PROCESS_NODE ProcessNode,
    _In_opt_ PVOID Context
    )
{
    if (LokiSmartFilterHasSyntax())
        return LokiSmartFilterMatchesProcessNode(ProcessNode);

    if (!LokipOriginalToolStatusFilter)
        return TRUE;

    return LokipOriginalToolStatusFilter(&ProcessNode->Node, Context);
}

static BOOLEAN LokipSubtreeMatchesOriginalFilter(
    _In_ PPH_PROCESS_NODE ProcessNode,
    _In_opt_ PVOID Context,
    _In_ ULONG Depth
    )
{
    if (LokipNodeMatchesBaseFilter(ProcessNode, Context))
        return TRUE;

    if (Depth >= 64 || !ProcessNode->Children)
        return FALSE;

    for (ULONG i = 0; i < ProcessNode->Children->Count; i++)
    {
        PPH_PROCESS_NODE child = ProcessNode->Children->Items[i];

        if (LokipSubtreeMatchesOriginalFilter(child, Context, Depth + 1))
            return TRUE;
    }

    return FALSE;
}

_Function_class_(PH_TN_FILTER_FUNCTION)
static BOOLEAN NTAPI LokipProcessTreeFilterWrapper(
    _In_ PPH_TREENEW_NODE Node,
    _In_opt_ PVOID Context
    )
{
    if (!Node)
        return FALSE;

    if (!LokipOriginalToolStatusFilter)
        return TRUE;

    if (LokipToolStatusInterface &&
        LokipToolStatusInterface->GetSearchMatchHandle &&
        !LokipToolStatusInterface->GetSearchMatchHandle())
    {
        return LokipOriginalToolStatusFilter(Node, Context);
    }

    if (!LokipFilterShowParentsEnabled)
        return LokipNodeMatchesBaseFilter((PPH_PROCESS_NODE)Node, Context);

    return LokipSubtreeMatchesOriginalFilter((PPH_PROCESS_NODE)Node, Context, 0);
}

static VOID LokipEnsureToolStatusFilterHook(
    VOID
    )
{
    PPH_TN_FILTER_SUPPORT filterSupport;
    HMODULE toolStatusModule;

    LOKI_TRACE("LokipEnsureToolStatusFilterHook enter");
    filterSupport = PhGetFilterSupportProcessTreeList();

    if (!filterSupport || !filterSupport->FilterList)
        return;

    if (!LokipToolStatusInterface)
        LokipToolStatusInterface = PhGetPluginInterfaceZ(TOOLSTATUS_INTERFACE_NAME, TOOLSTATUS_INTERFACE_VERSION);

    if (LokipToolStatusInterface &&
        LokipToolStatusInterface->SearchChangedEvent &&
        !LokipSearchCallbackRegistered)
    {
        PhRegisterCallback(
            LokipToolStatusInterface->SearchChangedEvent,
            LokipToolStatusSearchChangedCallback,
            NULL,
            &ToolStatusSearchChangedRegistration
            );
        LokipSearchCallbackRegistered = TRUE;
        LokipSyncSearchQueryFromToolbar();
    }

    toolStatusModule = GetModuleHandleW(L"ToolStatus.dll");

    if (!toolStatusModule)
        return;

    // If already hooked and still present, nothing to do.
    if (LokipWrappedFilterEntry)
    {
        for (ULONG i = 0; i < filterSupport->FilterList->Count; i++)
        {
            if (filterSupport->FilterList->Items[i] == LokipWrappedFilterEntry &&
                LokipWrappedFilterEntry->Filter == LokipProcessTreeFilterWrapper)
            {
                return;
            }
        }

        LokipWrappedFilterEntry = NULL;
        LokipOriginalToolStatusFilter = NULL;
        LokipOriginalToolStatusContext = NULL;
    }

    for (ULONG i = 0; i < filterSupport->FilterList->Count; i++)
    {
        PPH_TN_FILTER_ENTRY entry = filterSupport->FilterList->Items[i];
        HMODULE entryModule = NULL;

        if (!entry || !entry->Filter || entry->Filter == LokipProcessTreeFilterWrapper)
            continue;

        if (GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (PCWSTR)(ULONG_PTR)entry->Filter,
            &entryModule
            ) && entryModule == toolStatusModule)
        {
            LokipWrappedFilterEntry = entry;
            LokipOriginalToolStatusFilter = entry->Filter;
            LokipOriginalToolStatusContext = entry->Context;
            entry->Filter = LokipProcessTreeFilterWrapper;
            break;
        }
    }
}

static VOID LokipRestoreToolStatusFilterHook(
    VOID
    )
{
    PPH_TN_FILTER_SUPPORT filterSupport = PhGetFilterSupportProcessTreeList();

    if (filterSupport && filterSupport->FilterList && LokipWrappedFilterEntry)
    {
        for (ULONG i = 0; i < filterSupport->FilterList->Count; i++)
        {
            if (filterSupport->FilterList->Items[i] == LokipWrappedFilterEntry &&
                LokipWrappedFilterEntry->Filter == LokipProcessTreeFilterWrapper)
            {
                LokipWrappedFilterEntry->Filter = LokipOriginalToolStatusFilter;
                break;
            }
        }
    }

    LokipWrappedFilterEntry = NULL;
    LokipOriginalToolStatusFilter = NULL;
    LokipOriginalToolStatusContext = NULL;
}

static VOID NTAPI LokipApplyParentFilterInvoke(
    _In_ PVOID Parameter
    )
{
    PPH_TN_FILTER_SUPPORT filterSupport = PhGetFilterSupportProcessTreeList();

    LokipFilterShowParentsEnabled = !!PhGetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS);
    LokipEnsureToolStatusFilterHook();

    if (filterSupport)
    {
        if (LokipFilterShowParentsEnabled &&
            LokipToolStatusInterface &&
            LokipToolStatusInterface->GetSearchMatchHandle &&
            LokipToolStatusInterface->GetSearchMatchHandle())
        {
            PhExpandAllProcessNodes(TRUE);
        }

        PhApplyTreeNewFilters(filterSupport);
    }
}

VOID LokiApplyParentFilterPreference(
    VOID
    )
{
    if (SystemInformer_GetWindowHandle())
        SystemInformer_Invoke(LokipApplyParentFilterInvoke, NULL);
    else
        LokipFilterShowParentsEnabled = !!PhGetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS);
}

static VOID NTAPI LokipInvalidateProcessTreeInvoke(
    _In_ PVOID Parameter
    )
{
    LOKI_TRACE("InvalidateProcessTreeInvoke");
    PhInvalidateAllProcessNodes();
    LOKI_TRACE("InvalidateProcessTreeDone");
}

VOID LokiNotifyScanStateChanged(
    VOID
    )
{
    if (SystemInformer_GetWindowHandle())
        SystemInformer_Invoke(LokipInvalidateProcessTreeInvoke, NULL);
}

static VOID LokipShowToolbarDropdownMenu(
    _In_ HWND HostWindow,
    _In_ POINT ScreenPt
    )
{
    HWND mainWnd = SystemInformer_GetWindowHandle();
    PPH_EMENU menu = PhCreateEMenu();
    PPH_EMENU_ITEM picked;

    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_SCANNER,
        LOKI_STR(L"Open &Loki Scanner...", L"Mở &Loki Scanner..."), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_QUICK_SCAN,
        LOKI_STR(L"&Scan All Processes Now", L"&Quét tất cả tiến trình ngay"), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_ANOMALY_SCAN,
        LOKI_STR(L"Check &Anomalies Now (incl. RWX)", L"Kiểm tra &Bất thường ngay (gồm RWX)"), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuSeparator(), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_SYSMON,
        LOKI_STR(L"Sysmon &Logs...", L"Đọc log &Sysmon..."), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_TIMELINE,
        LOKI_STR(L"Activity &Timeline...", L"&Lịch sử hoạt động (Timeline)..."), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_PERSISTENCE,
        LOKI_STR(L"&Persistence / Autoruns...", L"Tự &khởi động (Autoruns)..."), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_NETINTEL,
        LOKI_STR(L"&Network Threat Intel...", L"&Tình báo Mạng (GeoIP / Intel)..."), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_DEFENSE,
        LOKI_STR(L"&Server Surface & Module Audit...", L"&Kiểm tra Bề mặt & Module Máy chủ..."), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuSeparator(), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_QUARANTINE,
        LOKI_STR(L"&Quarantine Manager...", L"Quản lý &Cách ly (Quarantine)..."), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, MENUITEM_LOKI_DFIR_BUNDLE,
        LOKI_STR(L"Export DFIR Evidence &Bundle...", L"Xuất &gói chứng cứ DFIR..."), NULL, NULL), ULONG_MAX);

    picked = PhShowEMenu(menu, HostWindow, PH_EMENU_SHOW_LEFTRIGHT, PH_ALIGN_LEFT | PH_ALIGN_TOP, ScreenPt.x, ScreenPt.y);
    if (picked)
    {
        switch (picked->Id)
        {
        case MENUITEM_LOKI_SCANNER:
            LokiShowScannerDialog(mainWnd, FALSE, NULL);
            break;
        case MENUITEM_LOKI_QUICK_SCAN:
            LokiShowScannerDialog(mainWnd, TRUE, NULL);
            break;
        case MENUITEM_LOKI_ANOMALY_SCAN:
            LokiAnomalyRunCheck(TRUE);
            LokiShowScannerDialog(mainWnd, FALSE, NULL);
            break;
        case MENUITEM_LOKI_SYSMON:
            LokiSysmonShowDialog(mainWnd, NULL);
            break;
        case MENUITEM_LOKI_TIMELINE:
            LokiTimelineShowDialog(mainWnd, NULL);
            break;
        case MENUITEM_LOKI_PERSISTENCE:
            LokiPersistenceShowDialog(mainWnd);
            break;
        case MENUITEM_LOKI_NETINTEL:
            LokiNetIntelShowDialog(mainWnd, NULL);
            break;
        case MENUITEM_LOKI_DEFENSE:
            LokiDefenseShowDialog(mainWnd, NULL);
            break;
        case MENUITEM_LOKI_QUARANTINE:
            LokiQuarantineShowDialog(mainWnd);
            break;
        case MENUITEM_LOKI_DFIR_BUNDLE:
            LokiExportDfirBundleDialog(mainWnd, NULL, NULL, NULL);
            break;
        }
    }

    PhDestroyEMenu(menu);
}

static LRESULT CALLBACK LokipToolbarHostWndProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    switch (WindowMessage)
    {
    case WM_SIZE:
        if (LokipToolbarHandle)
            MoveWindow(LokipToolbarHandle, 0, 0, LOWORD(lParam), HIWORD(lParam), TRUE);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wParam) == LOKI_TB_CMD_OPEN)
        {
            LokiShowScannerDialog(SystemInformer_GetWindowHandle(), FALSE, NULL);
            return 0;
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR hdr = (LPNMHDR)lParam;
            if (LokipToolbarHandle && hdr->hwndFrom == LokipToolbarHandle)
            {
                switch (hdr->code)
                {
                case TBN_DROPDOWN:
                    {
                        LPNMTOOLBARW nmtb = (LPNMTOOLBARW)lParam;
                        RECT rc = nmtb->rcButton;
                        POINT pt;
                        MapWindowRect(LokipToolbarHandle, HWND_DESKTOP, &rc);
                        pt.x = rc.left;
                        pt.y = rc.bottom;
                        LokipShowToolbarDropdownMenu(WindowHandle, pt);
                        return TBDDRET_DEFAULT;
                    }
                case NM_RCLICK:
                    {
                        POINT pt;
                        GetCursorPos(&pt);
                        LokipShowToolbarDropdownMenu(WindowHandle, pt);
                        return TRUE;
                    }
                case NM_CUSTOMDRAW:
                    if (PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT))
                        return PhThemeWindowDrawToolbar((LPNMTBCUSTOMDRAW)lParam);
                    break;
                }
            }
            else if (hdr->code == TTN_GETDISPINFOW)
            {
                LPNMTTDISPINFOW ttdi = (LPNMTTDISPINFOW)lParam;
                if (ttdi->hdr.idFrom == LOKI_TB_CMD_OPEN)
                {
                    ttdi->lpszText = L"Loki Scanner (Click: Open | Arrow: Sysmon / Tools)";
                    return 0;
                }
            }
        }
        break;
    }

    return DefWindowProcW(WindowHandle, WindowMessage, wParam, lParam);
}

static VOID LokipDestroyToolbarBand(
    VOID
    )
{
    if (LokipToolbarHandle)
    {
        DestroyWindow(LokipToolbarHandle);
        LokipToolbarHandle = NULL;
    }

    if (LokipToolbarHostHandle)
    {
        HWND parent = GetParent(LokipToolbarHostHandle);
        if (parent)
        {
            ULONG count = (ULONG)SendMessageW(parent, RB_GETBANDCOUNT, 0, 0);
            for (ULONG i = 0; i < count; i++)
            {
                REBARBANDINFOW rbbi = { sizeof(REBARBANDINFOW), RBBIM_ID };
                if (SendMessageW(parent, RB_GETBANDINFOW, i, (LPARAM)&rbbi) && rbbi.wID == LOKI_TOOLBAR_BAND_ID)
                {
                    SendMessageW(parent, RB_DELETEBAND, i, 0);
                    break;
                }
            }
        }

        DestroyWindow(LokipToolbarHostHandle);
        LokipToolbarHostHandle = NULL;
    }

    if (LokipToolbarImageList)
    {
        PhImageListDestroy(LokipToolbarImageList);
        LokipToolbarImageList = NULL;
    }

    if (LokipToolbarClassRegistered)
    {
        UnregisterClassW(LOKI_TOOLBAR_CLASS, PluginInstance->DllBase);
        LokipToolbarClassRegistered = FALSE;
    }
}

static VOID LokipEnsureToolbarBandOnUiThread(
    VOID
    )
{
    HWND mainWnd = SystemInformer_GetWindowHandle();
    HWND rebarWnd;
    ULONG bandCount;
    ULONG insertIndex = ULONG_MAX;
    LONG bandHeight = 0;
    LONG dpiValue;
    LONG iconSize;
    HICON icon;
    TBBUTTON btn;
    SIZE idealSize = { 0, 0 };
    ULONG btnSize;
    REBARBANDINFOW rbbi;

    if (!mainWnd)
        return;

    rebarWnd = FindWindowExW(mainWnd, NULL, REBARCLASSNAMEW, NULL);
    if (!rebarWnd)
        return;

    if (LokipToolbarHostHandle && IsWindow(LokipToolbarHostHandle) && GetParent(LokipToolbarHostHandle) == rebarWnd)
        return;

    if (LokipToolbarHostHandle)
        LokipDestroyToolbarBand();

    bandCount = (ULONG)SendMessageW(rebarWnd, RB_GETBANDCOUNT, 0, 0);
    if (bandCount == 0)
        return;

    for (ULONG i = 0; i < bandCount; i++)
    {
        REBARBANDINFOW info = { sizeof(REBARBANDINFOW), RBBIM_CHILD | RBBIM_CHILDSIZE | RBBIM_ID };
        if (SendMessageW(rebarWnd, RB_GETBANDINFOW, i, (LPARAM)&info))
        {
            if (info.wID == LOKI_TOOLBAR_BAND_ID)
                return;

            if (info.hwndChild)
            {
                WCHAR cls[64];
                if (GetClassNameW(info.hwndChild, cls, RTL_NUMBER_OF(cls)) > 0 &&
                    _wcsicmp(cls, TOOLBARCLASSNAMEW) == 0 &&
                    SendMessageW(info.hwndChild, TB_BUTTONCOUNT, 0, 0) > 0)
                {
                    // Match the main ToolBar band (if MenuBar is band 0, ToolBar is the later ToolbarWindow32)
                    insertIndex = i + 1;
                    bandHeight = info.cyChild > 0 ? (LONG)info.cyChild : (LONG)info.cyMinChild;
                }
            }
        }
    }

    if (insertIndex == ULONG_MAX)
        insertIndex = 1;

    if (!LokipToolbarClassRegistered)
    {
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(WNDCLASSEXW);
        wc.lpfnWndProc = LokipToolbarHostWndProc;
        wc.hInstance = PluginInstance->DllBase;
        wc.lpszClassName = LOKI_TOOLBAR_CLASS;
        wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
        wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
        if (RegisterClassExW(&wc) || GetLastError() == ERROR_CLASS_ALREADY_EXISTS)
            LokipToolbarClassRegistered = TRUE;
    }

    dpiValue = PhGetWindowDpi(rebarWnd);
    if (bandHeight <= 0)
        bandHeight = MulDiv(24, dpiValue, 96);

    LokipToolbarHostHandle = CreateWindowExW(
        0,
        LOKI_TOOLBAR_CLASS,
        NULL,
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN,
        0, 0, 72, bandHeight,
        rebarWnd,
        NULL,
        PluginInstance->DllBase,
        NULL
        );
    if (!LokipToolbarHostHandle)
        return;

    LokipToolbarHandle = CreateWindowExW(
        0,
        TOOLBARCLASSNAMEW,
        NULL,
        WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN |
        CCS_NORESIZE | CCS_NOPARENTALIGN | CCS_NODIVIDER |
        TBSTYLE_FLAT | TBSTYLE_LIST | TBSTYLE_TRANSPARENT | TBSTYLE_TOOLTIPS | TBSTYLE_AUTOSIZE,
        0, 0, 72, bandHeight,
        LokipToolbarHostHandle,
        NULL,
        NULL,
        NULL
        );
    if (!LokipToolbarHandle)
    {
        LokipDestroyToolbarBand();
        return;
    }

    SendMessageW(LokipToolbarHandle, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
    SendMessageW(LokipToolbarHandle, TB_SETEXTENDEDSTYLE, 0,
        TBSTYLE_EX_DOUBLEBUFFER | TBSTYLE_EX_MIXEDBUTTONS | TBSTYLE_EX_DRAWDDARROWS);
    {
        HFONT font = SystemInformer_GetFont();
        if (font)
            SetWindowFont(LokipToolbarHandle, font, FALSE);
    }

    iconSize = PhGetSystemMetrics(SM_CXSMICON, dpiValue);
    if (iconSize <= 0)
        iconSize = 16;

    LokipToolbarImageList = PhImageListCreate(iconSize, iconSize, ILC_MASK | ILC_COLOR32, 2, 2);
    icon = PhLoadIcon(PluginInstance->DllBase, MAKEINTRESOURCEW(IDI_LOKI_ICON), 0, iconSize, iconSize, dpiValue);
    if (!icon)
        icon = (HICON)LoadImageW(PluginInstance->DllBase, MAKEINTRESOURCEW(IDI_LOKI_ICON), IMAGE_ICON, iconSize, iconSize, LR_DEFAULTCOLOR);
    if (icon)
    {
        PhImageListAddIcon(LokipToolbarImageList, icon);
        DestroyIcon(icon);
    }

    SendMessageW(LokipToolbarHandle, TB_SETIMAGELIST, 0, (LPARAM)LokipToolbarImageList);

    memset(&btn, 0, sizeof(btn));
    btn.iBitmap = 0;
    btn.idCommand = LOKI_TB_CMD_OPEN;
    btn.fsState = TBSTATE_ENABLED;
    btn.fsStyle = BTNS_BUTTON | BTNS_AUTOSIZE | BTNS_SHOWTEXT | BTNS_DROPDOWN;
    btn.iString = (INT_PTR)L"Loki";

    SendMessageW(LokipToolbarHandle, TB_ADDBUTTONSW, 1, (LPARAM)&btn);
    SendMessageW(LokipToolbarHandle, TB_AUTOSIZE, 0, 0);

    btnSize = (ULONG)SendMessageW(LokipToolbarHandle, TB_GETBUTTONSIZE, 0, 0);
    SendMessageW(LokipToolbarHandle, TB_GETIDEALSIZE, FALSE, (LPARAM)&idealSize);
    if (idealSize.cx <= 0)
        idealSize.cx = LOWORD(btnSize) + 8;

    SendMessageW(LokipToolbarHandle, TB_SETBUTTONSIZE, 0, MAKELPARAM(0, bandHeight));
    MoveWindow(LokipToolbarHostHandle, 0, 0, idealSize.cx + 4, bandHeight, FALSE);
    MoveWindow(LokipToolbarHandle, 0, 0, idealSize.cx + 4, bandHeight, FALSE);

    PhInitializeWindowTheme(LokipToolbarHostHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));

    memset(&rbbi, 0, sizeof(rbbi));
    rbbi.cbSize = sizeof(REBARBANDINFOW);
    rbbi.fMask = RBBIM_STYLE | RBBIM_CHILD | RBBIM_CHILDSIZE | RBBIM_SIZE | RBBIM_IDEALSIZE | RBBIM_ID;
    rbbi.fStyle = RBBS_NOGRIPPER | RBBS_FIXEDSIZE;
    rbbi.hwndChild = LokipToolbarHostHandle;
    rbbi.cxMinChild = idealSize.cx + 4;
    rbbi.cyMinChild = bandHeight;
    rbbi.cyChild = bandHeight;
    rbbi.cyMaxChild = bandHeight;
    rbbi.cx = idealSize.cx + 4;
    rbbi.cxIdeal = idealSize.cx + 4;
    rbbi.wID = LOKI_TOOLBAR_BAND_ID;

    if (SendMessageW(rebarWnd, RB_INSERTBANDW, insertIndex, (LPARAM)&rbbi))
    {
        SendMessageW(rebarWnd, WM_SIZE, 0, 0);
        SystemInformer_InvalidateLayoutPadding();
    }
    else
    {
        LokipDestroyToolbarBand();
    }
}

static VOID NTAPI LokipEnsureToolbarBandInvoke(
    _In_ PVOID Parameter
    )
{
    InterlockedExchange(&LokipToolbarEnsurePending, 0);
    LokipEnsureToolbarBandOnUiThread();
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI LoadCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    LOKI_TRACE("LoadCallback");
    LokiRefreshLanguageCache();
    LokipFilterShowParentsEnabled = !!PhGetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS);
    LokiScannerInitialize();
    LokiTimelineInitialize();
    LokiAnomalyInitialize();
    LokiNetIntelInitialize();
    LokiSysmonInitialize();
    LokiDefenseInitialize();
    if (!LokipVehHandle)
        LokipVehHandle = AddVectoredExceptionHandler(1, LokipVectoredExceptionHandler);
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI UnloadCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    if (LokipVehHandle)
    {
        RemoveVectoredExceptionHandler(LokipVehHandle);
        LokipVehHandle = NULL;
    }
    LokipRestoreToolStatusFilterHook();
    LokipDestroyToolbarBand();
    LokiDefenseUninitialize();
    LokiSysmonUninitialize();
    LokiNetIntelUninitialize();
    LokiAnomalyUninitialize();
    LokiTimelineUninitialize();
    LokiScannerUninitialize();
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI MainWindowShowingCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    LokipEnsureToolStatusFilterHook();
    LokipEnsureToolbarBandOnUiThread();

    if (LokipFilterShowParentsEnabled &&
        LokipToolStatusInterface &&
        LokipToolStatusInterface->GetSearchMatchHandle &&
        LokipToolStatusInterface->GetSearchMatchHandle())
    {
        PhApplyTreeNewFilters(PhGetFilterSupportProcessTreeList());
    }
}

static BOOLEAN LokipQueryCombinedProcessSummary(
    _In_ PPH_PROCESS_ITEM ProcessItem,
    _Out_ PLOKI_SEVERITY MaxSeverity,
    _Out_opt_ PPH_STRING *SummaryText
    )
{
    LOKI_SEVERITY baseSev = LokiSeverityNone;
    PPH_STRING baseSum = NULL;
    LOKI_SEVERITY smSev = LokiSeverityNone;
    PPH_STRING smSum = NULL;
    BOOLEAN hasBase;
    BOOLEAN hasSm;

    hasBase = LokiQueryProcessSummary(ProcessItem, &baseSev, SummaryText ? &baseSum : NULL);
    hasSm = LokiSysmonQueryProcessAlertSummary(ProcessItem, &smSev, SummaryText ? &smSum : NULL);

    if (!hasBase && !hasSm)
    {
        *MaxSeverity = LokiSeverityNone;
        if (SummaryText)
            *SummaryText = NULL;
        return FALSE;
    }

    if (hasSm && (!hasBase || smSev > baseSev))
        *MaxSeverity = smSev;
    else
        *MaxSeverity = baseSev;

    if (SummaryText)
    {
        if (hasBase && hasSm && baseSum && smSum)
        {
            *SummaryText = PhFormatString(L"%s | %s", baseSum->Buffer, smSum->Buffer);
            PhDereferenceObject(baseSum);
            PhDereferenceObject(smSum);
        }
        else if (hasBase && baseSum)
        {
            *SummaryText = baseSum;
            PhClearReference(&smSum);
        }
        else
        {
            *SummaryText = smSum;
            PhClearReference(&baseSum);
        }
    }

    return TRUE;
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI ProcessesUpdatedCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_TN_FILTER_SUPPORT filterSupport;

    LOKI_TRACE("ProcessesUpdatedCallback");
    LokipEnsureToolStatusFilterHook();
    if (!LokipToolbarHostHandle && SystemInformer_GetWindowHandle() &&
        InterlockedCompareExchange(&LokipToolbarEnsurePending, 1, 0) == 0)
    {
        SystemInformer_Invoke(LokipEnsureToolbarBandInvoke, NULL);
    }
    LOKI_TRACE("TimelineRefresh");
    LokiTimelineRefreshActiveProcesses();
    LOKI_TRACE("AnomalyRunCheck");
    LokiAnomalyRunCheck(FALSE);
    LOKI_TRACE("SysmonTickWatcher");
    LokiSysmonTickWatcher();
    LOKI_TRACE("ScannerTickScheduler");
    LokiScannerTickScheduler();
    LOKI_TRACE("ProcessesUpdatedDone");

    if (!LokipFilterShowParentsEnabled ||
        !LokipToolStatusInterface ||
        !LokipToolStatusInterface->GetSearchMatchHandle ||
        !LokipToolStatusInterface->GetSearchMatchHandle())
    {
        return;
    }

    LOKI_TRACE("LokipEnsureToolStatusFilterHook enter");
    filterSupport = PhGetFilterSupportProcessTreeList();

    if (filterSupport && filterSupport->NodeList)
    {
        for (ULONG i = 0; i < filterSupport->NodeList->Count; i++)
        {
            PPH_PROCESS_NODE node = filterSupport->NodeList->Items[i];

            if (node->Node.Visible && node->Parent && !node->Parent->Node.Visible)
            {
                PhExpandAllProcessNodes(TRUE);
                PhApplyTreeNewFilters(filterSupport);
                break;
            }
        }
    }
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI OptionsWindowInitializingCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_OPTIONS_POINTERS optionsEntry = (PPH_PLUGIN_OPTIONS_POINTERS)Parameter;

    optionsEntry->CreateSection(
        L"LokiScanner",
        PluginInstance->DllBase,
        MAKEINTRESOURCE(IDD_LOKIOPTIONS),
        LokiOptionsDlgProc,
        NULL
        );
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI MainMenuInitializingCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_MENU_INFORMATION menuInfo = Parameter;
    PPH_EMENU_ITEM lokiMenuItem;

    if (menuInfo->u.MainMenu.SubMenuIndex != PH_MENU_ITEM_LOCATION_TOOLS)
        return;

    lokiMenuItem = PhPluginCreateEMenuItem(PluginInstance, 0, 0, L"&Loki Scanner", NULL);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_SCANNER,
        LOKI_STR(L"Open &Loki Scanner...", L"Mở &Loki Scanner..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_QUICK_SCAN,
        LOKI_STR(L"&Scan All Processes Now", L"&Quét tất cả tiến trình ngay"), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_ANOMALY_SCAN,
        LOKI_STR(L"Check &Anomalies Now (incl. RWX)", L"Kiểm tra &Bất thường ngay (gồm RWX)"), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhCreateEMenuSeparator(), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_TIMELINE,
        LOKI_STR(L"Activity &Timeline...", L"&Lịch sử hoạt động (Timeline)..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_SYSMON,
        LOKI_STR(L"Sysmon &Logs...", L"Đọc log &Sysmon..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_PERSISTENCE,
        LOKI_STR(L"&Persistence / Autoruns...", L"Tự &khởi động (Autoruns)..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_NETINTEL,
        LOKI_STR(L"&Network Threat Intel...", L"&Tình báo Mạng (GeoIP / Intel)..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_DEFENSE,
        LOKI_STR(L"&Server Surface & Module Audit...", L"&Kiểm tra Bề mặt & Module Máy chủ..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhCreateEMenuSeparator(), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_QUARANTINE,
        LOKI_STR(L"&Quarantine Manager...", L"Quản lý &Cách ly (Quarantine)..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_DFIR_BUNDLE,
        LOKI_STR(L"Export DFIR Evidence &Bundle...", L"Xuất &gói chứng cứ DFIR..."), NULL), ULONG_MAX);
    PhInsertEMenuItem(lokiMenuItem, PhCreateEMenuSeparator(), ULONG_MAX);
    {
        PPH_EMENU_ITEM parentFilterItem = PhPluginCreateEMenuItem(
            PluginInstance,
            0,
            MENUITEM_LOKI_SHOW_PARENTS,
            LOKI_STR(L"Show &Parent Processes When Filtering", L"Hiện tiến trình &cha khi lọc"),
            NULL
            );

        if (PhGetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS))
            parentFilterItem->Flags |= PH_EMENU_CHECKED;

        PhInsertEMenuItem(lokiMenuItem, parentFilterItem, ULONG_MAX);
    }
    {
        PPH_EMENU_ITEM langItem = PhPluginCreateEMenuItem(
            PluginInstance,
            0,
            MENUITEM_LOKI_TOGGLE_LANG,
            L"Tiếng &Việt (Vietnamese)",
            NULL
            );

        if (LokiIsVietnamese())
            langItem->Flags |= PH_EMENU_CHECKED;

        PhInsertEMenuItem(lokiMenuItem, langItem, ULONG_MAX);
    }
    PhInsertEMenuItem(menuInfo->Menu, lokiMenuItem, ULONG_MAX);
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI ProcessMenuInitializingCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_MENU_INFORMATION menuInfo = Parameter;
    PPH_EMENU_ITEM menuItem;
    PPH_PROCESS_ITEM processItem = NULL;
    LOKI_SEVERITY severity = LokiSeverityNone;
    PPH_STRING summary = NULL;
    PPH_EMENU_ITEM lokiSubMenu;
    PPH_EMENU_ITEM inspectItem;
    PPH_EMENU_ITEM isolateItem;
    BOOLEAN fwBlocked = FALSE;

    if (menuInfo->u.Process.NumberOfProcesses == 1)
    {
        processItem = menuInfo->u.Process.Processes[0];
        LokipQueryCombinedProcessSummary(processItem, &severity, &summary);
        if (!PhIsNullOrEmptyString(processItem->FileName))
        {
            PPH_STRING win32Path = LokiNtPathToWin32Path(processItem->FileName);
            if (win32Path)
            {
                LokiFirewallIsProcessBlocked(win32Path->Buffer, &fwBlocked);
                PhDereferenceObject(win32Path);
            }
        }
    }

    if (severity != LokiSeverityNone && summary)
    {
        PPH_STRING label = PhFormatString(L"Loki Scanner (%s)", summary->Buffer);
        lokiSubMenu = PhPluginCreateEMenuItem(PluginInstance, 0, 0, label->Buffer, NULL);
        PhDereferenceObject(label);
        inspectItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_PROCESS_INSPECT,
            LOKI_STR(L"Inspect Finding in Loki Scanner...", L"Xem cảnh báo trong Loki Scanner..."), processItem);
    }
    else
    {
        lokiSubMenu = PhPluginCreateEMenuItem(PluginInstance, 0, 0, L"Loki Scanner", NULL);
        inspectItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_SCANNER,
            LOKI_STR(L"Open Loki Scanner...", L"Mở Loki Scanner..."), processItem);
    }

    PhClearReference(&summary);

    isolateItem = PhPluginCreateEMenuItem(
        PluginInstance,
        0,
        MENUITEM_LOKI_PROCESS_ISOLATE,
        fwBlocked ?
            LOKI_STR(L"Unblock Network (Windows Firewall)", L"Gỡ chặn mạng (Windows Firewall)") :
            LOKI_STR(L"Isolate Network (Windows Firewall)...", L"Cô lập mạng (Windows Firewall)..."),
        processItem
        );
    if (!processItem || PhIsNullOrEmptyString(processItem->FileName))
        PhSetDisabledEMenuItem(isolateItem);

    PhInsertEMenuItem(lokiSubMenu, inspectItem, ULONG_MAX);
    {
        PPH_EMENU_ITEM singleScanItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_SCAN_SINGLE_PROC,
            LOKI_STR(L"Scan Target Folder Only (Loki)", L"Quét riêng thư mục tiến trình (Loki)"), processItem);
        PPH_EMENU_ITEM dumpFullItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_DUMP_FULL,
            LOKI_STR(L"Dump Process Memory (Full Minidump)...", L"Dump bộ nhớ Tiến trình (Minidump)..."), processItem);
        PPH_EMENU_ITEM dumpRwxItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_DUMP_RWX,
            LOKI_STR(L"Dump Private RWX / Shellcode Regions...", L"Dump vùng nhớ RWX / Shellcode..."), processItem);

        if (!processItem || PhIsNullOrEmptyString(processItem->FileName))
            PhSetDisabledEMenuItem(singleScanItem);
        if (!processItem || !processItem->ProcessId)
        {
            PhSetDisabledEMenuItem(dumpFullItem);
            PhSetDisabledEMenuItem(dumpRwxItem);
        }

        PhInsertEMenuItem(lokiSubMenu, singleScanItem, ULONG_MAX);
        PhInsertEMenuItem(lokiSubMenu, isolateItem, ULONG_MAX);
        PhInsertEMenuItem(lokiSubMenu, PhCreateEMenuSeparator(), ULONG_MAX);
        PhInsertEMenuItem(lokiSubMenu, dumpFullItem, ULONG_MAX);
        PhInsertEMenuItem(lokiSubMenu, dumpRwxItem, ULONG_MAX);
        PhInsertEMenuItem(lokiSubMenu, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_PROCESS_REPORT,
            LOKI_STR(L"Export Incident Report (HTML)...", L"Xuất báo cáo sự cố (HTML)..."), processItem), ULONG_MAX);
        PhInsertEMenuItem(lokiSubMenu, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_DFIR_BUNDLE,
            LOKI_STR(L"Export DFIR Evidence Bundle...", L"Xuất gói chứng cứ DFIR..."), processItem), ULONG_MAX);
    }
    PhInsertEMenuItem(lokiSubMenu, PhCreateEMenuSeparator(), ULONG_MAX);
    PhInsertEMenuItem(lokiSubMenu, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_PROCESS_TIMELINE,
        LOKI_STR(L"View in Activity Timeline...", L"Xem trong Lịch sử hoạt động..."), processItem), ULONG_MAX);
    PhInsertEMenuItem(lokiSubMenu, PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_PROCESS_SYSMON,
        LOKI_STR(L"View Sysmon Logs for Process...", L"Xem log Sysmon của tiến trình..."), processItem), ULONG_MAX);

    if ((menuItem = PhFindEMenuItem(menuInfo->Menu, 0, NULL, PHAPP_ID_PROCESS_SEARCHONLINE)))
    {
        ULONG insertIndex = PhIndexOfEMenuItem(menuInfo->Menu, menuItem);
        PhInsertEMenuItem(menuInfo->Menu, lokiSubMenu, insertIndex + 1);
    }
    else
    {
        PhInsertEMenuItem(menuInfo->Menu, PhCreateEMenuSeparator(), ULONG_MAX);
        PhInsertEMenuItem(menuInfo->Menu, lokiSubMenu, ULONG_MAX);
    }
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI NetworkMenuInitializingCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_MENU_INFORMATION menuInfo = Parameter;
    PPH_NETWORK_ITEM networkItem = NULL;
    PPH_EMENU_ITEM subMenu;
    PPH_EMENU_ITEM inspectItem;
    PPH_EMENU_ITEM vtItem;
    PPH_EMENU_ITEM abuseItem;
    PPH_EMENU_ITEM blockIpItem;
    PPH_EMENU_ITEM isolateProcItem;
    PPH_EMENU_ITEM scanProcItem;
    BOOLEAN hasRemote = FALSE;
    BOOLEAN ipBlocked = FALSE;

    if (menuInfo->u.Network.NumberOfNetworkItems == 1)
        networkItem = menuInfo->u.Network.NetworkItems[0];

    hasRemote = networkItem && !PhIsNullOrEmptyString(networkItem->RemoteAddressString);
    if (hasRemote)
        LokiFirewallIsRemoteIpBlocked(networkItem->RemoteAddressString->Buffer, &ipBlocked);

    subMenu = PhPluginCreateEMenuItem(PluginInstance, 0, 0, LOKI_STR(L"Loki Threat Intel", L"Loki Tình báo Mạng"), NULL);
    inspectItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_NET_INSPECT_IP,
        LOKI_STR(L"Inspect Remote IP (GeoIP / Intel)...", L"Kiểm tra IP đích (GeoIP / Intel)..."), networkItem);
    vtItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_NET_CHECK_VT,
        LOKI_STR(L"Check Remote IP on VirusTotal", L"Tra cứu IP trên VirusTotal"), networkItem);
    abuseItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_NET_CHECK_ABUSEIPDB,
        LOKI_STR(L"Check Remote IP on AbuseIPDB", L"Tra cứu IP trên AbuseIPDB"), networkItem);
    blockIpItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_NET_BLOCK_IP,
        ipBlocked ?
            LOKI_STR(L"Unblock Remote IP (Firewall)", L"Gỡ chặn IP đích (Firewall)") :
            LOKI_STR(L"Block Remote IP in Firewall...", L"Chặn IP đích bằng Firewall..."),
        networkItem);
    isolateProcItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_NET_ISOLATE_PROC,
        LOKI_STR(L"Isolate Owning Process in Firewall...", L"Cô lập tiến trình kết nối bằng Firewall..."), networkItem);
    scanProcItem = PhPluginCreateEMenuItem(PluginInstance, 0, MENUITEM_LOKI_NET_SCAN_PROC,
        LOKI_STR(L"Scan Owning Process with Loki...", L"Quét tiến trình kết nối bằng Loki..."), networkItem);

    if (!hasRemote)
    {
        PhSetDisabledEMenuItem(inspectItem);
        PhSetDisabledEMenuItem(vtItem);
        PhSetDisabledEMenuItem(abuseItem);
        PhSetDisabledEMenuItem(blockIpItem);
    }
    if (!networkItem || !networkItem->ProcessId)
    {
        PhSetDisabledEMenuItem(isolateProcItem);
        PhSetDisabledEMenuItem(scanProcItem);
    }

    PhInsertEMenuItem(subMenu, inspectItem, ULONG_MAX);
    PhInsertEMenuItem(subMenu, vtItem, ULONG_MAX);
    PhInsertEMenuItem(subMenu, abuseItem, ULONG_MAX);
    PhInsertEMenuItem(subMenu, PhCreateEMenuSeparator(), ULONG_MAX);
    PhInsertEMenuItem(subMenu, blockIpItem, ULONG_MAX);
    PhInsertEMenuItem(subMenu, isolateProcItem, ULONG_MAX);
    PhInsertEMenuItem(subMenu, scanProcItem, ULONG_MAX);

    PhInsertEMenuItem(menuInfo->Menu, PhCreateEMenuSeparator(), 0);
    PhInsertEMenuItem(menuInfo->Menu, subMenu, 0);
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI MenuItemCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_MENU_ITEM menuItem = Parameter;

    switch (menuItem->Id)
    {
    case MENUITEM_LOKI_SCANNER:
    case MENUITEM_LOKI_PROCESS_INSPECT:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            LokiShowScannerDialog(menuItem->OwnerWindow, FALSE,
                (menuItem->Id == MENUITEM_LOKI_PROCESS_INSPECT && proc && proc->ProcessName) ? proc->ProcessName->Buffer : NULL);
        }
        break;
    case MENUITEM_LOKI_QUICK_SCAN:
        LokiShowScannerDialog(menuItem->OwnerWindow, TRUE, NULL);
        break;
    case MENUITEM_LOKI_ANOMALY_SCAN:
        LokiAnomalyRunCheck(TRUE);
        LokiShowScannerDialog(menuItem->OwnerWindow, FALSE, NULL);
        break;
    case MENUITEM_LOKI_TIMELINE:
        LokiTimelineShowDialog(menuItem->OwnerWindow, NULL);
        break;
    case MENUITEM_LOKI_SYSMON:
        LokiSysmonShowDialog(menuItem->OwnerWindow, NULL);
        break;
    case MENUITEM_LOKI_PERSISTENCE:
        LokiPersistenceShowDialog(menuItem->OwnerWindow);
        break;
    case MENUITEM_LOKI_NETINTEL:
        LokiNetIntelShowDialog(menuItem->OwnerWindow, NULL);
        break;
    case MENUITEM_LOKI_DEFENSE:
        LokiDefenseShowDialog(menuItem->OwnerWindow, NULL);
        break;
    case MENUITEM_LOKI_QUARANTINE:
        LokiQuarantineShowDialog(menuItem->OwnerWindow);
        break;
    case MENUITEM_LOKI_DFIR_BUNDLE:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            PPH_STRING win32Path = (proc && !PhIsNullOrEmptyString(proc->FileName)) ? LokiNtPathToWin32Path(proc->FileName) : NULL;
            LokiExportDfirBundleDialog(
                menuItem->OwnerWindow,
                proc ? proc->ProcessId : NULL,
                proc && proc->ProcessName ? proc->ProcessName->Buffer : NULL,
                win32Path ? win32Path->Buffer : NULL
                );
            PhClearReference(&win32Path);
        }
        break;
    case MENUITEM_LOKI_SCAN_SINGLE_PROC:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            PPH_STRING win32Path = (proc && !PhIsNullOrEmptyString(proc->FileName)) ? LokiNtPathToWin32Path(proc->FileName) : NULL;
            PPH_STRING dir = win32Path ? PhGetBaseDirectory(win32Path) : NULL;
            PPH_STRING err = NULL;
            PhClearReference(&win32Path);
            if (!PhIsNullOrEmptyString(dir))
            {
                if (!LokiStartSingleTargetScan(NULL, dir->Buffer, &err))
                {
                    if (err)
                    {
                        PhShowError2(menuItem->OwnerWindow, L"Loki Scanner", L"%s", err->Buffer);
                        PhDereferenceObject(err);
                    }
                }
                else
                {
                    LokiShowScannerDialog(menuItem->OwnerWindow, FALSE,
                        (proc && proc->ProcessName) ? proc->ProcessName->Buffer : NULL);
                }
            }
            PhClearReference(&dir);
        }
        break;
    case MENUITEM_LOKI_DUMP_FULL:
    case MENUITEM_LOKI_DUMP_RWX:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            if (proc && proc->ProcessId)
            {
                LokiDumpProcessMemoryDialog(
                    menuItem->OwnerWindow,
                    proc->ProcessId,
                    proc->ProcessName ? proc->ProcessName->Buffer : L"process",
                    menuItem->Id == MENUITEM_LOKI_DUMP_RWX
                    );
            }
        }
        break;
    case MENUITEM_LOKI_PROCESS_SYSMON:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            WCHAR pidBuf[32];
            if (proc)
            {
                swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(proc->ProcessId));
                LokiSysmonShowDialog(menuItem->OwnerWindow, pidBuf);
            }
            else
            {
                LokiSysmonShowDialog(menuItem->OwnerWindow, NULL);
            }
        }
        break;
    case MENUITEM_LOKI_PROCESS_TIMELINE:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            WCHAR pidBuf[32];
            if (proc)
            {
                swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(proc->ProcessId));
                LokiTimelineShowDialog(menuItem->OwnerWindow, pidBuf);
            }
            else
            {
                LokiTimelineShowDialog(menuItem->OwnerWindow, NULL);
            }
        }
        break;
    case MENUITEM_LOKI_PROCESS_REPORT:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            PPH_STRING win32Path = (proc && !PhIsNullOrEmptyString(proc->FileName)) ? LokiNtPathToWin32Path(proc->FileName) : NULL;
            LokiExportIncidentReportDialog(
                menuItem->OwnerWindow,
                proc ? proc->ProcessId : NULL,
                proc && proc->ProcessName ? proc->ProcessName->Buffer : NULL,
                win32Path ? win32Path->Buffer : NULL
                );
            PhClearReference(&win32Path);
        }
        break;
    case MENUITEM_LOKI_PROCESS_ISOLATE:
        {
            PPH_PROCESS_ITEM proc = menuItem->Context;
            PPH_STRING win32Path = (proc && !PhIsNullOrEmptyString(proc->FileName)) ? LokiNtPathToWin32Path(proc->FileName) : NULL;
            if (win32Path)
            {
                BOOLEAN blocked = FALSE;
                PPH_STRING err = NULL;
                LokiFirewallIsProcessBlocked(win32Path->Buffer, &blocked);

                if (PhShowConfirmMessage(
                    menuItem->OwnerWindow,
                    blocked ? L"unblock Windows Firewall isolation for" : L"isolate network traffic via Windows Firewall for",
                    win32Path->Buffer,
                    NULL,
                    FALSE
                    ))
                {
                    if (LokiFirewallIsolateProcess(win32Path->Buffer, !blocked, &err))
                    {
                        PhShowInformation2(menuItem->OwnerWindow, L"Firewall Isolation", L"%s\r\n%s",
                            !blocked ? L"Process network traffic BLOCKED (Inbound & Outbound):" : L"Process network traffic UNBLOCKED:",
                            win32Path->Buffer);
                    }
                    else if (err)
                    {
                        PhShowError2(menuItem->OwnerWindow, L"Firewall Isolation", L"%s", err->Buffer);
                        PhDereferenceObject(err);
                    }
                }
                PhDereferenceObject(win32Path);
            }
        }
        break;
    case MENUITEM_LOKI_NET_INSPECT_IP:
        {
            PPH_NETWORK_ITEM ni = menuItem->Context;
            LokiNetIntelShowDialog(menuItem->OwnerWindow,
                (ni && ni->RemoteAddressString) ? ni->RemoteAddressString->Buffer : NULL);
        }
        break;
    case MENUITEM_LOKI_NET_CHECK_VT:
        {
            PPH_NETWORK_ITEM ni = menuItem->Context;
            if (ni && !PhIsNullOrEmptyString(ni->RemoteAddressString))
            {
                PPH_STRING url = PhFormatString(L"https://www.virustotal.com/gui/ip-address/%s", ni->RemoteAddressString->Buffer);
                PhShellExecute(menuItem->OwnerWindow, url->Buffer, NULL);
                PhDereferenceObject(url);
            }
        }
        break;
    case MENUITEM_LOKI_NET_CHECK_ABUSEIPDB:
        {
            PPH_NETWORK_ITEM ni = menuItem->Context;
            if (ni && !PhIsNullOrEmptyString(ni->RemoteAddressString))
            {
                PPH_STRING url = PhFormatString(L"https://www.abuseipdb.com/check/%s", ni->RemoteAddressString->Buffer);
                PhShellExecute(menuItem->OwnerWindow, url->Buffer, NULL);
                PhDereferenceObject(url);
            }
        }
        break;
    case MENUITEM_LOKI_NET_BLOCK_IP:
        {
            PPH_NETWORK_ITEM ni = menuItem->Context;
            if (ni && !PhIsNullOrEmptyString(ni->RemoteAddressString))
            {
                BOOLEAN blocked = FALSE;
                PPH_STRING err = NULL;
                LokiFirewallIsRemoteIpBlocked(ni->RemoteAddressString->Buffer, &blocked);
                if (PhShowConfirmMessage(menuItem->OwnerWindow,
                    blocked ? L"unblock remote IP in Windows Firewall" : L"block remote IP in Windows Firewall",
                    ni->RemoteAddressString->Buffer, NULL, FALSE))
                {
                    if (LokiFirewallBlockRemoteIp(ni->RemoteAddressString->Buffer, !blocked, &err))
                        PhShowInformation2(menuItem->OwnerWindow, L"Firewall IP Block", L"%s %s",
                            !blocked ? L"Blocked:" : L"Unblocked:", ni->RemoteAddressString->Buffer);
                    else if (err)
                    {
                        PhShowError2(menuItem->OwnerWindow, L"Firewall IP Block", L"%s", err->Buffer);
                        PhDereferenceObject(err);
                    }
                }
            }
        }
        break;
    case MENUITEM_LOKI_NET_ISOLATE_PROC:
        {
            PPH_NETWORK_ITEM ni = menuItem->Context;
            PPH_PROCESS_ITEM proc = ni ? PhReferenceProcessItem(ni->ProcessId) : NULL;
            PPH_STRING win32Path = (proc && !PhIsNullOrEmptyString(proc->FileName)) ? LokiNtPathToWin32Path(proc->FileName) : NULL;
            if (win32Path)
            {
                BOOLEAN blocked = FALSE;
                PPH_STRING err = NULL;
                LokiFirewallIsProcessBlocked(win32Path->Buffer, &blocked);
                if (PhShowConfirmMessage(menuItem->OwnerWindow,
                    blocked ? L"unblock Windows Firewall isolation for" : L"isolate network traffic via Windows Firewall for",
                    win32Path->Buffer, NULL, FALSE))
                {
                    if (!LokiFirewallIsolateProcess(win32Path->Buffer, !blocked, &err) && err)
                    {
                        PhShowError2(menuItem->OwnerWindow, L"Firewall Isolation", L"%s", err->Buffer);
                        PhDereferenceObject(err);
                    }
                }
                PhDereferenceObject(win32Path);
            }
            if (proc) PhDereferenceObject(proc);
        }
        break;
    case MENUITEM_LOKI_NET_SCAN_PROC:
        {
            PPH_NETWORK_ITEM ni = menuItem->Context;
            LokiShowScannerDialog(menuItem->OwnerWindow, TRUE,
                (ni && ni->ProcessName) ? ni->ProcessName->Buffer : NULL);
        }
        break;
    case MENUITEM_LOKI_SHOW_PARENTS:
        {
            BOOLEAN newVal = !PhGetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS);
            PhSetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS, newVal);
            LokiApplyParentFilterPreference();
        }
        break;
    case MENUITEM_LOKI_TOGGLE_LANG:
        {
            ULONG nextLang = LokiIsVietnamese() ? LOKI_LANG_ENGLISH : LOKI_LANG_VIETNAMESE;
            PhSetIntegerSetting(SETTING_NAME_LANGUAGE, nextLang);
            LokiRefreshLanguageCache();
        }
        break;
    }
}

_Function_class_(PH_PLUGIN_TREENEW_SORT_FUNCTION)
static LONG NTAPI LokipProcessNodeSortFunction(
    _In_ PVOID Node1,
    _In_ PVOID Node2,
    _In_ ULONG SubId,
    _In_ PH_SORT_ORDER SortOrder,
    _In_ PVOID Context
    )
{
    PPH_PROCESS_NODE node1 = Node1;
    PPH_PROCESS_NODE node2 = Node2;
    LOKI_SEVERITY sev1 = LokiSeverityNone;
    LOKI_SEVERITY sev2 = LokiSeverityNone;

    LokiQueryProcessSummary(node1->ProcessItem, &sev1, NULL);
    LokiQueryProcessSummary(node2->ProcessItem, &sev2, NULL);

    return uintcmp((ULONG)sev1, (ULONG)sev2);
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI ProcessTreeNewInitializingCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_TREENEW_INFORMATION info = Parameter;
    PH_TREENEW_COLUMN column;

    LokipProcessTreeHandle = info->TreeNewHandle;

    memset(&column, 0, sizeof(PH_TREENEW_COLUMN));
    column.Text = L"Loki / Anomaly";
    column.Width = 115;
    column.Alignment = PH_ALIGN_CENTER;
    column.CustomDraw = TRUE;
    column.Context = info->TreeNewHandle;

    PhPluginAddTreeNewColumn(
        PluginInstance,
        info->CmData,
        &column,
        COLUMN_ID_LOKI_STATUS,
        NULL,
        LokipProcessNodeSortFunction
        );
}

_Function_class_(PH_PLUGIN_TREENEW_SORT_FUNCTION)
static LONG NTAPI LokipNetworkIntelSortFunction(
    _In_ PVOID Node1,
    _In_ PVOID Node2,
    _In_ ULONG SubId,
    _In_ PH_SORT_ORDER SortOrder,
    _In_ PVOID Context
    )
{
    PPH_NETWORK_NODE node1 = Node1;
    PPH_NETWORK_NODE node2 = Node2;
    PCWSTR ip1 = (node1 && node1->NetworkItem && node1->NetworkItem->RemoteAddressString) ? node1->NetworkItem->RemoteAddressString->Buffer : L"";
    PCWSTR ip2 = (node2 && node2->NetworkItem && node2->NetworkItem->RemoteAddressString) ? node2->NetworkItem->RemoteAddressString->Buffer : L"";

    return _wcsicmp(ip1, ip2);
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI NetworkTreeNewInitializingCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_TREENEW_INFORMATION info = Parameter;
    PH_TREENEW_COLUMN column;

    LokipNetworkTreeHandle = info->TreeNewHandle;

    memset(&column, 0, sizeof(PH_TREENEW_COLUMN));
    column.Text = L"Threat Intel / GeoIP";
    column.Width = 175;
    column.Alignment = PH_ALIGN_LEFT;
    column.CustomDraw = TRUE;
    column.TextFlags = DT_LEFT | DT_VCENTER | DT_END_ELLIPSIS | DT_SINGLELINE;

    PhPluginAddTreeNewColumn(
        PluginInstance,
        info->CmData,
        &column,
        NETWORK_COLUMN_ID_LOKI_INTEL,
        NULL,
        LokipNetworkIntelSortFunction
        );
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI TreeNewMessageCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_TREENEW_MESSAGE message = Parameter;

    if (message->TreeNewHandle == LokipNetworkTreeHandle && message->SubId == NETWORK_COLUMN_ID_LOKI_INTEL)
    {
        if (message->Message == TreeNewGetCellText)
        {
            PPH_TREENEW_GET_CELL_TEXT getCellText = message->Parameter1;
            PPH_NETWORK_NODE netNode = getCellText ? (PPH_NETWORK_NODE)getCellText->Node : NULL;
            PPH_STRING summary = NULL;

            if (netNode && netNode->NetworkItem && !PhIsNullOrEmptyString(netNode->NetworkItem->RemoteAddressString))
            {
                if (LokiNetIntelGetSummaryForIp(netNode->NetworkItem->RemoteAddressString->Buffer, &summary, NULL) && summary)
                {
                    getCellText->Text = PhGetStringRef(PH_AUTO(summary));
                }
            }
        }
        else if (message->Message == TreeNewCustomDraw)
        {
            PPH_TREENEW_CUSTOM_DRAW customDraw = message->Parameter1;
            PPH_NETWORK_NODE netNode = customDraw ? (PPH_NETWORK_NODE)customDraw->Node : NULL;
            PPH_STRING summary = NULL;
            BOOLEAN isRisky = FALSE;

            if (netNode && netNode->NetworkItem && !PhIsNullOrEmptyString(netNode->NetworkItem->RemoteAddressString))
            {
                if (LokiNetIntelGetSummaryForIp(netNode->NetworkItem->RemoteAddressString->Buffer, &summary, &isRisky) && summary)
                {
                    RECT rect = customDraw->CellRect;
                    rect.left += 4;
                    if (isRisky)
                        SetTextColor(customDraw->Dc, RGB(200, 0, 0));

                    DrawText(
                        customDraw->Dc,
                        summary->Buffer,
                        (ULONG)(summary->Length / sizeof(WCHAR)),
                        &rect,
                        DT_LEFT | DT_VCENTER | DT_END_ELLIPSIS | DT_SINGLELINE
                        );

                    PhDereferenceObject(summary);
                }
            }
        }
        return;
    }

    if (message->TreeNewHandle != LokipProcessTreeHandle || message->SubId != COLUMN_ID_LOKI_STATUS)
        return;

    switch (message->Message)
    {
    case TreeNewGetCellText:
        {
            PPH_TREENEW_GET_CELL_TEXT getCellText = message->Parameter1;
            PPH_PROCESS_NODE processNode = getCellText ? (PPH_PROCESS_NODE)getCellText->Node : NULL;
            LOKI_SEVERITY severity;
            PPH_STRING summary = NULL;

            if (processNode && processNode->ProcessItem &&
                LokiQueryProcessSummary(processNode->ProcessItem, &severity, &summary) && summary)
            {
                getCellText->Text = PhGetStringRef(PH_AUTO(summary));
            }
        }
        break;
    case TreeNewCustomDraw:
        {
            PPH_TREENEW_CUSTOM_DRAW customDraw = message->Parameter1;
            PPH_PROCESS_NODE processNode = customDraw ? (PPH_PROCESS_NODE)customDraw->Node : NULL;
            LOKI_SEVERITY severity;
            PPH_STRING summary = NULL;

            if (processNode && processNode->ProcessItem &&
                LokiQueryProcessSummary(processNode->ProcessItem, &severity, &summary) && summary)
            {
                if (severity == LokiSeverityAlert)
                    SetTextColor(customDraw->Dc, RGB(200, 0, 0));
                else if (severity == LokiSeverityWarning)
                    SetTextColor(customDraw->Dc, RGB(180, 110, 0));

                DrawText(
                    customDraw->Dc,
                    summary->Buffer,
                    (ULONG)(summary->Length / sizeof(WCHAR)),
                    &customDraw->CellRect,
                    DT_CENTER | DT_VCENTER | DT_END_ELLIPSIS | DT_SINGLELINE
                    );

                PhDereferenceObject(summary);
            }
        }
        break;
    }
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI GetProcessHighlightingColorCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_GET_HIGHLIGHTING_COLOR getHighlightingColor = Parameter;
    PPH_PROCESS_ITEM processItem;
    LOKI_SEVERITY severity;

    if (!getHighlightingColor || getHighlightingColor->Handled)
        return;

    if (!PhGetIntegerSetting(SETTING_NAME_HIGHLIGHT_PROCESSES))
        return;

    processItem = (PPH_PROCESS_ITEM)getHighlightingColor->Parameter;

    if (LokipQueryCombinedProcessSummary(processItem, &severity, NULL))
    {
        if (severity == LokiSeverityAlert)
        {
            getHighlightingColor->BackColor = RGB(255, 190, 190);
            getHighlightingColor->ForeColor = RGB(0, 0, 0);
            getHighlightingColor->Cache = FALSE;
            getHighlightingColor->Handled = TRUE;
        }
        else if (severity == LokiSeverityWarning)
        {
            getHighlightingColor->BackColor = RGB(255, 240, 175);
            getHighlightingColor->ForeColor = RGB(0, 0, 0);
            getHighlightingColor->Cache = FALSE;
            getHighlightingColor->Handled = TRUE;
        }
    }
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI GetProcessTooltipTextCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_PLUGIN_GET_TOOLTIP_TEXT tooltipText = Parameter;
    PPH_PROCESS_ITEM processItem = tooltipText ? (PPH_PROCESS_ITEM)tooltipText->Parameter : NULL;
    LOKI_SEVERITY severity;
    PPH_STRING summary = NULL;

    if (!processItem)
        return;

    if (LokipQueryCombinedProcessSummary(processItem, &severity, &summary) && summary)
    {
        PhAppendFormatStringBuilder(tooltipText->StringBuilder, L"Loki Scanner: %s\n", summary->Buffer);
        PhDereferenceObject(summary);
    }
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI ProcessProviderAddedCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    LOKI_TRACE("ProcessProviderAdded");
    LokiTimelineOnProcessAdded((PPH_PROCESS_ITEM)Parameter);
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI ProcessProviderRemovedCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    LOKI_TRACE("ProcessProviderRemoved");
    LokiTimelineOnProcessRemoved((PPH_PROCESS_ITEM)Parameter);
}

_Function_class_(PH_CALLBACK_FUNCTION)
static VOID NTAPI NetworkProviderAddedCallback(
    _In_ PVOID Parameter,
    _In_ PVOID Context
    )
{
    PPH_NETWORK_ITEM netItem = (PPH_NETWORK_ITEM)Parameter;
    LOKI_TRACE("NetworkProviderAdded");
    LokiNetIntelOnNetworkItem(netItem);
    LokiTimelineOnNetworkAdded(netItem);
}

LOGICAL DllMain(
    _In_ HINSTANCE Instance,
    _In_ ULONG Reason,
    _Reserved_ PVOID Reserved
    )
{
    switch (Reason)
    {
    case DLL_PROCESS_ATTACH:
        {
            PPH_PLUGIN_INFORMATION info;
            LokipDllInstance = Instance;
            PH_SETTING_CREATE settings[] =
            {
                { StringSettingType, SETTING_NAME_LOKI_PATH, L"" },
                { IntegerSettingType, SETTING_NAME_PESIEVE_MODE, L"2" }, // 0=Off, 1=PE only, 2=Shellcode
                { IntegerSettingType, SETTING_NAME_INTENSE_SCAN, L"1" },
                { IntegerSettingType, SETTING_NAME_MAX_WORKING_SET, L"4000" }, // 16384 MB
                { IntegerSettingType, SETTING_NAME_HIGHLIGHT_PROCESSES, L"1" },
                { IntegerSettingType, SETTING_NAME_POPUP_ON_FINDINGS, L"1" },
                { StringSettingType, SETTING_NAME_SCAN_FOLDERS, L"" },
                { StringSettingType, SETTING_NAME_EXCLUDE_FOLDERS, L"" },
                { StringSettingType, SETTING_NAME_EXCLUDE_PROCESSES, L"" },
                { IntegerSettingType, SETTING_NAME_FILTER_ALERTS_ONLY, L"0" },
                { IntegerSettingType, SETTING_NAME_FILTER_HIDE_SHC_ONLY, L"0" },
                { IntegerSettingType, SETTING_NAME_FILTER_HIDE_SIGNED, L"0" },
                { IntegerSettingType, SETTING_NAME_FILTER_SHOW_PARENTS, L"1" },
                { IntegerSettingType, SETTING_NAME_FILTER_INCLUDE_ANOMALIES, L"1" },
                { IntegerSettingType, SETTING_NAME_TIMELINE_ENABLED, L"1" },
                { IntegerSettingType, SETTING_NAME_ANOMALY_ENABLED, L"1" },
                { IntegerSettingType, SETTING_NAME_ANOMALY_RWX, L"1" },
                { IntegerSettingType, SETTING_NAME_NETINTEL_GEOIP, L"1" },
                { StringSettingType, SETTING_NAME_VT_API_KEY, L"" },
                { StringSettingType, SETTING_NAME_ABUSEIPDB_KEY, L"" },
                { IntegerSettingType, SETTING_NAME_LANGUAGE, L"1" }, // 0=English, 1=Tiếng Việt
                { StringSettingType, SETTING_NAME_SYSMON_SOURCE, L"" },
                { IntegerSettingType, SETTING_NAME_SYSMON_MAX_EVENTS, L"1000" },
                { IntegerSettingType, SETTING_NAME_SYSMON_WATCH, L"1" },
                { StringSettingType, SETTING_NAME_CUSTOM_IOC_FILE, L"" },
                { StringSettingType, SETTING_NAME_QUARANTINE_DIR, L"" },
                { IntegerSettingType, SETTING_NAME_SCHEDULE_HOURS, L"0" },
                { IntegerSettingType, SETTING_NAME_AUTO_SCAN_ON_ALERT, L"0" },
                { IntegerSettingType, SETTING_NAME_AUTO_SUSPEND_ON_ALERT, L"0" },
                { IntegerSettingType, SETTING_NAME_ANOMALY_DLLS, L"1" },
                { StringSettingType, SETTING_NAME_WEBHOOK_URL, L"" },
                { StringSettingType, SETTING_NAME_SYSLOG_SERVER, L"" },
                { IntegerPairSettingType, SETTING_NAME_WINDOW_POSITION, L"0,0" },
                { ScalableIntegerPairSettingType, SETTING_NAME_WINDOW_SIZE, L"@96|980,600" },
                { StringSettingType, SETTING_NAME_LISTVIEW_COLUMNS, L"" },
            };

            WPP_INIT_TRACING(PLUGIN_NAME);

            PluginInstance = PhRegisterPlugin(PLUGIN_NAME, Instance, &info);

            if (!PluginInstance)
                return FALSE;

            info->DisplayName = L"Loki Scanner & Defense Suite";
            info->Author = L"LokiScanner Integration";
            info->Description = L"Integrates Loki (YARA & PE-Sieve), live Anomaly Detection, Process/Network Timeline, Persistence/Autoruns, Firewall Isolation, Smart Filters (!signed/net), and GeoIP/Threat Intel.";

            PhRegisterCallback(
                PhGetPluginCallback(PluginInstance, PluginCallbackLoad),
                LoadCallback,
                NULL,
                &PluginLoadCallbackRegistration
                );
            PhRegisterCallback(
                PhGetPluginCallback(PluginInstance, PluginCallbackUnload),
                UnloadCallback,
                NULL,
                &PluginUnloadCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackOptionsWindowInitializing),
                OptionsWindowInitializingCallback,
                NULL,
                &OptionsWindowInitializingCallbackRegistration
                );
            PhRegisterCallback(
                PhGetPluginCallback(PluginInstance, PluginCallbackMenuItem),
                MenuItemCallback,
                NULL,
                &MenuItemCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackMainMenuInitializing),
                MainMenuInitializingCallback,
                NULL,
                &MainMenuInitializingCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackProcessMenuInitializing),
                ProcessMenuInitializingCallback,
                NULL,
                &ProcessMenuInitializingCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackProcessTreeNewInitializing),
                ProcessTreeNewInitializingCallback,
                NULL,
                &ProcessTreeNewInitializingCallbackRegistration
                );
            PhRegisterCallback(
                PhGetPluginCallback(PluginInstance, PluginCallbackTreeNewMessage),
                TreeNewMessageCallback,
                NULL,
                &TreeNewMessageCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackGetProcessHighlightingColor),
                GetProcessHighlightingColorCallback,
                NULL,
                &GetProcessHighlightingColorCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackGetProcessTooltipText),
                GetProcessTooltipTextCallback,
                NULL,
                &GetProcessTooltipTextCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackMainWindowShowing),
                MainWindowShowingCallback,
                NULL,
                &MainWindowShowingCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackProcessesUpdated),
                ProcessesUpdatedCallback,
                NULL,
                &ProcessesUpdatedCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackProcessProviderAddedEvent),
                ProcessProviderAddedCallback,
                NULL,
                &ProcessProviderAddedCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackProcessProviderRemovedEvent),
                ProcessProviderRemovedCallback,
                NULL,
                &ProcessProviderRemovedCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackNetworkProviderAddedEvent),
                NetworkProviderAddedCallback,
                NULL,
                &NetworkProviderAddedCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackNetworkMenuInitializing),
                NetworkMenuInitializingCallback,
                NULL,
                &NetworkMenuInitializingCallbackRegistration
                );
            PhRegisterCallback(
                PhGetGeneralCallback(GeneralCallbackNetworkTreeNewInitializing),
                NetworkTreeNewInitializingCallback,
                NULL,
                &NetworkTreeNewInitializingCallbackRegistration
                );

            PhAddSettings(settings, RTL_NUMBER_OF(settings));
        }
        break;
    }

    return TRUE;
}
