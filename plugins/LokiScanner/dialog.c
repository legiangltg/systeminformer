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
#include <stdlib.h>

#define LOKI_COL_SEVERITY 0
#define LOKI_COL_PID 1
#define LOKI_COL_PROCESS 2
#define LOKI_COL_STATUS 3
#define LOKI_COL_SIGNER 4
#define LOKI_COL_RULE 5
#define LOKI_COL_PATH 6

#define IDM_CTX_GOTO 1
#define IDM_CTX_PROPERTIES 2
#define IDM_CTX_OPEN_LOCATION 3
#define IDM_CTX_CHECK_VT 4
#define IDM_CTX_SUSPEND 5
#define IDM_CTX_KILL 6
#define IDM_CTX_KILL_TREE 7
#define IDM_CTX_QUARANTINE 8
#define IDM_CTX_DELETE_FILE 9
#define IDM_CTX_EXCLUDE_PROC 10
#define IDM_CTX_COPY_SHA256 11
#define IDM_CTX_COPY_DETAILS 12
#define IDM_CTX_COPY_RAW 13
#define IDM_CTX_ISOLATE_NET 14
#define IDM_CTX_REPORT 15
#define IDM_CTX_TIMELINE 16

typedef struct _LOKI_DIALOG_CONTEXT
{
    HWND WindowHandle;
    HWND ParentWindowHandle;
    HWND ListViewHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_LIST AllFindings;
    PPH_LIST VisibleFindings;
    ULONG SortColumn;
    BOOLEAN SortDescending;
    BOOLEAN FilterAlertsOnly;
    BOOLEAN FilterHideShcOnly;
    BOOLEAN FilterHideSigned;
    BOOLEAN FilterIncludeAnomalies;
    PPH_STRING FilterText;
} LOKI_DIALOG_CONTEXT, *PLOKI_DIALOG_CONTEXT;

static HWND LokipDialogHandle = NULL;
static HANDLE LokipDialogThreadHandle = NULL;
static PH_EVENT LokipDialogInitializedEvent = PH_EVENT_INIT;

static VOID LokipFreeFindingsLists(
    _Inout_ PLOKI_DIALOG_CONTEXT Context
    )
{
    if (Context->VisibleFindings)
    {
        PhDereferenceObject(Context->VisibleFindings);
        Context->VisibleFindings = NULL;
    }

    if (Context->AllFindings)
    {
        LokiReleaseFindingsSnapshot(Context->AllFindings);
        Context->AllFindings = NULL;
    }
}

static BOOLEAN LokipIsFindingProcessRunning(
    _In_ PLOKI_FINDING Finding
    )
{
    PPH_PROCESS_ITEM processItem;
    BOOLEAN running = FALSE;

    if (!Finding->ProcessId)
        return FALSE;

    if (processItem = PhReferenceProcessItem(Finding->ProcessId))
    {
        if (Finding->ProcessCreateTime.QuadPart == 0 ||
            processItem->CreateTime.QuadPart == 0 ||
            Finding->ProcessCreateTime.QuadPart == processItem->CreateTime.QuadPart)
        {
            running = !(processItem->State & PH_PROCESS_ITEM_REMOVED);
        }

        PhDereferenceObject(processItem);
    }

    return running;
}

static PLOKI_FINDING LokipGetFocusedOrFirstSelectedFinding(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    LONG index;
    PVOID param = NULL;

    index = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED | LVNI_FOCUSED);
    if (index == INT_ERROR)
        index = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED);

    if (index == INT_ERROR)
        return NULL;

    if (!PhGetListViewItemParam(Context->ListViewHandle, index, &param))
        return NULL;

    return (PLOKI_FINDING)param;
}

static PPH_LIST LokipGetSelectedFindings(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_LIST list = PhCreateList(4);
    LONG index = -1;

    while ((index = ListView_GetNextItem(Context->ListViewHandle, index, LVNI_SELECTED)) != -1)
    {
        PVOID param = NULL;
        if (PhGetListViewItemParam(Context->ListViewHandle, index, &param) && param)
            PhAddItemList(list, param);
    }

    return list;
}

static PPH_STRING LokipResolveTargetFilePath(
    _In_ PLOKI_FINDING Finding
    )
{
    PPH_PROCESS_ITEM processItem;

    if (Finding->ProcessId && (processItem = PhReferenceProcessItem(Finding->ProcessId)))
    {
        PPH_STRING fileName = NULL;

        if ((Finding->ProcessCreateTime.QuadPart == 0 ||
             processItem->CreateTime.QuadPart == 0 ||
             Finding->ProcessCreateTime.QuadPart == processItem->CreateTime.QuadPart) &&
            !PhIsNullOrEmptyString(processItem->FileName))
        {
            fileName = PhReferenceObject(processItem->FileName);
        }

        PhDereferenceObject(processItem);

        if (fileName)
            return fileName;
    }

    if (!PhIsNullOrEmptyString(Finding->TargetPath) && PhDoesFileExistWin32(Finding->TargetPath->Buffer))
        return PhReferenceObject(Finding->TargetPath);

    return NULL;
}

static PPH_LIST LokipCollectSelectedLiveProcessItems(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_LIST selectedList = LokipGetSelectedFindings(Context);
    PPH_LIST processItems = PhCreateList(selectedList->Count > 0 ? selectedList->Count : 1);

    for (ULONG i = 0; i < selectedList->Count; i++)
    {
        PLOKI_FINDING finding = selectedList->Items[i];
        PPH_PROCESS_ITEM processItem;
        BOOLEAN duplicate = FALSE;

        if (!finding->ProcessId)
            continue;

        for (ULONG j = 0; j < processItems->Count; j++)
        {
            PPH_PROCESS_ITEM existing = processItems->Items[j];
            if (existing->ProcessId == finding->ProcessId)
            {
                duplicate = TRUE;
                break;
            }
        }

        if (duplicate)
            continue;

        if (processItem = PhReferenceProcessItem(finding->ProcessId))
        {
            if (finding->ProcessCreateTime.QuadPart != 0 &&
                processItem->CreateTime.QuadPart != 0 &&
                finding->ProcessCreateTime.QuadPart != processItem->CreateTime.QuadPart)
            {
                PhDereferenceObject(processItem);
                continue;
            }

            if (!(processItem->State & PH_PROCESS_ITEM_REMOVED))
                PhAddItemList(processItems, processItem);
            else
                PhDereferenceObject(processItem);
        }
    }

    PhDereferenceObject(selectedList);
    return processItems;
}

static VOID LokipFreeProcessItemList(
    _In_ PPH_LIST ProcessItems
    )
{
    for (ULONG i = 0; i < ProcessItems->Count; i++)
        PhDereferenceObject(ProcessItems->Items[i]);

    PhDereferenceObject(ProcessItems);
}

static VOID LokipUpdateDetailPane(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_STRING detailText;

    if (!finding)
    {
        PhSetDialogItemText(Context->WindowHandle, IDC_DETAIL_EDIT,
            LOKI_STR(
                L"Select a row above to inspect full rule details, digital signature, command line, and path. Right-click for VirusTotal, Quarantine, Kill Tree, or Exclude.",
                L"Chọn một dòng ở trên để xem chi tiết cảnh báo, chữ ký số, dòng lệnh và đường dẫn. Chuột phải để mở VirusTotal, Cách ly, Diệt cả cây hoặc Loại trừ."
                ));
        return;
    }

    detailText = PhFormatString(
        LOKI_STR(
            L"Severity: %s   |   PID: %lu   |   Process: %s   |   Signer: %s   |   Time: %s\r\n"
            L"Detection: %s\r\n"
            L"Path / Cmd: %s\r\n"
            L"Full Details: %s",
            L"Mức độ: %s   |   PID: %lu   |   Tiến trình: %s   |   Chữ ký: %s   |   Thời gian: %s\r\n"
            L"Phát hiện: %s\r\n"
            L"Đường dẫn / Lệnh: %s\r\n"
            L"Chi tiết đầy đủ: %s"
            ),
        finding->Severity == LokiSeverityAlert ? L"ALERT" : L"WARNING",
        HandleToUlong(finding->ProcessId),
        PhGetStringOrEmpty(finding->ProcessName),
        PhGetStringOrEmpty(finding->SignerText),
        PhGetStringOrEmpty(finding->Timestamp),
        PhGetStringOrEmpty(finding->RuleSummary),
        PhGetStringOrEmpty(finding->TargetPath),
        PhGetStringOrEmpty(finding->Details)
        );

    PhSetDialogItemText(Context->WindowHandle, IDC_DETAIL_EDIT, detailText->Buffer);
    PhDereferenceObject(detailText);
}

static VOID LokipUpdateActionButtons(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    BOOLEAN running = LokiIsScanRunning();
    PPH_LIST selectedList = LokipGetSelectedFindings(Context);
    PLOKI_FINDING primary = LokipGetFocusedOrFirstSelectedFinding(Context);
    BOOLEAN anyLiveProcess = FALSE;
    BOOLEAN primaryLiveProcess = FALSE;
    BOOLEAN hasTargetPath = FALSE;

    for (ULONG i = 0; i < selectedList->Count; i++)
    {
        if (LokipIsFindingProcessRunning(selectedList->Items[i]))
        {
            anyLiveProcess = TRUE;
            break;
        }
    }

    if (primary)
    {
        PPH_STRING resolvedPath = LokipResolveTargetFilePath(primary);
        primaryLiveProcess = LokipIsFindingProcessRunning(primary);
        hasTargetPath = resolvedPath != NULL;
        PhClearReference(&resolvedPath);
    }

    PhDereferenceObject(selectedList);

    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_UPDATE_SIGS), !running);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SCAN_BUTTON), !running);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_STOP_BUTTON), running);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_CLEAR_BUTTON), !running);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_GOTO_PROCESS), primaryLiveProcess);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_PROPERTIES_BUTTON), primaryLiveProcess);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_OPEN_LOCATION), hasTargetPath);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_CHECK_VT), hasTargetPath);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_ISOLATE_NET), hasTargetPath);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SUSPEND_PROCESS), anyLiveProcess);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_KILL_PROCESS), anyLiveProcess);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_KILL_TREE), primaryLiveProcess);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_EXPORT_REPORT), primary != NULL || (Context->VisibleFindings && Context->VisibleFindings->Count > 0));
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_EXPORT_BUTTON),
        Context->VisibleFindings && Context->VisibleFindings->Count > 0);
}

static VOID LokipUpdateHeaderAndStatus(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_STRING lokiPath;
    PPH_STRING statusText = NULL;
    PPH_STRING scanFoldersSetting;
    PPH_STRING excludeFoldersSetting;
    PPH_STRING excludeProcsSetting;
    PPH_LIST scanFolders;
    PPH_LIST excludeFolders;
    PPH_LIST excludeProcs;
    ULONG alerts = 0;
    ULONG warnings = 0;
    BOOLEAN adminWarning = FALSE;
    PPH_STRING headerText;
    PPH_STRING infoText;
    ULONG peSieveMode = PhGetIntegerSetting(SETTING_NAME_PESIEVE_MODE);
    PCWSTR peSieveLabel = L"PE-Sieve: PE+SHC";

    if (peSieveMode == LOKI_PESIEVE_OFF)
        peSieveLabel = L"PE-Sieve: Off";
    else if (peSieveMode == LOKI_PESIEVE_PE_ONLY)
        peSieveLabel = L"PE-Sieve: PE only";

    lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
    scanFoldersSetting = PhGetStringSetting(SETTING_NAME_SCAN_FOLDERS);
    excludeFoldersSetting = PhGetStringSetting(SETTING_NAME_EXCLUDE_FOLDERS);
    excludeProcsSetting = PhGetStringSetting(SETTING_NAME_EXCLUDE_PROCESSES);
    scanFolders = LokiSplitPipeList(scanFoldersSetting);
    excludeFolders = LokiSplitPipeList(excludeFoldersSetting);
    excludeProcs = LokiSplitPipeList(excludeProcsSetting);
    PhClearReference(&scanFoldersSetting);
    PhClearReference(&excludeFoldersSetting);
    PhClearReference(&excludeProcsSetting);

    if (LokiIsPathValid(lokiPath))
        headerText = PhFormatString(L"Loki: %s", lokiPath->Buffer);
    else
        headerText = PhCreateString(L"Loki: (not configured - click Options... to select loki.exe)");

    PhSetDialogItemText(Context->WindowHandle, IDC_LOKI_PATH_LABEL, headerText->Buffer);
    PhDereferenceObject(headerText);
    PhClearReference(&lokiPath);

    if (!PhGetOwnTokenAttributes().Elevated)
    {
        infoText = PhCreateString(L"Warning: Not running as Administrator. Loki will skip process memory & PE-Sieve scans!");
    }
    else
    {
        infoText = PhFormatString(
            L"All processes | %s%s | Folders: +%lu / -%lu | Excluded procs: %lu",
            peSieveLabel,
            PhGetIntegerSetting(SETTING_NAME_INTENSE_SCAN) ? L" | Intense" : L"",
            scanFolders->Count,
            excludeFolders->Count,
            excludeProcs->Count
            );
    }

    PhSetDialogItemText(Context->WindowHandle, IDC_ADMIN_WARNING, infoText->Buffer);
    PhDereferenceObject(infoText);

    for (ULONG i = 0; i < scanFolders->Count; i++)
        PhDereferenceObject(scanFolders->Items[i]);
    PhDereferenceObject(scanFolders);

    for (ULONG i = 0; i < excludeFolders->Count; i++)
        PhDereferenceObject(excludeFolders->Items[i]);
    PhDereferenceObject(excludeFolders);

    for (ULONG i = 0; i < excludeProcs->Count; i++)
        PhDereferenceObject(excludeProcs->Items[i]);
    PhDereferenceObject(excludeProcs);

    LokiGetScanSummary(&alerts, &warnings, &adminWarning, &statusText);
    {
        ULONG visibleCount = Context->VisibleFindings ? Context->VisibleFindings->Count : 0;
        ULONG totalCount = Context->AllFindings ? Context->AllFindings->Count : 0;
        PPH_STRING fullStatus = PhFormatString(
            L"%s   (Showing %lu of %lu findings)",
            PhGetStringOrEmpty(statusText),
            visibleCount,
            totalCount
            );
        PhSetDialogItemText(Context->WindowHandle, IDC_STATUS_TEXT, fullStatus->Buffer);
        PhDereferenceObject(fullStatus);
    }
    PhClearReference(&statusText);
}

static BOOLEAN LokipMatchesFilter(
    _In_ PLOKI_DIALOG_CONTEXT Context,
    _In_ PLOKI_FINDING Finding
    )
{
    if (Context->FilterAlertsOnly && Finding->Severity != LokiSeverityAlert)
        return FALSE;

    if (Context->FilterHideShcOnly && Finding->IsShellcodeOnlyWarning)
        return FALSE;

    if (Context->FilterHideSigned && Finding->IsSignedTrusted)
        return FALSE;

    if (!Context->FilterIncludeAnomalies && Finding->IsAnomalyFinding)
        return FALSE;

    if (!PhIsNullOrEmptyString(Context->FilterText))
    {
        WCHAR pidBuf[32];
        PH_STRINGREF pidRef;

        PhPrintUInt32(pidBuf, HandleToUlong(Finding->ProcessId));
        PhInitializeStringRefLongHint(&pidRef, pidBuf);

        if (PhFindStringInStringRef(&pidRef, &Context->FilterText->sr, TRUE) == SIZE_MAX &&
            (!Finding->ProcessName || PhFindStringInStringRef(&Finding->ProcessName->sr, &Context->FilterText->sr, TRUE) == SIZE_MAX) &&
            (!Finding->SignerText || PhFindStringInStringRef(&Finding->SignerText->sr, &Context->FilterText->sr, TRUE) == SIZE_MAX) &&
            (!Finding->RuleSummary || PhFindStringInStringRef(&Finding->RuleSummary->sr, &Context->FilterText->sr, TRUE) == SIZE_MAX) &&
            (!Finding->TargetPath || PhFindStringInStringRef(&Finding->TargetPath->sr, &Context->FilterText->sr, TRUE) == SIZE_MAX) &&
            (!Finding->Details || PhFindStringInStringRef(&Finding->Details->sr, &Context->FilterText->sr, TRUE) == SIZE_MAX))
        {
            return FALSE;
        }
    }

    return TRUE;
}

static int __cdecl LokipCompareFindings(
    void *ContextPtr,
    const void *Elem1,
    const void *Elem2
    )
{
    PLOKI_DIALOG_CONTEXT context = (PLOKI_DIALOG_CONTEXT)ContextPtr;
    PLOKI_FINDING f1 = *(PLOKI_FINDING *)Elem1;
    PLOKI_FINDING f2 = *(PLOKI_FINDING *)Elem2;
    int cmp = 0;

    switch (context->SortColumn)
    {
    case LOKI_COL_SEVERITY:
        cmp = (int)f1->Severity - (int)f2->Severity;
        break;
    case LOKI_COL_PID:
        {
            ULONG p1 = HandleToUlong(f1->ProcessId);
            ULONG p2 = HandleToUlong(f2->ProcessId);
            cmp = (p1 > p2) ? 1 : ((p1 < p2) ? -1 : 0);
        }
        break;
    case LOKI_COL_PROCESS:
        cmp = _wcsicmp(PhGetStringOrEmpty(f1->ProcessName), PhGetStringOrEmpty(f2->ProcessName));
        break;
    case LOKI_COL_STATUS:
        {
            int s1 = !f1->ProcessId ? 0 : (LokipIsFindingProcessRunning(f1) ? 2 : 1);
            int s2 = !f2->ProcessId ? 0 : (LokipIsFindingProcessRunning(f2) ? 2 : 1);
            cmp = s1 - s2;
        }
        break;
    case LOKI_COL_SIGNER:
        cmp = _wcsicmp(PhGetStringOrEmpty(f1->SignerText), PhGetStringOrEmpty(f2->SignerText));
        break;
    case LOKI_COL_RULE:
        cmp = _wcsicmp(PhGetStringOrEmpty(f1->RuleSummary), PhGetStringOrEmpty(f2->RuleSummary));
        break;
    case LOKI_COL_PATH:
        cmp = _wcsicmp(PhGetStringOrEmpty(f1->TargetPath), PhGetStringOrEmpty(f2->TargetPath));
        break;
    }

    if (cmp == 0)
    {
        ULONG p1 = HandleToUlong(f1->ProcessId);
        ULONG p2 = HandleToUlong(f2->ProcessId);
        cmp = (p1 > p2) ? 1 : ((p1 < p2) ? -1 : 0);
    }

    return context->SortDescending ? -cmp : cmp;
}

static VOID LokipRefreshListViewFromFilter(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    if (!Context->VisibleFindings)
        Context->VisibleFindings = PhCreateList(16);
    else
        PhClearList(Context->VisibleFindings);

    if (Context->AllFindings)
    {
        for (ULONG i = 0; i < Context->AllFindings->Count; i++)
        {
            PLOKI_FINDING finding = Context->AllFindings->Items[i];
            if (LokipMatchesFilter(Context, finding))
                PhAddItemList(Context->VisibleFindings, finding);
        }
    }

    if (Context->VisibleFindings->Count > 1)
    {
        qsort_s(
            Context->VisibleFindings->Items,
            Context->VisibleFindings->Count,
            sizeof(PVOID),
            LokipCompareFindings,
            Context
            );
    }

    SendMessage(Context->ListViewHandle, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(Context->ListViewHandle);

    for (ULONG i = 0; i < Context->VisibleFindings->Count; i++)
    {
        PLOKI_FINDING finding = Context->VisibleFindings->Items[i];
        WCHAR pidBuffer[32];
        LONG itemIndex;
        PCWSTR severityText;
        PCWSTR statusText;

        severityText = finding->Severity == LokiSeverityAlert ? L"ALERT" : L"WARNING";

        if (finding->ProcessId)
            PhPrintUInt32(pidBuffer, HandleToUlong(finding->ProcessId));
        else
            wcscpy_s(pidBuffer, RTL_NUMBER_OF(pidBuffer), L"-");

        if (!finding->ProcessId)
            statusText = L"File/Host";
        else if (LokipIsFindingProcessRunning(finding))
            statusText = L"Running";
        else
            statusText = L"Terminated";

        itemIndex = PhAddListViewItem(Context->ListViewHandle, MAXINT, severityText, finding);
        PhSetListViewSubItem(Context->ListViewHandle, itemIndex, LOKI_COL_PID, pidBuffer);
        PhSetListViewSubItem(Context->ListViewHandle, itemIndex, LOKI_COL_PROCESS, PhGetStringOrEmpty(finding->ProcessName));
        PhSetListViewSubItem(Context->ListViewHandle, itemIndex, LOKI_COL_STATUS, statusText);
        PhSetListViewSubItem(Context->ListViewHandle, itemIndex, LOKI_COL_SIGNER, PhGetStringOrEmpty(finding->SignerText));
        PhSetListViewSubItem(Context->ListViewHandle, itemIndex, LOKI_COL_RULE, PhGetStringOrEmpty(finding->RuleSummary));
        PhSetListViewSubItem(Context->ListViewHandle, itemIndex, LOKI_COL_PATH, PhGetStringOrEmpty(finding->TargetPath));
    }

    SendMessage(Context->ListViewHandle, WM_SETREDRAW, TRUE, 0);
    LokipUpdateDetailPane(Context);
    LokipUpdateActionButtons(Context);
    LokipUpdateHeaderAndStatus(Context);
}

static VOID LokipPopulateFindingsList(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_LIST snapshot = LokiAcquireFindingsSnapshot();
    PPH_LIST anomSnapshot = LokiAnomalyAcquireFindingsSnapshot();

    if (anomSnapshot)
    {
        for (ULONG i = 0; i < anomSnapshot->Count; i++)
            PhAddItemList(snapshot, anomSnapshot->Items[i]);
        PhDereferenceObject(anomSnapshot);
    }

    LokipFreeFindingsLists(Context);
    Context->AllFindings = snapshot;
    Context->VisibleFindings = PhCreateList(snapshot ? snapshot->Count : 1);

    LokipRefreshListViewFromFilter(Context);
}

static VOID LokipBrowseAndAddFolderSetting(
    _In_ PLOKI_DIALOG_CONTEXT Context,
    _In_ PCWSTR SettingName
    )
{
    PVOID fileDialog;

    fileDialog = PhCreateOpenFileDialog();
    PhSetFileDialogOptions(fileDialog, PhGetFileDialogOptions(fileDialog) | PH_FILEDIALOG_PICKFOLDERS);

    if (PhShowFileDialog(Context->WindowHandle, fileDialog))
    {
        PPH_STRING folder = PhGetFileDialogFileName(fileDialog);

        if (!PhIsNullOrEmptyString(folder))
        {
            LokiAddStringSettingItem(SettingName, folder->Buffer);
            LokipUpdateHeaderAndStatus(Context);
        }

        PhClearReference(&folder);
    }

    PhFreeFileDialog(fileDialog);
}

static VOID LokipGoToSelectedProcess(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_PROCESS_ITEM processItem;
    PPH_PROCESS_NODE processNode;

    if (!finding || !finding->ProcessId)
        return;

    if (processItem = PhReferenceProcessItem(finding->ProcessId))
    {
        if (finding->ProcessCreateTime.QuadPart != 0 &&
            processItem->CreateTime.QuadPart != 0 &&
            finding->ProcessCreateTime.QuadPart != processItem->CreateTime.QuadPart)
        {
            PhDereferenceObject(processItem);
            PhShowWarning2(Context->WindowHandle, L"Loki Scanner", L"%s", L"The original process has exited and its PID was reused.");
            LokipPopulateFindingsList(Context);
            return;
        }

        if (processNode = PhFindProcessNode(processItem->ProcessId))
        {
            SystemInformer_SelectTabPage(0);
            SystemInformer_SelectProcessNode(processNode);
            SystemInformer_ToggleVisible(FALSE);
        }

        PhDereferenceObject(processItem);
    }
    else
    {
        PhShowError2(Context->WindowHandle, L"Loki Scanner", L"Process (PID %lu) is no longer running.", HandleToUlong(finding->ProcessId));
        LokipPopulateFindingsList(Context);
    }
}

static VOID LokipShowSelectedProcessProperties(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_PROCESS_ITEM processItem;

    if (!finding || !finding->ProcessId)
        return;

    if (processItem = PhReferenceProcessItem(finding->ProcessId))
    {
        if (finding->ProcessCreateTime.QuadPart != 0 &&
            processItem->CreateTime.QuadPart != 0 &&
            finding->ProcessCreateTime.QuadPart != processItem->CreateTime.QuadPart)
        {
            PhDereferenceObject(processItem);
            PhShowWarning2(Context->WindowHandle, L"Loki Scanner", L"%s", L"The original process has exited and its PID was reused.");
            LokipPopulateFindingsList(Context);
            return;
        }

        SystemInformer_ShowProcessProperties(processItem);
        PhDereferenceObject(processItem);
    }
    else
    {
        PhShowError2(Context->WindowHandle, L"Loki Scanner", L"Process (PID %lu) is no longer running.", HandleToUlong(finding->ProcessId));
        LokipPopulateFindingsList(Context);
    }
}

static VOID LokipOpenSelectedLocation(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_STRING targetPath;

    if (!finding)
        return;

    targetPath = LokipResolveTargetFilePath(finding);
    if (targetPath)
    {
        PhShellExploreFile(Context->WindowHandle, targetPath->Buffer);
        PhDereferenceObject(targetPath);
    }
    else
    {
        PhShowInformation2(Context->WindowHandle, L"Loki Scanner", L"%s", L"No valid file path is available for the selected finding.");
    }
}

VOID LokiCopyTextToClipboard(
    _In_ HWND WindowHandle,
    _In_ PCWSTR Text
    )
{
    SIZE_T byteLen;
    HGLOBAL mem;
    PWSTR dst;

    if (!Text || !Text[0])
        return;

    if (!OpenClipboard(WindowHandle))
        return;

    EmptyClipboard();
    byteLen = (wcslen(Text) + 1) * sizeof(WCHAR);
    mem = GlobalAlloc(GMEM_MOVEABLE, byteLen);

    if (mem)
    {
        dst = (PWSTR)GlobalLock(mem);
        if (dst)
        {
            memcpy(dst, Text, byteLen);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        }
        else
        {
            GlobalFree(mem);
        }
    }

    CloseClipboard();
}

static VOID LokipCopyTextToClipboard(
    _In_ HWND WindowHandle,
    _In_ PCWSTR Text
    )
{
    LokiCopyTextToClipboard(WindowHandle, Text);
}

static VOID LokipIsolateSelectedNetwork(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING primary = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_STRING path;
    PPH_STRING win32Path;
    BOOLEAN blocked = FALSE;
    PPH_STRING err = NULL;

    if (!primary)
        return;

    path = LokipResolveTargetFilePath(primary);
    if (!path)
    {
        PhShowInformation2(Context->WindowHandle, L"Firewall Isolation", L"%s", L"No binary path available for this finding.");
        return;
    }

    win32Path = LokiNtPathToWin32Path(path);
    PhDereferenceObject(path);
    if (!win32Path)
        return;

    LokiFirewallIsProcessBlocked(win32Path->Buffer, &blocked);

    if (PhShowConfirmMessage(
        Context->WindowHandle,
        blocked ? L"remove Windows Firewall isolation for" : L"block Inbound/Outbound network traffic via Windows Firewall for",
        win32Path->Buffer,
        NULL,
        FALSE
        ))
    {
        if (LokiFirewallIsolateProcess(win32Path->Buffer, !blocked, &err))
        {
            PhShowInformation2(Context->WindowHandle, L"Firewall Isolation", L"%s\r\n%s",
                !blocked ? L"Process network traffic BLOCKED:" : L"Process network traffic UNBLOCKED:",
                win32Path->Buffer);
        }
        else if (err)
        {
            PhShowError2(Context->WindowHandle, L"Firewall Isolation", L"%s", err->Buffer);
            PhDereferenceObject(err);
        }
    }

    PhDereferenceObject(win32Path);
}

static VOID LokipExportSelectedReport(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING primary = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_STRING path = primary ? LokipResolveTargetFilePath(primary) : NULL;
    PPH_STRING win32Path = path ? LokiNtPathToWin32Path(path) : NULL;
    PhClearReference(&path);

    LokiExportIncidentReportDialog(
        Context->WindowHandle,
        primary ? primary->ProcessId : NULL,
        primary && primary->ProcessName ? primary->ProcessName->Buffer : NULL,
        win32Path ? win32Path->Buffer : NULL
        );

    PhClearReference(&win32Path);
}

static VOID LokipCheckSelectedVirusTotal(
    _In_ PLOKI_DIALOG_CONTEXT Context,
    _In_ BOOLEAN CopyHashOnly
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_STRING targetPath;
    PPH_STRING sha256 = NULL;
    NTSTATUS status;

    if (!finding)
        return;

    targetPath = LokipResolveTargetFilePath(finding);

    if (!targetPath)
    {
        PhShowInformation2(Context->WindowHandle, L"Loki Scanner", L"%s", L"No valid file path is available to hash.");
        return;
    }

    status = LokiComputeFileSha256(targetPath->Buffer, &sha256);
    PhDereferenceObject(targetPath);

    if (!NT_SUCCESS(status) || PhIsNullOrEmptyString(sha256))
    {
        PhClearReference(&sha256);
        PhShowError2(Context->WindowHandle, L"Loki Scanner", L"Unable to compute SHA-256 hash (0x%08lX).", status);
        return;
    }

    if (CopyHashOnly)
    {
        LokipCopyTextToClipboard(Context->WindowHandle, sha256->Buffer);
        PhShowInformation2(Context->WindowHandle, L"Loki Scanner", L"SHA-256 copied to clipboard:\r\n%s", sha256->Buffer);
    }
    else
    {
        PPH_STRING vtUrl = PhFormatString(L"https://www.virustotal.com/gui/file/%s", sha256->Buffer);
        PhShellExecute(Context->WindowHandle, vtUrl->Buffer, NULL);
        PhDereferenceObject(vtUrl);
    }

    PhDereferenceObject(sha256);
}

static VOID LokipSuspendSelectedProcesses(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_LIST processItems = LokipCollectSelectedLiveProcessItems(Context);

    if (processItems->Count > 0)
    {
        PhUiSuspendProcesses(
            Context->WindowHandle,
            (PPH_PROCESS_ITEM *)processItems->Items,
            processItems->Count
            );
    }
    else
    {
        PhShowError2(Context->WindowHandle, L"Loki Scanner", L"%s", L"None of the selected findings map to an active process.");
    }

    LokipFreeProcessItemList(processItems);
    LokipPopulateFindingsList(Context);
}

static VOID LokipKillSelectedProcesses(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_LIST processItems = LokipCollectSelectedLiveProcessItems(Context);

    if (processItems->Count > 0)
    {
        PhUiTerminateProcesses(
            Context->WindowHandle,
            (PPH_PROCESS_ITEM *)processItems->Items,
            processItems->Count
            );
    }
    else
    {
        PhShowError2(Context->WindowHandle, L"Loki Scanner", L"%s", L"None of the selected findings map to an active process.");
    }

    LokipFreeProcessItemList(processItems);
    LokipPopulateFindingsList(Context);
}

static VOID LokipKillSelectedProcessTree(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_PROCESS_ITEM processItem;

    if (!finding || !finding->ProcessId)
        return;

    if (processItem = PhReferenceProcessItem(finding->ProcessId))
    {
        if (finding->ProcessCreateTime.QuadPart != 0 &&
            processItem->CreateTime.QuadPart != 0 &&
            finding->ProcessCreateTime.QuadPart != processItem->CreateTime.QuadPart)
        {
            PhDereferenceObject(processItem);
            PhShowWarning2(Context->WindowHandle, L"Loki Scanner", L"%s", L"The original process has exited and its PID was reused.");
            LokipPopulateFindingsList(Context);
            return;
        }

        PhUiTerminateTreeProcess(Context->WindowHandle, processItem);
        PhDereferenceObject(processItem);
        LokipPopulateFindingsList(Context);
    }
    else
    {
        PhShowError2(Context->WindowHandle, L"Loki Scanner", L"Process (PID %lu) is no longer running.", HandleToUlong(finding->ProcessId));
        LokipPopulateFindingsList(Context);
    }
}

static VOID LokipQuarantineOrDeleteSelectedFile(
    _In_ PLOKI_DIALOG_CONTEXT Context,
    _In_ BOOLEAN DeletePermanently
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_STRING targetPath;
    NTSTATUS status;

    if (!finding)
        return;

    targetPath = LokipResolveTargetFilePath(finding);

    if (!targetPath)
    {
        PhShowInformation2(Context->WindowHandle, L"Loki Scanner", L"%s", L"No existing file path found for the selected finding.");
        return;
    }

    if (DeletePermanently)
    {
        if (PhShowConfirmMessage(
            Context->WindowHandle,
            L"delete",
            targetPath->Buffer,
            L"This will permanently delete the file from disk. Stop/kill any running process using it first.",
            TRUE
            ))
        {
            status = PhDeleteFileWin32(targetPath->Buffer);

            if (NT_SUCCESS(status))
                PhShowInformation2(Context->WindowHandle, L"Loki Scanner", L"Deleted:\r\n%s", targetPath->Buffer);
            else
                PhShowError2(Context->WindowHandle, L"Loki Scanner", L"Unable to delete file (0x%08lX). Make sure the process is terminated.", status);
        }
    }
    else
    {
        PPH_STRING lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
        PPH_STRING baseDir = !PhIsNullOrEmptyString(lokiPath) ? PhGetBaseDirectory(lokiPath) : PhGetBaseDirectory(targetPath);
        PPH_STRING quarantineDir;
        PPH_STRING baseName;
        PPH_STRING destPath;

        PhClearReference(&lokiPath);

        if (PhIsNullOrEmptyString(baseDir))
            PhMoveReference(&baseDir, PhGetBaseDirectory(targetPath));

        quarantineDir = PhConcatStringRefZ(&baseDir->sr, L"\\Quarantine");
        PhCreateDirectoryWin32(&quarantineDir->sr);

        baseName = PhGetBaseName(targetPath);
        destPath = PhFormatString(L"%s\\%s.%lu.quarantine", quarantineDir->Buffer, baseName->Buffer, GetTickCount());

        if (PhShowConfirmMessage(
            Context->WindowHandle,
            L"quarantine",
            targetPath->Buffer,
            destPath->Buffer,
            FALSE
            ))
        {
            status = PhMoveFileWin32(targetPath->Buffer, destPath->Buffer, TRUE);

            if (NT_SUCCESS(status))
                PhShowInformation2(Context->WindowHandle, L"Loki Scanner", L"File quarantined to:\r\n%s", destPath->Buffer);
            else
                PhShowError2(Context->WindowHandle, L"Loki Scanner", L"Unable to move file to Quarantine (0x%08lX). Terminate the process first.", status);
        }

        PhDereferenceObject(destPath);
        PhDereferenceObject(baseName);
        PhDereferenceObject(quarantineDir);
        PhClearReference(&baseDir);
    }

    PhDereferenceObject(targetPath);
}

static VOID LokipExcludeSelectedProcess(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PLOKI_FINDING finding = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_STRING procName = NULL;

    if (!finding)
        return;

    if (!PhIsNullOrEmptyString(finding->ProcessName) &&
        !PhEqualString2(finding->ProcessName, L"(unknown)", TRUE) &&
        !PhEqualString2(finding->ProcessName, L"(File / Host)", TRUE))
    {
        procName = PhGetBaseName(finding->ProcessName);
    }
    else
    {
        PPH_STRING path = LokipResolveTargetFilePath(finding);
        if (path)
        {
            procName = PhGetBaseName(path);
            PhDereferenceObject(path);
        }
    }

    if (!PhIsNullOrEmptyString(procName))
    {
        LokiAddStringSettingItem(SETTING_NAME_EXCLUDE_PROCESSES, procName->Buffer);
        LokipUpdateHeaderAndStatus(Context);
        PhShowInformation2(
            Context->WindowHandle,
            L"Loki Scanner",
            L"Added \"%s\" to --excludeprocess. It will be skipped on future scans.",
            procName->Buffer
            );
    }

    PhClearReference(&procName);
}

static VOID LokipAppendCsvCell(
    _Inout_ PPH_STRING_BUILDER Builder,
    _In_ PCWSTR Text
    )
{
    PhAppendCharStringBuilder(Builder, L'"');

    if (Text)
    {
        for (PCWSTR p = Text; *p; p++)
        {
            if (*p == L'"')
                PhAppendStringBuilder2(Builder, L"\"\"");
            else if (*p == L'\r' || *p == L'\n')
                PhAppendCharStringBuilder(Builder, L' ');
            else
                PhAppendCharStringBuilder(Builder, *p);
        }
    }

    PhAppendCharStringBuilder(Builder, L'"');
}

static VOID LokipExportFindings(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    static PH_FILETYPE_FILTER filters[] =
    {
        { L"CSV files (*.csv)", L"*.csv" },
        { L"Text files (*.txt)", L"*.txt" }
    };
    PVOID fileDialog;

    if (!Context->VisibleFindings || Context->VisibleFindings->Count == 0)
        return;

    fileDialog = PhCreateSaveFileDialog();
    PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));
    PhSetFileDialogFileName(fileDialog, L"loki-findings.csv");

    if (PhShowFileDialog(Context->WindowHandle, fileDialog))
    {
        PPH_STRING fileName = PhGetFileDialogFileName(fileDialog);

        if (!PhIsNullOrEmptyString(fileName))
        {
            HANDLE fileHandle = NULL;
            NTSTATUS status;

            status = PhCreateFileWin32(
                &fileHandle,
                fileName->Buffer,
                FILE_GENERIC_WRITE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ,
                FILE_OVERWRITE_IF,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
                );

            if (NT_SUCCESS(status))
            {
                PH_STRING_BUILDER sb;
                PPH_STRING finalText;
                PPH_BYTES utf8Bytes;
                IO_STATUS_BLOCK isb;

                PhInitializeStringBuilder(&sb, 4096);
                PhAppendStringBuilder2(&sb, L"Severity,PID,Process,Status,Signer,Rule,TargetPath,Timestamp,Details\r\n");

                for (ULONG i = 0; i < Context->VisibleFindings->Count; i++)
                {
                    PLOKI_FINDING f = Context->VisibleFindings->Items[i];
                    WCHAR pidBuf[32];
                    PCWSTR statusText = !f->ProcessId ? L"File/Host" : (LokipIsFindingProcessRunning(f) ? L"Running" : L"Terminated");

                    if (f->ProcessId)
                        PhPrintUInt32(pidBuf, HandleToUlong(f->ProcessId));
                    else
                        wcscpy_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"");

                    LokipAppendCsvCell(&sb, f->Severity == LokiSeverityAlert ? L"ALERT" : L"WARNING");
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, pidBuf);
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, PhGetStringOrEmpty(f->ProcessName));
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, statusText);
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, PhGetStringOrEmpty(f->SignerText));
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, PhGetStringOrEmpty(f->RuleSummary));
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, PhGetStringOrEmpty(f->TargetPath));
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, PhGetStringOrEmpty(f->Timestamp));
                    PhAppendCharStringBuilder(&sb, L',');
                    LokipAppendCsvCell(&sb, PhGetStringOrEmpty(f->Details));
                    PhAppendStringBuilder2(&sb, L"\r\n");
                }

                finalText = PhFinalStringBuilderString(&sb);
                utf8Bytes = PhConvertUtf16ToUtf8Ex(finalText->Buffer, finalText->Length);

                NtWriteFile(
                    fileHandle,
                    NULL,
                    NULL,
                    NULL,
                    &isb,
                    utf8Bytes->Buffer,
                    (ULONG)utf8Bytes->Length,
                    NULL,
                    NULL
                    );

                PhDereferenceObject(utf8Bytes);
                PhDereferenceObject(finalText);
                NtClose(fileHandle);
            }
            else
            {
                PhShowError2(Context->WindowHandle, L"Loki Scanner", L"Unable to save export file (0x%08lX).", status);
            }
        }

        PhClearReference(&fileName);
    }

    PhFreeFileDialog(fileDialog);
}

static VOID LokipShowContextMenu(
    _In_ PLOKI_DIALOG_CONTEXT Context,
    _In_ POINT ScreenPoint
    )
{
    PLOKI_FINDING primary = LokipGetFocusedOrFirstSelectedFinding(Context);
    PPH_LIST selectedList;
    HMENU menu;
    BOOLEAN primaryLive;
    BOOLEAN anyLive = FALSE;
    BOOLEAN hasPath = FALSE;
    BOOLEAN canExcludeProc = FALSE;
    PPH_STRING resolvedPath;
    int cmd;

    if (!primary)
        return;

    selectedList = LokipGetSelectedFindings(Context);
    for (ULONG i = 0; i < selectedList->Count; i++)
    {
        if (LokipIsFindingProcessRunning(selectedList->Items[i]))
        {
            anyLive = TRUE;
            break;
        }
    }
    PhDereferenceObject(selectedList);

    primaryLive = LokipIsFindingProcessRunning(primary);
    resolvedPath = LokipResolveTargetFilePath(primary);
    hasPath = resolvedPath != NULL;
    PhClearReference(&resolvedPath);

    if (!PhIsNullOrEmptyString(primary->ProcessName) &&
        !PhEqualString2(primary->ProcessName, L"(unknown)", TRUE) &&
        !PhEqualString2(primary->ProcessName, L"(File / Host)", TRUE))
    {
        canExcludeProc = TRUE;
    }

    menu = CreatePopupMenu();
    if (!menu)
        return;

    AppendMenuW(menu, MF_STRING | (primaryLive ? MF_ENABLED : MF_GRAYED), IDM_CTX_GOTO, LOKI_STR(L"Go to Process", L"Đi tới Tiến trình"));
    AppendMenuW(menu, MF_STRING | (primaryLive ? MF_ENABLED : MF_GRAYED), IDM_CTX_PROPERTIES, LOKI_STR(L"Process Properties...", L"Thuộc tính Tiến trình..."));
    AppendMenuW(menu, MF_STRING | (hasPath ? MF_ENABLED : MF_GRAYED), IDM_CTX_OPEN_LOCATION, LOKI_STR(L"Open File Location", L"Mở thư mục chứa file"));
    AppendMenuW(menu, MF_STRING | (hasPath ? MF_ENABLED : MF_GRAYED), IDM_CTX_CHECK_VT, LOKI_STR(L"Check on VirusTotal (SHA-256)", L"Kiểm tra VirusTotal (SHA-256)"));
    AppendMenuW(menu, MF_STRING | (hasPath ? MF_ENABLED : MF_GRAYED), IDM_CTX_ISOLATE_NET, LOKI_STR(L"Isolate / Unblock Network (Windows Firewall)...", L"Cô lập / Gỡ chặn mạng (Windows Firewall)..."));
    AppendMenuW(menu, MF_STRING, IDM_CTX_REPORT, LOKI_STR(L"Export Incident Report (HTML)...", L"Xuất báo cáo sự cố (HTML)..."));
    AppendMenuW(menu, MF_STRING | (primary->ProcessId ? MF_ENABLED : MF_GRAYED), IDM_CTX_TIMELINE, LOKI_STR(L"View in Activity Timeline...", L"Xem trong Lịch sử hoạt động..."));
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING | (anyLive ? MF_ENABLED : MF_GRAYED), IDM_CTX_SUSPEND, LOKI_STR(L"Suspend Process(es)...", L"Tạm dừng Tiến trình..."));
    AppendMenuW(menu, MF_STRING | (anyLive ? MF_ENABLED : MF_GRAYED), IDM_CTX_KILL, LOKI_STR(L"Kill Selected Process(es)...", L"Diệt Tiến trình đã chọn..."));
    AppendMenuW(menu, MF_STRING | (primaryLive ? MF_ENABLED : MF_GRAYED), IDM_CTX_KILL_TREE, LOKI_STR(L"Kill Process Tree...", L"Diệt cả cây Tiến trình..."));
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING | (hasPath ? MF_ENABLED : MF_GRAYED), IDM_CTX_QUARANTINE, LOKI_STR(L"Quarantine File...", L"Cách ly file (Quarantine)..."));
    AppendMenuW(menu, MF_STRING | (hasPath ? MF_ENABLED : MF_GRAYED), IDM_CTX_DELETE_FILE, LOKI_STR(L"Delete File from Disk...", L"Xóa vĩnh viễn file trên đĩa..."));

    if (canExcludeProc)
    {
        PPH_STRING label = PhFormatString(
            LOKI_STR(L"Exclude \"%s\" from Future Scans", L"Loại trừ \"%s\" ở các lần quét sau"),
            primary->ProcessName->Buffer
            );
        AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
        AppendMenuW(menu, MF_STRING, IDM_CTX_EXCLUDE_PROC, label->Buffer);
        PhDereferenceObject(label);
    }

    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING | (hasPath ? MF_ENABLED : MF_GRAYED), IDM_CTX_COPY_SHA256, LOKI_STR(L"Copy File SHA-256", L"Sao chép SHA-256 của file"));
    AppendMenuW(menu, MF_STRING, IDM_CTX_COPY_DETAILS, LOKI_STR(L"Copy Details", L"Sao chép Chi tiết"));
    AppendMenuW(menu, MF_STRING, IDM_CTX_COPY_RAW, LOKI_STR(L"Copy Raw CSV Line", L"Sao chép dòng CSV gốc"));

    cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, ScreenPoint.x, ScreenPoint.y, 0, Context->WindowHandle, NULL);
    DestroyMenu(menu);

    switch (cmd)
    {
    case IDM_CTX_GOTO:
        LokipGoToSelectedProcess(Context);
        break;
    case IDM_CTX_PROPERTIES:
        LokipShowSelectedProcessProperties(Context);
        break;
    case IDM_CTX_OPEN_LOCATION:
        LokipOpenSelectedLocation(Context);
        break;
    case IDM_CTX_CHECK_VT:
        LokipCheckSelectedVirusTotal(Context, FALSE);
        break;
    case IDM_CTX_ISOLATE_NET:
        LokipIsolateSelectedNetwork(Context);
        break;
    case IDM_CTX_REPORT:
        LokipExportSelectedReport(Context);
        break;
    case IDM_CTX_TIMELINE:
        {
            WCHAR pidBuf[32];
            if (primary->ProcessId)
            {
                swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(primary->ProcessId));
                LokiTimelineShowDialog(Context->WindowHandle, pidBuf);
            }
        }
        break;
    case IDM_CTX_SUSPEND:
        LokipSuspendSelectedProcesses(Context);
        break;
    case IDM_CTX_KILL:
        LokipKillSelectedProcesses(Context);
        break;
    case IDM_CTX_KILL_TREE:
        LokipKillSelectedProcessTree(Context);
        break;
    case IDM_CTX_QUARANTINE:
        LokipQuarantineOrDeleteSelectedFile(Context, FALSE);
        break;
    case IDM_CTX_DELETE_FILE:
        LokipQuarantineOrDeleteSelectedFile(Context, TRUE);
        break;
    case IDM_CTX_EXCLUDE_PROC:
        LokipExcludeSelectedProcess(Context);
        break;
    case IDM_CTX_COPY_SHA256:
        LokipCheckSelectedVirusTotal(Context, TRUE);
        break;
    case IDM_CTX_COPY_DETAILS:
        {
            PPH_STRING detail = PhGetWindowText(GetDlgItem(Context->WindowHandle, IDC_DETAIL_EDIT));
            if (detail)
            {
                LokipCopyTextToClipboard(Context->WindowHandle, detail->Buffer);
                PhDereferenceObject(detail);
            }
        }
        break;
    case IDM_CTX_COPY_RAW:
        if (primary->RawLine)
            LokipCopyTextToClipboard(Context->WindowHandle, primary->RawLine->Buffer);
        break;
    }
}

static VOID LokipTriggerScan(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_STRING errorMessage = NULL;

    if (!LokiStartScan(Context->WindowHandle, &errorMessage))
    {
        if (errorMessage)
        {
            PhShowError2(Context->WindowHandle, L"Loki Scanner", L"%s", errorMessage->Buffer);
            PhDereferenceObject(errorMessage);
        }

        {
            PPH_STRING lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
            BOOLEAN valid = LokiIsPathValid(lokiPath);
            PhClearReference(&lokiPath);

            if (!valid)
                SystemInformer_ShowOptions(L"LokiScanner");
        }
    }
    else
    {
        LokipPopulateFindingsList(Context);
        LokipUpdateHeaderAndStatus(Context);
        LokipUpdateActionButtons(Context);
    }
}

static VOID LokipTriggerUpdateSignatures(
    _In_ PLOKI_DIALOG_CONTEXT Context
    )
{
    PPH_STRING errorMessage = NULL;

    if (!LokiStartSignatureUpdate(Context->WindowHandle, &errorMessage))
    {
        if (errorMessage)
        {
            PhShowError2(Context->WindowHandle, L"Loki Scanner", L"%s", errorMessage->Buffer);
            PhDereferenceObject(errorMessage);
        }
    }
    else
    {
        LokipUpdateHeaderAndStatus(Context);
        LokipUpdateActionButtons(Context);
    }
}

static VOID LokipApplyScannerLanguage(
    _In_ HWND WindowHandle
    )
{
    SetWindowTextW(WindowHandle, LOKI_STR(L"Loki Process, Memory & Threat Scanner", L"Loki Scanner - Quét tiến trình, Bộ nhớ & Phát hiện mối đe dọa"));
    LokiApplyDialogText(WindowHandle, IDC_OPEN_TIMELINE, L"Timeline...", L"Lịch sử...");
    LokiApplyDialogText(WindowHandle, IDC_OPEN_PERSISTENCE, L"Autoruns...", L"Tự chạy...");
    LokiApplyDialogText(WindowHandle, IDC_OPEN_NETINTEL, L"Net Intel...", L"Mạng Intel");
    LokiApplyDialogText(WindowHandle, IDC_CHECK_ANOMALIES, L"Anomalies", L"Bất thường");
    LokiApplyDialogText(WindowHandle, IDC_UPDATE_SIGS, L"Upd Sigs", L"Cập nhật");
    LokiApplyDialogText(WindowHandle, IDC_SCAN_BUTTON, L"Scan Now", L"Quét ngay");
    LokiApplyDialogText(WindowHandle, IDC_STOP_BUTTON, L"Stop", L"Dừng");
    LokiApplyDialogText(WindowHandle, IDC_FILTER_ALERTS_ONLY, L"Alerts only", L"Chỉ ALERT");
    LokiApplyDialogText(WindowHandle, IDC_FILTER_HIDE_SHC_ONLY, L"Hide PE:0 shc", L"Ẩn PE:0 shc");
    LokiApplyDialogText(WindowHandle, IDC_FILTER_HIDE_SIGNED, L"Hide signed", L"Ẩn đã ký");
    LokiApplyDialogText(WindowHandle, IDC_FILTER_INCLUDE_ANOMALIES, L"Live anomalies", L"Kèm bất thường");
    Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_FILTER_TEXT),
        LOKI_STR(L"Filter by process, PID, signer, rule, or path...", L"Lọc theo tiến trình, PID, chữ ký, rule hoặc đường dẫn..."));
    LokiApplyDialogText(WindowHandle, IDC_GOTO_PROCESS, L"Go to Process", L"Đi tới Tiến trình");
    LokiApplyDialogText(WindowHandle, IDC_PROPERTIES_BUTTON, L"Properties", L"Thuộc tính");
    LokiApplyDialogText(WindowHandle, IDC_OPEN_LOCATION, L"Open Loc", L"Mở thư mục");
    LokiApplyDialogText(WindowHandle, IDC_CHECK_VT, L"VirusTotal", L"VirusTotal");
    LokiApplyDialogText(WindowHandle, IDC_ISOLATE_NET, L"Isolate Net", L"Cô lập Mạng");
    LokiApplyDialogText(WindowHandle, IDC_SUSPEND_PROCESS, L"Suspend", L"Tạm dừng");
    LokiApplyDialogText(WindowHandle, IDC_KILL_PROCESS, L"Kill", L"Diệt");
    LokiApplyDialogText(WindowHandle, IDC_KILL_TREE, L"Kill Tree", L"Diệt cây");
    LokiApplyDialogText(WindowHandle, IDC_EXPORT_REPORT, L"Report...", L"Báo cáo...");
    LokiApplyDialogText(WindowHandle, IDC_ADD_SCAN_FOLDER, L"+ Scan Dir", L"+ Thư mục quét");
    LokiApplyDialogText(WindowHandle, IDC_ADD_EXCLUDE_FOLDER, L"+ Exclude", L"+ Loại trừ");
    LokiApplyDialogText(WindowHandle, IDC_EXPORT_BUTTON, L"Export CSV...", L"Xuất CSV...");
    LokiApplyDialogText(WindowHandle, IDC_CLEAR_BUTTON, L"Clear", L"Xóa");
    LokiApplyDialogText(WindowHandle, IDC_OPTIONS_BUTTON, L"Options...", L"Tùy chọn...");
    LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");
}

INT_PTR CALLBACK LokipScannerDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_DIALOG_CONTEXT context;

    if (WindowMessage == WM_INITDIALOG)
    {
        context = PhAllocateZero(sizeof(LOKI_DIALOG_CONTEXT));
        context->WindowHandle = WindowHandle;
        context->ParentWindowHandle = (HWND)lParam;
        context->SortColumn = LOKI_COL_SEVERITY;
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
            context->ListViewHandle = GetDlgItem(WindowHandle, IDC_FINDINGS_LIST);

            PhSetApplicationWindowIcon(WindowHandle);

            PhSetListViewStyle(context->ListViewHandle, FALSE, TRUE);
            PhSetControlTheme(context->ListViewHandle, L"explorer");
            PhAddListViewColumn(context->ListViewHandle, LOKI_COL_SEVERITY, LOKI_COL_SEVERITY, LOKI_COL_SEVERITY, LVCFMT_LEFT, 70, L"Severity");
            PhAddListViewColumn(context->ListViewHandle, LOKI_COL_PID, LOKI_COL_PID, LOKI_COL_PID, LVCFMT_RIGHT, 58, L"PID");
            PhAddListViewColumn(context->ListViewHandle, LOKI_COL_PROCESS, LOKI_COL_PROCESS, LOKI_COL_PROCESS, LVCFMT_LEFT, 130, L"Process");
            PhAddListViewColumn(context->ListViewHandle, LOKI_COL_STATUS, LOKI_COL_STATUS, LOKI_COL_STATUS, LVCFMT_LEFT, 74, L"Status");
            PhAddListViewColumn(context->ListViewHandle, LOKI_COL_SIGNER, LOKI_COL_SIGNER, LOKI_COL_SIGNER, LVCFMT_LEFT, 140, L"Signer");
            PhAddListViewColumn(context->ListViewHandle, LOKI_COL_RULE, LOKI_COL_RULE, LOKI_COL_RULE, LVCFMT_LEFT, 220, L"Detection / Rule");
            PhAddListViewColumn(context->ListViewHandle, LOKI_COL_PATH, LOKI_COL_PATH, LOKI_COL_PATH, LVCFMT_LEFT, 240, L"Target / Path");
            PhSetExtendedListView(context->ListViewHandle);
            {
                HFONT windowFont = SystemInformer_GetFont();

                if (windowFont)
                    SetWindowFont(context->ListViewHandle, windowFont, FALSE);
            }

            context->FilterAlertsOnly = !!PhGetIntegerSetting(SETTING_NAME_FILTER_ALERTS_ONLY);
            context->FilterHideShcOnly = !!PhGetIntegerSetting(SETTING_NAME_FILTER_HIDE_SHC_ONLY);
            context->FilterHideSigned = !!PhGetIntegerSetting(SETTING_NAME_FILTER_HIDE_SIGNED);
            context->FilterIncludeAnomalies = !!PhGetIntegerSetting(SETTING_NAME_FILTER_INCLUDE_ANOMALIES);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_FILTER_ALERTS_ONLY),
                context->FilterAlertsOnly ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_FILTER_HIDE_SHC_ONLY),
                context->FilterHideShcOnly ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_FILTER_HIDE_SIGNED),
                context->FilterHideSigned ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_FILTER_INCLUDE_ANOMALIES),
                context->FilterIncludeAnomalies ? BST_CHECKED : BST_UNCHECKED);
            Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_FILTER_TEXT), L"Filter by process, PID, signer, rule, or path...");

            PhInitializeLayoutManager(&context->LayoutManager, WindowHandle);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_LOKI_PATH_LABEL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_ADMIN_WARNING), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_OPEN_TIMELINE), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_OPEN_PERSISTENCE), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_OPEN_NETINTEL), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_CHECK_ANOMALIES), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_UPDATE_SIGS), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SCAN_BUTTON), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_STOP_BUTTON), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_FILTER_TEXT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, context->ListViewHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DETAIL_EDIT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_GOTO_PROCESS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_PROPERTIES_BUTTON), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_OPEN_LOCATION), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_CHECK_VT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_ISOLATE_NET), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SUSPEND_PROCESS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_KILL_PROCESS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_KILL_TREE), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_EXPORT_REPORT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_ADD_SCAN_FOLDER), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_ADD_EXCLUDE_FOLDER), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_EXPORT_BUTTON), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_CLEAR_BUTTON), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_OPTIONS_BUTTON), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_STATUS_TEXT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhLoadListViewColumnsFromSetting(SETTING_NAME_LISTVIEW_COLUMNS, context->ListViewHandle);
            if (PhValidWindowPlacementFromSetting(SETTING_NAME_WINDOW_POSITION))
                PhLoadWindowPlacementFromSetting(SETTING_NAME_WINDOW_POSITION, SETTING_NAME_WINDOW_SIZE, WindowHandle);
            else
                PhCenterWindow(WindowHandle, context->ParentWindowHandle);

            LokiRegisterDialogHandle(WindowHandle);
            LokipApplyScannerLanguage(WindowHandle);
            LokipPopulateFindingsList(context);

            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
        }
        break;
    case WM_DESTROY:
        {
            LokiRegisterDialogHandle(NULL);
            PhSetIntegerSetting(SETTING_NAME_FILTER_ALERTS_ONLY, context->FilterAlertsOnly);
            PhSetIntegerSetting(SETTING_NAME_FILTER_HIDE_SHC_ONLY, context->FilterHideShcOnly);
            PhSetIntegerSetting(SETTING_NAME_FILTER_HIDE_SIGNED, context->FilterHideSigned);
            PhSetIntegerSetting(SETTING_NAME_FILTER_INCLUDE_ANOMALIES, context->FilterIncludeAnomalies);
            PhSaveListViewColumnsToSetting(SETTING_NAME_LISTVIEW_COLUMNS, context->ListViewHandle);
            PhSaveWindowPlacementToSetting(SETTING_NAME_WINDOW_POSITION, SETTING_NAME_WINDOW_SIZE, WindowHandle);
            PhDeleteLayoutManager(&context->LayoutManager);

            PhClearReference(&context->FilterText);
            LokipFreeFindingsLists(context);
            PhRemoveWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
            PhFree(context);
            PostQuitMessage(0);
        }
        break;
    case WM_CLOSE:
        {
            DestroyWindow(WindowHandle);
        }
        break;
    case WM_SIZE:
        {
            PhLayoutManagerLayout(&context->LayoutManager);
        }
        break;
    case WM_PH_SHOW_DIALOG:
        {
            PPH_STRING initFilter = (PPH_STRING)lParam;

            if (initFilter)
            {
                PhMoveReference(&context->FilterText, initFilter);
                PhSetDialogItemText(WindowHandle, IDC_FILTER_TEXT, context->FilterText->Buffer);
            }

            if (IsMinimized(WindowHandle))
                ShowWindow(WindowHandle, SW_RESTORE);
            else
                ShowWindow(WindowHandle, SW_SHOW);

            SetForegroundWindow(WindowHandle);
            LokipApplyScannerLanguage(WindowHandle);
            LokipPopulateFindingsList(context);

            if (wParam != 0 && !LokiIsScanRunning())
                LokipTriggerScan(context);
        }
        break;
    case WM_LOKI_SCAN_PROGRESS:
        {
            LokipUpdateHeaderAndStatus(context);
            LokipUpdateActionButtons(context);
        }
        break;
    case WM_LOKI_SCAN_FINDING:
        {
            LokipPopulateFindingsList(context);
        }
        break;
    case WM_LOKI_SCAN_FINISHED:
        {
            ULONG alerts = (ULONG)wParam;
            ULONG warnings = (ULONG)lParam;

            LokipPopulateFindingsList(context);

            if (PhGetIntegerSetting(SETTING_NAME_POPUP_ON_FINDINGS) && (alerts > 0 || warnings > 0))
            {
                if (IsMinimized(WindowHandle))
                    ShowWindow(WindowHandle, SW_RESTORE);
                else
                    ShowWindow(WindowHandle, SW_SHOW);

                SetForegroundWindow(WindowHandle);

                if (alerts > 0)
                {
                    PhShowWarning2(
                        WindowHandle,
                        LOKI_STR(L"Loki Security Alert", L"Cảnh báo bảo mật Loki"),
                        LOKI_STR(
                            L"Loki detected %lu ALERT(s) and %lu WARNING(s). Select a flagged process below and click \"Kill\" / \"Kill Tree\" or \"Go to Process\".",
                            L"Loki phát hiện %lu ALERT và %lu WARNING. Chọn tiến trình bên dưới rồi bấm \"Diệt\" / \"Diệt cây\" hoặc \"Đi tới Tiến trình\"."
                            ),
                        alerts,
                        warnings
                        );
                }
                else
                {
                    PhShowInformation2(
                        WindowHandle,
                        LOKI_STR(L"Loki Security Warning", L"Thông báo quét Loki"),
                        LOKI_STR(
                            L"Loki detected %lu WARNING(s). Use \"Hide PE:0 shellcode-only\" or \"Hide signed/trusted\" to filter AV/JIT/system noise.",
                            L"Loki phát hiện %lu WARNING. Dùng \"Ẩn PE:0 shc\" hoặc \"Ẩn đã ký\" để lọc nhiễu từ AV/JIT/hệ thống."
                            ),
                        warnings
                        );
                }
            }
        }
        break;
    case WM_LOKI_UPDATE_FINISHED:
        {
            NTSTATUS status = (NTSTATUS)wParam;
            LokipUpdateHeaderAndStatus(context);
            LokipUpdateActionButtons(context);

            if (NT_SUCCESS(status))
                PhShowInformation2(WindowHandle, L"Loki Signature Upgrader", L"%s", L"Signature update completed.");
        }
        break;
    case WM_COMMAND:
        {
            switch (GET_WM_COMMAND_ID(wParam, lParam))
            {
            case IDCANCEL:
            case IDOK:
                DestroyWindow(WindowHandle);
                break;
            case IDC_OPEN_TIMELINE:
                LokiTimelineShowDialog(WindowHandle, NULL);
                break;
            case IDC_OPEN_PERSISTENCE:
                LokiPersistenceShowDialog(WindowHandle);
                break;
            case IDC_OPEN_NETINTEL:
                LokiNetIntelShowDialog(WindowHandle, NULL);
                break;
            case IDC_CHECK_ANOMALIES:
                LokiAnomalyRunCheck(TRUE);
                LokipPopulateFindingsList(context);
                break;
            case IDC_ISOLATE_NET:
                LokipIsolateSelectedNetwork(context);
                break;
            case IDC_EXPORT_REPORT:
                LokipExportSelectedReport(context);
                break;
            case IDC_FILTER_INCLUDE_ANOMALIES:
                context->FilterIncludeAnomalies = Button_GetCheck(GetDlgItem(WindowHandle, IDC_FILTER_INCLUDE_ANOMALIES)) == BST_CHECKED;
                LokipRefreshListViewFromFilter(context);
                break;
            case IDC_UPDATE_SIGS:
                LokipTriggerUpdateSignatures(context);
                break;
            case IDC_SCAN_BUTTON:
                LokipTriggerScan(context);
                break;
            case IDC_STOP_BUTTON:
                LokiStopScan();
                LokipUpdateActionButtons(context);
                break;
            case IDC_GOTO_PROCESS:
                LokipGoToSelectedProcess(context);
                break;
            case IDC_PROPERTIES_BUTTON:
                LokipShowSelectedProcessProperties(context);
                break;
            case IDC_OPEN_LOCATION:
                LokipOpenSelectedLocation(context);
                break;
            case IDC_CHECK_VT:
                LokipCheckSelectedVirusTotal(context, FALSE);
                break;
            case IDC_SUSPEND_PROCESS:
                LokipSuspendSelectedProcesses(context);
                break;
            case IDC_KILL_PROCESS:
                LokipKillSelectedProcesses(context);
                break;
            case IDC_KILL_TREE:
                LokipKillSelectedProcessTree(context);
                break;
            case IDC_ADD_SCAN_FOLDER:
                LokipBrowseAndAddFolderSetting(context, SETTING_NAME_SCAN_FOLDERS);
                break;
            case IDC_ADD_EXCLUDE_FOLDER:
                LokipBrowseAndAddFolderSetting(context, SETTING_NAME_EXCLUDE_FOLDERS);
                break;
            case IDC_EXPORT_BUTTON:
                LokipExportFindings(context);
                break;
            case IDC_CLEAR_BUTTON:
                LokiClearFindings();
                LokipPopulateFindingsList(context);
                break;
            case IDC_OPTIONS_BUTTON:
                SystemInformer_ShowOptions(L"LokiScanner");
                break;
            case IDC_FILTER_ALERTS_ONLY:
                context->FilterAlertsOnly = Button_GetCheck(GetDlgItem(WindowHandle, IDC_FILTER_ALERTS_ONLY)) == BST_CHECKED;
                LokipRefreshListViewFromFilter(context);
                break;
            case IDC_FILTER_HIDE_SHC_ONLY:
                context->FilterHideShcOnly = Button_GetCheck(GetDlgItem(WindowHandle, IDC_FILTER_HIDE_SHC_ONLY)) == BST_CHECKED;
                LokipRefreshListViewFromFilter(context);
                break;
            case IDC_FILTER_HIDE_SIGNED:
                context->FilterHideSigned = Button_GetCheck(GetDlgItem(WindowHandle, IDC_FILTER_HIDE_SIGNED)) == BST_CHECKED;
                LokipRefreshListViewFromFilter(context);
                break;
            case IDC_FILTER_TEXT:
                if (GET_WM_COMMAND_CMD(wParam, lParam) == EN_CHANGE)
                {
                    PPH_STRING text = PhGetWindowText(GetDlgItem(WindowHandle, IDC_FILTER_TEXT));
                    PhMoveReference(&context->FilterText, text);
                    LokipRefreshListViewFromFilter(context);
                }
                break;
            }
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR header = (LPNMHDR)lParam;

            if (header->hwndFrom == context->ListViewHandle)
            {
                switch (header->code)
                {
                case LVN_ITEMCHANGED:
                    {
                        LokipUpdateDetailPane(context);
                        LokipUpdateActionButtons(context);
                    }
                    break;
                case LVN_COLUMNCLICK:
                    {
                        LPNMLISTVIEW nmlv = (LPNMLISTVIEW)lParam;
                        ULONG col = (ULONG)nmlv->iSubItem;

                        if (context->SortColumn == col)
                            context->SortDescending = !context->SortDescending;
                        else
                        {
                            context->SortColumn = col;
                            context->SortDescending = (col == LOKI_COL_SEVERITY);
                        }

                        LokipRefreshListViewFromFilter(context);
                    }
                    break;
                case NM_DBLCLK:
                    {
                        LokipGoToSelectedProcess(context);
                    }
                    break;
                case NM_RCLICK:
                    {
                        POINT pt;
                        GetCursorPos(&pt);
                        LokipShowContextMenu(context, pt);
                    }
                    break;
                case NM_CUSTOMDRAW:
                    {
                        LPNMLVCUSTOMDRAW lvcd = (LPNMLVCUSTOMDRAW)lParam;

                        switch (lvcd->nmcd.dwDrawStage)
                        {
                        case CDDS_PREPAINT:
                            SetWindowLongPtr(WindowHandle, DWLP_MSGRESULT, CDRF_NOTIFYITEMDRAW);
                            return TRUE;
                        case CDDS_ITEMPREPAINT:
                            {
                                PLOKI_FINDING finding = (PLOKI_FINDING)lvcd->nmcd.lItemlParam;

                                if (finding)
                                {
                                    if (finding->Severity == LokiSeverityAlert)
                                    {
                                        lvcd->clrTextBk = RGB(255, 200, 200);
                                        lvcd->clrText = RGB(0, 0, 0);
                                    }
                                    else if (finding->Severity == LokiSeverityWarning)
                                    {
                                        lvcd->clrTextBk = RGB(255, 240, 175);
                                        lvcd->clrText = RGB(0, 0, 0);
                                    }

                                    SetWindowLongPtr(WindowHandle, DWLP_MSGRESULT, CDRF_NEWFONT);
                                    return TRUE;
                                }
                            }
                            break;
                        }
                    }
                    break;
                }
            }
        }
        break;
    }

    return FALSE;
}

_Function_class_(USER_THREAD_START_ROUTINE)
static NTSTATUS NTAPI LokipShowScannerDialogThread(
    _In_ PVOID Parameter
    )
{
    BOOL result;
    MSG message;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    LokipDialogHandle = PhCreateDialog(
        PluginInstance->DllBase,
        MAKEINTRESOURCE(IDD_LOKISCANNER),
        NULL,
        LokipScannerDlgProc,
        Parameter
        );

    PhSetEvent(&LokipDialogInitializedEvent);

    while ((result = GetMessage(&message, NULL, 0, 0)) != 0)
    {
        if (result == INT_ERROR)
            break;

        if (!IsDialogMessage(LokipDialogHandle, &message))
        {
            TranslateMessage(&message);
            DispatchMessage(&message);
        }

        PhDrainAutoPool(&autoPool);
    }

    PhDeleteAutoPool(&autoPool);
    PhResetEvent(&LokipDialogInitializedEvent);

    NtClose(LokipDialogThreadHandle);
    LokipDialogThreadHandle = NULL;
    LokipDialogHandle = NULL;

    return STATUS_SUCCESS;
}

VOID LokiShowScannerDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_ BOOLEAN StartScanImmediately,
    _In_opt_ PCWSTR InitialFilterText
    )
{
    PPH_STRING filterCopy = (InitialFilterText && InitialFilterText[0]) ? PhCreateString(InitialFilterText) : NULL;

    if (!LokipDialogThreadHandle)
    {
        if (!NT_SUCCESS(PhCreateThreadEx(&LokipDialogThreadHandle, LokipShowScannerDialogThread, (PVOID)ParentWindowHandle)))
        {
            PhClearReference(&filterCopy);
            PhShowError2(ParentWindowHandle, L"Loki Scanner", L"%s", L"Unable to create the Loki Scanner window.");
            return;
        }

        PhWaitForEvent(&LokipDialogInitializedEvent, NULL);
    }

    PostMessage(LokipDialogHandle, WM_PH_SHOW_DIALOG, StartScanImmediately ? 1 : 0, (LPARAM)filterCopy);
}
