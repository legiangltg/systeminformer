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

#ifndef LOKISCANNER_H
#define LOKISCANNER_H

#include <phdk.h>
#include <phappresource.h>
#include <settings.h>
#include <verify.h>
#include <toolstatusintf.h>

#include "resource.h"

#define PLUGIN_NAME L"LokiScanner"

#define SETTING_NAME_LOKI_PATH (PLUGIN_NAME L".LokiPath")
#define SETTING_NAME_PESIEVE_MODE (PLUGIN_NAME L".PeSieveMode")
#define SETTING_NAME_INTENSE_SCAN (PLUGIN_NAME L".IntenseScan")
#define SETTING_NAME_MAX_WORKING_SET (PLUGIN_NAME L".MaxWorkingSetMB")
#define SETTING_NAME_HIGHLIGHT_PROCESSES (PLUGIN_NAME L".HighlightProcesses")
#define SETTING_NAME_POPUP_ON_FINDINGS (PLUGIN_NAME L".PopupOnFindings")
#define SETTING_NAME_SCAN_FOLDERS (PLUGIN_NAME L".ScanFolders")
#define SETTING_NAME_EXCLUDE_FOLDERS (PLUGIN_NAME L".ExcludeFolders")
#define SETTING_NAME_EXCLUDE_PROCESSES (PLUGIN_NAME L".ExcludeProcesses")
#define SETTING_NAME_FILTER_ALERTS_ONLY (PLUGIN_NAME L".FilterAlertsOnly")
#define SETTING_NAME_FILTER_HIDE_SHC_ONLY (PLUGIN_NAME L".FilterHideShcOnly")
#define SETTING_NAME_FILTER_HIDE_SIGNED (PLUGIN_NAME L".FilterHideSigned")
#define SETTING_NAME_FILTER_SHOW_PARENTS (PLUGIN_NAME L".FilterShowParents")
#define SETTING_NAME_FILTER_INCLUDE_ANOMALIES (PLUGIN_NAME L".FilterIncludeAnomalies")
#define SETTING_NAME_TIMELINE_ENABLED (PLUGIN_NAME L".TimelineEnabled")
#define SETTING_NAME_ANOMALY_ENABLED (PLUGIN_NAME L".AnomalyEnabled")
#define SETTING_NAME_ANOMALY_RWX (PLUGIN_NAME L".AnomalyRwxCheck")
#define SETTING_NAME_NETINTEL_GEOIP (PLUGIN_NAME L".NetIntelGeoIp")
#define SETTING_NAME_VT_API_KEY (PLUGIN_NAME L".VtApiKey")
#define SETTING_NAME_ABUSEIPDB_KEY (PLUGIN_NAME L".AbuseIpDbKey")
#define SETTING_NAME_LANGUAGE (PLUGIN_NAME L".Language")
#define SETTING_NAME_SYSMON_SOURCE (PLUGIN_NAME L".SysmonSource")
#define SETTING_NAME_SYSMON_MAX_EVENTS (PLUGIN_NAME L".SysmonMaxEvents")
#define SETTING_NAME_SYSMON_WATCH (PLUGIN_NAME L".SysmonWatch")
#define SETTING_NAME_CUSTOM_IOC_FILE (PLUGIN_NAME L".CustomIocFile")
#define SETTING_NAME_QUARANTINE_DIR (PLUGIN_NAME L".QuarantineDir")
#define SETTING_NAME_SCHEDULE_HOURS (PLUGIN_NAME L".ScheduleIntervalHours")
#define SETTING_NAME_AUTO_SCAN_ON_ALERT (PLUGIN_NAME L".AutoScanOnAlert")
#define SETTING_NAME_AUTO_SUSPEND_ON_ALERT (PLUGIN_NAME L".AutoSuspendOnAlert")
#define SETTING_NAME_ANOMALY_DLLS (PLUGIN_NAME L".AnomalyDllCheck")
#define SETTING_NAME_WEBHOOK_URL (PLUGIN_NAME L".WebhookUrl")
#define SETTING_NAME_SYSLOG_SERVER (PLUGIN_NAME L".SyslogServer")
#define SETTING_NAME_WINDOW_POSITION (PLUGIN_NAME L".WindowPosition")
#define SETTING_NAME_WINDOW_SIZE (PLUGIN_NAME L".WindowSize")
#define SETTING_NAME_LISTVIEW_COLUMNS (PLUGIN_NAME L".ListViewColumns")

#define LOKI_PESIEVE_OFF 0
#define LOKI_PESIEVE_PE_ONLY 1
#define LOKI_PESIEVE_SHELLCODE 2

#define MENUITEM_LOKI_SCANNER 1
#define MENUITEM_LOKI_QUICK_SCAN 2
#define MENUITEM_LOKI_PROCESS_INSPECT 3
#define MENUITEM_LOKI_SHOW_PARENTS 4
#define MENUITEM_LOKI_ANOMALY_SCAN 5
#define MENUITEM_LOKI_TIMELINE 6
#define MENUITEM_LOKI_PERSISTENCE 7
#define MENUITEM_LOKI_NETINTEL 8
#define MENUITEM_LOKI_PROCESS_ISOLATE 9
#define MENUITEM_LOKI_PROCESS_REPORT 10
#define MENUITEM_LOKI_PROCESS_TIMELINE 11
#define MENUITEM_LOKI_NET_INSPECT_IP 12
#define MENUITEM_LOKI_NET_CHECK_VT 13
#define MENUITEM_LOKI_NET_CHECK_ABUSEIPDB 14
#define MENUITEM_LOKI_NET_BLOCK_IP 15
#define MENUITEM_LOKI_NET_ISOLATE_PROC 16
#define MENUITEM_LOKI_NET_SCAN_PROC 17
#define MENUITEM_LOKI_TOGGLE_LANG 18
#define MENUITEM_LOKI_SYSMON 19
#define MENUITEM_LOKI_PROCESS_SYSMON 20
#define MENUITEM_LOKI_QUARANTINE 21
#define MENUITEM_LOKI_DUMP_FULL 22
#define MENUITEM_LOKI_DUMP_RWX 23
#define MENUITEM_LOKI_DFIR_BUNDLE 24
#define MENUITEM_LOKI_SCAN_SINGLE_PROC 25
#define MENUITEM_LOKI_DEFENSE 26

#define LOKI_LANG_ENGLISH 0
#define LOKI_LANG_VIETNAMESE 1

#define LOKI_STR(EnText, ViText) (LokiIsVietnamese() ? (ViText) : (EnText))

#define COLUMN_ID_LOKI_STATUS 1
#define NETWORK_COLUMN_ID_LOKI_INTEL 1

#define WM_LOKI_SCAN_PROGRESS (WM_APP + 501)
#define WM_LOKI_SCAN_FINDING (WM_APP + 502)
#define WM_LOKI_SCAN_FINISHED (WM_APP + 503)
#define WM_LOKI_UPDATE_FINISHED (WM_APP + 504)
#define WM_LOKI_PERSISTENCE_DONE (WM_APP + 505)
#define WM_LOKI_NETINTEL_UPDATED (WM_APP + 506)
#define WM_LOKI_SYSMON_DONE (WM_APP + 507)
#define WM_LOKI_VT_HASH_DONE (WM_APP + 508)
#define WM_LOKI_DEFENSE_DONE (WM_APP + 509)

typedef enum _LOKI_SEVERITY
{
    LokiSeverityNone = 0,
    LokiSeverityWarning = 1,
    LokiSeverityAlert = 2
} LOKI_SEVERITY, *PLOKI_SEVERITY;

typedef struct _LOKI_FINDING
{
    LOKI_SEVERITY Severity;
    BOOLEAN IsShellcodeOnlyWarning;
    BOOLEAN IsSignedTrusted;
    BOOLEAN IsAnomalyFinding;
    VERIFY_RESULT VerifyResult;
    HANDLE ProcessId;
    LARGE_INTEGER ProcessCreateTime;
    PPH_STRING Timestamp;
    PPH_STRING ProcessName;
    PPH_STRING SignerText;
    PPH_STRING RuleSummary;
    PPH_STRING TargetPath;
    PPH_STRING Details;
    PPH_STRING RawLine;
} LOKI_FINDING, *PLOKI_FINDING;

typedef struct _LOKI_PROCESS_SUMMARY
{
    LOKI_SEVERITY MaxSeverity;
    ULONG AlertCount;
    ULONG WarningCount;
    LARGE_INTEGER ProcessCreateTime;
    PPH_STRING SummaryText;
} LOKI_PROCESS_SUMMARY, *PLOKI_PROCESS_SUMMARY;

typedef enum _LOKI_TIMELINE_EVENT_TYPE
{
    LokiTimelineProcessStart = 1,
    LokiTimelineProcessExit = 2,
    LokiTimelineNetwork = 3
} LOKI_TIMELINE_EVENT_TYPE;

typedef struct _LOKI_TIMELINE_EVENT
{
    LOKI_TIMELINE_EVENT_TYPE Type;
    LARGE_INTEGER Timestamp;
    HANDLE ProcessId;
    HANDLE ParentProcessId;
    PPH_STRING TimeText;
    PPH_STRING ProcessName;
    PPH_STRING ParentName;
    PPH_STRING SignerText;
    PPH_STRING FileName;
    PPH_STRING CommandLine;
    PPH_STRING RemoteAddress;
    PPH_STRING Details;
} LOKI_TIMELINE_EVENT, *PLOKI_TIMELINE_EVENT;

extern PPH_PLUGIN PluginInstance;

// main.c
VOID LokiNotifyScanStateChanged(
    VOID
    );

VOID LokiApplyParentFilterPreference(
    VOID
    );

BOOLEAN LokiIsVietnamese(
    VOID
    );

VOID LokiRefreshLanguageCache(
    VOID
    );

VOID LokiApplyDialogText(
    _In_ HWND WindowHandle,
    _In_ INT ControlId,
    _In_ PCWSTR EnglishText,
    _In_ PCWSTR VietnameseText
    );

// options.c
INT_PTR CALLBACK LokiOptionsDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    );

// scanner.c
VOID LokiScannerInitialize(
    VOID
    );

VOID LokiScannerUninitialize(
    VOID
    );

BOOLEAN LokiIsScanRunning(
    VOID
    );

BOOLEAN LokiStartScan(
    _In_opt_ HWND NotifyWindowHandle,
    _Out_opt_ PPH_STRING *ErrorMessage
    );

BOOLEAN LokiStartSingleTargetScan(
    _In_opt_ HWND NotifyWindowHandle,
    _In_ PCWSTR TargetPath,
    _Out_opt_ PPH_STRING *ErrorMessage
    );

BOOLEAN LokiStartSignatureUpdate(
    _In_opt_ HWND NotifyWindowHandle,
    _Out_opt_ PPH_STRING *ErrorMessage
    );

VOID LokiStopScan(
    VOID
    );

VOID LokiClearFindings(
    VOID
    );

PPH_LIST LokiAcquireFindingsSnapshot(
    VOID
    );

VOID LokiReleaseFindingsSnapshot(
    _In_ PPH_LIST Findings
    );

VOID LokiGetScanSummary(
    _Out_ PULONG AlertCount,
    _Out_ PULONG WarningCount,
    _Out_ PBOOLEAN AdminWarningSeen,
    _Out_opt_ PPH_STRING *StatusText
    );

_Success_(return)
BOOLEAN LokiQueryProcessSummary(
    _In_ PPH_PROCESS_ITEM ProcessItem,
    _Out_ PLOKI_SEVERITY MaxSeverity,
    _Out_opt_ PPH_STRING *SummaryText
    );

VOID LokiRegisterDialogHandle(
    _In_opt_ HWND WindowHandle
    );

PPH_LIST LokiSplitPipeList(
    _In_opt_ PPH_STRING SettingValue
    );

PPH_STRING LokiJoinPipeList(
    _In_ PPH_LIST Items
    );

VOID LokiAddStringSettingItem(
    _In_ PCWSTR SettingName,
    _In_ PCWSTR Value
    );

BOOLEAN LokiIsPathValid(
    _In_opt_ PPH_STRING Path
    );

_Success_(NT_SUCCESS(return))
NTSTATUS LokiComputeFileSha256(
    _In_ PCWSTR FilePath,
    _Out_ PPH_STRING *Sha256Hex
    );

VOID LokiResolvePathSignature(
    _In_ PCWSTR FilePath,
    _Out_ VERIFY_RESULT *VerifyResult,
    _Out_ PBOOLEAN IsSignedTrusted,
    _Out_ PPH_STRING *SignerText
    );

PCWSTR LokiVerifyResultToLabel(
    _In_ VERIFY_RESULT Result
    );

PPH_STRING LokiNtPathToWin32Path(
    _In_opt_ PPH_STRING Path
    );

// dialog.c
VOID LokiShowScannerDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_ BOOLEAN AutoStartScan,
    _In_opt_ PCWSTR InitialFilterText
    );

VOID LokiCopyTextToClipboard(
    _In_ HWND WindowHandle,
    _In_ PCWSTR Text
    );

// timeline.c
VOID LokiTimelineInitialize(
    VOID
    );

VOID LokiTimelineUninitialize(
    VOID
    );

VOID LokiTimelineOnProcessAdded(
    _In_ PPH_PROCESS_ITEM ProcessItem
    );

VOID LokiTimelineOnProcessRemoved(
    _In_ PPH_PROCESS_ITEM ProcessItem
    );

VOID LokiTimelineOnNetworkAdded(
    _In_ PPH_NETWORK_ITEM NetworkItem
    );

VOID LokiTimelineRefreshActiveProcesses(
    VOID
    );

VOID LokiTimelineShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialFilterText
    );

PPH_LIST LokiTimelineQueryProcessEvents(
    _In_ HANDLE ProcessId,
    _In_ ULONG MaxEvents
    );

VOID LokiTimelineReleaseEvents(
    _In_ PPH_LIST Events
    );

// persistence.c
VOID LokiPersistenceShowDialog(
    _In_opt_ HWND ParentWindowHandle
    );

// anomaly.c
VOID LokiAnomalyInitialize(
    VOID
    );

VOID LokiAnomalyUninitialize(
    VOID
    );

VOID LokiAnomalyRunCheck(
    _In_ BOOLEAN ForceRwxCheck
    );

_Success_(return)
BOOLEAN LokiAnomalyQueryProcessSummary(
    _In_ PPH_PROCESS_ITEM ProcessItem,
    _Out_ PLOKI_SEVERITY MaxSeverity,
    _Out_opt_ PPH_STRING *SummaryText
    );

PPH_LIST LokiAnomalyAcquireFindingsSnapshot(
    VOID
    );

// mitigation.c
_Success_(return)
BOOLEAN LokiFirewallIsProcessBlocked(
    _In_ PCWSTR ExePath,
    _Out_opt_ PBOOLEAN HasBlockRule
    );

_Success_(return)
BOOLEAN LokiFirewallIsolateProcess(
    _In_ PCWSTR ExePath,
    _In_ BOOLEAN EnableBlock,
    _Out_opt_ PPH_STRING *ErrorMessage
    );

_Success_(return)
BOOLEAN LokiFirewallIsRemoteIpBlocked(
    _In_ PCWSTR RemoteIp,
    _Out_opt_ PBOOLEAN HasBlockRule
    );

_Success_(return)
BOOLEAN LokiFirewallBlockRemoteIp(
    _In_ PCWSTR RemoteIp,
    _In_ BOOLEAN EnableBlock,
    _Out_opt_ PPH_STRING *ErrorMessage
    );

VOID LokiExportIncidentReportDialog(
    _In_ HWND WindowHandle,
    _In_opt_ HANDLE TargetProcessId,
    _In_opt_ PCWSTR TargetProcessName,
    _In_opt_ PCWSTR TargetPath
    );

VOID LokiDumpProcessMemoryDialog(
    _In_ HWND WindowHandle,
    _In_ HANDLE ProcessId,
    _In_opt_ PCWSTR ProcessName,
    _In_ BOOLEAN RwxOnly
    );

VOID LokiExportDfirBundleDialog(
    _In_ HWND WindowHandle,
    _In_opt_ HANDLE TargetProcessId,
    _In_opt_ PCWSTR TargetProcessName,
    _In_opt_ PCWSTR TargetPath
    );

PPH_STRING LokiGetQuarantineDirectory(
    VOID
    );

VOID LokiQuarantineShowDialog(
    _In_opt_ HWND ParentWindowHandle
    );

VOID LokiWriteQuarantineMeta(
    _In_ PCWSTR QuarantineFilePath,
    _In_ PCWSTR OriginalPath,
    _In_opt_ PCWSTR RuleSummary,
    _In_opt_ PCWSTR Sha256
    );

// netintel.c
VOID LokiNetIntelInitialize(
    VOID
    );

VOID LokiNetIntelUninitialize(
    VOID
    );

VOID LokiNetIntelOnNetworkItem(
    _In_ PPH_NETWORK_ITEM NetworkItem
    );

_Success_(return)
BOOLEAN LokiNetIntelGetSummaryForIp(
    _In_ PCWSTR IpString,
    _Out_ PPH_STRING *SummaryText,
    _Out_opt_ PBOOLEAN IsRisky
    );

VOID LokiNetIntelShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialIp
    );

VOID LokiNetIntelUpdateSearchString(
    _In_opt_ PCWSTR SearchString
    );

BOOLEAN LokiSmartFilterHasSyntax(
    VOID
    );

BOOLEAN LokiSmartFilterMatchesProcessNode(
    _In_ PPH_PROCESS_NODE ProcessNode
    );

_Success_(return)
BOOLEAN LokiVtLookupFileHash(
    _In_ PCWSTR HashHex,
    _Out_ PPH_STRING *SummaryText,
    _Out_opt_ PBOOLEAN IsMalicious,
    _Out_opt_ PPH_STRING *ErrorMessage
    );

BOOLEAN LokiVtGetCachedFileHashSummary(
    _In_ PCWSTR HashHex,
    _Out_ PPH_STRING *SummaryText,
    _Out_opt_ PBOOLEAN IsMalicious
    );

// sysmon.c
VOID LokiSysmonInitialize(
    VOID
    );

VOID LokiSysmonUninitialize(
    VOID
    );

VOID LokiSysmonShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialFilterText
    );

VOID LokiSysmonTickWatcher(
    VOID
    );

_Success_(return)
BOOLEAN LokiSysmonQueryProcessAlertSummary(
    _In_ PPH_PROCESS_ITEM ProcessItem,
    _Out_ PLOKI_SEVERITY MaxSeverity,
    _Out_opt_ PPH_STRING *SummaryText
    );

PPH_LIST LokiSysmonQueryProcessEvents(
    _In_opt_ HANDLE ProcessId,
    _In_opt_ PCWSTR ProcessName,
    _In_ ULONG MaxEvents
    );

VOID LokiSysmonReleaseProcessEventStrings(
    _In_ PPH_LIST Lines
    );

VOID LokiSysmonReloadIocRules(
    VOID
    );

LONG LokiSysmonCheckCustomIoc(
    _In_opt_ PCWSTR Text,
    _In_opt_ PCWSTR HashText,
    _In_opt_ PCWSTR IpText,
    _Out_opt_ PPH_STRING *MatchedRule
    );

VOID LokiSysmonExportWatcherCsvToStream(
    _In_ PPH_FILE_STREAM FileStream
    );

// scanner.c scheduler & auto-response
VOID LokiScannerTickScheduler(
    VOID
    );

VOID LokiNotifyLiveAlert(
    _In_ LOKI_SEVERITY Severity,
    _In_ PCWSTR SourceTag,
    _In_opt_ HANDLE ProcessId,
    _In_opt_ LARGE_INTEGER ProcessCreateTime,
    _In_opt_ PCWSTR ProcessName,
    _In_opt_ PCWSTR TargetPath,
    _In_opt_ PCWSTR RuleSummary,
    _In_opt_ PCWSTR Details
    );

// defense.c
VOID LokiDefenseInitialize(
    VOID
    );

VOID LokiDefenseUninitialize(
    VOID
    );

VOID LokiDefenseShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialFilterText
    );

VOID LokiSendExternalAlert(
    _In_ LOKI_SEVERITY Severity,
    _In_ PCWSTR SourceTag,
    _In_opt_ HANDLE ProcessId,
    _In_opt_ PCWSTR ProcessName,
    _In_opt_ PCWSTR RuleSummary,
    _In_opt_ PCWSTR Details
    );

VOID LokiSendTestExternalAlert(
    _In_opt_ HWND OwnerWindow,
    _In_opt_ PCWSTR WebhookUrl,
    _In_opt_ PCWSTR SyslogServer
    );

#endif
