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
#include <winevt.h>
#include <stdlib.h>

typedef EVT_HANDLE (WINAPI *PFN_EvtOpenSession)(
    EVT_LOGIN_CLASS LoginClass,
    PVOID Login,
    DWORD Timeout,
    DWORD Flags
    );
typedef EVT_HANDLE (WINAPI *PFN_EvtOpenLog)(
    EVT_HANDLE Session,
    LPCWSTR Path,
    DWORD Flags
    );
typedef BOOL (WINAPI *PFN_EvtGetLogInfo)(
    EVT_HANDLE Log,
    EVT_LOG_PROPERTY_ID PropertyId,
    DWORD PropertyValueBufferSize,
    PEVT_VARIANT PropertyValueBuffer,
    PDWORD PropertyValueBufferUsed
    );
typedef EVT_HANDLE (WINAPI *PFN_EvtQuery)(
    EVT_HANDLE Session,
    LPCWSTR Path,
    LPCWSTR Query,
    DWORD Flags
    );
typedef BOOL (WINAPI *PFN_EvtNext)(
    EVT_HANDLE ResultSet,
    DWORD EventsSize,
    PEVT_HANDLE Events,
    DWORD Timeout,
    DWORD Flags,
    PDWORD Returned
    );
typedef BOOL (WINAPI *PFN_EvtRender)(
    EVT_HANDLE Context,
    EVT_HANDLE Fragment,
    DWORD Flags,
    DWORD BufferSize,
    PVOID Buffer,
    PDWORD BufferUsed,
    PDWORD PropertyCount
    );
typedef BOOL (WINAPI *PFN_EvtClose)(
    EVT_HANDLE Object
    );

static HMODULE LokiWevtApiModule = NULL;
static PFN_EvtOpenSession pEvtOpenSession = NULL;
static PFN_EvtOpenLog pEvtOpenLog = NULL;
static PFN_EvtGetLogInfo pEvtGetLogInfo = NULL;
static PFN_EvtQuery pEvtQuery = NULL;
static PFN_EvtNext pEvtNext = NULL;
static PFN_EvtRender pEvtRender = NULL;
static PFN_EvtClose pEvtClose = NULL;

static BOOLEAN LokipEnsureWevtApiLoaded(
    VOID
    )
{
    HMODULE mod;

    if (pEvtQuery && pEvtNext && pEvtRender && pEvtClose)
        return TRUE;

    mod = LokiWevtApiModule;
    if (!mod)
    {
        mod = LoadLibraryW(L"wevtapi.dll");
        if (!mod)
            return FALSE;
        LokiWevtApiModule = mod;
    }

    pEvtOpenSession = (PFN_EvtOpenSession)GetProcAddress(mod, "EvtOpenSession");
    pEvtOpenLog = (PFN_EvtOpenLog)GetProcAddress(mod, "EvtOpenLog");
    pEvtGetLogInfo = (PFN_EvtGetLogInfo)GetProcAddress(mod, "EvtGetLogInfo");
    pEvtQuery = (PFN_EvtQuery)GetProcAddress(mod, "EvtQuery");
    pEvtNext = (PFN_EvtNext)GetProcAddress(mod, "EvtNext");
    pEvtRender = (PFN_EvtRender)GetProcAddress(mod, "EvtRender");
    pEvtClose = (PFN_EvtClose)GetProcAddress(mod, "EvtClose");

    return pEvtQuery && pEvtNext && pEvtRender && pEvtClose;
}

#define LOKI_SYSMON_CHANNEL L"Microsoft-Windows-Sysmon/Operational"
#define LOKI_SECURITY_CHANNEL L"Security"
#define LOKI_POWERSHELL_CHANNEL L"Microsoft-Windows-PowerShell/Operational"
#define LOKI_SYSTEM_CHANNEL L"System"
#define LOKI_SYSMON_TIMER_ID 1

typedef enum _LOKI_LOG_CHANNEL_TYPE
{
    LokiChannelSysmon = 0,
    LokiChannelSecurity = 1,
    LokiChannelPowerShell = 2,
    LokiChannelSystem = 3
} LOKI_LOG_CHANNEL_TYPE;

#define SM_COL_SEVERITY 0
#define SM_COL_TIME 1
#define SM_COL_EVENT 2
#define SM_COL_PID 3
#define SM_COL_PROCESS 4
#define SM_COL_USER 5
#define SM_COL_DETAILS 6
#define SM_COL_HASH_SIG 7

#define IDM_SM_GOTO 1
#define IDM_SM_PROC_TREE 2
#define IDM_SM_OPEN_LOC 3
#define IDM_SM_SCAN_LOKI 4
#define IDM_SM_CHECK_VT_WEB 5
#define IDM_SM_CHECK_VT_API 6
#define IDM_SM_NETINTEL 7
#define IDM_SM_COPY_DETAIL 8
#define IDM_SM_COPY_XML 9
#define IDM_SM_COPY_HASH 10

#define IDM_SM_HDR_FILTER_COL 100
#define IDM_SM_HDR_SORT_ASC 101
#define IDM_SM_HDR_SORT_DESC 102
#define IDM_SM_HDR_CLEAR_FILTER 103
#define IDM_SM_HDR_VALUE_BASE 200
#define LOKI_SM_MAX_HDR_VALUES 15

typedef enum _LOKI_SM_FILTER_GROUP
{
    LokiSmFilterAll = 0,
    LokiSmFilterProcCreate = 1,   // 1, 5 (Sysmon) or 4688 (Sec)
    LokiSmFilterNetwork = 2,      // 3 (Sysmon) or 4624/4625 (Sec)
    LokiSmFilterImageDriver = 3,  // 6, 7 (Sysmon) or 4697/7045 (Svc)
    LokiSmFilterInjection = 4,    // 8, 10, 25 (Sysmon) or 4104 (PS)
    LokiSmFilterFileOps = 5,      // 2, 11, 15, 23, 26, 27, 28, 29
    LokiSmFilterRegistry = 6,     // 12, 13, 14
    LokiSmFilterWmiPipe = 7,      // 17, 18, 19, 20, 21
    LokiSmFilterDns = 8           // 22
} LOKI_SM_FILTER_GROUP;

typedef struct _LOKI_SYSMON_EVENT
{
    LOKI_SEVERITY Severity;
    ULONG ChannelType;
    ULONG EventId;
    ULONG64 RecordId;
    HANDLE ProcessId;
    HANDLE ParentProcessId;
    HANDLE TargetProcessId;
    PPH_STRING ProcessGuid;
    PPH_STRING ParentProcessGuid;
    PPH_STRING EventName;
    PPH_STRING TimeText;
    PPH_STRING Computer;
    PPH_STRING ProcessName;
    PPH_STRING ImagePath;
    PPH_STRING TargetPath;
    PPH_STRING User;
    PPH_STRING CommandLine;
    PPH_STRING Hashes;
    PPH_STRING LookupHash;
    PPH_STRING SignatureInfo;
    PPH_STRING VtSummary;
    PPH_STRING RemoteIp;
    PPH_STRING RiskReason;
    PPH_STRING SummaryText;
    PPH_STRING DetailText;
    PPH_STRING RawXml;
} LOKI_SYSMON_EVENT, *PLOKI_SYSMON_EVENT;

typedef struct _LOKI_SYSMON_LOAD_RESULT
{
    BOOLEAN Success;
    BOOLEAN IsFileSource;
    DWORD ErrorCode;
    ULONG64 TotalLogRecords;
    PPH_STRING SourceDisplay;
    PPH_STRING ErrorMessage;
    PPH_LIST Events;
} LOKI_SYSMON_LOAD_RESULT, *PLOKI_SYSMON_LOAD_RESULT;

typedef struct _LOKI_SYSMON_WORKER_ARGS
{
    HWND NotifyWindow;
    PPH_STRING SourceText;
    ULONG ChannelType;
    ULONG TimeRangeIndex;
    ULONG EventGroupFilter;
    ULONG MaxEvents;
} LOKI_SYSMON_WORKER_ARGS, *PLOKI_SYSMON_WORKER_ARGS;

typedef struct _LOKI_SYSMON_CTX
{
    HWND WindowHandle;
    HWND ParentWindowHandle;
    HWND ListViewHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_LIST AllEvents;
    PPH_LIST VisibleEvents;
    ULONG ChannelType;
    ULONG TimeRangeIndex;
    ULONG EventGroupFilter;
    ULONG FilterColumn;
    LONG SortColumn;
    BOOLEAN SortDescending;
    BOOLEAN SuspiciousOnly;
    BOOLEAN AutoRefresh;
    BOOLEAN Loading;
    BOOLEAN VtChecking;
    BOOLEAN LastSourceIsFile;
    ULONG MaxEvents;
    ULONG64 TotalLogRecords;
    PPH_STRING SourceText;
    PPH_STRING FilterText;
    PPH_STRING LastErrorText;
} LOKI_SYSMON_CTX, *PLOKI_SYSMON_CTX;

// Custom IOC / Whitelist rules
typedef enum _LOKI_IOC_KIND
{
    LokiIocAllow = 0,
    LokiIocHash = 1,
    LokiIocIp = 2,
    LokiIocDomain = 3,
    LokiIocCmd = 4
} LOKI_IOC_KIND;

typedef struct _LOKI_IOC_RULE
{
    LOKI_IOC_KIND Kind;
    PPH_STRING Pattern;
} LOKI_IOC_RULE, *PLOKI_IOC_RULE;

static PH_QUEUED_LOCK LokiIocLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiIocRuleList = NULL;
static BOOLEAN LokiIocLoaded = FALSE;

// Background Sysmon alert watcher cache
static PH_QUEUED_LOCK LokiWatcherLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiWatcherEvents = NULL;
static ULONG64 LokiWatcherLastTick = 0;
static volatile LONG LokiWatcherRunning = 0;
static BOOLEAN LokiWatcherChannelMissing = FALSE;

static HWND LokiSysmonDialogHandle = NULL;
static HANDLE LokiSysmonThreadHandle = NULL;
static PH_EVENT LokiSysmonInitEvent = PH_EVENT_INIT;

static VOID LokipFreeSysmonEvent(
    _In_ PLOKI_SYSMON_EVENT Event
    )
{
    PhClearReference(&Event->ProcessGuid);
    PhClearReference(&Event->ParentProcessGuid);
    PhClearReference(&Event->EventName);
    PhClearReference(&Event->TimeText);
    PhClearReference(&Event->Computer);
    PhClearReference(&Event->ProcessName);
    PhClearReference(&Event->ImagePath);
    PhClearReference(&Event->TargetPath);
    PhClearReference(&Event->User);
    PhClearReference(&Event->CommandLine);
    PhClearReference(&Event->Hashes);
    PhClearReference(&Event->LookupHash);
    PhClearReference(&Event->SignatureInfo);
    PhClearReference(&Event->VtSummary);
    PhClearReference(&Event->RemoteIp);
    PhClearReference(&Event->RiskReason);
    PhClearReference(&Event->SummaryText);
    PhClearReference(&Event->DetailText);
    PhClearReference(&Event->RawXml);
    PhFree(Event);
}

static VOID LokipFreeSysmonEventList(
    _In_opt_ PPH_LIST List
    )
{
    if (!List)
        return;

    for (ULONG i = 0; i < List->Count; i++)
        LokipFreeSysmonEvent(List->Items[i]);

    PhDereferenceObject(List);
}

static PLOKI_SYSMON_EVENT LokipCloneSysmonEvent(
    _In_ PLOKI_SYSMON_EVENT Src
    )
{
    PLOKI_SYSMON_EVENT dst = PhAllocateZero(sizeof(LOKI_SYSMON_EVENT));
    dst->Severity = Src->Severity;
    dst->ChannelType = Src->ChannelType;
    dst->EventId = Src->EventId;
    dst->RecordId = Src->RecordId;
    dst->ProcessId = Src->ProcessId;
    dst->ParentProcessId = Src->ParentProcessId;
    dst->TargetProcessId = Src->TargetProcessId;
    dst->ProcessGuid = Src->ProcessGuid ? PhReferenceObject(Src->ProcessGuid) : NULL;
    dst->ParentProcessGuid = Src->ParentProcessGuid ? PhReferenceObject(Src->ParentProcessGuid) : NULL;
    dst->EventName = Src->EventName ? PhReferenceObject(Src->EventName) : NULL;
    dst->TimeText = Src->TimeText ? PhReferenceObject(Src->TimeText) : NULL;
    dst->Computer = Src->Computer ? PhReferenceObject(Src->Computer) : NULL;
    dst->ProcessName = Src->ProcessName ? PhReferenceObject(Src->ProcessName) : NULL;
    dst->ImagePath = Src->ImagePath ? PhReferenceObject(Src->ImagePath) : NULL;
    dst->TargetPath = Src->TargetPath ? PhReferenceObject(Src->TargetPath) : NULL;
    dst->User = Src->User ? PhReferenceObject(Src->User) : NULL;
    dst->CommandLine = Src->CommandLine ? PhReferenceObject(Src->CommandLine) : NULL;
    dst->Hashes = Src->Hashes ? PhReferenceObject(Src->Hashes) : NULL;
    dst->LookupHash = Src->LookupHash ? PhReferenceObject(Src->LookupHash) : NULL;
    dst->SignatureInfo = Src->SignatureInfo ? PhReferenceObject(Src->SignatureInfo) : NULL;
    dst->VtSummary = Src->VtSummary ? PhReferenceObject(Src->VtSummary) : NULL;
    dst->RemoteIp = Src->RemoteIp ? PhReferenceObject(Src->RemoteIp) : NULL;
    dst->RiskReason = Src->RiskReason ? PhReferenceObject(Src->RiskReason) : NULL;
    dst->SummaryText = Src->SummaryText ? PhReferenceObject(Src->SummaryText) : NULL;
    dst->DetailText = Src->DetailText ? PhReferenceObject(Src->DetailText) : NULL;
    dst->RawXml = Src->RawXml ? PhReferenceObject(Src->RawXml) : NULL;
    return dst;
}

static PPH_STRING LokipTrimAllocString(
    _In_opt_ PCWSTR Text
    )
{
    PH_STRINGREF sr;
    PH_STRINGREF trimChars = PH_STRINGREF_INIT(L" \t\r\n");

    if (!Text)
        return PhCreateString(L"");

    PhInitializeStringRefLongHint(&sr, Text);
    PhTrimStringRef(&sr, &trimChars, 0);
    return PhCreateString2(&sr);
}

static BOOLEAN LokipStrContainsI(
    _In_opt_ PPH_STRING Haystack,
    _In_ PCWSTR Needle
    )
{
    PH_STRINGREF needleRef;

    if (PhIsNullOrEmptyString(Haystack) || !Needle || !Needle[0])
        return FALSE;

    PhInitializeStringRefLongHint(&needleRef, Needle);
    return PhFindStringInStringRef(&Haystack->sr, &needleRef, TRUE) != SIZE_MAX;
}

static BOOLEAN LokipTextContainsI(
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

static BOOLEAN LokipStrEndsWithI(
    _In_opt_ PPH_STRING Str,
    _In_ PCWSTR Suffix
    )
{
    PH_STRINGREF suffixRef;

    if (PhIsNullOrEmptyString(Str) || !Suffix)
        return FALSE;

    PhInitializeStringRefLongHint(&suffixRef, Suffix);
    return PhEndsWithStringRef(&Str->sr, &suffixRef, TRUE);
}

static PPH_STRING LokipBaseNameFromPath(
    _In_opt_ PPH_STRING Path
    )
{
    if (PhIsNullOrEmptyString(Path))
        return NULL;

    return PhGetBaseName(Path);
}

// ============================================================================
// Custom IOC & Whitelist Rules
// ============================================================================

static VOID LokipClearIocList(
    _Inout_opt_ PPH_LIST List
    )
{
    if (!List)
        return;

    for (ULONG i = 0; i < List->Count; i++)
    {
        PLOKI_IOC_RULE r = List->Items[i];
        PhClearReference(&r->Pattern);
        PhFree(r);
    }
    PhDereferenceObject(List);
}

VOID LokiSysmonReloadIocRules(
    VOID
    )
{
    PPH_STRING filePath = PhGetStringSetting(SETTING_NAME_CUSTOM_IOC_FILE);
    PPH_LIST newRules = PhCreateList(16);
    HANDLE fileHandle = NULL;

    if (!PhIsNullOrEmptyString(filePath) && PhDoesFileExistWin32(filePath->Buffer))
    {
        if (NT_SUCCESS(PhCreateFileWin32(
            &fileHandle,
            filePath->Buffer,
            FILE_GENERIC_READ,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
            )))
        {
            PH_BYTES_BUILDER bb;
            IO_STATUS_BLOCK isb;
            CHAR buf[4096];

            PhInitializeBytesBuilder(&bb, 1024);
            while (NT_SUCCESS(NtReadFile(fileHandle, NULL, NULL, NULL, &isb, buf, sizeof(buf), NULL, NULL)) &&
                   isb.Information > 0)
            {
                PhAppendBytesBuilderEx(&bb, buf, (SIZE_T)isb.Information, 0, NULL);
            }
            NtClose(fileHandle);

            if (bb.Bytes->Length > 0)
            {
                PPH_STRING text = PhConvertUtf8ToUtf16Ex(bb.Bytes->Buffer, bb.Bytes->Length);
                if (text)
                {
                    PH_STRINGREF remaining = text->sr;
                    PH_STRINGREF line;
                    PH_STRINGREF trimChars = PH_STRINGREF_INIT(L" \t\r\n");

                    while (remaining.Length != 0)
                    {
                        PH_STRINGREF prefix;
                        PH_STRINGREF val;
                        PhSplitStringRefAtChar(&remaining, L'\n', &line, &remaining);
                        PhTrimStringRef(&line, &trimChars, 0);

                        if (line.Length == 0 || line.Buffer[0] == L'#' || line.Buffer[0] == L';')
                            continue;

                        if (PhSplitStringRefAtChar(&line, L':', &prefix, &val))
                        {
                            PhTrimStringRef(&prefix, &trimChars, 0);
                            PhTrimStringRef(&val, &trimChars, 0);
                            if (val.Length == 0)
                                continue;

                            PLOKI_IOC_RULE r = PhAllocateZero(sizeof(LOKI_IOC_RULE));
                            if (PhEqualStringRef2(&prefix, L"ALLOW", TRUE))
                                r->Kind = LokiIocAllow;
                            else if (PhEqualStringRef2(&prefix, L"HASH", TRUE))
                                r->Kind = LokiIocHash;
                            else if (PhEqualStringRef2(&prefix, L"IP", TRUE))
                                r->Kind = LokiIocIp;
                            else if (PhEqualStringRef2(&prefix, L"DOMAIN", TRUE))
                                r->Kind = LokiIocDomain;
                            else if (PhEqualStringRef2(&prefix, L"CMD", TRUE))
                                r->Kind = LokiIocCmd;
                            else
                            {
                                PhFree(r);
                                continue;
                            }
                            r->Pattern = PhCreateString2(&val);
                            PhAddItemList(newRules, r);
                        }
                    }
                    PhDereferenceObject(text);
                }
            }
            PhDeleteBytesBuilder(&bb);
        }
    }

    PhClearReference(&filePath);

    PhAcquireQueuedLockExclusive(&LokiIocLock);
    LokipClearIocList(LokiIocRuleList);
    LokiIocRuleList = newRules;
    LokiIocLoaded = TRUE;
    PhReleaseQueuedLockExclusive(&LokiIocLock);
}

// Returns: 1 = IOC Alert match, -1 = ALLOW whitelist match, 0 = no match
LONG LokiSysmonCheckCustomIoc(
    _In_opt_ PCWSTR Text,
    _In_opt_ PCWSTR HashText,
    _In_opt_ PCWSTR IpText,
    _Out_opt_ PPH_STRING *MatchedRule
    )
{
    LONG result = 0;

    if (MatchedRule)
        *MatchedRule = NULL;

    if (!LokiIocLoaded)
        LokiSysmonReloadIocRules();

    PhAcquireQueuedLockShared(&LokiIocLock);
    if (LokiIocRuleList)
    {
        for (ULONG i = 0; i < LokiIocRuleList->Count; i++)
        {
            PLOKI_IOC_RULE r = LokiIocRuleList->Items[i];
            if (r->Kind == LokiIocAllow)
            {
                if (Text && LokipTextContainsI(Text, &r->Pattern->sr))
                {
                    result = -1;
                    if (MatchedRule)
                        *MatchedRule = PhFormatString(L"ALLOW:%s", r->Pattern->Buffer);
                    break;
                }
            }
        }

        if (result == 0)
        {
            for (ULONG i = 0; i < LokiIocRuleList->Count; i++)
            {
                PLOKI_IOC_RULE r = LokiIocRuleList->Items[i];
                BOOLEAN hit = FALSE;
                PCWSTR tag = L"IOC";

                switch (r->Kind)
                {
                case LokiIocHash:
                    tag = L"HASH";
                    hit = HashText && LokipTextContainsI(HashText, &r->Pattern->sr);
                    break;
                case LokiIocIp:
                    tag = L"IP";
                    hit = IpText && _wcsicmp(IpText, r->Pattern->Buffer) == 0;
                    if (!hit && Text)
                        hit = LokipTextContainsI(Text, &r->Pattern->sr);
                    break;
                case LokiIocDomain:
                    tag = L"DOMAIN";
                    hit = Text && LokipTextContainsI(Text, &r->Pattern->sr);
                    break;
                case LokiIocCmd:
                    tag = L"CMD";
                    hit = Text && LokipTextContainsI(Text, &r->Pattern->sr);
                    break;
                }

                if (hit)
                {
                    result = 1;
                    if (MatchedRule)
                        *MatchedRule = PhFormatString(L"[Custom IOC %s] %s", tag, r->Pattern->Buffer);
                    break;
                }
            }
        }
    }
    PhReleaseQueuedLockShared(&LokiIocLock);

    return result;
}

// ============================================================================
// XML Parsing Helpers
// ============================================================================

static PPH_STRING LokipXmlUnescape(
    _In_ PCWSTR Start,
    _In_ SIZE_T CharLen
    )
{
    PH_STRING_BUILDER sb;
    SIZE_T i = 0;

    if (!Start || CharLen == 0)
        return PhCreateString(L"");

    PhInitializeStringBuilder(&sb, CharLen * sizeof(WCHAR));

    while (i < CharLen)
    {
        if (Start[i] == L'&')
        {
            if (i + 5 <= CharLen && wcsncmp(&Start[i], L"&amp;", 5) == 0)
            {
                PhAppendCharStringBuilder(&sb, L'&');
                i += 5;
                continue;
            }
            if (i + 4 <= CharLen && wcsncmp(&Start[i], L"&lt;", 4) == 0)
            {
                PhAppendCharStringBuilder(&sb, L'<');
                i += 4;
                continue;
            }
            if (i + 4 <= CharLen && wcsncmp(&Start[i], L"&gt;", 4) == 0)
            {
                PhAppendCharStringBuilder(&sb, L'>');
                i += 4;
                continue;
            }
            if (i + 6 <= CharLen && wcsncmp(&Start[i], L"&quot;", 6) == 0)
            {
                PhAppendCharStringBuilder(&sb, L'"');
                i += 6;
                continue;
            }
            if (i + 6 <= CharLen && wcsncmp(&Start[i], L"&apos;", 6) == 0)
            {
                PhAppendCharStringBuilder(&sb, L'\'');
                i += 6;
                continue;
            }
        }

        PhAppendCharStringBuilder(&sb, Start[i]);
        i++;
    }

    return PhFinalStringBuilderString(&sb);
}

static PPH_STRING LokipXmlExtractTagText(
    _In_ PCWSTR Xml,
    _In_ PCWSTR OpenTagPrefix,
    _In_ PCWSTR CloseTag
    )
{
    PCWSTR start = wcsstr(Xml, OpenTagPrefix);
    PCWSTR gt;
    PCWSTR end;

    if (!start)
        return NULL;

    gt = wcschr(start, L'>');
    if (!gt)
        return NULL;

    if (gt > start && *(gt - 1) == L'/')
        return PhCreateString(L"");

    gt++;
    end = wcsstr(gt, CloseTag);
    if (!end || end < gt)
        return NULL;

    return LokipXmlUnescape(gt, (SIZE_T)(end - gt));
}

static PPH_STRING LokipXmlExtractAttr(
    _In_ PCWSTR Xml,
    _In_ PCWSTR TagPrefix,
    _In_ PCWSTR AttrPattern
    )
{
    PCWSTR tag = wcsstr(Xml, TagPrefix);
    PCWSTR tagEnd;
    PCWSTR attr;
    WCHAR quoteChar;
    PCWSTR valStart;
    PCWSTR valEnd;

    if (!tag)
        return NULL;

    tagEnd = wcschr(tag, L'>');
    if (!tagEnd)
        return NULL;

    attr = wcsstr(tag, AttrPattern);
    if (!attr || attr > tagEnd)
        return NULL;

    valStart = attr + wcslen(AttrPattern);
    if (*valStart != L'\'' && *valStart != L'"')
        return NULL;

    quoteChar = *valStart++;
    valEnd = wcschr(valStart, quoteChar);
    if (!valEnd || valEnd > tagEnd)
        return NULL;

    return LokipXmlUnescape(valStart, (SIZE_T)(valEnd - valStart));
}

static PPH_STRING LokipXmlExtractEventData(
    _In_ PCWSTR Xml,
    _In_ PCWSTR FieldName
    )
{
    WCHAR pattern1[96];
    WCHAR pattern2[96];
    PCWSTR pos;
    PCWSTR gt;
    PCWSTR end;

    swprintf_s(pattern1, RTL_NUMBER_OF(pattern1), L"<Data Name='%s'", FieldName);
    pos = wcsstr(Xml, pattern1);
    if (!pos)
    {
        swprintf_s(pattern2, RTL_NUMBER_OF(pattern2), L"<Data Name=\"%s\"", FieldName);
        pos = wcsstr(Xml, pattern2);
    }

    if (!pos)
        return NULL;

    gt = wcschr(pos, L'>');
    if (!gt)
        return NULL;

    if (gt > pos && *(gt - 1) == L'/')
        return PhCreateString(L"");

    gt++;
    end = wcsstr(gt, L"</Data>");
    if (!end || end < gt)
        return NULL;

    return LokipXmlUnescape(gt, (SIZE_T)(end - gt));
}

static PPH_STRING LokipFormatIsoUtcToLocal(
    _In_opt_ PCWSTR IsoTime
    )
{
    SYSTEMTIME utcSt = { 0 };
    SYSTEMTIME localSt = { 0 };
    int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
    ULONG ms = 0;
    PCWSTR dot;

    if (!IsoTime || !IsoTime[0])
        return PhCreateString(L"-");

    if (swscanf_s(IsoTime, L"%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) >= 6)
    {
        dot = wcschr(IsoTime, L'.');
        if (dot)
        {
            WCHAR msBuf[4] = L"000";
            ULONG idx = 0;
            dot++;
            while (*dot >= L'0' && *dot <= L'9' && idx < 3)
                msBuf[idx++] = *dot++;
            ms = wcstoul(msBuf, NULL, 10);
        }

        utcSt.wYear = (WORD)y;
        utcSt.wMonth = (WORD)mo;
        utcSt.wDay = (WORD)d;
        utcSt.wHour = (WORD)h;
        utcSt.wMinute = (WORD)mi;
        utcSt.wSecond = (WORD)s;
        utcSt.wMilliseconds = (WORD)ms;

        if (SystemTimeToTzSpecificLocalTime(NULL, &utcSt, &localSt))
        {
            return PhFormatString(
                L"%04u-%02u-%02u %02u:%02u:%02u.%03u",
                localSt.wYear,
                localSt.wMonth,
                localSt.wDay,
                localSt.wHour,
                localSt.wMinute,
                localSt.wSecond,
                localSt.wMilliseconds
                );
        }

        return PhFormatString(
            L"%04u-%02u-%02u %02u:%02u:%02u.%03u UTC",
            utcSt.wYear,
            utcSt.wMonth,
            utcSt.wDay,
            utcSt.wHour,
            utcSt.wMinute,
            utcSt.wSecond,
            utcSt.wMilliseconds
            );
    }

    return PhCreateString(IsoTime);
}

static PCWSTR LokipEventIdLabel(
    _In_ ULONG ChannelType,
    _In_ ULONG EventId
    )
{
    if (ChannelType == LokiChannelSecurity)
    {
        switch (EventId)
        {
        case 4624: return L"LogonSuccess";
        case 4625: return L"LogonFailed";
        case 4634: return L"Logoff";
        case 4648: return L"ExplicitCredLogon";
        case 4672: return L"SpecialPrivsAssigned";
        case 4688: return L"ProcessCreate";
        case 4697: return L"ServiceInstalled";
        case 4698: return L"SchedTaskCreated";
        case 4720: return L"UserAccountCreated";
        case 4728: return L"GlobalGroupMemberAdd";
        case 4732: return L"LocalGroupMemberAdd";
        case 1102: return L"AuditLogCleared";
        default: return L"SecurityEvent";
        }
    }

    if (ChannelType == LokiChannelPowerShell)
    {
        switch (EventId)
        {
        case 4103: return L"PSModuleLogging";
        case 4104: return L"PSScriptBlock";
        case 4105: return L"PSScriptStart";
        case 4106: return L"PSScriptStop";
        default: return L"PowerShellEvent";
        }
    }

    if (ChannelType == LokiChannelSystem)
    {
        switch (EventId)
        {
        case 7045: return L"NewServiceInstalled";
        case 7040: return L"ServiceStartChanged";
        case 7036: return L"ServiceStateChanged";
        case 104: return L"SystemLogCleared";
        default: return L"SystemEvent";
        }
    }

    switch (EventId)
    {
    case 1: return L"ProcessCreate";
    case 2: return L"FileCreateTime";
    case 3: return L"NetworkConnect";
    case 4: return L"ServiceStateChanged";
    case 5: return L"ProcessTerminate";
    case 6: return L"DriverLoad";
    case 7: return L"ImageLoad";
    case 8: return L"CreateRemoteThread";
    case 9: return L"RawAccessRead";
    case 10: return L"ProcessAccess";
    case 11: return L"FileCreate";
    case 12: return L"RegistryObjAddDel";
    case 13: return L"RegistryValueSet";
    case 14: return L"RegistryRename";
    case 15: return L"FileCreateStreamHash";
    case 16: return L"ConfigChange";
    case 17: return L"PipeCreated";
    case 18: return L"PipeConnected";
    case 19: return L"WmiFilter";
    case 20: return L"WmiConsumer";
    case 21: return L"WmiBinding";
    case 22: return L"DnsQuery";
    case 23: return L"FileDelete";
    case 24: return L"ClipboardChange";
    case 25: return L"ProcessTampering";
    case 26: return L"FileDeleteLogged";
    case 27: return L"FileBlockExecutable";
    case 28: return L"FileBlockShredding";
    case 29: return L"FileExecutableDetected";
    case 255: return L"SysmonError";
    default: return L"SysmonEvent";
    }
}

static PPH_STRING LokipExtractPrimaryHash(
    _In_opt_ PPH_STRING Hashes
    )
{
    static CONST PCWSTR keys[] = { L"SHA256=", L"SHA1=", L"MD5=" };

    if (PhIsNullOrEmptyString(Hashes))
        return NULL;

    for (ULONG i = 0; i < RTL_NUMBER_OF(keys); i++)
    {
        PCWSTR pos = wcsstr(Hashes->Buffer, keys[i]);
        if (pos)
        {
            PCWSTR val = pos + wcslen(keys[i]);
            PCWSTR comma = wcschr(val, L',');
            SIZE_T len = comma ? (SIZE_T)(comma - val) : wcslen(val);
            if (len > 0)
                return PhCreateStringEx(val, len * sizeof(WCHAR));
        }
    }

    return NULL;
}

static BOOLEAN LokipIsSuspiciousDropLocation(
    _In_opt_ PPH_STRING Path
    )
{
    static CONST PCWSTR riskDirs[] =
    {
        L"\\Temp\\",
        L"\\AppData\\",
        L"\\Users\\Public\\",
        L"\\ProgramData\\",
        L"\\$Recycle.Bin\\",
        L"\\PerfLogs\\",
        L"\\Windows\\Tasks\\",
        L"\\Windows\\Temp\\",
        L"\\inetpub\\"
    };

    if (PhIsNullOrEmptyString(Path))
        return FALSE;

    for (ULONG i = 0; i < RTL_NUMBER_OF(riskDirs); i++)
    {
        if (LokipStrContainsI(Path, riskDirs[i]))
            return TRUE;
    }

    return FALSE;
}

static BOOLEAN LokipIsLolBinName(
    _In_opt_ PPH_STRING ProcName
    )
{
    static CONST PCWSTR lolbins[] =
    {
        L"powershell.exe", L"pwsh.exe", L"cmd.exe", L"wscript.exe", L"cscript.exe",
        L"mshta.exe", L"rundll32.exe", L"regsvr32.exe", L"certutil.exe",
        L"bitsadmin.exe", L"wmic.exe", L"curl.exe", L"msiexec.exe", L"installutil.exe"
    };

    if (PhIsNullOrEmptyString(ProcName))
        return FALSE;

    for (ULONG i = 0; i < RTL_NUMBER_OF(lolbins); i++)
    {
        if (PhEqualString2(ProcName, lolbins[i], TRUE))
            return TRUE;
    }

    return FALSE;
}

static VOID LokipAnalyzeEvent(
    _Inout_ PLOKI_SYSMON_EVENT Ev,
    _In_opt_ PPH_STRING SignedStr,
    _In_opt_ PPH_STRING SigStatusStr,
    _In_opt_ PPH_STRING GrantedAccessStr
    )
{
    Ev->Severity = LokiSeverityNone;

    if (Ev->ChannelType == LokiChannelSecurity)
    {
        if (Ev->EventId == 1102)
        {
            Ev->Severity = LokiSeverityAlert;
            Ev->RiskReason = PhCreateString(L"Security Audit Log was cleared!");
        }
        else if (Ev->EventId == 4625)
        {
            Ev->Severity = LokiSeverityWarning;
            Ev->RiskReason = PhCreateString(L"Failed logon attempt (check source IP for brute-force)");
        }
        else if (Ev->EventId == 4697 || Ev->EventId == 4698)
        {
            Ev->Severity = LokiSeverityWarning;
            Ev->RiskReason = PhCreateString(L"New Service / Scheduled Task persistence created");
        }
        else if (Ev->EventId == 4720 || Ev->EventId == 4728 || Ev->EventId == 4732)
        {
            Ev->Severity = LokiSeverityAlert;
            Ev->RiskReason = PhCreateString(L"Account created or added to privileged group");
        }
        else if (Ev->EventId == 4688)
        {
            if (LokipIsSuspiciousDropLocation(Ev->ImagePath) ||
                LokipStrContainsI(Ev->CommandLine, L"-enc ") ||
                LokipStrContainsI(Ev->CommandLine, L"frombase64string") ||
                LokipStrContainsI(Ev->CommandLine, L"iex"))
            {
                Ev->Severity = LokiSeverityAlert;
                Ev->RiskReason = PhCreateString(L"Suspicious process created in Security 4688");
            }
        }
        return;
    }

    if (Ev->ChannelType == LokiChannelPowerShell)
    {
        static CONST PCWSTR psAlerts[] =
        {
            L"AmsiUtils", L"amsiInitFailed", L"FromBase64String", L"Invoke-Expression",
            L"DownloadString", L"DownloadFile", L"Net.WebClient", L"VirtualAlloc",
            L"Invoke-Mimikatz", L"Reflection.Assembly", L"Set-MpPreference",
            L"-ExecutionPolicy Bypass", L"EncodedCommand"
        };
        for (ULONG i = 0; i < RTL_NUMBER_OF(psAlerts); i++)
        {
            if (LokipStrContainsI(Ev->CommandLine, psAlerts[i]))
            {
                Ev->Severity = LokiSeverityAlert;
                Ev->RiskReason = PhFormatString(L"Suspicious PowerShell ScriptBlock pattern: %s", psAlerts[i]);
                return;
            }
        }
        return;
    }

    if (Ev->ChannelType == LokiChannelSystem)
    {
        if (Ev->EventId == 104)
        {
            Ev->Severity = LokiSeverityAlert;
            Ev->RiskReason = PhCreateString(L"System Event Log cleared!");
        }
        else if (Ev->EventId == 7045)
        {
            if (LokipIsSuspiciousDropLocation(Ev->ImagePath) ||
                LokipStrContainsI(Ev->ImagePath, L"cmd.exe") ||
                LokipStrContainsI(Ev->ImagePath, L"powershell"))
            {
                Ev->Severity = LokiSeverityAlert;
                Ev->RiskReason = PhCreateString(L"High-risk Service installed (System 7045)");
            }
            else
            {
                Ev->Severity = LokiSeverityWarning;
                Ev->RiskReason = PhCreateString(L"New Windows Service installed (7045)");
            }
        }
        return;
    }

    switch (Ev->EventId)
    {
    case 1: // ProcessCreate
        {
            static CONST PCWSTR alertPatterns[] =
            {
                L"-enc ", L"-encodedcommand", L"frombase64string", L"invoke-expression",
                L"iex(", L"iex ", L"downloadstring", L"downloadfile", L"net.webclient",
                L"certutil -urlcache", L"certutil -decode", L"bitsadmin /transfer",
                L"mshta http", L"mshta vbscript:", L"mshta javascript:",
                L"regsvr32 /s /u", L"rundll32 javascript:", L"wmic process call create",
                L"vssadmin delete shadows", L"wbadmin delete catalog", L"bcdedit /set",
                L"sekurlsa", L"mimikatz", L"comsvcs.dll", L"procdump"
            };

            for (ULONG i = 0; i < RTL_NUMBER_OF(alertPatterns); i++)
            {
                if (LokipStrContainsI(Ev->CommandLine, alertPatterns[i]))
                {
                    Ev->Severity = LokiSeverityAlert;
                    Ev->RiskReason = PhFormatString(L"Suspicious command pattern: %s", alertPatterns[i]);
                    return;
                }
            }

            if (LokipIsSuspiciousDropLocation(Ev->ImagePath))
            {
                Ev->Severity = LokiSeverityWarning;
                Ev->RiskReason = PhCreateString(L"Executed from high-risk user/temp directory");
                return;
            }

            if (LokipIsLolBinName(Ev->ProcessName) &&
                (LokipStrContainsI(Ev->CommandLine, L"http://") ||
                 LokipStrContainsI(Ev->CommandLine, L"https://") ||
                 LokipStrContainsI(Ev->CommandLine, L"-w hidden") ||
                 LokipStrContainsI(Ev->CommandLine, L"-windowstyle hidden") ||
                 LokipStrContainsI(Ev->CommandLine, L"bypass")))
            {
                Ev->Severity = LokiSeverityWarning;
                Ev->RiskReason = PhCreateString(L"LOLBin with network/hidden/bypass flags");
            }
        }
        break;
    case 2:
        Ev->Severity = LokiSeverityAlert;
        Ev->RiskReason = PhCreateString(L"File creation timestamp modified (possible timestomping)");
        break;
    case 3:
        if (LokipIsLolBinName(Ev->ProcessName) || LokipIsSuspiciousDropLocation(Ev->ImagePath))
        {
            Ev->Severity = LokiSeverityWarning;
            Ev->RiskReason = PhCreateString(L"Network connection from LOLBin or high-risk path");
        }
        break;
    case 6:
        if (SignedStr && _wcsicmp(SignedStr->Buffer, L"false") == 0)
        {
            Ev->Severity = LokiSeverityAlert;
            Ev->RiskReason = PhCreateString(L"Unsigned kernel driver loaded");
        }
        else if (SigStatusStr && SigStatusStr->Length > 0 && _wcsicmp(SigStatusStr->Buffer, L"Valid") != 0)
        {
            Ev->Severity = LokiSeverityAlert;
            Ev->RiskReason = PhFormatString(L"Driver signature status: %s", SigStatusStr->Buffer);
        }
        break;
    case 7:
        if ((SignedStr && _wcsicmp(SignedStr->Buffer, L"false") == 0) &&
            LokipIsSuspiciousDropLocation(Ev->TargetPath))
        {
            Ev->Severity = LokiSeverityWarning;
            Ev->RiskReason = PhCreateString(L"Unsigned DLL/image loaded from high-risk path");
        }
        else if (SigStatusStr && SigStatusStr->Length > 0 &&
            _wcsicmp(SigStatusStr->Buffer, L"Valid") != 0 &&
            _wcsicmp(SigStatusStr->Buffer, L"Unavailable") != 0)
        {
            Ev->Severity = LokiSeverityWarning;
            Ev->RiskReason = PhFormatString(L"Image signature status: %s", SigStatusStr->Buffer);
        }
        break;
    case 8:
        if (Ev->ProcessId != Ev->TargetProcessId)
        {
            Ev->Severity = LokiSeverityAlert;
            Ev->RiskReason = PhCreateString(L"Cross-process CreateRemoteThread (code injection)");
        }
        break;
    case 9:
        Ev->Severity = LokiSeverityWarning;
        Ev->RiskReason = PhCreateString(L"Direct raw disk/volume read");
        break;
    case 10:
        if (LokipStrEndsWithI(Ev->TargetPath, L"\\lsass.exe"))
        {
            if (!LokipStrEndsWithI(Ev->ImagePath, L"\\lsass.exe") &&
                !LokipStrEndsWithI(Ev->ImagePath, L"\\csrss.exe") &&
                !LokipStrEndsWithI(Ev->ImagePath, L"\\wininit.exe") &&
                !LokipStrEndsWithI(Ev->ImagePath, L"\\services.exe") &&
                !LokipStrEndsWithI(Ev->ImagePath, L"\\MsMpEng.exe") &&
                !LokipStrEndsWithI(Ev->ImagePath, L"\\svchost.exe"))
            {
                ULONG accessMask = (GrantedAccessStr && GrantedAccessStr->Length > 0) ?
                    wcstoul(GrantedAccessStr->Buffer, NULL, 0) : 0;

                if (accessMask == 0 || (accessMask & 0x0010) || (accessMask & 0x0040) || accessMask == 0x1fffff)
                {
                    Ev->Severity = LokiSeverityAlert;
                    Ev->RiskReason = PhFormatString(L"LSASS process access (%s) - possible credential dump",
                        GrantedAccessStr ? GrantedAccessStr->Buffer : L"?");
                }
            }
        }
        else if (LokipIsSuspiciousDropLocation(Ev->ImagePath))
        {
            ULONG accessMask = GrantedAccessStr ? wcstoul(GrantedAccessStr->Buffer, NULL, 0) : 0;
            if ((accessMask & 0x002A) != 0)
            {
                Ev->Severity = LokiSeverityWarning;
                Ev->RiskReason = PhCreateString(L"Suspicious process opening handle with write/thread rights");
            }
        }
        break;
    case 11:
        if (LokipIsSuspiciousDropLocation(Ev->TargetPath) &&
            (LokipStrEndsWithI(Ev->TargetPath, L".exe") ||
             LokipStrEndsWithI(Ev->TargetPath, L".dll") ||
             LokipStrEndsWithI(Ev->TargetPath, L".sys") ||
             LokipStrEndsWithI(Ev->TargetPath, L".ps1") ||
             LokipStrEndsWithI(Ev->TargetPath, L".vbs") ||
             LokipStrEndsWithI(Ev->TargetPath, L".hta") ||
             LokipStrEndsWithI(Ev->TargetPath, L".bat") ||
             LokipStrEndsWithI(Ev->TargetPath, L".cmd")))
        {
            Ev->Severity = LokiSeverityWarning;
            Ev->RiskReason = PhCreateString(L"Executable/script dropped in high-risk folder");
        }
        break;
    case 12:
    case 13:
    case 14:
        if (LokipStrContainsI(Ev->TargetPath, L"\\CurrentVersion\\Run") ||
            LokipStrContainsI(Ev->TargetPath, L"\\Winlogon\\") ||
            LokipStrContainsI(Ev->TargetPath, L"\\Image File Execution Options\\") ||
            LokipStrContainsI(Ev->TargetPath, L"\\AppInit_DLLs") ||
            LokipStrContainsI(Ev->TargetPath, L"\\Control\\Lsa\\"))
        {
            if (LokipIsSuspiciousDropLocation(Ev->CommandLine) ||
                LokipStrContainsI(Ev->CommandLine, L"powershell") ||
                LokipStrContainsI(Ev->CommandLine, L"mshta") ||
                LokipStrContainsI(Ev->CommandLine, L"cmd.exe /c"))
            {
                Ev->Severity = LokiSeverityAlert;
                Ev->RiskReason = PhCreateString(L"High-risk persistence registry modification");
            }
            else
            {
                Ev->Severity = LokiSeverityWarning;
                Ev->RiskReason = PhCreateString(L"Autorun / Security registry key modified");
            }
        }
        break;
    case 15:
        Ev->Severity = LokiSeverityWarning;
        Ev->RiskReason = PhCreateString(L"Alternate Data Stream (ADS) created");
        break;
    case 19:
    case 20:
    case 21:
        Ev->Severity = LokiSeverityAlert;
        Ev->RiskReason = PhCreateString(L"WMI event subscription activity (possible persistence)");
        break;
    case 25:
        Ev->Severity = LokiSeverityAlert;
        Ev->RiskReason = PhCreateString(L"Process image tampering detected (hollowing/herpaderping)");
        break;
    case 27:
    case 28:
    case 29:
        Ev->Severity = LokiSeverityWarning;
        Ev->RiskReason = PhCreateString(L"Sysmon file executable block/shred/detect event");
        break;
    }
}

static VOID LokipApplyCustomIocToEvent(
    _Inout_ PLOKI_SYSMON_EVENT Ev
    )
{
    PPH_STRING matched = NULL;
    LONG iocRes = LokiSysmonCheckCustomIoc(
        Ev->DetailText ? Ev->DetailText->Buffer : PhGetStringOrEmpty(Ev->SummaryText),
        Ev->Hashes ? Ev->Hashes->Buffer : NULL,
        Ev->RemoteIp ? Ev->RemoteIp->Buffer : NULL,
        &matched
        );

    if (iocRes < 0)
    {
        Ev->Severity = LokiSeverityNone;
        PhClearReference(&Ev->RiskReason);
    }
    else if (iocRes > 0 && matched)
    {
        Ev->Severity = LokiSeverityAlert;
        PhMoveReference(&Ev->RiskReason, matched);
        matched = NULL;
    }

    PhClearReference(&matched);
}

static PLOKI_SYSMON_EVENT LokipParseEventXml(
    _In_ PCWSTR Xml,
    _In_ ULONG ChannelType
    )
{
    PLOKI_SYSMON_EVENT ev;
    PPH_STRING eventIdStr = NULL;
    PPH_STRING recordIdStr = NULL;
    PPH_STRING timeStr = NULL;
    PPH_STRING pidStr = NULL;
    PPH_STRING ppidStr = NULL;
    PPH_STRING targetPidStr = NULL;
    PPH_STRING parentImg = NULL;
    PPH_STRING signedStr = NULL;
    PPH_STRING sigStr = NULL;
    PPH_STRING sigStatusStr = NULL;
    PPH_STRING grantedAccessStr = NULL;
    PPH_STRING protoStr = NULL;
    PPH_STRING srcIpStr = NULL;
    PPH_STRING srcPortStr = NULL;
    PPH_STRING dstIpStr = NULL;
    PPH_STRING dstPortStr = NULL;
    PPH_STRING dstHostStr = NULL;
    PPH_STRING queryNameStr = NULL;
    PPH_STRING queryResStr = NULL;
    PPH_STRING detailsVal = NULL;
    PPH_STRING pipeName = NULL;
    PPH_STRING tamperType = NULL;
    PPH_STRING wmiOp = NULL;
    PPH_STRING wmiName = NULL;
    PPH_STRING wmiDest = NULL;
    PPH_STRING wmiQuery = NULL;
    PH_STRING_BUILDER detailSb;

    ev = PhAllocateZero(sizeof(LOKI_SYSMON_EVENT));
    ev->ChannelType = ChannelType;
    ev->RawXml = PhCreateString(Xml);

    eventIdStr = LokipXmlExtractTagText(Xml, L"<EventID", L"</EventID>");
    if (eventIdStr)
    {
        ev->EventId = wcstoul(eventIdStr->Buffer, NULL, 10);
        PhDereferenceObject(eventIdStr);
    }

    ev->EventName = PhFormatString(L"%lu - %s", ev->EventId, LokipEventIdLabel(ChannelType, ev->EventId));

    recordIdStr = LokipXmlExtractTagText(Xml, L"<EventRecordID", L"</EventRecordID>");
    if (recordIdStr)
    {
        ev->RecordId = _wcstoui64(recordIdStr->Buffer, NULL, 10);
        PhDereferenceObject(recordIdStr);
    }

    timeStr = LokipXmlExtractAttr(Xml, L"<TimeCreated", L"SystemTime=");
    ev->TimeText = LokipFormatIsoUtcToLocal(timeStr ? timeStr->Buffer : NULL);
    PhClearReference(&timeStr);

    ev->Computer = LokipXmlExtractTagText(Xml, L"<Computer", L"</Computer>");

    if (ChannelType == LokiChannelSecurity)
    {
        PPH_STRING targetUser = LokipXmlExtractEventData(Xml, L"TargetUserName");
        PPH_STRING subjectUser = LokipXmlExtractEventData(Xml, L"SubjectUserName");
        PPH_STRING ipAddr = LokipXmlExtractEventData(Xml, L"IpAddress");
        PPH_STRING logonType = LokipXmlExtractEventData(Xml, L"LogonType");
        PPH_STRING newProc = LokipXmlExtractEventData(Xml, L"NewProcessName");
        PPH_STRING newPid = LokipXmlExtractEventData(Xml, L"NewProcessId");
        PPH_STRING cmdLine = LokipXmlExtractEventData(Xml, L"CommandLine");
        PPH_STRING svcName = LokipXmlExtractEventData(Xml, L"ServiceName");
        PPH_STRING svcFile = LokipXmlExtractEventData(Xml, L"ServiceFileName");
        PPH_STRING taskName = LokipXmlExtractEventData(Xml, L"TaskName");

        ev->User = targetUser && targetUser->Length > 0 ? PhReferenceObject(targetUser) :
            (subjectUser ? PhReferenceObject(subjectUser) : NULL);
        if (newPid)
            ev->ProcessId = UlongToHandle(wcstoul(newPid->Buffer, NULL, 0));
        if (newProc)
            ev->ImagePath = PhReferenceObject(newProc);
        else if (svcFile)
            ev->ImagePath = PhReferenceObject(svcFile);

        ev->ProcessName = LokipBaseNameFromPath(ev->ImagePath);
        if (PhIsNullOrEmptyString(ev->ProcessName))
        {
            PhClearReference(&ev->ProcessName);
            ev->ProcessName = PhCreateString(svcName ? svcName->Buffer : L"Security");
        }
        ev->CommandLine = cmdLine ? PhReferenceObject(cmdLine) : NULL;

        if (ipAddr && ipAddr->Length > 0 && !PhEqualString2(ipAddr, L"-", FALSE))
            ev->RemoteIp = PhReferenceObject(ipAddr);

        if (ev->EventId == 4624 || ev->EventId == 4625 || ev->EventId == 4648)
        {
            ev->SummaryText = PhFormatString(
                L"User=%s | Type=%s | SrcIP=%s",
                ev->User ? ev->User->Buffer : L"-",
                logonType ? logonType->Buffer : L"-",
                ev->RemoteIp ? ev->RemoteIp->Buffer : L"local"
                );
        }
        else if (ev->EventId == 4688)
        {
            ev->SummaryText = PhFormatString(L"%s %s",
                ev->ImagePath ? ev->ImagePath->Buffer : L"",
                ev->CommandLine ? ev->CommandLine->Buffer : L"");
        }
        else if (ev->EventId == 4697)
        {
            ev->SummaryText = PhFormatString(L"Service=%s | Path=%s",
                svcName ? svcName->Buffer : L"-",
                svcFile ? svcFile->Buffer : L"-");
        }
        else if (ev->EventId == 4698)
        {
            ev->SummaryText = PhFormatString(L"Task=%s", taskName ? taskName->Buffer : L"-");
        }
        else
        {
            ev->SummaryText = PhFormatString(L"TargetUser=%s | Subject=%s",
                targetUser ? targetUser->Buffer : L"-",
                subjectUser ? subjectUser->Buffer : L"-");
        }

        ev->SignatureInfo = PhCreateString(L"Security");
        PhClearReference(&targetUser);
        PhClearReference(&subjectUser);
        PhClearReference(&ipAddr);
        PhClearReference(&logonType);
        PhClearReference(&newProc);
        PhClearReference(&newPid);
        PhClearReference(&cmdLine);
        PhClearReference(&svcName);
        PhClearReference(&svcFile);
        PhClearReference(&taskName);
    }
    else if (ChannelType == LokiChannelPowerShell)
    {
        PPH_STRING scriptBlock = LokipXmlExtractEventData(Xml, L"ScriptBlockText");
        PPH_STRING scriptPath = LokipXmlExtractEventData(Xml, L"Path");
        PPH_STRING execPid = LokipXmlExtractAttr(Xml, L"<Execution", L"ProcessID=");

        if (execPid)
        {
            ev->ProcessId = UlongToHandle(wcstoul(execPid->Buffer, NULL, 10));
            PhDereferenceObject(execPid);
        }
        ev->ProcessName = PhCreateString(L"powershell.exe");
        ev->ImagePath = scriptPath ? PhReferenceObject(scriptPath) : PhCreateString(L"PowerShell ScriptBlock");
        ev->CommandLine = scriptBlock ? PhReferenceObject(scriptBlock) : PhCreateString(L"");
        ev->SummaryText = scriptBlock ? PhReferenceObject(scriptBlock) : PhCreateString(L"-");
        ev->SignatureInfo = PhCreateString(scriptPath && scriptPath->Length > 0 ? scriptPath->Buffer : L"Interactive/Memory");

        PhClearReference(&scriptBlock);
        PhClearReference(&scriptPath);
    }
    else if (ChannelType == LokiChannelSystem)
    {
        PPH_STRING svcName = LokipXmlExtractEventData(Xml, L"ServiceName");
        PPH_STRING imgPath = LokipXmlExtractEventData(Xml, L"ImagePath");
        PPH_STRING acctName = LokipXmlExtractEventData(Xml, L"AccountName");
        PPH_STRING param1 = LokipXmlExtractEventData(Xml, L"param1");

        ev->ProcessName = svcName ? PhReferenceObject(svcName) : PhCreateString(param1 ? param1->Buffer : L"System");
        ev->ImagePath = imgPath ? PhReferenceObject(imgPath) : NULL;
        ev->User = acctName ? PhReferenceObject(acctName) : NULL;
        ev->SummaryText = PhFormatString(L"%s%s%s",
            ev->ProcessName->Buffer,
            imgPath ? L" -> " : L"",
            imgPath ? imgPath->Buffer : L"");
        ev->SignatureInfo = PhCreateString(L"System");

        PhClearReference(&svcName);
        PhClearReference(&imgPath);
        PhClearReference(&acctName);
        PhClearReference(&param1);
    }
    else
    {
        // Sysmon channel
        ev->ProcessGuid = LokipXmlExtractEventData(Xml, L"ProcessGuid");
        ev->ParentProcessGuid = LokipXmlExtractEventData(Xml, L"ParentProcessGuid");

        pidStr = LokipXmlExtractEventData(Xml, L"ProcessId");
        if (!pidStr)
            pidStr = LokipXmlExtractEventData(Xml, L"SourceProcessId");
        if (pidStr)
        {
            ev->ProcessId = UlongToHandle(wcstoul(pidStr->Buffer, NULL, 10));
            PhDereferenceObject(pidStr);
        }

        ppidStr = LokipXmlExtractEventData(Xml, L"ParentProcessId");
        if (ppidStr)
            ev->ParentProcessId = UlongToHandle(wcstoul(ppidStr->Buffer, NULL, 10));

        targetPidStr = LokipXmlExtractEventData(Xml, L"TargetProcessId");
        if (targetPidStr)
        {
            ev->TargetProcessId = UlongToHandle(wcstoul(targetPidStr->Buffer, NULL, 10));
            PhDereferenceObject(targetPidStr);
        }
        else if (ppidStr)
        {
            ev->TargetProcessId = ev->ParentProcessId;
        }
        PhClearReference(&ppidStr);

        ev->ImagePath = LokipXmlExtractEventData(Xml, L"Image");
        if (!ev->ImagePath)
            ev->ImagePath = LokipXmlExtractEventData(Xml, L"SourceImage");
        if (!ev->ImagePath)
            ev->ImagePath = LokipXmlExtractEventData(Xml, L"ImageLoaded");

        ev->ProcessName = LokipBaseNameFromPath(ev->ImagePath);
        if (PhIsNullOrEmptyString(ev->ProcessName))
        {
            PhClearReference(&ev->ProcessName);
            ev->ProcessName = PhCreateString(ev->EventId == 6 ? L"(Kernel Driver)" : L"-");
        }

        ev->User = LokipXmlExtractEventData(Xml, L"User");
        ev->CommandLine = LokipXmlExtractEventData(Xml, L"CommandLine");
        parentImg = LokipXmlExtractEventData(Xml, L"ParentImage");
        ev->Hashes = LokipXmlExtractEventData(Xml, L"Hashes");
        if (!ev->Hashes)
            ev->Hashes = LokipXmlExtractEventData(Xml, L"Hash");
        ev->LookupHash = LokipExtractPrimaryHash(ev->Hashes);

        signedStr = LokipXmlExtractEventData(Xml, L"Signed");
        sigStr = LokipXmlExtractEventData(Xml, L"Signature");
        sigStatusStr = LokipXmlExtractEventData(Xml, L"SignatureStatus");
        grantedAccessStr = LokipXmlExtractEventData(Xml, L"GrantedAccess");

        if (signedStr || sigStr || sigStatusStr)
        {
            ev->SignatureInfo = PhFormatString(
                L"Signed=%s | %s (%s)",
                signedStr ? signedStr->Buffer : L"?",
                sigStr ? sigStr->Buffer : L"-",
                sigStatusStr ? sigStatusStr->Buffer : L"?"
                );
        }
        else if (ev->LookupHash)
        {
            PPH_STRING cachedVt = NULL;
            if (LokiVtGetCachedFileHashSummary(ev->LookupHash->Buffer, &cachedVt, NULL) && cachedVt)
            {
                ev->VtSummary = cachedVt;
                ev->SignatureInfo = PhReferenceObject(cachedVt);
            }
            else
            {
                ev->SignatureInfo = PhReferenceObject(ev->LookupHash);
            }
        }
        else
        {
            ev->SignatureInfo = PhCreateString(L"-");
        }

        protoStr = LokipXmlExtractEventData(Xml, L"Protocol");
        srcIpStr = LokipXmlExtractEventData(Xml, L"SourceIp");
        srcPortStr = LokipXmlExtractEventData(Xml, L"SourcePort");
        dstIpStr = LokipXmlExtractEventData(Xml, L"DestinationIp");
        dstPortStr = LokipXmlExtractEventData(Xml, L"DestinationPort");
        dstHostStr = LokipXmlExtractEventData(Xml, L"DestinationHostname");
        queryNameStr = LokipXmlExtractEventData(Xml, L"QueryName");
        queryResStr = LokipXmlExtractEventData(Xml, L"QueryResults");
        detailsVal = LokipXmlExtractEventData(Xml, L"Details");
        pipeName = LokipXmlExtractEventData(Xml, L"PipeName");
        tamperType = LokipXmlExtractEventData(Xml, L"Type");
        wmiOp = LokipXmlExtractEventData(Xml, L"Operation");
        wmiName = LokipXmlExtractEventData(Xml, L"Name");
        wmiDest = LokipXmlExtractEventData(Xml, L"Destination");
        wmiQuery = LokipXmlExtractEventData(Xml, L"Query");

        if (dstIpStr && dstIpStr->Length > 0)
            ev->RemoteIp = PhReferenceObject(dstIpStr);

        if (ev->EventId == 1)
        {
            ev->TargetPath = ev->ImagePath ? PhReferenceObject(ev->ImagePath) : NULL;
            ev->SummaryText = PhFormatString(
                L"%s%s%s",
                PhGetStringOrEmpty(ev->CommandLine),
                parentImg ? L"  | Parent: " : L"",
                parentImg ? parentImg->Buffer : L""
                );
        }
        else if (ev->EventId == 3)
        {
            ev->TargetPath = ev->ImagePath ? PhReferenceObject(ev->ImagePath) : NULL;
            ev->SummaryText = PhFormatString(
                L"[%s] %s:%s -> %s:%s%s%s",
                protoStr ? protoStr->Buffer : L"NET",
                srcIpStr ? srcIpStr->Buffer : L"*",
                srcPortStr ? srcPortStr->Buffer : L"*",
                dstIpStr ? dstIpStr->Buffer : L"*",
                dstPortStr ? dstPortStr->Buffer : L"*",
                (dstHostStr && dstHostStr->Length > 0) ? L" (" : L"",
                (dstHostStr && dstHostStr->Length > 0) ? dstHostStr->Buffer : L""
                );
            if (dstHostStr && dstHostStr->Length > 0)
            {
                PPH_STRING tmp = PhConcatStringRefZ(&ev->SummaryText->sr, L")");
                PhDereferenceObject(ev->SummaryText);
                ev->SummaryText = tmp;
            }
        }
        else if (ev->EventId == 6 || ev->EventId == 7)
        {
            ev->TargetPath = LokipXmlExtractEventData(Xml, L"ImageLoaded");
            ev->SummaryText = PhFormatString(L"Loaded: %s", ev->TargetPath ? ev->TargetPath->Buffer : L"-");
        }
        else if (ev->EventId == 8 || ev->EventId == 10)
        {
            ev->TargetPath = LokipXmlExtractEventData(Xml, L"TargetImage");
            ev->SummaryText = PhFormatString(
                L"Target: %s (PID %lu)%s%s",
                ev->TargetPath ? ev->TargetPath->Buffer : L"-",
                HandleToUlong(ev->TargetProcessId),
                grantedAccessStr ? L" | Access: " : L"",
                grantedAccessStr ? grantedAccessStr->Buffer : L""
                );
        }
        else if (ev->EventId == 12 || ev->EventId == 13 || ev->EventId == 14)
        {
            ev->TargetPath = LokipXmlExtractEventData(Xml, L"TargetObject");
            if (!ev->CommandLine && detailsVal)
                ev->CommandLine = PhReferenceObject(detailsVal);
            ev->SummaryText = PhFormatString(
                L"%s%s%s",
                ev->TargetPath ? ev->TargetPath->Buffer : L"-",
                (detailsVal && detailsVal->Length > 0) ? L" = " : L"",
                (detailsVal && detailsVal->Length > 0) ? detailsVal->Buffer : L""
                );
        }
        else if (ev->EventId == 17 || ev->EventId == 18)
        {
            ev->TargetPath = pipeName ? PhReferenceObject(pipeName) : NULL;
            ev->SummaryText = PhFormatString(L"Pipe: %s", pipeName ? pipeName->Buffer : L"-");
        }
        else if (ev->EventId == 19 || ev->EventId == 20 || ev->EventId == 21)
        {
            ev->TargetPath = wmiDest ? PhReferenceObject(wmiDest) : (wmiName ? PhReferenceObject(wmiName) : NULL);
            ev->SummaryText = PhFormatString(
                L"%s | Name=%s %s",
                wmiOp ? wmiOp->Buffer : L"WMI",
                wmiName ? wmiName->Buffer : L"-",
                wmiQuery ? wmiQuery->Buffer : (wmiDest ? wmiDest->Buffer : L"")
                );
        }
        else if (ev->EventId == 22)
        {
            ev->TargetPath = queryNameStr ? PhReferenceObject(queryNameStr) : NULL;
            ev->SummaryText = PhFormatString(
                L"DNS: %s -> %s",
                queryNameStr ? queryNameStr->Buffer : L"-",
                (queryResStr && queryResStr->Length > 0) ? queryResStr->Buffer : L"(no result)"
                );
        }
        else if (ev->EventId == 25)
        {
            ev->TargetPath = ev->ImagePath ? PhReferenceObject(ev->ImagePath) : NULL;
            ev->SummaryText = PhFormatString(
                L"Tamper: %s (%s)",
                tamperType ? tamperType->Buffer : L"?",
                ev->ImagePath ? ev->ImagePath->Buffer : L"-"
                );
        }
        else
        {
            ev->TargetPath = LokipXmlExtractEventData(Xml, L"TargetFilename");
            if (!ev->TargetPath)
                ev->TargetPath = LokipXmlExtractEventData(Xml, L"Device");
            if (!ev->TargetPath && ev->ImagePath)
                ev->TargetPath = PhReferenceObject(ev->ImagePath);
            ev->SummaryText = ev->TargetPath ? PhReferenceObject(ev->TargetPath) :
                (ev->ImagePath ? PhReferenceObject(ev->ImagePath) : PhCreateString(L"-"));
        }
    }

    LokipAnalyzeEvent(ev, signedStr, sigStatusStr, grantedAccessStr);

    PhInitializeStringBuilder(&detailSb, 512);
    PhAppendFormatStringBuilder(&detailSb,
        L"Event ID: %s  |  RecordID: %llu  |  Time: %s  |  Host: %s\r\n",
        PhGetStringOrEmpty(ev->EventName),
        (unsigned long long)ev->RecordId,
        PhGetStringOrEmpty(ev->TimeText),
        ev->Computer ? ev->Computer->Buffer : L"-"
        );

    PhAppendFormatStringBuilder(&detailSb,
        L"Process: %s (PID %lu, PPID %lu)  |  User: %s\r\n",
        PhGetStringOrEmpty(ev->ProcessName),
        HandleToUlong(ev->ProcessId),
        HandleToUlong(ev->ParentProcessId),
        ev->User ? ev->User->Buffer : L"-"
        );

    if (ev->ImagePath)
        PhAppendFormatStringBuilder(&detailSb, L"Image: %s\r\n", ev->ImagePath->Buffer);
    if (ev->CommandLine && ev->CommandLine->Length > 0)
        PhAppendFormatStringBuilder(&detailSb, L"CommandLine / Script / Value: %s\r\n", ev->CommandLine->Buffer);
    if (parentImg && parentImg->Length > 0)
        PhAppendFormatStringBuilder(&detailSb, L"ParentImage: %s\r\n", parentImg->Buffer);
    if (ev->TargetPath && ev->TargetPath->Length > 0 &&
        (!ev->ImagePath || !PhEqualString(ev->TargetPath, ev->ImagePath, FALSE)))
    {
        PhAppendFormatStringBuilder(&detailSb, L"Target: %s\r\n", ev->TargetPath->Buffer);
    }
    if (ev->SummaryText && ev->SummaryText->Length > 0)
        PhAppendFormatStringBuilder(&detailSb, L"Summary: %s\r\n", ev->SummaryText->Buffer);
    if (ev->Hashes && ev->Hashes->Length > 0)
        PhAppendFormatStringBuilder(&detailSb, L"Hashes: %s\r\n", ev->Hashes->Buffer);
    if (signedStr || sigStr || sigStatusStr)
        PhAppendFormatStringBuilder(&detailSb, L"Signature: %s\r\n", PhGetStringOrEmpty(ev->SignatureInfo));

    ev->DetailText = PhFinalStringBuilderString(&detailSb);

    // Apply custom IOC / Allow rules on full detail text
    LokipApplyCustomIocToEvent(ev);
    if (ev->RiskReason)
    {
        PPH_STRING prefix = PhFormatString(L"Risk Assessment: [%s] %s\r\n",
            ev->Severity == LokiSeverityAlert ? L"ALERT" : L"WARNING",
            ev->RiskReason->Buffer);
        PPH_STRING combined = PhConcatStringRef2(&prefix->sr, &ev->DetailText->sr);
        PhDereferenceObject(prefix);
        PhDereferenceObject(ev->DetailText);
        ev->DetailText = combined;
    }

    PhClearReference(&parentImg);
    PhClearReference(&signedStr);
    PhClearReference(&sigStr);
    PhClearReference(&sigStatusStr);
    PhClearReference(&grantedAccessStr);
    PhClearReference(&protoStr);
    PhClearReference(&srcIpStr);
    PhClearReference(&srcPortStr);
    PhClearReference(&dstIpStr);
    PhClearReference(&dstPortStr);
    PhClearReference(&dstHostStr);
    PhClearReference(&queryNameStr);
    PhClearReference(&queryResStr);
    PhClearReference(&detailsVal);
    PhClearReference(&pipeName);
    PhClearReference(&tamperType);
    PhClearReference(&wmiOp);
    PhClearReference(&wmiName);
    PhClearReference(&wmiDest);
    PhClearReference(&wmiQuery);

    return ev;
}

static PPH_STRING LokipFormatEvtError(
    _In_ DWORD ErrCode,
    _In_ PCWSTR ChannelName,
    _In_ PCWSTR SourceDisplay,
    _In_ BOOLEAN IsFile
    )
{
    if (ErrCode == ERROR_EVT_CHANNEL_NOT_FOUND || ErrCode == ERROR_PATH_NOT_FOUND || ErrCode == ERROR_FILE_NOT_FOUND)
    {
        if (IsFile)
        {
            return PhFormatString(
                LOKI_STR(L"Log file not found: %s (Error %lu).", L"Không tìm thấy tệp log: %s (Mã lỗi %lu)."),
                SourceDisplay,
                ErrCode
                );
        }

        return PhFormatString(
            LOKI_STR(
                L"Event log channel '%s' not found on '%s' (open an exported .evtx file instead).",
                L"Không tìm thấy kênh log '%s' trên '%s' (có thể mở tệp .evtx đã xuất)."
                ),
            ChannelName,
            SourceDisplay
            );
    }

    if (ErrCode == ERROR_ACCESS_DENIED)
    {
        return PhFormatString(
            LOKI_STR(
                L"Access denied reading '%s' on '%s'. Run System Informer as Administrator.",
                L"Bị từ chối quyền đọc '%s' trên '%s'. Hãy chạy System Informer với quyền Administrator."
                ),
            ChannelName,
            SourceDisplay
            );
    }

    return PhFormatString(
        LOKI_STR(
            L"Failed to query '%s' from '%s' (Windows Error %lu).",
            L"Không thể truy vấn '%s' từ '%s' (Mã lỗi Windows %lu)."
            ),
        ChannelName,
        SourceDisplay,
        ErrCode
        );
}

static PCWSTR LokipChannelNameFromType(
    _In_ ULONG ChannelType
    )
{
    switch (ChannelType)
    {
    case LokiChannelSecurity: return LOKI_SECURITY_CHANNEL;
    case LokiChannelPowerShell: return LOKI_POWERSHELL_CHANNEL;
    case LokiChannelSystem: return LOKI_SYSTEM_CHANNEL;
    default: return LOKI_SYSMON_CHANNEL;
    }
}

static PPH_STRING LokipBuildXPathQuery(
    _In_ ULONG ChannelType,
    _In_ ULONG TimeRangeIndex,
    _In_ ULONG EventGroupFilter
    )
{
    static CONST ULONG64 timeMs[] = { 0, 900000ULL, 3600000ULL, 86400000ULL, 604800000ULL };
    PCWSTR eidCond = NULL;
    ULONG64 ms = (TimeRangeIndex < RTL_NUMBER_OF(timeMs)) ? timeMs[TimeRangeIndex] : 0;

    if (ChannelType == LokiChannelSysmon && EventGroupFilter != LokiSmFilterAll)
    {
        switch (EventGroupFilter)
        {
        case LokiSmFilterProcCreate: eidCond = L"(EventID=1 or EventID=5)"; break;
        case LokiSmFilterNetwork: eidCond = L"(EventID=3)"; break;
        case LokiSmFilterImageDriver: eidCond = L"(EventID=6 or EventID=7)"; break;
        case LokiSmFilterInjection: eidCond = L"(EventID=8 or EventID=10 or EventID=25)"; break;
        case LokiSmFilterFileOps: eidCond = L"(EventID=2 or EventID=11 or EventID=15 or EventID=23 or EventID=26 or EventID=27 or EventID=28 or EventID=29)"; break;
        case LokiSmFilterRegistry: eidCond = L"(EventID=12 or EventID=13 or EventID=14)"; break;
        case LokiSmFilterWmiPipe: eidCond = L"(EventID=17 or EventID=18 or EventID=19 or EventID=20 or EventID=21)"; break;
        case LokiSmFilterDns: eidCond = L"(EventID=22)"; break;
        }
    }
    else if (ChannelType == LokiChannelSecurity)
    {
        eidCond = L"(EventID=4624 or EventID=4625 or EventID=4648 or EventID=4688 or EventID=4697 or EventID=4698 or EventID=4720 or EventID=4728 or EventID=4732 or EventID=1102)";
    }
    else if (ChannelType == LokiChannelPowerShell)
    {
        eidCond = L"(EventID=4103 or EventID=4104)";
    }
    else if (ChannelType == LokiChannelSystem)
    {
        eidCond = L"(EventID=7045 or EventID=7040 or EventID=104)";
    }

    if (ms > 0 && eidCond)
    {
        return PhFormatString(L"*[System[%s and TimeCreated[timediff(@SystemTime) <= %llu]]]", eidCond, ms);
    }
    else if (ms > 0)
    {
        return PhFormatString(L"*[System[TimeCreated[timediff(@SystemTime) <= %llu]]]", ms);
    }
    else if (eidCond)
    {
        return PhFormatString(L"*[System[%s]]", eidCond);
    }

    return PhCreateString(L"*");
}

static NTSTATUS NTAPI LokipSysmonLoadWorker(
    _In_ PVOID Parameter
    )
{
    PLOKI_SYSMON_WORKER_ARGS args = Parameter;
    PLOKI_SYSMON_LOAD_RESULT result;
    PPH_STRING cleanSource;
    PPH_STRING xpathQuery = NULL;
    BOOLEAN isFile = FALSE;
    EVT_HANDLE hSession = NULL;
    EVT_HANDLE hLog = NULL;
    EVT_HANDLE hQuery = NULL;
    DWORD queryFlags = EvtQueryReverseDirection;
    PCWSTR channelName = LokipChannelNameFromType(args->ChannelType);
    PCWSTR queryPath = channelName;
    PWSTR xmlBuf = NULL;
    DWORD xmlBufChars = 32768;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    result = PhAllocateZero(sizeof(LOKI_SYSMON_LOAD_RESULT));
    result->Events = PhCreateList(256);

    cleanSource = LokipTrimAllocString(args->SourceText ? args->SourceText->Buffer : L"");

    if (!LokipEnsureWevtApiLoaded())
    {
        result->ErrorCode = GetLastError();
        result->ErrorMessage = PhCreateString(LOKI_STR(
            L"Unable to load wevtapi.dll (Windows Event Log API) on this system.",
            L"Không thể nạp wevtapi.dll (Windows Event Log API) trên hệ thống này."
            ));
        goto Cleanup;
    }

    if (cleanSource->Length == 0 ||
        PhEqualString2(cleanSource, L"localhost", TRUE) ||
        PhEqualString2(cleanSource, L".", TRUE))
    {
        result->SourceDisplay = PhCreateString(L"Local Host");
        queryFlags |= EvtQueryChannelPath;
    }
    else if (LokipStrEndsWithI(cleanSource, L".evtx") ||
             wcschr(cleanSource->Buffer, L'\\') != NULL ||
             wcschr(cleanSource->Buffer, L':') != NULL)
    {
        isFile = TRUE;
        result->IsFileSource = TRUE;
        result->SourceDisplay = PhReferenceObject(cleanSource);
        queryPath = cleanSource->Buffer;
        queryFlags |= EvtQueryFilePath;
    }
    else
    {
        EVT_RPC_LOGIN rpcLogin;
        result->SourceDisplay = PhReferenceObject(cleanSource);
        queryFlags |= EvtQueryChannelPath;

        memset(&rpcLogin, 0, sizeof(rpcLogin));
        rpcLogin.Server = cleanSource->Buffer;
        rpcLogin.Flags = EvtRpcLoginAuthNegotiate;

        if (!pEvtOpenSession)
        {
            result->ErrorCode = ERROR_PROC_NOT_FOUND;
            result->ErrorMessage = LokipFormatEvtError(result->ErrorCode, channelName, result->SourceDisplay->Buffer, FALSE);
            goto Cleanup;
        }

        hSession = pEvtOpenSession(EvtRpcLogin, &rpcLogin, 0, 0);
        if (!hSession)
        {
            result->ErrorCode = GetLastError();
            result->ErrorMessage = LokipFormatEvtError(result->ErrorCode, channelName, result->SourceDisplay->Buffer, FALSE);
            goto Cleanup;
        }
    }

    hLog = pEvtOpenLog ? pEvtOpenLog(hSession, queryPath, isFile ? EvtOpenFilePath : EvtOpenChannelPath) : NULL;
    if (hLog)
    {
        EVT_VARIANT val;
        DWORD used = 0;
        memset(&val, 0, sizeof(val));
        if (pEvtGetLogInfo &&
            pEvtGetLogInfo(hLog, EvtLogNumberOfLogRecords, sizeof(val), &val, &used) &&
            val.Type == EvtVarTypeUInt64)
        {
            result->TotalLogRecords = val.UInt64Val;
        }
        pEvtClose(hLog);
        hLog = NULL;
    }

    xpathQuery = LokipBuildXPathQuery(args->ChannelType, args->TimeRangeIndex, args->EventGroupFilter);
    hQuery = pEvtQuery(hSession, queryPath, xpathQuery->Buffer, queryFlags);
    if (!hQuery)
    {
        result->ErrorCode = GetLastError();
        result->ErrorMessage = LokipFormatEvtError(result->ErrorCode, channelName, result->SourceDisplay->Buffer, isFile);
        goto Cleanup;
    }

    xmlBuf = PhAllocate(xmlBufChars * sizeof(WCHAR));

    while (result->Events->Count < args->MaxEvents)
    {
        EVT_HANDLE batch[64];
        DWORD returned = 0;

        if (!pEvtNext(hQuery, RTL_NUMBER_OF(batch), batch, 2000, 0, &returned))
            break;

        for (DWORD i = 0; i < returned; i++)
        {
            if (result->Events->Count < args->MaxEvents)
            {
                DWORD bufferUsed = 0;
                DWORD propCount = 0;

                if (!pEvtRender(NULL, batch[i], EvtRenderEventXml, xmlBufChars * sizeof(WCHAR), xmlBuf, &bufferUsed, &propCount))
                {
                    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER && bufferUsed > 0 && bufferUsed <= 2 * 1024 * 1024)
                    {
                        PhFree(xmlBuf);
                        xmlBufChars = (bufferUsed / sizeof(WCHAR)) + 256;
                        xmlBuf = PhAllocate(xmlBufChars * sizeof(WCHAR));
                        if (!pEvtRender(NULL, batch[i], EvtRenderEventXml, xmlBufChars * sizeof(WCHAR), xmlBuf, &bufferUsed, &propCount))
                            bufferUsed = 0;
                    }
                    else
                    {
                        bufferUsed = 0;
                    }
                }

                if (bufferUsed > 0)
                {
                    PLOKI_SYSMON_EVENT ev = LokipParseEventXml(xmlBuf, args->ChannelType);
                    PhAddItemList(result->Events, ev);
                }
            }

            pEvtClose(batch[i]);
        }
    }

    result->Success = TRUE;

Cleanup:
    PhClearReference(&xpathQuery);
    if (xmlBuf)
        PhFree(xmlBuf);
    if (hQuery && pEvtClose)
        pEvtClose(hQuery);
    if (hSession && pEvtClose)
        pEvtClose(hSession);
    PhClearReference(&cleanSource);
    PhClearReference(&args->SourceText);

    if (IsWindow(args->NotifyWindow))
    {
        PostMessageW(args->NotifyWindow, WM_LOKI_SYSMON_DONE, 0, (LPARAM)result);
    }
    else
    {
        LokipFreeSysmonEventList(result->Events);
        PhClearReference(&result->SourceDisplay);
        PhClearReference(&result->ErrorMessage);
        PhFree(result);
    }

    PhFree(args);
    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

// ============================================================================
// Column Text, Filtering (with !exclude and col:value), Sorting
// ============================================================================

static PCWSTR LokipSysmonColText(
    _In_ PLOKI_SYSMON_EVENT Ev,
    _In_ ULONG Col,
    _Out_writes_(BufChars) PWSTR Buf,
    _In_ SIZE_T BufChars
    )
{
    Buf[0] = L'\0';

    switch (Col)
    {
    case SM_COL_SEVERITY:
        if (Ev->Severity == LokiSeverityAlert) return L"ALERT";
        if (Ev->Severity == LokiSeverityWarning) return L"WARN";
        return L"INFO";
    case SM_COL_TIME:
        return PhGetStringOrEmpty(Ev->TimeText);
    case SM_COL_EVENT:
        return PhGetStringOrEmpty(Ev->EventName);
    case SM_COL_PID:
        if (Ev->ProcessId)
            swprintf_s(Buf, BufChars, L"%lu", HandleToUlong(Ev->ProcessId));
        else
            wcscpy_s(Buf, BufChars, L"-");
        return Buf;
    case SM_COL_PROCESS:
        return PhGetStringOrEmpty(Ev->ProcessName);
    case SM_COL_USER:
        return Ev->User ? Ev->User->Buffer : L"-";
    case SM_COL_DETAILS:
        return Ev->RiskReason ? Ev->RiskReason->Buffer : PhGetStringOrEmpty(Ev->SummaryText);
    case SM_COL_HASH_SIG:
        if (Ev->VtSummary)
            return Ev->VtSummary->Buffer;
        return PhGetStringOrEmpty(Ev->SignatureInfo);
    default:
        return L"";
    }
}

static BOOLEAN LokipSysmonMatchesColumnValue(
    _In_ PLOKI_SYSMON_EVENT Ev,
    _In_ ULONG Col,
    _In_ PCPH_STRINGREF Needle
    )
{
    WCHAR buf[64];
    PCWSTR colText = LokipSysmonColText(Ev, Col, buf, RTL_NUMBER_OF(buf));

    if (LokipTextContainsI(colText, Needle))
        return TRUE;

    switch (Col)
    {
    case SM_COL_PROCESS:
        return Ev->ImagePath && LokipTextContainsI(Ev->ImagePath->Buffer, Needle);
    case SM_COL_DETAILS:
        return (Ev->CommandLine && LokipTextContainsI(Ev->CommandLine->Buffer, Needle)) ||
               (Ev->TargetPath && LokipTextContainsI(Ev->TargetPath->Buffer, Needle)) ||
               (Ev->SummaryText && LokipTextContainsI(Ev->SummaryText->Buffer, Needle)) ||
               (Ev->RiskReason && LokipTextContainsI(Ev->RiskReason->Buffer, Needle)) ||
               (Ev->RemoteIp && LokipTextContainsI(Ev->RemoteIp->Buffer, Needle));
    case SM_COL_HASH_SIG:
        return (Ev->Hashes && LokipTextContainsI(Ev->Hashes->Buffer, Needle)) ||
               (Ev->SignatureInfo && LokipTextContainsI(Ev->SignatureInfo->Buffer, Needle));
    }

    return FALSE;
}

static BOOLEAN LokipSysmonMatchSingleToken(
    _In_ PLOKI_SYSMON_EVENT Ev,
    _In_ ULONG FilterColumn,
    _In_ PCPH_STRINGREF Token
    )
{
    PH_STRINGREF prefix;
    PH_STRINGREF value;

    if (FilterColumn >= 1 && FilterColumn <= 8)
        return LokipSysmonMatchesColumnValue(Ev, FilterColumn - 1, Token);

    if (PhSplitStringRefAtChar((PPH_STRINGREF)Token, L':', &prefix, &value) && value.Length > 0)
    {
        LONG targetCol = -1;
        if (PhEqualStringRef2(&prefix, L"level", TRUE) || PhEqualStringRef2(&prefix, L"sev", TRUE))
            targetCol = SM_COL_SEVERITY;
        else if (PhEqualStringRef2(&prefix, L"time", TRUE))
            targetCol = SM_COL_TIME;
        else if (PhEqualStringRef2(&prefix, L"event", TRUE) || PhEqualStringRef2(&prefix, L"eid", TRUE))
            targetCol = SM_COL_EVENT;
        else if (PhEqualStringRef2(&prefix, L"pid", TRUE))
            targetCol = SM_COL_PID;
        else if (PhEqualStringRef2(&prefix, L"process", TRUE) || PhEqualStringRef2(&prefix, L"proc", TRUE))
            targetCol = SM_COL_PROCESS;
        else if (PhEqualStringRef2(&prefix, L"user", TRUE))
            targetCol = SM_COL_USER;
        else if (PhEqualStringRef2(&prefix, L"details", TRUE) || PhEqualStringRef2(&prefix, L"cmd", TRUE) || PhEqualStringRef2(&prefix, L"risk", TRUE))
            targetCol = SM_COL_DETAILS;
        else if (PhEqualStringRef2(&prefix, L"hash", TRUE) || PhEqualStringRef2(&prefix, L"sig", TRUE) || PhEqualStringRef2(&prefix, L"vt", TRUE))
            targetCol = SM_COL_HASH_SIG;

        if (targetCol >= 0)
            return LokipSysmonMatchesColumnValue(Ev, (ULONG)targetCol, &value);
    }

    for (ULONG col = 0; col <= SM_COL_HASH_SIG; col++)
    {
        if (LokipSysmonMatchesColumnValue(Ev, col, Token))
            return TRUE;
    }

    return FALSE;
}

static BOOLEAN LokipSysmonMatchesEventFilter(
    _In_ PLOKI_SYSMON_EVENT Ev,
    _In_ ULONG GroupFilter,
    _In_ ULONG FilterColumn,
    _In_ BOOLEAN SuspiciousOnly,
    _In_opt_ PPH_STRING FilterText
    )
{
    if (SuspiciousOnly && Ev->Severity == LokiSeverityNone)
        return FALSE;

    if (Ev->ChannelType == LokiChannelSysmon)
    {
        switch (GroupFilter)
        {
        case LokiSmFilterProcCreate:
            if (Ev->EventId != 1 && Ev->EventId != 5) return FALSE;
            break;
        case LokiSmFilterNetwork:
            if (Ev->EventId != 3) return FALSE;
            break;
        case LokiSmFilterImageDriver:
            if (Ev->EventId != 6 && Ev->EventId != 7) return FALSE;
            break;
        case LokiSmFilterInjection:
            if (Ev->EventId != 8 && Ev->EventId != 10 && Ev->EventId != 25) return FALSE;
            break;
        case LokiSmFilterFileOps:
            if (Ev->EventId != 2 && Ev->EventId != 11 && Ev->EventId != 15 &&
                Ev->EventId != 23 && Ev->EventId != 26 &&
                Ev->EventId != 27 && Ev->EventId != 28 && Ev->EventId != 29)
                return FALSE;
            break;
        case LokiSmFilterRegistry:
            if (Ev->EventId != 12 && Ev->EventId != 13 && Ev->EventId != 14) return FALSE;
            break;
        case LokiSmFilterWmiPipe:
            if (Ev->EventId != 17 && Ev->EventId != 18 &&
                Ev->EventId != 19 && Ev->EventId != 20 && Ev->EventId != 21)
                return FALSE;
            break;
        case LokiSmFilterDns:
            if (Ev->EventId != 22) return FALSE;
            break;
        }
    }

    if (PhIsNullOrEmptyString(FilterText))
        return TRUE;

    // If user selected a specific column filter or entered spaces, check !exclude tokens
    if (FilterColumn >= 1 && FilterColumn <= 8 && wcschr(FilterText->Buffer, L'!') == NULL)
        return LokipSysmonMatchesColumnValue(Ev, FilterColumn - 1, &FilterText->sr);

    {
        PH_STRINGREF remaining = FilterText->sr;
        PH_STRINGREF tok;
        PH_STRINGREF ws = PH_STRINGREF_INIT(L" \t");
        BOOLEAN anyToken = FALSE;

        while (remaining.Length > 0)
        {
            PhTrimStringRef(&remaining, &ws, PH_TRIM_START_ONLY);
            if (remaining.Length == 0)
                break;

            PhSplitStringRefAtChar(&remaining, L' ', &tok, &remaining);
            if (tok.Length == 0)
                continue;

            anyToken = TRUE;
            if (tok.Buffer[0] == L'!' && tok.Length > sizeof(WCHAR))
            {
                PH_STRINGREF excl = { tok.Length - sizeof(WCHAR), tok.Buffer + 1 };
                if (LokipSysmonMatchSingleToken(Ev, 0, &excl))
                    return FALSE;
            }
            else
            {
                if (!LokipSysmonMatchSingleToken(Ev, FilterColumn, &tok))
                    return FALSE;
            }
        }

        if (anyToken)
            return TRUE;
    }

    return TRUE;
}

static int __cdecl LokipSysmonCompareEvents(
    void *ContextPtr,
    const void *Elem1,
    const void *Elem2
    )
{
    PLOKI_SYSMON_CTX context = (PLOKI_SYSMON_CTX)ContextPtr;
    PLOKI_SYSMON_EVENT e1 = *(PLOKI_SYSMON_EVENT *)Elem1;
    PLOKI_SYSMON_EVENT e2 = *(PLOKI_SYSMON_EVENT *)Elem2;
    int cmp = 0;

    switch (context->SortColumn)
    {
    case SM_COL_SEVERITY:
        cmp = (int)e1->Severity - (int)e2->Severity;
        break;
    case SM_COL_TIME:
        cmp = _wcsicmp(PhGetStringOrEmpty(e1->TimeText), PhGetStringOrEmpty(e2->TimeText));
        break;
    case SM_COL_EVENT:
        cmp = (e1->EventId > e2->EventId) ? 1 : ((e1->EventId < e2->EventId) ? -1 : 0);
        break;
    case SM_COL_PID:
        {
            ULONG p1 = HandleToUlong(e1->ProcessId);
            ULONG p2 = HandleToUlong(e2->ProcessId);
            cmp = (p1 > p2) ? 1 : ((p1 < p2) ? -1 : 0);
        }
        break;
    case SM_COL_PROCESS:
        cmp = _wcsicmp(PhGetStringOrEmpty(e1->ProcessName), PhGetStringOrEmpty(e2->ProcessName));
        break;
    case SM_COL_USER:
        cmp = _wcsicmp(e1->User ? e1->User->Buffer : L"-", e2->User ? e2->User->Buffer : L"-");
        break;
    case SM_COL_DETAILS:
        {
            PCWSTR d1 = e1->RiskReason ? e1->RiskReason->Buffer : PhGetStringOrEmpty(e1->SummaryText);
            PCWSTR d2 = e2->RiskReason ? e2->RiskReason->Buffer : PhGetStringOrEmpty(e2->SummaryText);
            cmp = _wcsicmp(d1, d2);
        }
        break;
    case SM_COL_HASH_SIG:
        {
            PCWSTR h1 = e1->VtSummary ? e1->VtSummary->Buffer : PhGetStringOrEmpty(e1->SignatureInfo);
            PCWSTR h2 = e2->VtSummary ? e2->VtSummary->Buffer : PhGetStringOrEmpty(e2->SignatureInfo);
            cmp = _wcsicmp(h1, h2);
        }
        break;
    }

    if (cmp == 0)
        cmp = (e1->RecordId > e2->RecordId) ? 1 : ((e1->RecordId < e2->RecordId) ? -1 : 0);

    return context->SortDescending ? -cmp : cmp;
}

static VOID LokipSysmonUpdateHeaderSortArrow(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    HWND hdr = ListView_GetHeader(Context->ListViewHandle);
    int count;

    if (!hdr)
        return;

    count = Header_GetItemCount(hdr);
    for (int i = 0; i < count; i++)
    {
        HDITEMW hdi = { 0 };
        hdi.mask = HDI_FORMAT;
        if (Header_GetItem(hdr, i, &hdi))
        {
            hdi.fmt &= ~(HDF_SORTUP | HDF_SORTDOWN);
            if (i == Context->SortColumn)
                hdi.fmt |= Context->SortDescending ? HDF_SORTDOWN : HDF_SORTUP;
            Header_SetItem(hdr, i, &hdi);
        }
    }
}

// ============================================================================
// Sysmon Process Tree Reconstruction Dialog
// ============================================================================

typedef struct _LOKI_SM_TREE_CTX
{
    HWND WindowHandle;
    HWND TreeHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_LIST Events;
    PLOKI_SYSMON_EVENT SeedEvent;
    PPH_STRING SummaryText;
} LOKI_SM_TREE_CTX, *PLOKI_SM_TREE_CTX;

static BOOLEAN LokipSysmonSameProcess(
    _In_ PLOKI_SYSMON_EVENT A,
    _In_ PLOKI_SYSMON_EVENT B
    )
{
    if (A->ProcessGuid && B->ProcessGuid && A->ProcessGuid->Length > 0 &&
        PhEqualString(A->ProcessGuid, B->ProcessGuid, TRUE))
        return TRUE;

    return A->ProcessId && A->ProcessId == B->ProcessId &&
           A->ProcessName && B->ProcessName &&
           PhEqualString(A->ProcessName, B->ProcessName, TRUE);
}

static PLOKI_SYSMON_EVENT LokipSysmonFindCreatorEvent(
    _In_ PPH_LIST Events,
    _In_opt_ PPH_STRING Guid,
    _In_opt_ HANDLE Pid
    )
{
    if (Guid && Guid->Length > 0)
    {
        for (ULONG i = 0; i < Events->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = Events->Items[i];
            if (ev->EventId == 1 && ev->ProcessGuid && PhEqualString(ev->ProcessGuid, Guid, TRUE))
                return ev;
        }
    }

    if (Pid)
    {
        for (ULONG i = 0; i < Events->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = Events->Items[i];
            if (ev->EventId == 1 && ev->ProcessId == Pid)
                return ev;
        }
    }

    return NULL;
}

static HTREEITEM LokipInsertTreeItem(
    _In_ HWND TreeHandle,
    _In_opt_ HTREEITEM Parent,
    _In_ PCWSTR Text,
    _In_opt_ PLOKI_SYSMON_EVENT Event
    )
{
    TVINSERTSTRUCTW tvis = { 0 };
    tvis.hParent = Parent ? Parent : TVI_ROOT;
    tvis.hInsertAfter = TVI_LAST;
    tvis.item.mask = TVIF_TEXT | TVIF_PARAM;
    tvis.item.pszText = (PWSTR)Text;
    tvis.item.lParam = (LPARAM)Event;
    return TreeView_InsertItem(TreeHandle, &tvis);
}

static VOID LokipExpandTreeRecursive(
    _In_ HWND TreeHandle,
    _In_ HTREEITEM Item
    )
{
    HTREEITEM child;
    TreeView_Expand(TreeHandle, Item, TVE_EXPAND);
    child = TreeView_GetChild(TreeHandle, Item);
    while (child)
    {
        LokipExpandTreeRecursive(TreeHandle, child);
        child = TreeView_GetNextSibling(TreeHandle, child);
    }
}

static VOID LokipAddSysmonChildTreeNodes(
    _In_ HWND TreeHandle,
    _In_ PPH_LIST Events,
    _In_ HTREEITEM ParentItem,
    _In_ PLOKI_SYSMON_EVENT ProcEvent,
    _In_ ULONG Depth,
    _Inout_ PPH_STRING_BUILDER SummarySb
    )
{
    if (Depth > 6)
        return;

    // 1. Add non-ProcessCreate activity events belonging to this process (limit 25)
    ULONG actCount = 0;
    for (ULONG i = Events->Count; i > 0 && actCount < 25; i--)
    {
        PLOKI_SYSMON_EVENT ev = Events->Items[i - 1];
        if (ev->EventId == 1)
            continue;
        if (!LokipSysmonSameProcess(ev, ProcEvent))
            continue;

        actCount++;
        {
            PPH_STRING label = PhFormatString(L"[%s] %s | %s",
                ev->Severity == LokiSeverityAlert ? L"ALERT" :
                    (ev->Severity == LokiSeverityWarning ? L"WARN" : L"INFO"),
                PhGetStringOrEmpty(ev->EventName),
                ev->RiskReason ? ev->RiskReason->Buffer : PhGetStringOrEmpty(ev->SummaryText));
            LokipInsertTreeItem(TreeHandle, ParentItem, label->Buffer, ev);
            for (ULONG d = 0; d < Depth + 1; d++) PhAppendStringBuilder2(SummarySb, L"  ");
            PhAppendFormatStringBuilder(SummarySb, L"- %s\r\n", label->Buffer);
            PhDereferenceObject(label);
        }
    }

    // 2. Add child processes spawned by this process
    for (ULONG i = Events->Count; i > 0; i--)
    {
        PLOKI_SYSMON_EVENT ev = Events->Items[i - 1];
        BOOLEAN isChild = FALSE;

        if (ev->EventId != 1 || ev == ProcEvent)
            continue;

        if (ProcEvent->ProcessGuid && ev->ParentProcessGuid &&
            ProcEvent->ProcessGuid->Length > 0 &&
            PhEqualString(ProcEvent->ProcessGuid, ev->ParentProcessGuid, TRUE))
        {
            isChild = TRUE;
        }
        else if (ProcEvent->ProcessId && ev->ParentProcessId == ProcEvent->ProcessId)
        {
            isChild = TRUE;
        }

        if (isChild)
        {
            PPH_STRING label = PhFormatString(L"[PROC PID %lu] %s — %s",
                HandleToUlong(ev->ProcessId),
                PhGetStringOrEmpty(ev->ProcessName),
                PhGetStringOrEmpty(ev->CommandLine));
            HTREEITEM childNode = LokipInsertTreeItem(TreeHandle, ParentItem, label->Buffer, ev);
            for (ULONG d = 0; d < Depth + 1; d++) PhAppendStringBuilder2(SummarySb, L"  ");
            PhAppendFormatStringBuilder(SummarySb, L"+ %s\r\n", label->Buffer);
            PhDereferenceObject(label);
            LokipAddSysmonChildTreeNodes(TreeHandle, Events, childNode, ev, Depth + 1, SummarySb);
        }
    }
}

static INT_PTR CALLBACK LokipSysmonTreeDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_SM_TREE_CTX ctx;

    if (WindowMessage == WM_INITDIALOG)
    {
        ctx = (PLOKI_SM_TREE_CTX)lParam;
        ctx->WindowHandle = WindowHandle;
        PhSetWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT, ctx);
    }
    else
    {
        ctx = PhGetWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
    }

    if (!ctx)
        return FALSE;

    switch (WindowMessage)
    {
    case WM_INITDIALOG:
        {
            PPH_LIST chain = PhCreateList(8);
            PLOKI_SYSMON_EVENT rootProc = ctx->SeedEvent;
            PLOKI_SYSMON_EVENT cur;
            HTREEITEM parentNode = NULL;
            HTREEITEM focusNode = NULL;
            PH_STRING_BUILDER sumSb;

            ctx->TreeHandle = GetDlgItem(WindowHandle, IDC_SMT_TREE);
            PhSetApplicationWindowIcon(WindowHandle);
            PhSetControlTheme(ctx->TreeHandle, L"explorer");
            SetWindowTextW(WindowHandle, LOKI_STR(L"Sysmon Process & Activity Tree", L"Cây tiến trình & hoạt động Sysmon"));
            LokiApplyDialogText(WindowHandle, IDC_SMT_EXPAND, L"Expand All", L"Mở rộng hết");
            LokiApplyDialogText(WindowHandle, IDC_SMT_COPY, L"Copy Summary", L"Chép tóm tắt");
            LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");

            // Find Event 1 creator for SeedEvent if SeedEvent isn't Event 1
            if (rootProc->EventId != 1)
            {
                PLOKI_SYSMON_EVENT creator = LokipSysmonFindCreatorEvent(ctx->Events, rootProc->ProcessGuid, rootProc->ProcessId);
                if (creator)
                    rootProc = creator;
            }

            // Walk upwards through ancestors (up to 8 levels)
            cur = rootProc;
            for (ULONG depth = 0; depth < 8 && cur; depth++)
            {
                PhInsertItemList(chain, 0, cur);
                cur = LokipSysmonFindCreatorEvent(ctx->Events, cur->ParentProcessGuid, cur->ParentProcessId);
                if (cur)
                {
                    BOOLEAN seen = FALSE;
                    for (ULONG j = 0; j < chain->Count; j++)
                    {
                        if (chain->Items[j] == cur) { seen = TRUE; break; }
                    }
                    if (seen) break;
                }
            }

            PhInitializeStringBuilder(&sumSb, 1024);
            for (ULONG i = 0; i < chain->Count; i++)
            {
                PLOKI_SYSMON_EVENT nodeEv = chain->Items[i];
                PPH_STRING label = PhFormatString(L"[PID %lu] %s — %s",
                    HandleToUlong(nodeEv->ProcessId),
                    PhGetStringOrEmpty(nodeEv->ProcessName),
                    PhGetStringOrEmpty(nodeEv->CommandLine ? nodeEv->CommandLine : nodeEv->ImagePath));
                parentNode = LokipInsertTreeItem(ctx->TreeHandle, parentNode, label->Buffer, nodeEv);
                for (ULONG d = 0; d < i; d++) PhAppendStringBuilder2(&sumSb, L"  ");
                PhAppendFormatStringBuilder(&sumSb, L"%s\r\n", label->Buffer);
                PhDereferenceObject(label);
                focusNode = parentNode;
            }

            if (parentNode && chain->Count > 0)
            {
                PLOKI_SYSMON_EVENT leaf = chain->Items[chain->Count - 1];
                LokipAddSysmonChildTreeNodes(ctx->TreeHandle, ctx->Events, parentNode, leaf, chain->Count, &sumSb);
            }

            ctx->SummaryText = PhFinalStringBuilderString(&sumSb);
            PhDereferenceObject(chain);

            if (TreeView_GetRoot(ctx->TreeHandle))
                LokipExpandTreeRecursive(ctx->TreeHandle, TreeView_GetRoot(ctx->TreeHandle));
            if (focusNode)
                TreeView_SelectItem(ctx->TreeHandle, focusNode);

            PhInitializeLayoutManager(&ctx->LayoutManager, WindowHandle);
            PhAddLayoutItem(&ctx->LayoutManager, ctx->TreeHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_SMT_DETAIL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_SMT_EXPAND), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_SMT_COPY), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhCenterWindow(WindowHandle, GetParent(WindowHandle));
            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
        }
        return TRUE;
    case WM_DESTROY:
        PhDeleteLayoutManager(&ctx->LayoutManager);
        PhClearReference(&ctx->SummaryText);
        PhRemoveWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
        break;
    case WM_SIZE:
        PhLayoutManagerLayout(&ctx->LayoutManager);
        break;
    case WM_COMMAND:
        switch (GET_WM_COMMAND_ID(wParam, lParam))
        {
        case IDCANCEL:
        case IDOK:
            EndDialog(WindowHandle, IDOK);
            return TRUE;
        case IDC_SMT_EXPAND:
            if (TreeView_GetRoot(ctx->TreeHandle))
                LokipExpandTreeRecursive(ctx->TreeHandle, TreeView_GetRoot(ctx->TreeHandle));
            break;
        case IDC_SMT_COPY:
            if (ctx->SummaryText)
                LokiCopyTextToClipboard(WindowHandle, ctx->SummaryText->Buffer);
            break;
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR hdr = (LPNMHDR)lParam;
            if (hdr->hwndFrom == ctx->TreeHandle && hdr->code == TVN_SELCHANGEDW)
            {
                LPNMTREEVIEWW nmtv = (LPNMTREEVIEWW)lParam;
                PLOKI_SYSMON_EVENT ev = (PLOKI_SYSMON_EVENT)nmtv->itemNew.lParam;
                PhSetDialogItemText(WindowHandle, IDC_SMT_DETAIL, ev && ev->DetailText ? ev->DetailText->Buffer : L"");
            }
        }
        break;
    }

    return FALSE;
}

static VOID LokipShowSysmonProcessTree(
    _In_ PLOKI_SYSMON_CTX Context,
    _In_ PLOKI_SYSMON_EVENT SeedEvent
    )
{
    LOKI_SM_TREE_CTX ctx = { 0 };
    if (!Context->AllEvents || !SeedEvent)
        return;

    ctx.Events = Context->AllEvents;
    ctx.SeedEvent = SeedEvent;

    DialogBoxParamW(
        PluginInstance->DllBase,
        MAKEINTRESOURCEW(IDD_LOKISYSMONTREE),
        Context->WindowHandle,
        LokipSysmonTreeDlgProc,
        (LPARAM)&ctx
        );
}

// ============================================================================
// UI Population, VT Batch Lookup, Export & Header Context Menu
// ============================================================================

static PLOKI_SYSMON_EVENT LokipSysmonGetSelected(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    LONG idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED | LVNI_FOCUSED);
    PVOID param = NULL;

    if (idx == INT_ERROR)
        idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED);
    if (idx == INT_ERROR)
        return NULL;

    if (PhGetListViewItemParam(Context->ListViewHandle, idx, &param))
        return (PLOKI_SYSMON_EVENT)param;

    return NULL;
}

static VOID LokipSysmonUpdateDetailAndButtons(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(Context);
    BOOLEAN hasLivePid = FALSE;
    BOOLEAN hasPath = FALSE;
    BOOLEAN hasHash = FALSE;
    BOOLEAN hasIp = FALSE;

    if (ev)
    {
        PhSetDialogItemText(Context->WindowHandle, IDC_SM_DETAIL, PhGetStringOrEmpty(ev->DetailText));

        if (ev->ProcessId)
        {
            PPH_PROCESS_ITEM proc = PhReferenceProcessItem(ev->ProcessId);
            if (proc)
            {
                hasLivePid = !(proc->State & PH_PROCESS_ITEM_REMOVED);
                PhDereferenceObject(proc);
            }
        }

        hasPath = (!PhIsNullOrEmptyString(ev->ImagePath) && PhDoesFileExistWin32(ev->ImagePath->Buffer)) ||
                  (!PhIsNullOrEmptyString(ev->TargetPath) && PhDoesFileExistWin32(ev->TargetPath->Buffer));
        hasHash = !PhIsNullOrEmptyString(ev->LookupHash) || hasPath;
        hasIp = !PhIsNullOrEmptyString(ev->RemoteIp);
    }
    else
    {
        PhSetDialogItemText(Context->WindowHandle, IDC_SM_DETAIL,
            LOKI_STR(
                L"Select an event above to inspect process, command line, script block, hashes, network, or XML details.",
                L"Chọn một sự kiện ở trên để xem chi tiết tiến trình, dòng lệnh, ScriptBlock, hash, mạng hoặc XML."
                ));
    }

    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_GOTO), hasLivePid);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_PROC_TREE), ev != NULL && ev->ChannelType == LokiChannelSysmon);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_OPEN_LOC), hasPath);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_SCAN_LOKI), hasPath || (ev && !PhIsNullOrEmptyString(ev->ImagePath)));
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_CHECK_VT), hasHash);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_VT_BATCH), !Context->VtChecking && Context->VisibleEvents && Context->VisibleEvents->Count > 0);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_NETINTEL), hasIp);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_COPY_XML), ev != NULL);
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_EXPORT), Context->VisibleEvents && Context->VisibleEvents->Count > 0);
}

static VOID LokipSysmonPopulateList(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    ULONG alerts = 0;
    ULONG warnings = 0;

    PhClearReference(&Context->VisibleEvents);
    Context->VisibleEvents = PhCreateList(128);

    if (Context->AllEvents)
    {
        for (ULONG i = 0; i < Context->AllEvents->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = Context->AllEvents->Items[i];
            if (!LokipSysmonMatchesEventFilter(ev, Context->EventGroupFilter, Context->FilterColumn, Context->SuspiciousOnly, Context->FilterText))
                continue;
            PhAddItemList(Context->VisibleEvents, ev);
        }
    }

    if (Context->SortColumn >= 0 && Context->VisibleEvents->Count > 1)
    {
        qsort_s(
            Context->VisibleEvents->Items,
            Context->VisibleEvents->Count,
            sizeof(PVOID),
            LokipSysmonCompareEvents,
            Context
            );
    }

    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(Context->ListViewHandle);

    for (ULONG i = 0; i < Context->VisibleEvents->Count; i++)
    {
        PLOKI_SYSMON_EVENT ev = Context->VisibleEvents->Items[i];
        WCHAR pidBuf[32];
        PCWSTR sevLabel;
        INT idx;

        if (ev->Severity == LokiSeverityAlert)
        {
            alerts++;
            sevLabel = L"ALERT";
        }
        else if (ev->Severity == LokiSeverityWarning)
        {
            warnings++;
            sevLabel = L"WARN";
        }
        else
        {
            sevLabel = L"INFO";
        }

        if (ev->ProcessId)
            swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(ev->ProcessId));
        else
            wcscpy_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"-");

        idx = PhAddListViewItem(Context->ListViewHandle, MAXINT, sevLabel, ev);
        PhSetListViewSubItem(Context->ListViewHandle, idx, SM_COL_TIME, PhGetStringOrEmpty(ev->TimeText));
        PhSetListViewSubItem(Context->ListViewHandle, idx, SM_COL_EVENT, PhGetStringOrEmpty(ev->EventName));
        PhSetListViewSubItem(Context->ListViewHandle, idx, SM_COL_PID, pidBuf);
        PhSetListViewSubItem(Context->ListViewHandle, idx, SM_COL_PROCESS, PhGetStringOrEmpty(ev->ProcessName));
        PhSetListViewSubItem(Context->ListViewHandle, idx, SM_COL_USER, ev->User ? ev->User->Buffer : L"-");
        PhSetListViewSubItem(Context->ListViewHandle, idx, SM_COL_DETAILS,
            ev->RiskReason ? ev->RiskReason->Buffer : PhGetStringOrEmpty(ev->SummaryText));
        PhSetListViewSubItem(Context->ListViewHandle, idx, SM_COL_HASH_SIG,
            ev->VtSummary ? ev->VtSummary->Buffer : PhGetStringOrEmpty(ev->SignatureInfo));
    }

    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, TRUE, 0);
    LokipSysmonUpdateHeaderSortArrow(Context);
    LokipSysmonUpdateDetailAndButtons(Context);

    if (Context->LastErrorText)
    {
        PhSetDialogItemText(Context->WindowHandle, IDC_SM_STATUS, Context->LastErrorText->Buffer);
    }
    else
    {
        PPH_STRING status = PhFormatString(
            LOKI_STR(
                L"[%s] Showing %lu events (Alert: %lu, Warn: %lu) out of %lu loaded (Total in log: %llu).",
                L"[%s] Đang hiện %lu sự kiện (Alert: %lu, Warn: %lu) trên %lu đã tải (Tổng trong log: %llu)."
                ),
            LokipChannelNameFromType(Context->ChannelType),
            Context->VisibleEvents->Count,
            alerts,
            warnings,
            Context->AllEvents ? Context->AllEvents->Count : 0,
            (unsigned long long)Context->TotalLogRecords
            );
        PhSetDialogItemText(Context->WindowHandle, IDC_SM_STATUS, status->Buffer);
        PhDereferenceObject(status);
    }
}

static VOID LokipSysmonStartLoad(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    PLOKI_SYSMON_WORKER_ARGS args;
    HANDLE threadHandle;

    if (Context->Loading)
        return;

    PhMoveReference(&Context->SourceText, PhGetWindowText(GetDlgItem(Context->WindowHandle, IDC_SM_SOURCE_EDIT)));
    {
        PH_STRINGREF emptyRef = PH_STRINGREF_INIT(L"");
        PhSetStringSetting2(SETTING_NAME_SYSMON_SOURCE, Context->SourceText ? &Context->SourceText->sr : &emptyRef);
    }
    PhSetIntegerSetting(SETTING_NAME_SYSMON_MAX_EVENTS, Context->MaxEvents);

    Context->Loading = TRUE;
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_REFRESH), FALSE);
    {
        PPH_STRING msg = PhFormatString(
            LOKI_STR(L"Querying %s...", L"Đang đọc log %s..."),
            LokipChannelNameFromType(Context->ChannelType));
        PhSetDialogItemText(Context->WindowHandle, IDC_SM_STATUS, msg->Buffer);
        PhDereferenceObject(msg);
    }

    args = PhAllocateZero(sizeof(LOKI_SYSMON_WORKER_ARGS));
    args->NotifyWindow = Context->WindowHandle;
    args->SourceText = Context->SourceText ? PhReferenceObject(Context->SourceText) : NULL;
    args->ChannelType = Context->ChannelType;
    args->TimeRangeIndex = Context->TimeRangeIndex;
    args->EventGroupFilter = Context->EventGroupFilter;
    args->MaxEvents = Context->MaxEvents;

    threadHandle = PhCreateThread(0, LokipSysmonLoadWorker, args);
    if (threadHandle)
        NtClose(threadHandle);
    else
    {
        PhClearReference(&args->SourceText);
        PhFree(args);
        Context->Loading = FALSE;
        EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_REFRESH), TRUE);
    }
}

typedef struct _LOKI_SM_VT_WORK
{
    HWND NotifyWindow;
    PPH_LIST Hashes;
} LOKI_SM_VT_WORK, *PLOKI_SM_VT_WORK;

typedef struct _LOKI_SM_VT_RESULT
{
    ULONG CheckedCount;
    ULONG MaliciousCount;
    PPH_STRING ErrorMessage;
} LOKI_SM_VT_RESULT, *PLOKI_SM_VT_RESULT;

static NTSTATUS NTAPI LokipSysmonVtBatchWorker(
    _In_ PVOID Parameter
    )
{
    PLOKI_SM_VT_WORK work = Parameter;
    PLOKI_SM_VT_RESULT res = PhAllocateZero(sizeof(LOKI_SM_VT_RESULT));
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    for (ULONG i = 0; i < work->Hashes->Count; i++)
    {
        PPH_STRING hash = work->Hashes->Items[i];
        PPH_STRING summary = NULL;
        BOOLEAN mal = FALSE;
        PPH_STRING err = NULL;

        if (LokiVtLookupFileHash(hash->Buffer, &summary, &mal, &err))
        {
            res->CheckedCount++;
            if (mal)
                res->MaliciousCount++;
            PhClearReference(&summary);
        }
        else if (err && !res->ErrorMessage)
        {
            res->ErrorMessage = err;
            err = NULL;
            break;
        }
        PhClearReference(&err);
    }

    HWND notifyWnd = work->NotifyWindow;
    for (ULONG i = 0; i < work->Hashes->Count; i++)
        PhDereferenceObject(work->Hashes->Items[i]);
    PhDereferenceObject(work->Hashes);
    PhFree(work);

    if (IsWindow(notifyWnd))
    {
        PostMessageW(notifyWnd, WM_LOKI_VT_HASH_DONE, 0, (LPARAM)res);
    }
    else
    {
        PhClearReference(&res->ErrorMessage);
        PhFree(res);
    }

    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

static VOID LokipSysmonStartVtBatch(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    PPH_LIST uniqueHashes;
    PLOKI_SYSMON_EVENT sel;
    PLOKI_SM_VT_WORK work;
    HANDLE th;

    if (Context->VtChecking || !Context->VisibleEvents || Context->VisibleEvents->Count == 0)
        return;

    uniqueHashes = PhCreateList(16);
    sel = LokipSysmonGetSelected(Context);
    if (sel && !PhIsNullOrEmptyString(sel->LookupHash))
        PhAddItemList(uniqueHashes, PhReferenceObject(sel->LookupHash));

    for (ULONG i = 0; i < Context->VisibleEvents->Count && uniqueHashes->Count < 15; i++)
    {
        PLOKI_SYSMON_EVENT ev = Context->VisibleEvents->Items[i];
        BOOLEAN dup = FALSE;
        if (PhIsNullOrEmptyString(ev->LookupHash))
            continue;
        for (ULONG j = 0; j < uniqueHashes->Count; j++)
        {
            if (PhEqualString(uniqueHashes->Items[j], ev->LookupHash, TRUE))
            {
                dup = TRUE;
                break;
            }
        }
        if (!dup)
            PhAddItemList(uniqueHashes, PhReferenceObject(ev->LookupHash));
    }

    if (uniqueHashes->Count == 0)
    {
        PhDereferenceObject(uniqueHashes);
        PhShowInformation2(Context->WindowHandle, L"VirusTotal API", L"%s",
            LOKI_STR(L"No hashes available in the visible events.", L"Không có mã băm (hash) nào trong các sự kiện đang hiển thị."));
        return;
    }

    Context->VtChecking = TRUE;
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_VT_BATCH), FALSE);
    PhSetDialogItemText(Context->WindowHandle, IDC_SM_STATUS,
        LOKI_STR(L"Querying VirusTotal API v3 for visible hashes...", L"Đang tra cứu VirusTotal API v3 cho các hash..."));

    work = PhAllocateZero(sizeof(LOKI_SM_VT_WORK));
    work->NotifyWindow = Context->WindowHandle;
    work->Hashes = uniqueHashes;

    th = PhCreateThread(0, LokipSysmonVtBatchWorker, work);
    if (th)
        NtClose(th);
    else
    {
        for (ULONG i = 0; i < uniqueHashes->Count; i++)
            PhDereferenceObject(uniqueHashes->Items[i]);
        PhDereferenceObject(uniqueHashes);
        PhFree(work);
        Context->VtChecking = FALSE;
        EnableWindow(GetDlgItem(Context->WindowHandle, IDC_SM_VT_BATCH), TRUE);
    }
}

static PPH_STRING LokipSysmonResolveBestLocalPath(
    _In_ PLOKI_SYSMON_EVENT Ev
    )
{
    if (!PhIsNullOrEmptyString(Ev->ImagePath) && PhDoesFileExistWin32(Ev->ImagePath->Buffer))
        return PhReferenceObject(Ev->ImagePath);
    if (!PhIsNullOrEmptyString(Ev->TargetPath) && PhDoesFileExistWin32(Ev->TargetPath->Buffer))
        return PhReferenceObject(Ev->TargetPath);
    return NULL;
}

static VOID LokipSysmonOpenVtWeb(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(Context);
    PPH_STRING hash = NULL;
    PPH_STRING url;

    if (!ev)
        return;

    if (!PhIsNullOrEmptyString(ev->LookupHash))
    {
        hash = PhReferenceObject(ev->LookupHash);
    }
    else
    {
        PPH_STRING localPath = LokipSysmonResolveBestLocalPath(ev);
        if (localPath)
        {
            LokiComputeFileSha256(localPath->Buffer, &hash);
            PhDereferenceObject(localPath);
        }
    }

    if (PhIsNullOrEmptyString(hash))
    {
        PhShowInformation2(Context->WindowHandle, L"Sysmon VirusTotal", L"%s",
            LOKI_STR(L"No hash or local file available for this event.", L"Không có mã băm hoặc tệp cục bộ cho sự kiện này."));
        PhClearReference(&hash);
        return;
    }

    url = PhFormatString(L"https://www.virustotal.com/gui/file/%s", hash->Buffer);
    PhShellExecute(Context->WindowHandle, url->Buffer, NULL);
    PhDereferenceObject(url);
    PhDereferenceObject(hash);
}

static VOID LokipSysmonAppendCsvCell(
    _Inout_ PPH_STRING_BUILDER Builder,
    _In_opt_ PCWSTR Text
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

static VOID LokipSysmonExportCsv(
    _In_ PLOKI_SYSMON_CTX Context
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

    if (!Context->VisibleEvents || Context->VisibleEvents->Count == 0)
        return;

    fileDialog = PhCreateSaveFileDialog();
    PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));
    PhSetFileDialogFileName(fileDialog, L"LokiEventLogs.csv");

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
        static const PH_STRINGREF header = PH_STRINGREF_INIT(L"Severity,Time,Event,PID,Process,User,Risk,Image,Target,Summary,Hashes\r\n");

        PhWriteFileStream(fileStream, (PVOID)utf8Bom, sizeof(utf8Bom));
        PhWriteStringAsUtf8FileStream(fileStream, (PPH_STRINGREF)&header);

        for (ULONG i = 0; i < Context->VisibleEvents->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = Context->VisibleEvents->Items[i];
            PCWSTR sev = ev->Severity == LokiSeverityAlert ? L"ALERT" :
                (ev->Severity == LokiSeverityWarning ? L"WARN" : L"INFO");
            WCHAR pidBuf[32];
            PH_STRING_BUILDER row;
            PPH_STRING line;

            swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(ev->ProcessId));
            PhInitializeStringBuilder(&row, 512);
            LokipSysmonAppendCsvCell(&row, sev);
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->TimeText));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->EventName));
            PhAppendCharStringBuilder(&row, L',');
            PhAppendStringBuilder2(&row, pidBuf);
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->ProcessName));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->User));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->RiskReason));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->ImagePath));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->TargetPath));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->SummaryText));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->Hashes));
            PhAppendStringBuilder2(&row, L"\r\n");

            line = PhFinalStringBuilderString(&row);
            PhWriteStringAsUtf8FileStream(fileStream, &line->sr);
            PhDereferenceObject(line);
        }

        PhDereferenceObject(fileStream);
    }

    PhDereferenceObject(fileName);
}

static VOID LokipSysmonShowContextMenu(
    _In_ PLOKI_SYSMON_CTX Context,
    _In_ POINT Point
    )
{
    PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(Context);
    PPH_EMENU menu;
    PPH_EMENU_ITEM item;
    BOOLEAN hasLivePid = FALSE;
    BOOLEAN hasPath = FALSE;
    BOOLEAN hasHash = FALSE;
    BOOLEAN hasIp = FALSE;

    if (!ev)
        return;

    if (ev->ProcessId)
    {
        PPH_PROCESS_ITEM proc = PhReferenceProcessItem(ev->ProcessId);
        if (proc)
        {
            hasLivePid = !(proc->State & PH_PROCESS_ITEM_REMOVED);
            PhDereferenceObject(proc);
        }
    }

    {
        PPH_STRING localPath = LokipSysmonResolveBestLocalPath(ev);
        hasPath = localPath != NULL;
        PhClearReference(&localPath);
    }
    hasHash = !PhIsNullOrEmptyString(ev->LookupHash) || hasPath;
    hasIp = !PhIsNullOrEmptyString(ev->RemoteIp);

    menu = PhCreateEMenu();
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_GOTO, LOKI_STR(L"Go to Process", L"Đi tới Tiến trình"), NULL, NULL);
        if (!hasLivePid) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_PROC_TREE, LOKI_STR(L"View Sysmon Process Tree...", L"Xem cây tiến trình Sysmon..."), NULL, NULL);
        if (ev->ChannelType != LokiChannelSysmon) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_OPEN_LOC, LOKI_STR(L"Open File Location", L"Mở thư mục tệp"), NULL, NULL);
        if (!hasPath) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_SCAN_LOKI, LOKI_STR(L"Scan Target Dir with Loki...", L"Quét thư mục bằng Loki..."), NULL, NULL);
        if (!hasPath && PhIsNullOrEmptyString(ev->ImagePath)) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }
    PhInsertEMenuItem(menu, PhCreateEMenuSeparator(), ULONG_MAX);
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_CHECK_VT_API, LOKI_STR(L"Check Hash via VT API", L"Kiểm tra Hash qua VT API"), NULL, NULL);
        if (PhIsNullOrEmptyString(ev->LookupHash)) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_CHECK_VT_WEB, LOKI_STR(L"Open Hash on VirusTotal Web", L"Mở Hash trên VirusTotal Web"), NULL, NULL);
        if (!hasHash) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_NETINTEL, LOKI_STR(L"Inspect Remote IP (Net Intel)...", L"Kiểm tra IP đích (Net Intel)..."), NULL, NULL);
        if (!hasIp) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }
    PhInsertEMenuItem(menu, PhCreateEMenuSeparator(), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, IDM_SM_COPY_DETAIL, LOKI_STR(L"Copy Event Details", L"Sao chép chi tiết sự kiện"), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, IDM_SM_COPY_XML, LOKI_STR(L"Copy Raw XML", L"Sao chép XML gốc"), NULL, NULL), ULONG_MAX);
    {
        PPH_EMENU_ITEM m = PhCreateEMenuItem(0, IDM_SM_COPY_HASH, LOKI_STR(L"Copy Hash", L"Sao chép Hash"), NULL, NULL);
        if (PhIsNullOrEmptyString(ev->LookupHash)) PhSetDisabledEMenuItem(m);
        PhInsertEMenuItem(menu, m, ULONG_MAX);
    }

    item = PhShowEMenu(menu, Context->WindowHandle, PH_EMENU_SHOW_LEFTRIGHT, PH_ALIGN_LEFT | PH_ALIGN_TOP, Point.x, Point.y);
    if (item)
    {
        switch (item->Id)
        {
        case IDM_SM_GOTO:
            SendMessageW(Context->WindowHandle, WM_COMMAND, MAKEWPARAM(IDC_SM_GOTO, BN_CLICKED), 0);
            break;
        case IDM_SM_PROC_TREE:
            LokipShowSysmonProcessTree(Context, ev);
            break;
        case IDM_SM_OPEN_LOC:
            SendMessageW(Context->WindowHandle, WM_COMMAND, MAKEWPARAM(IDC_SM_OPEN_LOC, BN_CLICKED), 0);
            break;
        case IDM_SM_SCAN_LOKI:
            SendMessageW(Context->WindowHandle, WM_COMMAND, MAKEWPARAM(IDC_SM_SCAN_LOKI, BN_CLICKED), 0);
            break;
        case IDM_SM_CHECK_VT_API:
            LokipSysmonStartVtBatch(Context);
            break;
        case IDM_SM_CHECK_VT_WEB:
            LokipSysmonOpenVtWeb(Context);
            break;
        case IDM_SM_NETINTEL:
            SendMessageW(Context->WindowHandle, WM_COMMAND, MAKEWPARAM(IDC_SM_NETINTEL, BN_CLICKED), 0);
            break;
        case IDM_SM_COPY_DETAIL:
            if (ev->DetailText)
                LokiCopyTextToClipboard(Context->WindowHandle, ev->DetailText->Buffer);
            break;
        case IDM_SM_COPY_XML:
            if (ev->RawXml)
                LokiCopyTextToClipboard(Context->WindowHandle, ev->RawXml->Buffer);
            break;
        case IDM_SM_COPY_HASH:
            if (ev->LookupHash)
                LokiCopyTextToClipboard(Context->WindowHandle, ev->LookupHash->Buffer);
            break;
        }
    }

    PhDestroyEMenu(menu);
}

typedef struct _LOKI_HDR_VAL_COUNT
{
    PPH_STRING Value;
    ULONG Count;
} LOKI_HDR_VAL_COUNT, *PLOKI_HDR_VAL_COUNT;

static int __cdecl LokipCmpHdrValCount(
    const void *A,
    const void *B
    )
{
    const LOKI_HDR_VAL_COUNT *va = *(const PLOKI_HDR_VAL_COUNT *)A;
    const LOKI_HDR_VAL_COUNT *vb = *(const PLOKI_HDR_VAL_COUNT *)B;
    if (va->Count != vb->Count)
        return (vb->Count > va->Count) ? 1 : -1;
    return _wcsicmp(va->Value->Buffer, vb->Value->Buffer);
}

static PCWSTR LokipSysmonColumnDisplayName(
    _In_ ULONG Col
    )
{
    switch (Col)
    {
    case SM_COL_SEVERITY: return LOKI_STR(L"Level", L"Mức độ");
    case SM_COL_TIME: return LOKI_STR(L"Time", L"Thời gian");
    case SM_COL_EVENT: return LOKI_STR(L"Event ID", L"Mã sự kiện");
    case SM_COL_PID: return L"PID";
    case SM_COL_PROCESS: return LOKI_STR(L"Process", L"Tiến trình");
    case SM_COL_USER: return LOKI_STR(L"User", L"Người dùng");
    case SM_COL_DETAILS: return LOKI_STR(L"Details / Cmd", L"Chi tiết / Lệnh");
    case SM_COL_HASH_SIG: return LOKI_STR(L"Hash / VT / Sig", L"Hash / VT / Chữ ký");
    default: return L"";
    }
}

static VOID LokipSysmonShowHeaderFilterMenu(
    _In_ PLOKI_SYSMON_CTX Context,
    _In_ ULONG Col,
    _In_ POINT ScreenPt
    )
{
    PPH_EMENU menu;
    PPH_EMENU_ITEM picked;
    PPH_LIST counts = PhCreateList(32);
    PCWSTR colName = LokipSysmonColumnDisplayName(Col);

    if (Context->AllEvents)
    {
        for (ULONG i = 0; i < Context->AllEvents->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = Context->AllEvents->Items[i];
            WCHAR buf[64];
            PCWSTR val = LokipSysmonColText(ev, Col, buf, RTL_NUMBER_OF(buf));
            BOOLEAN found = FALSE;

            if (!val || !val[0] || wcscmp(val, L"-") == 0)
                continue;

            for (ULONG j = 0; j < counts->Count; j++)
            {
                PLOKI_HDR_VAL_COUNT c = counts->Items[j];
                if (PhEqualString2(c->Value, val, TRUE))
                {
                    c->Count++;
                    found = TRUE;
                    break;
                }
            }

            if (!found && counts->Count < 128)
            {
                PLOKI_HDR_VAL_COUNT c = PhAllocateZero(sizeof(LOKI_HDR_VAL_COUNT));
                c->Value = PhCreateString(val);
                c->Count = 1;
                PhAddItemList(counts, c);
            }
        }
    }

    if (counts->Count > 1)
        qsort(counts->Items, counts->Count, sizeof(PVOID), LokipCmpHdrValCount);

    menu = PhCreateEMenu();
    {
        PPH_STRING lbl = PhFormatString(LOKI_STR(L"Filter by column [%s]...", L"Lọc theo cột [%s]..."), colName);
        PhInsertEMenuItem(menu, PhCreateEMenuItem(0, IDM_SM_HDR_FILTER_COL, lbl->Buffer, NULL, NULL), ULONG_MAX);
        PhDereferenceObject(lbl);
    }
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, IDM_SM_HDR_SORT_ASC, LOKI_STR(L"Sort Ascending", L"Sắp xếp tăng dần"), NULL, NULL), ULONG_MAX);
    PhInsertEMenuItem(menu, PhCreateEMenuItem(0, IDM_SM_HDR_SORT_DESC, LOKI_STR(L"Sort Descending", L"Sắp xếp giảm dần"), NULL, NULL), ULONG_MAX);

    if (Context->FilterColumn != 0 || !PhIsNullOrEmptyString(Context->FilterText))
        PhInsertEMenuItem(menu, PhCreateEMenuItem(0, IDM_SM_HDR_CLEAR_FILTER, LOKI_STR(L"Clear Column Filter", L"Xóa lọc cột"), NULL, NULL), ULONG_MAX);

    if (counts->Count > 0)
    {
        ULONG limit = min(counts->Count, LOKI_SM_MAX_HDR_VALUES);
        PhInsertEMenuItem(menu, PhCreateEMenuSeparator(), ULONG_MAX);
        {
            PPH_EMENU_ITEM hdr = PhCreateEMenuItem(0, 0, LOKI_STR(L"Quick filter value:", L"Lọc nhanh giá trị:"), NULL, NULL);
            PhSetDisabledEMenuItem(hdr);
            PhInsertEMenuItem(menu, hdr, ULONG_MAX);
        }

        for (ULONG i = 0; i < limit; i++)
        {
            PLOKI_HDR_VAL_COUNT c = counts->Items[i];
            WCHAR shortVal[68];
            PPH_STRING itemLbl;

            if (c->Value->Length / sizeof(WCHAR) > 60)
            {
                wcsncpy_s(shortVal, RTL_NUMBER_OF(shortVal), c->Value->Buffer, 60);
                wcscat_s(shortVal, RTL_NUMBER_OF(shortVal), L"...");
            }
            else
            {
                wcscpy_s(shortVal, RTL_NUMBER_OF(shortVal), c->Value->Buffer);
            }

            itemLbl = PhFormatString(L"%s (%lu)", shortVal, c->Count);
            PhInsertEMenuItem(menu, PhCreateEMenuItem(0, IDM_SM_HDR_VALUE_BASE + i, itemLbl->Buffer, NULL, NULL), ULONG_MAX);
            PhDereferenceObject(itemLbl);
        }
    }

    picked = PhShowEMenu(menu, Context->WindowHandle, PH_EMENU_SHOW_LEFTRIGHT, PH_ALIGN_LEFT | PH_ALIGN_TOP, ScreenPt.x, ScreenPt.y);
    if (picked)
    {
        if (picked->Id == IDM_SM_HDR_FILTER_COL)
        {
            Context->FilterColumn = Col + 1;
            ComboBox_SetCurSel(GetDlgItem(Context->WindowHandle, IDC_SM_FILTER_COL), (int)Context->FilterColumn);
            SetFocus(GetDlgItem(Context->WindowHandle, IDC_SM_FILTER_TEXT));
            LokipSysmonPopulateList(Context);
        }
        else if (picked->Id == IDM_SM_HDR_SORT_ASC || picked->Id == IDM_SM_HDR_SORT_DESC)
        {
            Context->SortColumn = (LONG)Col;
            Context->SortDescending = (picked->Id == IDM_SM_HDR_SORT_DESC);
            LokipSysmonPopulateList(Context);
        }
        else if (picked->Id == IDM_SM_HDR_CLEAR_FILTER)
        {
            Context->FilterColumn = 0;
            ComboBox_SetCurSel(GetDlgItem(Context->WindowHandle, IDC_SM_FILTER_COL), 0);
            PhSetDialogItemText(Context->WindowHandle, IDC_SM_FILTER_TEXT, L"");
            PhClearReference(&Context->FilterText);
            LokipSysmonPopulateList(Context);
        }
        else if (picked->Id >= IDM_SM_HDR_VALUE_BASE && picked->Id < IDM_SM_HDR_VALUE_BASE + counts->Count)
        {
            PLOKI_HDR_VAL_COUNT c = counts->Items[picked->Id - IDM_SM_HDR_VALUE_BASE];
            Context->FilterColumn = Col + 1;
            ComboBox_SetCurSel(GetDlgItem(Context->WindowHandle, IDC_SM_FILTER_COL), (int)Context->FilterColumn);
            PhMoveReference(&Context->FilterText, PhReferenceObject(c->Value));
            PhSetDialogItemText(Context->WindowHandle, IDC_SM_FILTER_TEXT, c->Value->Buffer);
            LokipSysmonPopulateList(Context);
        }
    }

    PhDestroyEMenu(menu);

    for (ULONG i = 0; i < counts->Count; i++)
    {
        PLOKI_HDR_VAL_COUNT c = counts->Items[i];
        PhClearReference(&c->Value);
        PhFree(c);
    }
    PhDereferenceObject(counts);
}

static VOID LokipSysmonConfigureIocFile(
    _In_ PLOKI_SYSMON_CTX Context
    )
{
    static PH_FILETYPE_FILTER filters[] =
    {
        { L"IOC / Rule text files (*.txt;*.ioc)", L"*.txt;*.ioc" },
        { L"All files (*.*)", L"*.*" }
    };
    PVOID dlg = PhCreateOpenFileDialog();
    PPH_STRING cur = PhGetStringSetting(SETTING_NAME_CUSTOM_IOC_FILE);

    PhSetFileDialogFilter(dlg, filters, RTL_NUMBER_OF(filters));
    if (!PhIsNullOrEmptyString(cur))
        PhSetFileDialogFileName(dlg, cur->Buffer);
    PhClearReference(&cur);

    if (PhShowFileDialog(Context->WindowHandle, dlg))
    {
        PPH_STRING path = PhGetFileDialogFileName(dlg);
        if (!PhIsNullOrEmptyString(path))
        {
            PhSetStringSetting2(SETTING_NAME_CUSTOM_IOC_FILE, &path->sr);
            LokiSysmonReloadIocRules();
            if (Context->AllEvents)
            {
                for (ULONG i = 0; i < Context->AllEvents->Count; i++)
                    LokipApplyCustomIocToEvent(Context->AllEvents->Items[i]);
            }
            LokipSysmonPopulateList(Context);
        }
        PhClearReference(&path);
    }
    PhFreeFileDialog(dlg);
}

static VOID LokipSysmonApplyLanguage(
    _In_ HWND WindowHandle
    )
{
    SetWindowTextW(WindowHandle, LOKI_STR(L"Loki Scanner - Server Event & Sysmon Log Analyzer", L"Loki Scanner - Đọc & Phân tích Log Sysmon / Máy chủ"));
    LokiApplyDialogText(WindowHandle, IDC_SM_SOURCE_LABEL, L"Source:", L"Nguồn:");
    Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_SM_SOURCE_EDIT),
        LOKI_STR(L"Empty = Local Host, or Server Name / .evtx path", L"Trống = Máy này, hoặc Tên máy chủ / .evtx"));
    LokiApplyDialogText(WindowHandle, IDC_SM_BROWSE_EVTX, L".evtx...", L".evtx...");
    LokiApplyDialogText(WindowHandle, IDC_SM_RESET_LOCAL, L"Local", L"Máy này");
    LokiApplyDialogText(WindowHandle, IDC_SM_REFRESH, L"Refresh", L"Làm mới");
    LokiApplyDialogText(WindowHandle, IDC_SM_IOC_RULES, L"IOC...", L"IOC...");
    LokiApplyDialogText(WindowHandle, IDC_SM_AUTO_REFRESH, L"Auto", L"Tự động");
    LokiApplyDialogText(WindowHandle, IDC_SM_SUSPICIOUS_ONLY, L"Suspicious only", L"Chỉ cảnh báo");
    Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_SM_FILTER_TEXT),
        LOKI_STR(L"Filter (pid:, event:, !exclude)... Right-click header to filter",
                 L"Lọc (pid:, event:, !loại_trừ)... Chuột phải tiêu đề cột để lọc"));
    LokiApplyDialogText(WindowHandle, IDC_SM_GOTO, L"Go to Process", L"Đi tới Tiến trình");
    LokiApplyDialogText(WindowHandle, IDC_SM_PROC_TREE, L"Proc Tree...", L"Cây tiến trình...");
    LokiApplyDialogText(WindowHandle, IDC_SM_OPEN_LOC, L"Open Loc", L"Mở thư mục");
    LokiApplyDialogText(WindowHandle, IDC_SM_SCAN_LOKI, L"Scan Target", L"Quét đích");
    LokiApplyDialogText(WindowHandle, IDC_SM_CHECK_VT, L"VT Web", L"VT Web");
    LokiApplyDialogText(WindowHandle, IDC_SM_VT_BATCH, L"VT API", L"VT API");
    LokiApplyDialogText(WindowHandle, IDC_SM_NETINTEL, L"Net Intel", L"Mạng Intel");
    LokiApplyDialogText(WindowHandle, IDC_SM_COPY_XML, L"Copy XML", L"Chép XML");
    LokiApplyDialogText(WindowHandle, IDC_SM_EXPORT, L"Export CSV...", L"Xuất CSV...");
    LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");
}

static INT_PTR CALLBACK LokipSysmonDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_SYSMON_CTX context;

    if (WindowMessage == WM_INITDIALOG)
    {
        context = PhAllocateZero(sizeof(LOKI_SYSMON_CTX));
        context->WindowHandle = WindowHandle;
        context->ParentWindowHandle = (HWND)lParam;
        context->SortColumn = -1;
        context->MaxEvents = PhGetIntegerSetting(SETTING_NAME_SYSMON_MAX_EVENTS);
        if (context->MaxEvents == 0)
            context->MaxEvents = 1000;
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
            HWND chCombo = GetDlgItem(WindowHandle, IDC_SM_CHANNEL_COMBO);
            HWND tmCombo = GetDlgItem(WindowHandle, IDC_SM_TIME_COMBO);
            HWND maxCombo = GetDlgItem(WindowHandle, IDC_SM_MAX_COMBO);
            HWND evCombo = GetDlgItem(WindowHandle, IDC_SM_EVENT_COMBO);
            HWND colCombo = GetDlgItem(WindowHandle, IDC_SM_FILTER_COL);
            PPH_STRING savedSource;
            static CONST ULONG maxOpts[] = { 200, 500, 1000, 2000, 5000 };
            int maxSel = 2;

            context->ListViewHandle = GetDlgItem(WindowHandle, IDC_SM_LIST);

            PhSetApplicationWindowIcon(WindowHandle);
            PhSetListViewStyle(context->ListViewHandle, FALSE, TRUE);
            PhSetControlTheme(context->ListViewHandle, L"explorer");

            PhAddListViewColumn(context->ListViewHandle, SM_COL_SEVERITY, SM_COL_SEVERITY, SM_COL_SEVERITY, LVCFMT_LEFT, 56, L"Level");
            PhAddListViewColumn(context->ListViewHandle, SM_COL_TIME, SM_COL_TIME, SM_COL_TIME, LVCFMT_LEFT, 138, L"Time");
            PhAddListViewColumn(context->ListViewHandle, SM_COL_EVENT, SM_COL_EVENT, SM_COL_EVENT, LVCFMT_LEFT, 130, L"Event ID");
            PhAddListViewColumn(context->ListViewHandle, SM_COL_PID, SM_COL_PID, SM_COL_PID, LVCFMT_RIGHT, 50, L"PID");
            PhAddListViewColumn(context->ListViewHandle, SM_COL_PROCESS, SM_COL_PROCESS, SM_COL_PROCESS, LVCFMT_LEFT, 118, L"Process");
            PhAddListViewColumn(context->ListViewHandle, SM_COL_USER, SM_COL_USER, SM_COL_USER, LVCFMT_LEFT, 110, L"User");
            PhAddListViewColumn(context->ListViewHandle, SM_COL_DETAILS, SM_COL_DETAILS, SM_COL_DETAILS, LVCFMT_LEFT, 290, L"Details / Cmd / Script / Risk");
            PhAddListViewColumn(context->ListViewHandle, SM_COL_HASH_SIG, SM_COL_HASH_SIG, SM_COL_HASH_SIG, LVCFMT_LEFT, 170, L"Hash / VT / Signature");
            PhSetExtendedListView(context->ListViewHandle);
            {
                HFONT windowFont = SystemInformer_GetFont();
                if (windowFont)
                    SetWindowFont(context->ListViewHandle, windowFont, FALSE);
            }

            ComboBox_AddString(chCombo, L"Sysmon/Operational");
            ComboBox_AddString(chCombo, L"Security (Logon/4688)");
            ComboBox_AddString(chCombo, L"PowerShell (4104)");
            ComboBox_AddString(chCombo, L"System (7045 Service)");
            ComboBox_SetCurSel(chCombo, 0);

            ComboBox_AddString(tmCombo, LOKI_STR(L"All Time", L"Mọi lúc"));
            ComboBox_AddString(tmCombo, LOKI_STR(L"Last 15 min", L"15 phút qua"));
            ComboBox_AddString(tmCombo, LOKI_STR(L"Last 1 hour", L"1 giờ qua"));
            ComboBox_AddString(tmCombo, LOKI_STR(L"Last 24 hours", L"24 giờ qua"));
            ComboBox_AddString(tmCombo, LOKI_STR(L"Last 7 days", L"7 ngày qua"));
            ComboBox_SetCurSel(tmCombo, 0);

            for (ULONG i = 0; i < RTL_NUMBER_OF(maxOpts); i++)
            {
                WCHAR buf[32];
                swprintf_s(buf, RTL_NUMBER_OF(buf), L"%lu events", maxOpts[i]);
                ComboBox_AddString(maxCombo, buf);
                if (maxOpts[i] == context->MaxEvents)
                    maxSel = (int)i;
            }
            ComboBox_SetCurSel(maxCombo, maxSel);

            ComboBox_AddString(evCombo, LOKI_STR(L"All Event Groups", L"Tất cả nhóm sự kiện"));
            ComboBox_AddString(evCombo, LOKI_STR(L"1,5: Process Create / Exit", L"1,5: Tạo / Thoát tiến trình"));
            ComboBox_AddString(evCombo, LOKI_STR(L"3: Network Connect", L"3: Kết nối mạng"));
            ComboBox_AddString(evCombo, LOKI_STR(L"6,7: Driver / Image Load", L"6,7: Nạp Driver / DLL"));
            ComboBox_AddString(evCombo, LOKI_STR(L"8,10,25: Injection / Access / Tamper", L"8,10,25: Tiêm mã / Truy cập / Sửa tiến trình"));
            ComboBox_AddString(evCombo, LOKI_STR(L"2,11,15,23+: File Ops / Timestomp", L"2,11,15,23+: Thao tác tệp / ADS"));
            ComboBox_AddString(evCombo, LOKI_STR(L"12-14: Registry Events", L"12-14: Thay đổi Registry"));
            ComboBox_AddString(evCombo, LOKI_STR(L"17-21: Named Pipes / WMI", L"17-21: Named Pipe / WMI"));
            ComboBox_AddString(evCombo, LOKI_STR(L"22: DNS Query", L"22: Truy vấn DNS"));
            ComboBox_SetCurSel(evCombo, 0);

            ComboBox_AddString(colCombo, LOKI_STR(L"All Columns", L"Tất cả cột"));
            for (ULONG col = 0; col <= SM_COL_HASH_SIG; col++)
                ComboBox_AddString(colCombo, LokipSysmonColumnDisplayName(col));
            ComboBox_SetCurSel(colCombo, 0);

            savedSource = PhGetStringSetting(SETTING_NAME_SYSMON_SOURCE);
            if (!PhIsNullOrEmptyString(savedSource))
                PhSetDialogItemText(WindowHandle, IDC_SM_SOURCE_EDIT, savedSource->Buffer);
            PhClearReference(&savedSource);

            PhInitializeLayoutManager(&context->LayoutManager, WindowHandle);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_SOURCE_EDIT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_BROWSE_EVTX), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_RESET_LOCAL), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_TIME_COMBO), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_MAX_COMBO), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_REFRESH), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_IOC_RULES), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_AUTO_REFRESH), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_FILTER_TEXT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, context->ListViewHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_DETAIL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_GOTO), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_PROC_TREE), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_OPEN_LOC), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_SCAN_LOKI), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_CHECK_VT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_VT_BATCH), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_NETINTEL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_COPY_XML), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_EXPORT), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_SM_STATUS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhCenterWindow(WindowHandle, context->ParentWindowHandle);
            LokipSysmonApplyLanguage(WindowHandle);
            LokipSysmonUpdateDetailAndButtons(context);
            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
            LokipSysmonStartLoad(context);
        }
        break;
    case WM_DESTROY:
        {
            KillTimer(WindowHandle, LOKI_SYSMON_TIMER_ID);
            LokiSysmonDialogHandle = NULL;
            PhDeleteLayoutManager(&context->LayoutManager);
            LokipFreeSysmonEventList(context->AllEvents);
            PhClearReference(&context->VisibleEvents);
            PhClearReference(&context->SourceText);
            PhClearReference(&context->FilterText);
            PhClearReference(&context->LastErrorText);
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
    case WM_TIMER:
        if (wParam == LOKI_SYSMON_TIMER_ID && context->AutoRefresh && !context->Loading && !context->LastSourceIsFile)
            LokipSysmonStartLoad(context);
        break;
    case WM_PH_SHOW_DIALOG:
        {
            PPH_STRING initFilter = (PPH_STRING)lParam;
            if (initFilter)
            {
                PhMoveReference(&context->FilterText, initFilter);
                PhSetDialogItemText(WindowHandle, IDC_SM_FILTER_TEXT, context->FilterText->Buffer);
            }
            if (IsMinimized(WindowHandle))
                ShowWindow(WindowHandle, SW_RESTORE);
            else
                ShowWindow(WindowHandle, SW_SHOW);
            SetForegroundWindow(WindowHandle);
            LokipSysmonApplyLanguage(WindowHandle);
            LokipSysmonPopulateList(context);
        }
        break;
    case WM_LOKI_SYSMON_DONE:
        {
            PLOKI_SYSMON_LOAD_RESULT res = (PLOKI_SYSMON_LOAD_RESULT)lParam;
            context->Loading = FALSE;
            EnableWindow(GetDlgItem(WindowHandle, IDC_SM_REFRESH), TRUE);

            if (res)
            {
                LokipFreeSysmonEventList(context->AllEvents);
                context->AllEvents = res->Events;
                res->Events = NULL;
                context->LastSourceIsFile = res->IsFileSource;
                context->TotalLogRecords = res->TotalLogRecords;

                if (res->Success)
                    PhClearReference(&context->LastErrorText);
                else
                    PhMoveReference(&context->LastErrorText, res->ErrorMessage ? PhReferenceObject(res->ErrorMessage) : PhCreateString(L"Log query failed."));

                PhClearReference(&res->SourceDisplay);
                PhClearReference(&res->ErrorMessage);
                PhFree(res);
            }

            LokipSysmonPopulateList(context);
        }
        break;
    case WM_LOKI_VT_HASH_DONE:
        {
            PLOKI_SM_VT_RESULT res = (PLOKI_SM_VT_RESULT)lParam;
            context->VtChecking = FALSE;
            EnableWindow(GetDlgItem(WindowHandle, IDC_SM_VT_BATCH), TRUE);

            if (res)
            {
                if (context->AllEvents)
                {
                    for (ULONG i = 0; i < context->AllEvents->Count; i++)
                    {
                        PLOKI_SYSMON_EVENT ev = context->AllEvents->Items[i];
                        PPH_STRING vt = NULL;
                        BOOLEAN mal = FALSE;
                        if (!PhIsNullOrEmptyString(ev->LookupHash) &&
                            LokiVtGetCachedFileHashSummary(ev->LookupHash->Buffer, &vt, &mal) && vt)
                        {
                            PhMoveReference(&ev->VtSummary, vt);
                            if (mal && ev->Severity < LokiSeverityAlert)
                            {
                                ev->Severity = LokiSeverityAlert;
                                PhMoveReference(&ev->RiskReason, PhReferenceObject(ev->VtSummary));
                            }
                        }
                    }
                }

                LokipSysmonPopulateList(context);
                if (res->ErrorMessage)
                    PhSetDialogItemText(WindowHandle, IDC_SM_STATUS, res->ErrorMessage->Buffer);
                else
                {
                    PPH_STRING msg = PhFormatString(
                        LOKI_STR(L"VT API checked %lu hash(es), %lu malicious.", L"VT API đã kiểm tra %lu hash, phát hiện %lu độc hại."),
                        res->CheckedCount, res->MaliciousCount);
                    PhSetDialogItemText(WindowHandle, IDC_SM_STATUS, msg->Buffer);
                    PhDereferenceObject(msg);
                }
                PhClearReference(&res->ErrorMessage);
                PhFree(res);
            }
        }
        break;
    case WM_CONTEXTMENU:
        {
            HWND headerHwnd = ListView_GetHeader(context->ListViewHandle);
            if (headerHwnd && (HWND)wParam == headerHwnd)
            {
                POINT screenPt;
                POINT clientPt;
                HDHITTESTINFO hti = { 0 };
                int col;

                screenPt.x = GET_X_LPARAM(lParam);
                screenPt.y = GET_Y_LPARAM(lParam);
                if (screenPt.x == -1 && screenPt.y == -1)
                    GetCursorPos(&screenPt);

                clientPt = screenPt;
                ScreenToClient(headerHwnd, &clientPt);
                hti.pt = clientPt;
                col = (int)SendMessageW(headerHwnd, HDM_HITTEST, 0, (LPARAM)&hti);
                if (col >= 0 && col <= SM_COL_HASH_SIG)
                    LokipSysmonShowHeaderFilterMenu(context, (ULONG)col, screenPt);
                return TRUE;
            }
        }
        break;
    case WM_COMMAND:
        switch (GET_WM_COMMAND_ID(wParam, lParam))
        {
        case IDCANCEL:
        case IDOK:
            DestroyWindow(WindowHandle);
            break;
        case IDC_SM_CHANNEL_COMBO:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                context->ChannelType = (ULONG)ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_SM_CHANNEL_COMBO));
                LokipSysmonStartLoad(context);
            }
            break;
        case IDC_SM_TIME_COMBO:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                context->TimeRangeIndex = (ULONG)ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_SM_TIME_COMBO));
                LokipSysmonStartLoad(context);
            }
            break;
        case IDC_SM_REFRESH:
            LokipSysmonStartLoad(context);
            break;
        case IDC_SM_IOC_RULES:
            LokipSysmonConfigureIocFile(context);
            break;
        case IDC_SM_RESET_LOCAL:
            PhSetDialogItemText(WindowHandle, IDC_SM_SOURCE_EDIT, L"");
            LokipSysmonStartLoad(context);
            break;
        case IDC_SM_BROWSE_EVTX:
            {
                static PH_FILETYPE_FILTER filters[] =
                {
                    { L"Windows Event Log (*.evtx)", L"*.evtx" },
                    { L"All files (*.*)", L"*.*" }
                };
                PVOID fileDialog = PhCreateOpenFileDialog();
                PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));
                if (PhShowFileDialog(WindowHandle, fileDialog))
                {
                    PPH_STRING fileName = PhGetFileDialogFileName(fileDialog);
                    if (!PhIsNullOrEmptyString(fileName))
                    {
                        PhSetDialogItemText(WindowHandle, IDC_SM_SOURCE_EDIT, fileName->Buffer);
                        LokipSysmonStartLoad(context);
                    }
                    PhClearReference(&fileName);
                }
                PhFreeFileDialog(fileDialog);
            }
            break;
        case IDC_SM_MAX_COMBO:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                static CONST ULONG maxOpts[] = { 200, 500, 1000, 2000, 5000 };
                int sel = ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_SM_MAX_COMBO));
                if (sel >= 0 && sel < (int)RTL_NUMBER_OF(maxOpts))
                {
                    context->MaxEvents = maxOpts[sel];
                    LokipSysmonStartLoad(context);
                }
            }
            break;
        case IDC_SM_AUTO_REFRESH:
            context->AutoRefresh = Button_GetCheck(GetDlgItem(WindowHandle, IDC_SM_AUTO_REFRESH)) == BST_CHECKED;
            if (context->AutoRefresh)
                SetTimer(WindowHandle, LOKI_SYSMON_TIMER_ID, 3000, NULL);
            else
                KillTimer(WindowHandle, LOKI_SYSMON_TIMER_ID);
            break;
        case IDC_SM_EVENT_COMBO:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                context->EventGroupFilter = (ULONG)ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_SM_EVENT_COMBO));
                if (context->ChannelType == LokiChannelSysmon)
                    LokipSysmonStartLoad(context); // Re-query via XPath so older events aren't missed
                else
                    LokipSysmonPopulateList(context);
            }
            break;
        case IDC_SM_FILTER_COL:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                context->FilterColumn = (ULONG)ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_SM_FILTER_COL));
                LokipSysmonPopulateList(context);
            }
            break;
        case IDC_SM_SUSPICIOUS_ONLY:
            context->SuspiciousOnly = Button_GetCheck(GetDlgItem(WindowHandle, IDC_SM_SUSPICIOUS_ONLY)) == BST_CHECKED;
            LokipSysmonPopulateList(context);
            break;
        case IDC_SM_FILTER_TEXT:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == EN_CHANGE)
            {
                PhMoveReference(&context->FilterText, PhGetWindowText(GetDlgItem(WindowHandle, IDC_SM_FILTER_TEXT)));
                LokipSysmonPopulateList(context);
            }
            break;
        case IDC_SM_GOTO:
            {
                PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(context);
                PPH_PROCESS_NODE node;
                if (ev && ev->ProcessId && (node = PhFindProcessNode(ev->ProcessId)))
                {
                    SystemInformer_SelectTabPage(0);
                    SystemInformer_SelectProcessNode(node);
                    if (SystemInformer_GetWindowHandle())
                        SetForegroundWindow(SystemInformer_GetWindowHandle());
                }
            }
            break;
        case IDC_SM_PROC_TREE:
            {
                PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(context);
                if (ev && ev->ChannelType == LokiChannelSysmon)
                    LokipShowSysmonProcessTree(context, ev);
            }
            break;
        case IDC_SM_OPEN_LOC:
            {
                PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(context);
                PPH_STRING path = ev ? LokipSysmonResolveBestLocalPath(ev) : NULL;
                if (path)
                {
                    PhShellExploreFile(WindowHandle, path->Buffer);
                    PhDereferenceObject(path);
                }
            }
            break;
        case IDC_SM_SCAN_LOKI:
            {
                PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(context);
                if (ev)
                {
                    PPH_STRING path = LokipSysmonResolveBestLocalPath(ev);
                    if (!path && !PhIsNullOrEmptyString(ev->ImagePath))
                        path = PhReferenceObject(ev->ImagePath);
                    if (path)
                    {
                        PPH_STRING err = NULL;
                        if (!LokiStartSingleTargetScan(WindowHandle, path->Buffer, &err))
                        {
                            if (err)
                            {
                                PhShowError2(WindowHandle, L"Loki Target Scan", L"%s", err->Buffer);
                                PhDereferenceObject(err);
                            }
                        }
                        else
                        {
                            LokiShowScannerDialog(WindowHandle, FALSE,
                                ev->ProcessName ? ev->ProcessName->Buffer : NULL);
                        }
                        PhDereferenceObject(path);
                    }
                }
            }
            break;
        case IDC_SM_CHECK_VT:
            LokipSysmonOpenVtWeb(context);
            break;
        case IDC_SM_VT_BATCH:
            LokipSysmonStartVtBatch(context);
            break;
        case IDC_SM_NETINTEL:
            {
                PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(context);
                if (ev && !PhIsNullOrEmptyString(ev->RemoteIp))
                    LokiNetIntelShowDialog(WindowHandle, ev->RemoteIp->Buffer);
            }
            break;
        case IDC_SM_COPY_XML:
            {
                PLOKI_SYSMON_EVENT ev = LokipSysmonGetSelected(context);
                if (ev && ev->RawXml)
                    LokiCopyTextToClipboard(WindowHandle, ev->RawXml->Buffer);
            }
            break;
        case IDC_SM_EXPORT:
            LokipSysmonExportCsv(context);
            break;
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR hdr = (LPNMHDR)lParam;
            if (hdr->hwndFrom == context->ListViewHandle)
            {
                switch (hdr->code)
                {
                case LVN_ITEMCHANGED:
                    LokipSysmonUpdateDetailAndButtons(context);
                    break;
                case LVN_COLUMNCLICK:
                    {
                        LPNMLISTVIEW nmlv = (LPNMLISTVIEW)lParam;
                        LONG col = nmlv->iSubItem;
                        if (context->SortColumn == col)
                            context->SortDescending = !context->SortDescending;
                        else
                        {
                            context->SortColumn = col;
                            context->SortDescending = (col == SM_COL_SEVERITY || col == SM_COL_TIME || col == SM_COL_PID);
                        }
                        LokipSysmonPopulateList(context);
                    }
                    break;
                case NM_DBLCLK:
                    SendMessageW(WindowHandle, WM_COMMAND, MAKEWPARAM(IDC_SM_GOTO, BN_CLICKED), 0);
                    break;
                case NM_RCLICK:
                    {
                        POINT pt;
                        GetCursorPos(&pt);
                        LokipSysmonShowContextMenu(context, pt);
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
                                PLOKI_SYSMON_EVENT ev = (PLOKI_SYSMON_EVENT)lvcd->nmcd.lItemlParam;
                                if (ev)
                                {
                                    if (ev->Severity == LokiSeverityAlert)
                                    {
                                        lvcd->clrTextBk = RGB(255, 200, 200);
                                        lvcd->clrText = RGB(0, 0, 0);
                                    }
                                    else if (ev->Severity == LokiSeverityWarning)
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

typedef struct _LOKI_SM_THREAD_START
{
    HWND ParentWindowHandle;
    PPH_STRING InitialFilter;
} LOKI_SM_THREAD_START, *PLOKI_SM_THREAD_START;

static NTSTATUS NTAPI LokipSysmonDialogThread(
    _In_ PVOID Parameter
    )
{
    PLOKI_SM_THREAD_START start = Parameter;
    BOOL result;
    MSG message;
    HWND dlgHandle;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    dlgHandle = PhCreateDialog(
        PluginInstance->DllBase,
        MAKEINTRESOURCE(IDD_LOKISYSMON),
        NULL,
        LokipSysmonDlgProc,
        start->ParentWindowHandle
        );

    LokiSysmonDialogHandle = dlgHandle;
    PhSetEvent(&LokiSysmonInitEvent);

    PostMessageW(dlgHandle, WM_PH_SHOW_DIALOG, 0, (LPARAM)start->InitialFilter);
    PhFree(start);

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

// ============================================================================
// Background Sysmon Alert Watcher & Cross-Module Query APIs
// ============================================================================

static NTSTATUS NTAPI LokipSysmonWatcherWorker(
    _In_ PVOID Parameter
    )
{
    EVT_HANDLE hQuery = NULL;
    PWSTR xmlBuf = NULL;
    DWORD xmlBufChars = 16384;
    PPH_LIST foundAlerts = PhCreateList(32);
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    if (!LokipEnsureWevtApiLoaded())
        goto Cleanup;

    hQuery = pEvtQuery(
        NULL,
        LOKI_SYSMON_CHANNEL,
        L"*[System[(EventID=1 or EventID=2 or EventID=6 or EventID=8 or EventID=10 or EventID=19 or EventID=20 or EventID=21 or EventID=25) and TimeCreated[timediff(@SystemTime) <= 60000]]]",
        EvtQueryChannelPath | EvtQueryReverseDirection
        );

    if (!hQuery)
    {
        if (GetLastError() == ERROR_EVT_CHANNEL_NOT_FOUND)
            LokiWatcherChannelMissing = TRUE;
        goto Cleanup;
    }

    xmlBuf = PhAllocate(xmlBufChars * sizeof(WCHAR));
    while (foundAlerts->Count < 256)
    {
        EVT_HANDLE batch[32];
        DWORD returned = 0;
        if (!pEvtNext(hQuery, RTL_NUMBER_OF(batch), batch, 1000, 0, &returned))
            break;

        for (DWORD i = 0; i < returned; i++)
        {
            DWORD used = 0, props = 0;
            if (pEvtRender(NULL, batch[i], EvtRenderEventXml, xmlBufChars * sizeof(WCHAR), xmlBuf, &used, &props))
            {
                PLOKI_SYSMON_EVENT ev = LokipParseEventXml(xmlBuf, LokiChannelSysmon);
                if (ev->Severity != LokiSeverityNone)
                    PhAddItemList(foundAlerts, ev);
                else
                    LokipFreeSysmonEvent(ev);
            }
            pEvtClose(batch[i]);
        }
    }

    if (foundAlerts->Count > 0)
    {
        BOOLEAN changed = FALSE;
        PPH_LIST newlyAdded = PhCreateList(16);
        PhAcquireQueuedLockExclusive(&LokiWatcherLock);
        if (!LokiWatcherEvents)
            LokiWatcherEvents = PhCreateList(64);

        for (ULONG i = 0; i < foundAlerts->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = foundAlerts->Items[i];
            BOOLEAN dup = FALSE;
            for (ULONG j = 0; j < LokiWatcherEvents->Count; j++)
            {
                PLOKI_SYSMON_EVENT old = LokiWatcherEvents->Items[j];
                if (old->RecordId == ev->RecordId && ev->RecordId != 0)
                {
                    dup = TRUE;
                    break;
                }
            }
            if (!dup)
            {
                while (LokiWatcherEvents->Count >= 500)
                {
                    LokipFreeSysmonEvent(LokiWatcherEvents->Items[0]);
                    PhRemoveItemList(LokiWatcherEvents, 0);
                }
                PhAddItemList(LokiWatcherEvents, ev);
                PhAddItemList(newlyAdded, ev);
                foundAlerts->Items[i] = NULL;
                changed = TRUE;
            }
        }
        PhReleaseQueuedLockExclusive(&LokiWatcherLock);

        for (ULONG i = 0; i < newlyAdded->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = newlyAdded->Items[i];
            if (ev->Severity == LokiSeverityAlert)
            {
                LARGE_INTEGER zeroTime = { 0 };
                LokiNotifyLiveAlert(
                    ev->Severity,
                    L"Sysmon",
                    ev->ProcessId,
                    zeroTime,
                    ev->ProcessName ? ev->ProcessName->Buffer : NULL,
                    ev->ImagePath ? ev->ImagePath->Buffer : NULL,
                    ev->RiskReason ? ev->RiskReason->Buffer : (ev->EventName ? ev->EventName->Buffer : NULL),
                    ev->CommandLine ? ev->CommandLine->Buffer : (ev->SummaryText ? ev->SummaryText->Buffer : NULL)
                    );
            }
        }
        PhDereferenceObject(newlyAdded);

        if (changed)
            LokiNotifyScanStateChanged();
    }

Cleanup:
    if (xmlBuf)
        PhFree(xmlBuf);
    if (hQuery && pEvtClose)
        pEvtClose(hQuery);
    for (ULONG i = 0; i < foundAlerts->Count; i++)
    {
        if (foundAlerts->Items[i])
            LokipFreeSysmonEvent(foundAlerts->Items[i]);
    }
    PhDereferenceObject(foundAlerts);
    InterlockedExchange(&LokiWatcherRunning, 0);
    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

VOID LokiSysmonTickWatcher(
    VOID
    )
{
    ULONG64 now;
    HANDLE th;

    if (LokiWatcherChannelMissing || !PhGetIntegerSetting(SETTING_NAME_SYSMON_WATCH))
        return;

    now = NtGetTickCount64();
    if (LokiWatcherLastTick != 0 && (now - LokiWatcherLastTick) < 15000)
        return;

    if (InterlockedCompareExchange(&LokiWatcherRunning, 1, 0) != 0)
        return;

    LokiWatcherLastTick = now;
    th = PhCreateThread(0, LokipSysmonWatcherWorker, NULL);
    if (th)
        NtClose(th);
    else
        InterlockedExchange(&LokiWatcherRunning, 0);
}

_Success_(return)
BOOLEAN LokiSysmonQueryProcessAlertSummary(
    _In_ PPH_PROCESS_ITEM ProcessItem,
    _Out_ PLOKI_SEVERITY MaxSeverity,
    _Out_opt_ PPH_STRING *SummaryText
    )
{
    LOKI_SEVERITY maxSev = LokiSeverityNone;
    ULONG count = 0;
    PPH_STRING firstRule = NULL;

    *MaxSeverity = LokiSeverityNone;
    if (SummaryText)
        *SummaryText = NULL;

    if (!ProcessItem || !PhGetIntegerSetting(SETTING_NAME_SYSMON_WATCH))
        return FALSE;

    PhAcquireQueuedLockShared(&LokiWatcherLock);
    if (LokiWatcherEvents)
    {
        for (ULONG i = 0; i < LokiWatcherEvents->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = LokiWatcherEvents->Items[i];
            if (ev->ProcessId != ProcessItem->ProcessId)
                continue;
            if (ev->ProcessName && ProcessItem->ProcessName &&
                !PhEqualString(ev->ProcessName, ProcessItem->ProcessName, TRUE))
                continue;

            count++;
            if (ev->Severity > maxSev)
                maxSev = ev->Severity;
            if (!firstRule && ev->RiskReason)
                firstRule = PhReferenceObject(ev->RiskReason);
        }
    }
    PhReleaseQueuedLockShared(&LokiWatcherLock);

    if (count == 0)
        return FALSE;

    *MaxSeverity = maxSev;
    if (SummaryText)
    {
        *SummaryText = PhFormatString(
            L"SYSMON-%s (%lu)%s%s",
            maxSev == LokiSeverityAlert ? L"ALERT" : L"WARN",
            count,
            firstRule ? L" " : L"",
            firstRule ? firstRule->Buffer : L""
            );
    }

    PhClearReference(&firstRule);
    return TRUE;
}

PPH_LIST LokiSysmonQueryProcessEvents(
    _In_opt_ HANDLE ProcessId,
    _In_opt_ PCWSTR ProcessName,
    _In_ ULONG MaxEvents
    )
{
    PPH_LIST lines = PhCreateList(16);

    PhAcquireQueuedLockShared(&LokiWatcherLock);
    if (LokiWatcherEvents)
    {
        for (ULONG idx = LokiWatcherEvents->Count; idx > 0; idx--)
        {
            PLOKI_SYSMON_EVENT ev = LokiWatcherEvents->Items[idx - 1];
            if (ProcessId && ev->ProcessId != ProcessId &&
                (!ProcessName || !ev->ProcessName || !PhEqualString2(ev->ProcessName, ProcessName, TRUE)))
                continue;

            {
                PPH_STRING row = PhFormatString(
                    L"%s | [%s] %s | PID %lu (%s) | %s",
                    PhGetStringOrEmpty(ev->TimeText),
                    ev->Severity == LokiSeverityAlert ? L"ALERT" : L"WARN",
                    PhGetStringOrEmpty(ev->EventName),
                    HandleToUlong(ev->ProcessId),
                    PhGetStringOrEmpty(ev->ProcessName),
                    ev->RiskReason ? ev->RiskReason->Buffer : PhGetStringOrEmpty(ev->SummaryText)
                    );
                PhAddItemList(lines, row);
            }

            if (MaxEvents > 0 && lines->Count >= MaxEvents)
                break;
        }
    }
    PhReleaseQueuedLockShared(&LokiWatcherLock);

    return lines;
}

VOID LokiSysmonReleaseProcessEventStrings(
    _In_ PPH_LIST Lines
    )
{
    if (!Lines)
        return;

    for (ULONG i = 0; i < Lines->Count; i++)
        PhDereferenceObject(Lines->Items[i]);
    PhDereferenceObject(Lines);
}

VOID LokiSysmonExportWatcherCsvToStream(
    _In_ PPH_FILE_STREAM FileStream
    )
{
    static const PH_STRINGREF header = PH_STRINGREF_INIT(L"Severity,Time,Event,PID,Process,User,Risk,Image,Target,Summary,Hashes\r\n");
    PhWriteStringAsUtf8FileStream(FileStream, (PPH_STRINGREF)&header);

    PhAcquireQueuedLockShared(&LokiWatcherLock);
    if (LokiWatcherEvents)
    {
        for (ULONG i = 0; i < LokiWatcherEvents->Count; i++)
        {
            PLOKI_SYSMON_EVENT ev = LokiWatcherEvents->Items[i];
            PCWSTR sev = ev->Severity == LokiSeverityAlert ? L"ALERT" :
                (ev->Severity == LokiSeverityWarning ? L"WARN" : L"INFO");
            WCHAR pidBuf[32];
            PH_STRING_BUILDER row;
            PPH_STRING line;

            swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(ev->ProcessId));
            PhInitializeStringBuilder(&row, 512);
            LokipSysmonAppendCsvCell(&row, sev);
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->TimeText));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->EventName));
            PhAppendCharStringBuilder(&row, L',');
            PhAppendStringBuilder2(&row, pidBuf);
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->ProcessName));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->User));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->RiskReason));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->ImagePath));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->TargetPath));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->SummaryText));
            PhAppendCharStringBuilder(&row, L',');
            LokipSysmonAppendCsvCell(&row, PhGetStringOrEmpty(ev->Hashes));
            PhAppendStringBuilder2(&row, L"\r\n");

            line = PhFinalStringBuilderString(&row);
            PhWriteStringAsUtf8FileStream(FileStream, &line->sr);
            PhDereferenceObject(line);
        }
    }
    PhReleaseQueuedLockShared(&LokiWatcherLock);
}

VOID LokiSysmonInitialize(
    VOID
    )
{
    PhAcquireQueuedLockExclusive(&LokiWatcherLock);
    if (!LokiWatcherEvents)
        LokiWatcherEvents = PhCreateList(32);
    PhReleaseQueuedLockExclusive(&LokiWatcherLock);
    LokiSysmonReloadIocRules();
}

VOID LokiSysmonUninitialize(
    VOID
    )
{
    if (LokiSysmonDialogHandle)
    {
        SendMessageW(LokiSysmonDialogHandle, WM_CLOSE, 0, 0);
    }

    if (LokiSysmonThreadHandle)
    {
        NtWaitForSingleObject(LokiSysmonThreadHandle, FALSE, NULL);
        NtClose(LokiSysmonThreadHandle);
        LokiSysmonThreadHandle = NULL;
    }

    PhAcquireQueuedLockExclusive(&LokiWatcherLock);
    if (LokiWatcherEvents)
    {
        LokipFreeSysmonEventList(LokiWatcherEvents);
        LokiWatcherEvents = NULL;
    }
    PhReleaseQueuedLockExclusive(&LokiWatcherLock);

    PhAcquireQueuedLockExclusive(&LokiIocLock);
    LokipClearIocList(LokiIocRuleList);
    LokiIocRuleList = NULL;
    PhReleaseQueuedLockExclusive(&LokiIocLock);
}

VOID LokiSysmonShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialFilterText
    )
{
    PPH_STRING filterCopy = (InitialFilterText && InitialFilterText[0]) ? PhCreateString(InitialFilterText) : NULL;

    if (!LokiSysmonDialogHandle)
    {
        PLOKI_SM_THREAD_START start;

        if (LokiSysmonThreadHandle)
        {
            NtClose(LokiSysmonThreadHandle);
            LokiSysmonThreadHandle = NULL;
        }

        start = PhAllocateZero(sizeof(LOKI_SM_THREAD_START));
        start->ParentWindowHandle = ParentWindowHandle ? ParentWindowHandle : SystemInformer_GetWindowHandle();
        start->InitialFilter = filterCopy;

        PhResetEvent(&LokiSysmonInitEvent);
        LokiSysmonThreadHandle = PhCreateThread(0, LokipSysmonDialogThread, start);
        PhWaitForEvent(&LokiSysmonInitEvent, NULL);
    }
    else
    {
        PostMessageW(LokiSysmonDialogHandle, WM_PH_SHOW_DIALOG, 0, (LPARAM)filterCopy);
    }
}
