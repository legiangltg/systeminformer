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
#include <wincrypt.h>
#include <tlhelp32.h>
#include <ws2tcpip.h>
#include <shellapi.h>
#include <stdlib.h>

// ---------------------------------------------------------------------------
// Section 1: External Alert Forwarding (Webhook JSON + SIEM UDP Syslog)
// ---------------------------------------------------------------------------

#define LOKI_MAX_ALERT_QUEUE 64

typedef struct _LOKI_EXT_ALERT_ITEM
{
    LOKI_SEVERITY Severity;
    PPH_STRING SourceTag;
    HANDLE ProcessId;
    PPH_STRING ProcessName;
    PPH_STRING RuleSummary;
    PPH_STRING Details;
} LOKI_EXT_ALERT_ITEM, *PLOKI_EXT_ALERT_ITEM;

typedef struct _LOKI_ALERT_DEDUP_ENTRY
{
    ULONG64 Tick;
    PPH_STRING Key;
} LOKI_ALERT_DEDUP_ENTRY, *PLOKI_ALERT_DEDUP_ENTRY;

static PH_QUEUED_LOCK LokiExtAlertLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiExtAlertQueue = NULL;
static PPH_LIST LokiExtAlertDedup = NULL;
static HANDLE LokiExtAlertEvent = NULL;
static HANDLE LokiExtAlertThread = NULL;
static BOOLEAN LokiExtAlertStopping = FALSE;

static VOID LokipFreeExtAlertItem(
    _In_ PLOKI_EXT_ALERT_ITEM Item
    )
{
    PhClearReference(&Item->SourceTag);
    PhClearReference(&Item->ProcessName);
    PhClearReference(&Item->RuleSummary);
    PhClearReference(&Item->Details);
    PhFree(Item);
}

static PPH_STRING LokipJsonEscapeAlloc(
    _In_opt_ PCWSTR Input
    )
{
    PH_STRING_BUILDER sb;

    if (!Input || !Input[0])
        return PhCreateString(L"");

    PhInitializeStringBuilder(&sb, wcslen(Input) + 32);
    for (PCWSTR p = Input; *p; p++)
    {
        WCHAR c = *p;
        switch (c)
        {
        case L'\\': PhAppendStringBuilder2(&sb, L"\\\\"); break;
        case L'"':  PhAppendStringBuilder2(&sb, L"\\\""); break;
        case L'\r': PhAppendStringBuilder2(&sb, L"\\r"); break;
        case L'\n': PhAppendStringBuilder2(&sb, L"\\n"); break;
        case L'\t': PhAppendStringBuilder2(&sb, L"\\t"); break;
        default:
            if (c < 0x20)
                PhAppendFormatStringBuilder(&sb, L"\\u%04x", (unsigned int)c);
            else
                PhAppendCharStringBuilder(&sb, c);
            break;
        }
    }

    return PhFinalStringBuilderString(&sb);
}

static BOOLEAN LokipParseHttpUrl(
    _In_ PCWSTR Url,
    _Out_ PBOOLEAN IsHttps,
    _Out_ PPH_STRING *Host,
    _Out_ PUSHORT Port,
    _Out_ PPH_STRING *PathAndQuery
    )
{
    PCWSTR p = Url;
    PCWSTR hostStart;
    PCWSTR pathStart;
    PCWSTR colon;
    SIZE_T hostLen;

    *IsHttps = FALSE;
    *Host = NULL;
    *Port = 80;
    *PathAndQuery = NULL;

    if (!p || !p[0])
        return FALSE;

    if (_wcsnicmp(p, L"https://", 8) == 0)
    {
        *IsHttps = TRUE;
        *Port = PH_HTTP_DEFAULT_HTTPS_PORT;
        p += 8;
    }
    else if (_wcsnicmp(p, L"http://", 7) == 0)
    {
        *IsHttps = FALSE;
        *Port = PH_HTTP_DEFAULT_HTTP_PORT;
        p += 7;
    }
    else
    {
        return FALSE;
    }

    hostStart = p;
    pathStart = wcschr(hostStart, L'/');
    if (!pathStart)
        pathStart = wcschr(hostStart, L'?');

    hostLen = pathStart ? (SIZE_T)(pathStart - hostStart) : wcslen(hostStart);
    if (hostLen == 0 || hostLen > 255)
        return FALSE;

    // Handle optional [ipv6]:port or host:port
    if (hostStart[0] == L'[')
    {
        PCWSTR closeBracket = wcschr(hostStart, L']');
        if (!closeBracket || closeBracket >= hostStart + hostLen)
            return FALSE;
        *Host = PhCreateStringEx((PWSTR)(hostStart + 1), (SIZE_T)(closeBracket - hostStart - 1) * sizeof(WCHAR));
        if (closeBracket + 1 < hostStart + hostLen && closeBracket[1] == L':')
        {
            int parsedPort = _wtoi(closeBracket + 2);
            if (parsedPort > 0 && parsedPort <= 65535)
                *Port = (USHORT)parsedPort;
        }
    }
    else
    {
        colon = NULL;
        for (SIZE_T i = 0; i < hostLen; i++)
        {
            if (hostStart[i] == L':')
            {
                colon = hostStart + i;
                break;
            }
        }
        if (colon)
        {
            int parsedPort = _wtoi(colon + 1);
            *Host = PhCreateStringEx((PWSTR)hostStart, (SIZE_T)(colon - hostStart) * sizeof(WCHAR));
            if (parsedPort > 0 && parsedPort <= 65535)
                *Port = (USHORT)parsedPort;
        }
        else
        {
            *Host = PhCreateStringEx((PWSTR)hostStart, hostLen * sizeof(WCHAR));
        }
    }

    if (!pathStart || !pathStart[0])
        *PathAndQuery = PhCreateString(L"/");
    else if (pathStart[0] == L'?')
        *PathAndQuery = PhFormatString(L"/%s", pathStart);
    else
        *PathAndQuery = PhCreateString(pathStart);

    return !PhIsNullOrEmptyString(*Host);
}

static BOOLEAN LokipSendWebhookSync(
    _In_ PCWSTR WebhookUrl,
    _In_ PLOKI_EXT_ALERT_ITEM Alert,
    _Out_opt_ PULONG HttpStatusOut,
    _Out_opt_ PPH_STRING *ErrorOut
    )
{
    BOOLEAN isHttps = FALSE;
    PPH_STRING host = NULL;
    USHORT port = 0;
    PPH_STRING path = NULL;
    PPH_HTTP_CONTEXT httpCtx = NULL;
    BOOLEAN success = FALSE;
    ULONG statusCode = 0;
    WCHAR compName[MAX_COMPUTERNAME_LENGTH + 1] = L"UNKNOWN";
    DWORD compLen = RTL_NUMBER_OF(compName);
    PCWSTR sevLabel = (Alert->Severity == LokiSeverityAlert) ? L"ALERT" :
        (Alert->Severity == LokiSeverityWarning ? L"WARNING" : L"INFO");
    PPH_STRING summaryMsg;
    PPH_STRING escHost;
    PPH_STRING escSource;
    PPH_STRING escProc;
    PPH_STRING escRule;
    PPH_STRING escDetails;
    PPH_STRING escMsg;
    PPH_STRING jsonBody;
    PPH_BYTES jsonUtf8;
    PH_STRINGREF lowerUrl;
    BOOLEAN isDiscord;
    BOOLEAN isSlack;
    BOOLEAN isTelegram;

    if (HttpStatusOut)
        *HttpStatusOut = 0;
    if (ErrorOut)
        *ErrorOut = NULL;

    if (!LokipParseHttpUrl(WebhookUrl, &isHttps, &host, &port, &path))
    {
        if (ErrorOut)
            *ErrorOut = PhCreateString(L"Invalid HTTP/HTTPS Webhook URL.");
        return FALSE;
    }

    GetComputerNameW(compName, &compLen);

    summaryMsg = PhFormatString(
        L"[LokiScanner %s] Host: %s | Source: %s | Process: %s (PID %lu)\nRule: %s\nDetails: %s",
        sevLabel,
        compName,
        Alert->SourceTag ? Alert->SourceTag->Buffer : L"Loki",
        Alert->ProcessName ? Alert->ProcessName->Buffer : L"(host)",
        HandleToUlong(Alert->ProcessId),
        Alert->RuleSummary ? Alert->RuleSummary->Buffer : L"-",
        Alert->Details ? Alert->Details->Buffer : L"-"
        );

    escHost = LokipJsonEscapeAlloc(compName);
    escSource = LokipJsonEscapeAlloc(Alert->SourceTag ? Alert->SourceTag->Buffer : L"Loki");
    escProc = LokipJsonEscapeAlloc(Alert->ProcessName ? Alert->ProcessName->Buffer : L"(host)");
    escRule = LokipJsonEscapeAlloc(Alert->RuleSummary ? Alert->RuleSummary->Buffer : L"");
    escDetails = LokipJsonEscapeAlloc(Alert->Details ? Alert->Details->Buffer : L"");
    escMsg = LokipJsonEscapeAlloc(summaryMsg->Buffer);

    PhInitializeStringRefLongHint(&lowerUrl, WebhookUrl);
    {
        PH_STRINGREF patDiscord = PH_STRINGREF_INIT(L"discord");
        PH_STRINGREF patSlack = PH_STRINGREF_INIT(L"slack.com");
        PH_STRINGREF patTg = PH_STRINGREF_INIT(L"api.telegram.org");
        isDiscord = PhFindStringInStringRef(&lowerUrl, &patDiscord, TRUE) != SIZE_MAX;
        isSlack = PhFindStringInStringRef(&lowerUrl, &patSlack, TRUE) != SIZE_MAX;
        isTelegram = PhFindStringInStringRef(&lowerUrl, &patTg, TRUE) != SIZE_MAX;
    }

    if (isDiscord)
    {
        jsonBody = PhFormatString(L"{\"content\":\"%s\"}", escMsg->Buffer);
    }
    else if (isSlack || isTelegram)
    {
        jsonBody = PhFormatString(L"{\"text\":\"%s\"}", escMsg->Buffer);
    }
    else
    {
        jsonBody = PhFormatString(
            L"{\"source\":\"LokiScanner\",\"host\":\"%s\",\"severity\":\"%s\",\"sensor\":\"%s\","
            L"\"pid\":%lu,\"process\":\"%s\",\"rule\":\"%s\",\"details\":\"%s\",\"text\":\"%s\"}",
            escHost->Buffer,
            sevLabel,
            escSource->Buffer,
            HandleToUlong(Alert->ProcessId),
            escProc->Buffer,
            escRule->Buffer,
            escDetails->Buffer,
            escMsg->Buffer
            );
    }

    jsonUtf8 = PhConvertUtf16ToUtf8Ex(jsonBody->Buffer, jsonBody->Length);

    if (NT_SUCCESS(PhHttpInitialize(&httpCtx)) && httpCtx)
    {
        static CONST PCWSTR jsonHeaders = L"Content-Type: application/json\r\n";

        if (NT_SUCCESS(PhHttpConnect(httpCtx, host->Buffer, port)) &&
            NT_SUCCESS(PhHttpBeginRequest(httpCtx, L"POST", path->Buffer, isHttps ? PH_HTTP_FLAG_SECURE : 0)) &&
            NT_SUCCESS(PhHttpSendRequest(
                httpCtx,
                jsonHeaders,
                (ULONG)wcslen(jsonHeaders),
                jsonUtf8->Buffer,
                (ULONG)jsonUtf8->Length,
                (ULONG)jsonUtf8->Length
                )) &&
            NT_SUCCESS(PhHttpReceiveResponse(httpCtx)))
        {
            if (NT_SUCCESS(PhHttpQueryHeaderUlong(httpCtx, PH_HTTP_QUERY_STATUS_CODE, &statusCode)))
            {
                if (HttpStatusOut)
                    *HttpStatusOut = statusCode;
                success = (statusCode >= 200 && statusCode < 300);
                if (!success && ErrorOut)
                    *ErrorOut = PhFormatString(L"Webhook returned HTTP %lu.", statusCode);
            }
            else
            {
                success = TRUE;
            }
        }
        else if (ErrorOut)
        {
            *ErrorOut = PhCreateString(L"HTTP POST request to Webhook URL failed.");
        }

        PhHttpDestroy(httpCtx);
    }
    else if (ErrorOut)
    {
        *ErrorOut = PhCreateString(L"Unable to initialize HTTP client.");
    }

    PhDereferenceObject(jsonUtf8);
    PhDereferenceObject(jsonBody);
    PhDereferenceObject(escMsg);
    PhDereferenceObject(escDetails);
    PhDereferenceObject(escRule);
    PhDereferenceObject(escProc);
    PhDereferenceObject(escSource);
    PhDereferenceObject(escHost);
    PhDereferenceObject(summaryMsg);
    PhClearReference(&host);
    PhClearReference(&path);

    return success;
}

static BOOLEAN LokipSendSyslogUdpSync(
    _In_ PCWSTR ServerSpec,
    _In_ PLOKI_EXT_ALERT_ITEM Alert,
    _Out_opt_ PPH_STRING *ErrorOut
    )
{
    static CONST PCWSTR months[] = { L"Jan", L"Feb", L"Mar", L"Apr", L"May", L"Jun", L"Jul", L"Aug", L"Sep", L"Oct", L"Nov", L"Dec" };
    WSADATA wsa;
    ADDRINFOW hints = { 0 };
    PADDRINFOW res = NULL;
    PPH_STRING hostCopy = NULL;
    WCHAR portBuf[16] = L"514";
    PCWSTR colon;
    WCHAR compName[MAX_COMPUTERNAME_LENGTH + 1] = L"localhost";
    DWORD compLen = RTL_NUMBER_OF(compName);
    SYSTEMTIME st;
    ULONG facility = 4; // security/auth
    ULONG priSev = (Alert->Severity == LokiSeverityAlert) ? 2 : (Alert->Severity == LokiSeverityWarning ? 4 : 6);
    ULONG pri = facility * 8 + priSev;
    PPH_STRING msg;
    PPH_BYTES utf8;
    BOOLEAN ok = FALSE;

    if (ErrorOut)
        *ErrorOut = NULL;

    if (!ServerSpec || !ServerSpec[0])
        return FALSE;

    colon = wcsrchr(ServerSpec, L':');
    if (colon && colon > ServerSpec && colon[1] >= L'0' && colon[1] <= L'9')
    {
        hostCopy = PhCreateStringEx((PWSTR)ServerSpec, (SIZE_T)(colon - ServerSpec) * sizeof(WCHAR));
        wcscpy_s(portBuf, RTL_NUMBER_OF(portBuf), colon + 1);
    }
    else
    {
        hostCopy = PhCreateString(ServerSpec);
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        PhDereferenceObject(hostCopy);
        if (ErrorOut)
            *ErrorOut = PhCreateString(L"WSAStartup failed.");
        return FALSE;
    }

    GetLocalTime(&st);
    GetComputerNameW(compName, &compLen);

    msg = PhFormatString(
        L"<%lu>%s %2u %02u:%02u:%02u %s LokiScanner[%lu]: [%s] %s | Process=%s | %s",
        pri,
        (st.wMonth >= 1 && st.wMonth <= 12) ? months[st.wMonth - 1] : L"Jan",
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond,
        compName,
        HandleToUlong(Alert->ProcessId),
        Alert->SourceTag ? Alert->SourceTag->Buffer : L"Loki",
        Alert->RuleSummary ? Alert->RuleSummary->Buffer : L"Alert",
        Alert->ProcessName ? Alert->ProcessName->Buffer : L"(host)",
        Alert->Details ? Alert->Details->Buffer : L""
        );
    utf8 = PhConvertUtf16ToUtf8Ex(msg->Buffer, msg->Length);
    PhDereferenceObject(msg);

    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    if (GetAddrInfoW(hostCopy->Buffer, portBuf, &hints, &res) == 0 && res)
    {
        for (PADDRINFOW ptr = res; ptr != NULL; ptr = ptr->ai_next)
        {
            SOCKET s = socket(ptr->ai_family, ptr->ai_socktype, ptr->ai_protocol);
            if (s != INVALID_SOCKET)
            {
                int sendLen = (int)min(utf8->Length, 2048);
                if (sendto(s, utf8->Buffer, sendLen, 0, ptr->ai_addr, (int)ptr->ai_addrlen) != SOCKET_ERROR)
                {
                    ok = TRUE;
                    closesocket(s);
                    break;
                }
                closesocket(s);
            }
        }
        FreeAddrInfoW(res);
    }
    else if (ErrorOut)
    {
        *ErrorOut = PhFormatString(L"Unable to resolve Syslog host \"%s\".", hostCopy->Buffer);
    }

    if (!ok && ErrorOut && !*ErrorOut)
        *ErrorOut = PhCreateString(L"UDP Syslog sendto failed.");

    PhDereferenceObject(utf8);
    PhDereferenceObject(hostCopy);
    WSACleanup();
    return ok;
}

static NTSTATUS NTAPI LokipExtAlertWorkerThread(
    _In_ PVOID Parameter
    )
{
    PH_AUTO_POOL autoPool;
    PhInitializeAutoPool(&autoPool);

    while (!LokiExtAlertStopping)
    {
        PLOKI_EXT_ALERT_ITEM item = NULL;

        PhAcquireQueuedLockExclusive(&LokiExtAlertLock);
        if (LokiExtAlertQueue && LokiExtAlertQueue->Count > 0)
        {
            item = LokiExtAlertQueue->Items[0];
            PhRemoveItemList(LokiExtAlertQueue, 0);
        }
        PhReleaseQueuedLockExclusive(&LokiExtAlertLock);

        if (!item)
        {
            WaitForSingleObject(LokiExtAlertEvent, 2000);
            PhDrainAutoPool(&autoPool);
            continue;
        }

        {
            PPH_STRING webhook = PhGetStringSetting(SETTING_NAME_WEBHOOK_URL);
            PPH_STRING syslog = PhGetStringSetting(SETTING_NAME_SYSLOG_SERVER);

            if (!PhIsNullOrEmptyString(webhook))
                LokipSendWebhookSync(webhook->Buffer, item, NULL, NULL);
            if (!PhIsNullOrEmptyString(syslog))
                LokipSendSyslogUdpSync(syslog->Buffer, item, NULL);

            PhClearReference(&webhook);
            PhClearReference(&syslog);
        }

        LokipFreeExtAlertItem(item);
        PhDrainAutoPool(&autoPool);
    }

    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

VOID LokiSendExternalAlert(
    _In_ LOKI_SEVERITY Severity,
    _In_ PCWSTR SourceTag,
    _In_opt_ HANDLE ProcessId,
    _In_opt_ PCWSTR ProcessName,
    _In_opt_ PCWSTR RuleSummary,
    _In_opt_ PCWSTR Details
    )
{
    PPH_STRING webhook;
    PPH_STRING syslog;
    PPH_STRING dedupKey;
    ULONG64 nowTick;
    PLOKI_EXT_ALERT_ITEM item;
    BOOLEAN duplicate = FALSE;

    if (Severity < LokiSeverityAlert)
        return;

    webhook = PhGetStringSetting(SETTING_NAME_WEBHOOK_URL);
    syslog = PhGetStringSetting(SETTING_NAME_SYSLOG_SERVER);
    if (PhIsNullOrEmptyString(webhook) && PhIsNullOrEmptyString(syslog))
    {
        PhClearReference(&webhook);
        PhClearReference(&syslog);
        return;
    }
    PhClearReference(&webhook);
    PhClearReference(&syslog);

    dedupKey = PhFormatString(
        L"%s|%lu|%s|%s",
        SourceTag ? SourceTag : L"",
        HandleToUlong(ProcessId),
        ProcessName ? ProcessName : L"",
        RuleSummary ? RuleSummary : L""
        );
    nowTick = NtGetTickCount64();

    item = PhAllocateZero(sizeof(LOKI_EXT_ALERT_ITEM));
    item->Severity = Severity;
    item->SourceTag = PhCreateString(SourceTag ? SourceTag : L"LokiScanner");
    item->ProcessId = ProcessId;
    item->ProcessName = ProcessName ? PhCreateString(ProcessName) : PhCreateString(L"(host)");
    item->RuleSummary = RuleSummary ? PhCreateString(RuleSummary) : PhCreateString(L"Security Alert");
    item->Details = Details ? PhCreateString(Details) : PhCreateString(L"");

    PhAcquireQueuedLockExclusive(&LokiExtAlertLock);
    if (!LokiExtAlertDedup)
        LokiExtAlertDedup = PhCreateList(32);

    // Prune expired dedup keys (> 60s)
    for (ULONG i = LokiExtAlertDedup->Count; i > 0; i--)
    {
        PLOKI_ALERT_DEDUP_ENTRY d = LokiExtAlertDedup->Items[i - 1];
        if (nowTick - d->Tick > 60000ULL)
        {
            PhClearReference(&d->Key);
            PhFree(d);
            PhRemoveItemList(LokiExtAlertDedup, i - 1);
        }
        else if (PhEqualString(d->Key, dedupKey, TRUE))
        {
            duplicate = TRUE;
        }
    }

    if (!duplicate && !LokiExtAlertStopping)
    {
        PLOKI_ALERT_DEDUP_ENTRY d = PhAllocateZero(sizeof(LOKI_ALERT_DEDUP_ENTRY));
        d->Tick = nowTick;
        d->Key = PhReferenceObject(dedupKey);
        if (LokiExtAlertDedup->Count >= 128)
        {
            PLOKI_ALERT_DEDUP_ENTRY old = LokiExtAlertDedup->Items[0];
            PhClearReference(&old->Key);
            PhFree(old);
            PhRemoveItemList(LokiExtAlertDedup, 0);
        }
        PhAddItemList(LokiExtAlertDedup, d);

        if (!LokiExtAlertQueue)
            LokiExtAlertQueue = PhCreateList(16);
        if (LokiExtAlertQueue->Count < LOKI_MAX_ALERT_QUEUE)
        {
            PhAddItemList(LokiExtAlertQueue, item);
            item = NULL;
        }
        if (LokiExtAlertEvent)
            SetEvent(LokiExtAlertEvent);
    }
    PhReleaseQueuedLockExclusive(&LokiExtAlertLock);

    if (item)
        LokipFreeExtAlertItem(item);
    PhDereferenceObject(dedupKey);
}

VOID LokiSendTestExternalAlert(
    _In_opt_ HWND OwnerWindow,
    _In_opt_ PCWSTR WebhookUrl,
    _In_opt_ PCWSTR SyslogServer
    )
{
    LOKI_EXT_ALERT_ITEM item = { 0 };
    PH_STRING_BUILDER report;
    PPH_STRING finalReport;
    BOOLEAN anyConfigured = FALSE;

    if ((!WebhookUrl || !WebhookUrl[0]) && (!SyslogServer || !SyslogServer[0]))
    {
        PhShowInformation2(
            OwnerWindow,
            L"Loki Scanner - Alert Forwarding",
            L"%s",
            LOKI_STR(
                L"Enter a Webhook URL and/or SIEM Syslog server (host:port) first.",
                L"Vui lòng nhập Webhook URL và/hoặc máy chủ SIEM Syslog (host:port) trước."
                )
            );
        return;
    }

    item.Severity = LokiSeverityAlert;
    item.SourceTag = PhCreateString(L"TestAlert");
    item.ProcessId = UlongToHandle(GetCurrentProcessId());
    item.ProcessName = PhCreateString(L"SystemInformer.exe");
    item.RuleSummary = PhCreateString(L"LokiScanner Test Connectivity Alert");
    item.Details = PhCreateString(L"This is a test security alert from System Informer LokiScanner.");

    PhInitializeStringBuilder(&report, 256);

    if (WebhookUrl && WebhookUrl[0])
    {
        ULONG httpStatus = 0;
        PPH_STRING err = NULL;
        anyConfigured = TRUE;
        if (LokipSendWebhookSync(WebhookUrl, &item, &httpStatus, &err))
            PhAppendFormatStringBuilder(&report, L"Webhook: OK (HTTP %lu)\r\n", httpStatus ? httpStatus : 200);
        else
            PhAppendFormatStringBuilder(&report, L"Webhook: FAILED (%s)\r\n", err ? err->Buffer : L"Error");
        PhClearReference(&err);
    }

    if (SyslogServer && SyslogServer[0])
    {
        PPH_STRING err = NULL;
        anyConfigured = TRUE;
        if (LokipSendSyslogUdpSync(SyslogServer, &item, &err))
            PhAppendFormatStringBuilder(&report, L"Syslog UDP (%s): Sent OK\r\n", SyslogServer);
        else
            PhAppendFormatStringBuilder(&report, L"Syslog UDP (%s): FAILED (%s)\r\n", SyslogServer, err ? err->Buffer : L"Error");
        PhClearReference(&err);
    }

    PhClearReference(&item.SourceTag);
    PhClearReference(&item.ProcessName);
    PhClearReference(&item.RuleSummary);
    PhClearReference(&item.Details);

    if (anyConfigured)
    {
        finalReport = PhFinalStringBuilderString(&report);
        PhShowInformation2(OwnerWindow, L"Loki Scanner - Test Alert", L"%s", finalReport->Buffer);
        PhDereferenceObject(finalReport);
    }
    else
    {
        PhDeleteStringBuilder(&report);
    }
}

// ---------------------------------------------------------------------------
// Section 2: Server Security Surface & Unsigned Module Audit (IDD_LOKIDEFENSE)
// ---------------------------------------------------------------------------

#define DF_COL_CATEGORY 0
#define DF_COL_RISK     1
#define DF_COL_NAME     2
#define DF_COL_PID      3
#define DF_COL_SIGNER   4
#define DF_COL_PATH     5
#define DF_COL_DETAILS  6

typedef enum _LOKI_DEFENSE_CAT
{
    LokiDefCatAll = 0,
    LokiDefCatDrivers = 1,
    LokiDefCatUnsignedDlls = 2,
    LokiDefCatNamedPipes = 3,
    LokiDefCatLsaPackages = 4,
    LokiDefCatNetSurface = 5 // Hosts, DNS Cache, Proxy, Root CA
} LOKI_DEFENSE_CAT;

typedef struct _LOKI_DEFENSE_ENTRY
{
    LOKI_DEFENSE_CAT Category;
    PPH_STRING CategoryName;
    LOKI_SEVERITY Severity;
    PPH_STRING RiskText;
    PPH_STRING Name;
    HANDLE ProcessId;
    PPH_STRING SignerText;
    PPH_STRING Path;
    PPH_STRING RegKeyPath;
    PPH_STRING Sha256Text;
    PPH_STRING Details;
    BOOLEAN IsSuspicious;
} LOKI_DEFENSE_ENTRY, *PLOKI_DEFENSE_ENTRY;

typedef struct _LOKI_DEFENSE_CTX
{
    HWND WindowHandle;
    HWND ParentWindowHandle;
    HWND ListViewHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_LIST AllEntries;
    PPH_LIST VisibleEntries;
    ULONG CategoryFilter;
    BOOLEAN SuspiciousOnly;
    BOOLEAN Loading;
    PPH_STRING FilterText;
    LONG SortColumn;
    BOOLEAN SortDescending;
} LOKI_DEFENSE_CTX, *PLOKI_DEFENSE_CTX;

static HWND LokiDefenseDialogHandle = NULL;
static HANDLE LokiDefenseThreadHandle = NULL;
static PH_EVENT LokiDefenseInitEvent = PH_EVENT_INIT;

typedef struct _LOKI_DF_CACHE_ITEM
{
    PPH_STRING PathLower;
    VERIFY_RESULT VerifyResult;
    BOOLEAN IsTrusted;
    BOOLEAN IsMicrosoft;
    PPH_STRING SignerText;
    PPH_STRING Sha256Text;
} LOKI_DF_CACHE_ITEM, *PLOKI_DF_CACHE_ITEM;

static VOID LokipFreeDefenseEntry(
    _In_ PLOKI_DEFENSE_ENTRY Entry
    )
{
    PhClearReference(&Entry->CategoryName);
    PhClearReference(&Entry->RiskText);
    PhClearReference(&Entry->Name);
    PhClearReference(&Entry->SignerText);
    PhClearReference(&Entry->Path);
    PhClearReference(&Entry->RegKeyPath);
    PhClearReference(&Entry->Sha256Text);
    PhClearReference(&Entry->Details);
    PhFree(Entry);
}

static VOID LokipFreeDefenseList(
    _In_opt_ PPH_LIST List
    )
{
    if (!List)
        return;
    for (ULONG i = 0; i < List->Count; i++)
        LokipFreeDefenseEntry(List->Items[i]);
    PhDereferenceObject(List);
}

static VOID LokipDfInspectFile(
    _Inout_ PPH_LIST Cache,
    _In_ PCWSTR Win32Path,
    _In_ BOOLEAN ComputeHash,
    _Out_ VERIFY_RESULT *VerifyOut,
    _Out_ PBOOLEAN IsTrustedOut,
    _Out_ PBOOLEAN IsMsOut,
    _Out_ PPH_STRING *SignerOut,
    _Out_opt_ PPH_STRING *Sha256Out
    )
{
    PPH_STRING lower = PhCreateString(Win32Path);
    PLOKI_DF_CACHE_ITEM found = NULL;

    _wcslwr(lower->Buffer);
    for (ULONG i = 0; i < Cache->Count; i++)
    {
        PLOKI_DF_CACHE_ITEM c = Cache->Items[i];
        if (PhEqualString(c->PathLower, lower, FALSE))
        {
            found = c;
            break;
        }
    }

    if (!found)
    {
        PPH_STRING signerName = NULL;
        found = PhAllocateZero(sizeof(LOKI_DF_CACHE_ITEM));
        found->PathLower = PhReferenceObject(lower);
        found->VerifyResult = PhVerifyFile(Win32Path, &signerName);
        found->IsTrusted = (found->VerifyResult == VrTrusted);
        if (found->IsTrusted)
            found->SignerText = signerName ? PhReferenceObject(signerName) : PhCreateString(L"Trusted");
        else
            found->SignerText = PhCreateString(LokiVerifyResultToLabel(found->VerifyResult));
        PhClearReference(&signerName);
        if (found->IsTrusted && found->SignerText)
        {
            PH_STRINGREF msRef = PH_STRINGREF_INIT(L"Microsoft");
            found->IsMicrosoft = PhFindStringInStringRef(&found->SignerText->sr, &msRef, TRUE) != SIZE_MAX;
        }
        if (ComputeHash && PhDoesFileExistWin32(Win32Path))
            LokiComputeFileSha256(Win32Path, &found->Sha256Text);
        PhAddItemList(Cache, found);
    }
    else if (ComputeHash && !found->Sha256Text && PhDoesFileExistWin32(Win32Path))
    {
        LokiComputeFileSha256(Win32Path, &found->Sha256Text);
    }

    PhDereferenceObject(lower);
    *VerifyOut = found->VerifyResult;
    *IsTrustedOut = found->IsTrusted;
    *IsMsOut = found->IsMicrosoft;
    *SignerOut = found->SignerText ? PhReferenceObject(found->SignerText) : PhCreateString(L"Unknown");
    if (Sha256Out)
        *Sha256Out = found->Sha256Text ? PhReferenceObject(found->Sha256Text) : NULL;
}

static PPH_STRING LokipNormalizeDriverPath(
    _In_ PCWSTR RawImagePath
    )
{
    WCHAR winDir[MAX_PATH] = L"C:\\Windows";
    GetWindowsDirectoryW(winDir, RTL_NUMBER_OF(winDir));

    if (!RawImagePath || !RawImagePath[0])
        return NULL;

    if (_wcsnicmp(RawImagePath, L"\\SystemRoot\\", 12) == 0)
        return PhFormatString(L"%s\\%s", winDir, RawImagePath + 12);
    if (_wcsnicmp(RawImagePath, L"SystemRoot\\", 11) == 0)
        return PhFormatString(L"%s\\%s", winDir, RawImagePath + 11);
    if (_wcsnicmp(RawImagePath, L"\\??\\", 4) == 0)
        return PhCreateString(RawImagePath + 4);
    if (_wcsnicmp(RawImagePath, L"\\Windows\\", 9) == 0)
        return PhFormatString(L"%s\\%s", winDir, RawImagePath + 9);
    if (!wcschr(RawImagePath, L'\\') && !wcschr(RawImagePath, L'/'))
        return PhFormatString(L"%s\\System32\\%s", winDir, RawImagePath);

    return PhCreateString(RawImagePath);
}

static BOOLEAN LokipPathHasHighRiskDir(
    _In_ PCWSTR Path
    )
{
    PH_STRINGREF sr;
    static CONST PH_STRINGREF dirs[] =
    {
        PH_STRINGREF_INIT(L"\\Users\\"),
        PH_STRINGREF_INIT(L"\\AppData\\"),
        PH_STRINGREF_INIT(L"\\Temp\\"),
        PH_STRINGREF_INIT(L"\\ProgramData\\"),
        PH_STRINGREF_INIT(L"\\Public\\")
    };
    if (!Path || !Path[0])
        return FALSE;
    PhInitializeStringRefLongHint(&sr, Path);
    for (ULONG i = 0; i < RTL_NUMBER_OF(dirs); i++)
    {
        if (PhFindStringInStringRef(&sr, (PPH_STRINGREF)&dirs[i], TRUE) != SIZE_MAX)
            return TRUE;
    }
    return FALSE;
}

static VOID LokipAuditKernelDrivers(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache
    )
{
    PVOID buffer = NULL;
    ULONG bufferSize = 64 * 1024;
    NTSTATUS status;
    PRTL_PROCESS_MODULES modules;

    for (ULONG attempt = 0; attempt < 6; attempt++)
    {
        buffer = PhAllocate(bufferSize);
        status = NtQuerySystemInformation(SystemModuleInformation, buffer, bufferSize, &bufferSize);
        if (status == STATUS_INFO_LENGTH_MISMATCH)
        {
            PhFree(buffer);
            buffer = NULL;
            bufferSize += 32 * 1024;
            continue;
        }
        break;
    }

    if (!NT_SUCCESS(status) || !buffer)
    {
        if (buffer) PhFree(buffer);
        return;
    }

    modules = (PRTL_PROCESS_MODULES)buffer;
    for (ULONG i = 0; i < modules->NumberOfModules; i++)
    {
        PRTL_PROCESS_MODULE_INFORMATION mod = &modules->Modules[i];
        PPH_STRING rawPathW = PhConvertUtf8ToUtf16((PCSTR)mod->FullPathName);
        PPH_STRING win32Path = LokipNormalizeDriverPath(rawPathW->Buffer);
        VERIFY_RESULT vr = VrUnknown;
        BOOLEAN trusted = FALSE, isMs = FALSE;
        PPH_STRING signer = NULL;
        PPH_STRING sha256 = NULL;
        BOOLEAN outsideDriversDir = FALSE;
        BOOLEAN suspicious = FALSE;
        PLOKI_DEFENSE_ENTRY e;

        PhDereferenceObject(rawPathW);
        if (!win32Path)
            continue;

        LokipDfInspectFile(Cache, win32Path->Buffer, FALSE, &vr, &trusted, &isMs, &signer, NULL);
        {
            PH_STRINGREF drvRef = PH_STRINGREF_INIT(L"\\System32\\drivers\\");
            outsideDriversDir = (PhFindStringInStringRef(&win32Path->sr, &drvRef, TRUE) == SIZE_MAX);
        }

        if (!PhDoesFileExistWin32(win32Path->Buffer) || (!trusted && vr != VrUnknown) ||
            LokipPathHasHighRiskDir(win32Path->Buffer) || (outsideDriversDir && !isMs))
        {
            suspicious = (!trusted && vr != VrUnknown) || LokipPathHasHighRiskDir(win32Path->Buffer) || !PhDoesFileExistWin32(win32Path->Buffer);
            if (suspicious)
                LokipDfInspectFile(Cache, win32Path->Buffer, TRUE, &vr, &trusted, &isMs, &signer, &sha256);
        }

        e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
        e->Category = LokiDefCatDrivers;
        e->CategoryName = PhCreateString(L"Kernel Driver");
        e->Severity = suspicious ? LokiSeverityAlert : (!isMs ? LokiSeverityWarning : LokiSeverityNone);
        e->IsSuspicious = suspicious || (!trusted);
        e->RiskText = PhCreateString(!PhDoesFileExistWin32(win32Path->Buffer) ? L"MISSING ON DISK" :
            (!trusted ? L"UNSIGNED DRIVER" : (outsideDriversDir && !isMs ? L"NON-STD PATH" : L"Trusted")));
        e->Name = PhGetBaseName(win32Path);
        e->SignerText = signer;
        e->Path = win32Path;
        e->Sha256Text = sha256;
        e->Details = PhFormatString(L"ImageBase: 0x%p | Size: %lu KB | %s",
            mod->ImageBase, mod->ImageSize / 1024, outsideDriversDir ? L"Outside System32\\drivers" : L"Standard driver folder");
        PhAddItemList(Results, e);
    }

    PhFree(buffer);
}

static VOID LokipAuditUnsignedDlls(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache
    )
{
    PPH_PROCESS_ITEM *items = NULL;
    ULONG count = 0;

    PhEnumProcessItems(&items, &count);
    if (!items)
        return;

    for (ULONG i = 0; i < count; i++)
    {
        PPH_PROCESS_ITEM proc = items[i];
        HANDLE snap;
        MODULEENTRY32W me;

        if (!proc || HandleToUlong(proc->ProcessId) <= 4 || proc->IsProtectedProcess)
            continue;

        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, HandleToUlong(proc->ProcessId));
        if (snap == INVALID_HANDLE_VALUE)
            continue;

        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me))
        {
            while (Module32NextW(snap, &me))
            {
                PPH_STRING modPath = PhCreateString(me.szExePath);
                VERIFY_RESULT vr = VrUnknown;
                BOOLEAN trusted = FALSE, isMs = FALSE;
                PPH_STRING signer = NULL;
                BOOLEAN highRisk = LokipPathHasHighRiskDir(modPath->Buffer);

                LokipDfInspectFile(Cache, modPath->Buffer, FALSE, &vr, &trusted, &isMs, &signer, NULL);

                if ((!trusted && vr != VrUnknown) || (highRisk && !isMs))
                {
                    PPH_STRING sha256 = NULL;
                    PLOKI_DEFENSE_ENTRY e;

                    LokipDfInspectFile(Cache, modPath->Buffer, TRUE, &vr, &trusted, &isMs, &signer, &sha256);
                    e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                    e->Category = LokiDefCatUnsignedDlls;
                    e->CategoryName = PhCreateString(L"Loaded DLL");
                    e->Severity = (!trusted && highRisk) ? LokiSeverityAlert : LokiSeverityWarning;
                    e->IsSuspicious = TRUE;
                    e->RiskText = PhCreateString((!trusted && highRisk) ? L"HIGH-RISK UNSIGNED DLL" :
                        (!trusted ? L"UNSIGNED DLL" : L"3rd-Party in Risk Dir"));
                    e->Name = PhGetBaseName(modPath);
                    e->ProcessId = proc->ProcessId;
                    e->SignerText = signer;
                    e->Path = modPath;
                    e->Sha256Text = sha256;
                    e->Details = PhFormatString(L"Loaded in %s (PID %lu) | Process Verify: %s",
                        proc->ProcessName ? proc->ProcessName->Buffer : L"(unknown)",
                        HandleToUlong(proc->ProcessId),
                        LokiVerifyResultToLabel(proc->VerifyResult));
                    PhAddItemList(Results, e);
                }
                else
                {
                    PhClearReference(&signer);
                    PhDereferenceObject(modPath);
                }
            }
        }
        CloseHandle(snap);
    }

    PhDereferenceObjects(items, count);
    PhFree(items);
}

static BOOLEAN LokipIsKnownMaliciousPipePattern(
    _In_ PCWSTR PipeName,
    _Out_ PCWSTR *Reason
    )
{
    static CONST PCWSTR patterns[] =
    {
        L"msagent_", L"MSSE-", L"postex_", L"status_", L"psexesvc",
        L"paexec", L"remcom", L"csexec", L"winexesvc", L"meterpreter", L"mimikatz"
    };
    *Reason = NULL;
    for (ULONG i = 0; i < RTL_NUMBER_OF(patterns); i++)
    {
        if (_wcsnicmp(PipeName, patterns[i], wcslen(patterns[i])) == 0 || wcsstr(PipeName, patterns[i]))
        {
            *Reason = patterns[i];
            return TRUE;
        }
    }
    return FALSE;
}

static VOID LokipAuditNamedPipes(
    _Inout_ PPH_LIST Results
    )
{
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    ULONG total = 0;

    if (hFind == INVALID_HANDLE_VALUE)
        return;

    do
    {
        PCWSTR reason = NULL;
        BOOLEAN susp = LokipIsKnownMaliciousPipePattern(fd.cFileName, &reason);
        PLOKI_DEFENSE_ENTRY e;

        if (total++ >= 500 && !susp)
            continue;

        e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
        e->Category = LokiDefCatNamedPipes;
        e->CategoryName = PhCreateString(L"Named Pipe");
        e->Severity = susp ? LokiSeverityAlert : LokiSeverityNone;
        e->IsSuspicious = susp;
        e->RiskText = PhCreateString(susp ? L"C2 / LATERAL PIPE MATCH" : L"Active Pipe");
        e->Name = PhCreateString(fd.cFileName);
        e->SignerText = PhCreateString(L"-");
        e->Path = PhFormatString(L"\\\\.\\pipe\\%s", fd.cFileName);
        e->Details = susp ?
            PhFormatString(L"Matched suspicious C2/lateral movement pipe signature: \"%s\"", reason) :
            PhCreateString(L"Standard IPC named pipe.");
        PhAddItemList(Results, e);
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

static VOID LokipAuditLsaValueList(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache,
    _In_ PCWSTR RegSubKey,
    _In_ PCWSTR ValueName,
    _In_ ULONG SamFlags
    )
{
    HKEY hKey = NULL;
    DWORD type = 0, cbData = 0;
    PWSTR buf;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, RegSubKey, 0, KEY_READ | SamFlags, &hKey) != ERROR_SUCCESS)
        return;

    if (RegQueryValueExW(hKey, ValueName, NULL, &type, NULL, &cbData) == ERROR_SUCCESS && cbData > sizeof(WCHAR))
    {
        buf = PhAllocateZero(cbData + sizeof(WCHAR) * 2);
        if (RegQueryValueExW(hKey, ValueName, NULL, &type, (LPBYTE)buf, &cbData) == ERROR_SUCCESS)
        {
            WCHAR winDir[MAX_PATH] = L"C:\\Windows";
            GetWindowsDirectoryW(winDir, RTL_NUMBER_OF(winDir));

            if (type == REG_MULTI_SZ)
            {
                for (PCWSTR p = buf; *p; p += wcslen(p) + 1)
                {
                    if (_wcsicmp(p, L"\"\"") == 0)
                        continue;
                    {
                        PPH_STRING full = (!wcschr(p, L'\\')) ?
                            PhFormatString(L"%s\\System32\\%s.dll", winDir, p) :
                            PhCreateString(p);
                        VERIFY_RESULT vr = VrUnknown;
                        BOOLEAN trusted = FALSE, isMs = FALSE;
                        PPH_STRING signer = NULL, sha256 = NULL;
                        BOOLEAN exists = PhDoesFileExistWin32(full->Buffer);
                        PLOKI_DEFENSE_ENTRY e;

                        if (!exists && !wcsstr(full->Buffer, L".dll"))
                        {
                            PPH_STRING alt = PhFormatString(L"%s.dll", full->Buffer);
                            if (PhDoesFileExistWin32(alt->Buffer))
                            {
                                PhDereferenceObject(full);
                                full = alt;
                                exists = TRUE;
                            }
                            else
                            {
                                PhDereferenceObject(alt);
                            }
                        }

                        if (exists)
                            LokipDfInspectFile(Cache, full->Buffer, TRUE, &vr, &trusted, &isMs, &signer, &sha256);
                        else
                            signer = PhCreateString(L"File Missing");

                        e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                        e->Category = LokiDefCatLsaPackages;
                        e->CategoryName = PhCreateString(L"LSA / AppInit");
                        e->IsSuspicious = (!trusted && vr != VrUnknown) || !exists || LokipPathHasHighRiskDir(full->Buffer);
                        e->Severity = e->IsSuspicious ? LokiSeverityAlert : (!isMs ? LokiSeverityWarning : LokiSeverityNone);
                        e->RiskText = PhCreateString(!exists ? L"MISSING DLL" : (!trusted ? L"UNSIGNED LSA MODULE" : (!isMs ? L"3rd-Party Package" : L"Microsoft Signed")));
                        e->Name = PhFormatString(L"%s: %s", ValueName, p);
                        e->SignerText = signer;
                        e->Path = full;
                        e->RegKeyPath = PhFormatString(L"HKLM\\%s", RegSubKey);
                        e->Sha256Text = sha256;
                        e->Details = PhFormatString(L"Registry LSA/Hook value HKLM\\%s [%s]", RegSubKey, ValueName);
                        PhAddItemList(Results, e);
                    }
                }
            }
            else if (type == REG_SZ && buf[0])
            {
                PPH_STRING full = LokipNormalizeDriverPath(buf);
                VERIFY_RESULT vr = VrUnknown;
                BOOLEAN trusted = FALSE, isMs = FALSE;
                PPH_STRING signer = NULL, sha256 = NULL;
                PLOKI_DEFENSE_ENTRY e;

                if (full && PhDoesFileExistWin32(full->Buffer))
                    LokipDfInspectFile(Cache, full->Buffer, TRUE, &vr, &trusted, &isMs, &signer, &sha256);
                else
                    signer = PhCreateString(L"Configured");

                e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                e->Category = LokiDefCatLsaPackages;
                e->CategoryName = PhCreateString(L"LSA / AppInit");
                e->IsSuspicious = TRUE;
                e->Severity = (!trusted) ? LokiSeverityAlert : LokiSeverityWarning;
                e->RiskText = PhCreateString(!trusted ? L"UNSIGNED APPINIT DLL" : L"AppInit_DLLs ACTIVE");
                e->Name = PhCreateString(ValueName);
                e->SignerText = signer;
                e->Path = full ? full : PhCreateString(buf);
                e->RegKeyPath = PhFormatString(L"HKLM\\%s", RegSubKey);
                e->Sha256Text = sha256;
                e->Details = PhFormatString(L"AppInit_DLLs injects into user-mode GUI processes: %s", buf);
                PhAddItemList(Results, e);
            }
        }
        PhFree(buf);
    }
    RegCloseKey(hKey);
}

static VOID LokipAuditLsaAndHooks(
    _Inout_ PPH_LIST Results,
    _Inout_ PPH_LIST Cache
    )
{
    HKEY monKey = NULL;

    LokipAuditLsaValueList(Results, Cache, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"Security Packages", 0);
    LokipAuditLsaValueList(Results, Cache, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"Authentication Packages", 0);
    LokipAuditLsaValueList(Results, Cache, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"Notification Packages", 0);
    LokipAuditLsaValueList(Results, Cache, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", L"AppInit_DLLs", KEY_WOW64_64KEY);
    LokipAuditLsaValueList(Results, Cache, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", L"AppInit_DLLs", KEY_WOW64_32KEY);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors", 0, KEY_READ, &monKey) == ERROR_SUCCESS)
    {
        WCHAR subName[256];
        for (DWORD idx = 0; ; idx++)
        {
            DWORD subLen = RTL_NUMBER_OF(subName);
            HKEY sub = NULL;
            WCHAR drv[MAX_PATH] = L"";
            DWORD cb = sizeof(drv), type = 0;

            if (RegEnumKeyExW(monKey, idx, subName, &subLen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
                break;
            if (RegOpenKeyExW(monKey, subName, 0, KEY_READ, &sub) == ERROR_SUCCESS)
            {
                if (RegQueryValueExW(sub, L"Driver", NULL, &type, (LPBYTE)drv, &cb) == ERROR_SUCCESS && drv[0])
                {
                    PPH_STRING full = LokipNormalizeDriverPath(drv);
                    VERIFY_RESULT vr = VrUnknown;
                    BOOLEAN trusted = FALSE, isMs = FALSE;
                    PPH_STRING signer = NULL, sha256 = NULL;
                    PLOKI_DEFENSE_ENTRY e;

                    if (full && PhDoesFileExistWin32(full->Buffer))
                        LokipDfInspectFile(Cache, full->Buffer, TRUE, &vr, &trusted, &isMs, &signer, &sha256);
                    else
                        signer = PhCreateString(L"Unknown");

                    e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                    e->Category = LokiDefCatLsaPackages;
                    e->CategoryName = PhCreateString(L"Print Monitor");
                    e->IsSuspicious = !trusted;
                    e->Severity = !trusted ? LokiSeverityAlert : (!isMs ? LokiSeverityWarning : LokiSeverityNone);
                    e->RiskText = PhCreateString(!trusted ? L"UNSIGNED PRINT MONITOR" : (!isMs ? L"3rd-Party Monitor" : L"Microsoft Signed"));
                    e->Name = PhCreateString(subName);
                    e->SignerText = signer;
                    e->Path = full ? full : PhCreateString(drv);
                    e->RegKeyPath = PhFormatString(L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print\\Monitors\\%s", subName);
                    e->Sha256Text = sha256;
                    e->Details = PhCreateString(L"Spooler Print Monitor DLL (SYSTEM persistence vector)");
                    PhAddItemList(Results, e);
                }
                RegCloseKey(sub);
            }
        }
        RegCloseKey(monKey);
    }
}

typedef struct _LOKI_DNS_CACHE_ENTRY
{
    struct _LOKI_DNS_CACHE_ENTRY *pNext;
    PWSTR pszName;
    WORD wType;
    WORD wDataLength;
    DWORD dwFlags;
} LOKI_DNS_CACHE_ENTRY, *PLOKI_DNS_CACHE_ENTRY;

typedef BOOL (WINAPI *PFN_DnsGetCacheDataTable)(PLOKI_DNS_CACHE_ENTRY *Data);
typedef HCERTSTORE (WINAPI *PFN_CertOpenSystemStoreW)(HCRYPTPROV_LEGACY hProv, LPCWSTR szSubsystemProtocol);
typedef PCCERT_CONTEXT (WINAPI *PFN_CertEnumCertificatesInStore)(HCERTSTORE hCertStore, PCCERT_CONTEXT pPrevCertContext);
typedef DWORD (WINAPI *PFN_CertGetNameStringW)(PCCERT_CONTEXT pCertContext, DWORD dwType, DWORD dwFlags, void *pvTypePara, LPWSTR pszNameString, DWORD cchNameString);
typedef BOOL (WINAPI *PFN_CertCloseStore)(HCERTSTORE hCertStore, DWORD dwFlags);

static VOID LokipAuditHostsDnsProxyAndCerts(
    _Inout_ PPH_LIST Results
    )
{
    WCHAR winDir[MAX_PATH] = L"C:\\Windows";
    PPH_STRING hostsPath;
    HANDLE hFile = NULL;
    HMODULE hDnsApi, hCrypt32;

    GetWindowsDirectoryW(winDir, RTL_NUMBER_OF(winDir));

    // 1. Hosts file active entries
    hostsPath = PhFormatString(L"%s\\System32\\drivers\\etc\\hosts", winDir);
    if (NT_SUCCESS(PhCreateFileWin32(&hFile, hostsPath->Buffer, FILE_GENERIC_READ, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE)))
    {
        CHAR buf[32768];
        IO_STATUS_BLOCK isb;
        if (NT_SUCCESS(NtReadFile(hFile, NULL, NULL, NULL, &isb, buf, sizeof(buf) - 1, NULL, NULL)))
        {
            PPH_STRING text;
            buf[(ULONG)isb.Information] = 0;
            text = PhConvertUtf8ToUtf16(buf);
            if (text)
            {
                PH_STRINGREF rem = text->sr, line;
                while (rem.Length != 0)
                {
                    PH_STRINGREF trimChars = PH_STRINGREF_INIT(L" \t\r\n");
                    PhSplitStringRefAtChar(&rem, L'\n', &line, &rem);
                    PhTrimStringRef(&line, &trimChars, 0);
                    if (line.Length == 0 || line.Buffer[0] == L'#')
                        continue;

                    {
                        PPH_STRING lineStr = PhCreateString2(&line);
                        BOOLEAN isLocal = (wcsncmp(lineStr->Buffer, L"127.0.0.1", 9) == 0 || wcsncmp(lineStr->Buffer, L"::1", 3) == 0);
                        PLOKI_DEFENSE_ENTRY e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                        e->Category = LokiDefCatNetSurface;
                        e->CategoryName = PhCreateString(L"Hosts Entry");
                        e->IsSuspicious = TRUE;
                        e->Severity = !isLocal ? LokiSeverityWarning : LokiSeverityNone;
                        e->RiskText = PhCreateString(!isLocal ? L"NON-LOCAL REDIRECT" : L"Localhost Override");
                        e->Name = lineStr;
                        e->SignerText = PhCreateString(L"-");
                        e->Path = PhReferenceObject(hostsPath);
                        e->Details = PhCreateString(L"Active override in %SystemRoot%\\System32\\drivers\\etc\\hosts");
                        PhAddItemList(Results, e);
                    }
                }
                PhDereferenceObject(text);
            }
        }
        NtClose(hFile);
    }
    PhDereferenceObject(hostsPath);

    // 2. Active Proxy settings (HKCU / HKLM)
    {
        static CONST struct { HKEY Root; PCWSTR RootName; } roots[] =
        {
            { HKEY_CURRENT_USER, L"HKCU" },
            { HKEY_LOCAL_MACHINE, L"HKLM" }
        };
        for (ULONG r = 0; r < RTL_NUMBER_OF(roots); r++)
        {
            HKEY hKey = NULL;
            if (RegOpenKeyExW(roots[r].Root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_READ, &hKey) == ERROR_SUCCESS)
            {
                DWORD proxyEnable = 0, cb = sizeof(proxyEnable), type = 0;
                WCHAR proxySrv[512] = L"", autoCfg[512] = L"";
                RegQueryValueExW(hKey, L"ProxyEnable", NULL, &type, (LPBYTE)&proxyEnable, &cb);
                cb = sizeof(proxySrv);
                RegQueryValueExW(hKey, L"ProxyServer", NULL, &type, (LPBYTE)proxySrv, &cb);
                cb = sizeof(autoCfg);
                RegQueryValueExW(hKey, L"AutoConfigURL", NULL, &type, (LPBYTE)autoCfg, &cb);

                if (proxyEnable || autoCfg[0])
                {
                    PLOKI_DEFENSE_ENTRY e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                    e->Category = LokiDefCatNetSurface;
                    e->CategoryName = PhCreateString(L"Proxy Config");
                    e->IsSuspicious = TRUE;
                    e->Severity = LokiSeverityWarning;
                    e->RiskText = PhCreateString(L"ACTIVE PROXY / PAC");
                    e->Name = PhFormatString(L"%s ProxySettings", roots[r].RootName);
                    e->SignerText = PhCreateString(L"-");
                    e->Path = PhCreateString(autoCfg[0] ? autoCfg : proxySrv);
                    e->RegKeyPath = PhFormatString(L"%s\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", roots[r].RootName);
                    e->Details = PhFormatString(L"ProxyEnable=%lu | Server=%s | PAC=%s",
                        proxyEnable, proxySrv[0] ? proxySrv : L"(none)", autoCfg[0] ? autoCfg : L"(none)");
                    PhAddItemList(Results, e);
                }
                RegCloseKey(hKey);
            }
        }
    }

    // 3. Local DNS Client Cache (dnsapi.dll)
    hDnsApi = LoadLibraryW(L"dnsapi.dll");
    if (hDnsApi)
    {
        PFN_DnsGetCacheDataTable pDnsGetCacheDataTable = (PFN_DnsGetCacheDataTable)GetProcAddress(hDnsApi, "DnsGetCacheDataTable");
        if (pDnsGetCacheDataTable)
        {
            PLOKI_DNS_CACHE_ENTRY head = NULL;
            if (pDnsGetCacheDataTable(&head) && head)
            {
                ULONG dnsCount = 0;
                for (PLOKI_DNS_CACHE_ENTRY cur = head; cur && dnsCount < 250; cur = cur->pNext)
                {
                    if (cur->pszName && cur->pszName[0])
                    {
                        PLOKI_DEFENSE_ENTRY e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                        e->Category = LokiDefCatNetSurface;
                        e->CategoryName = PhCreateString(L"DNS Cache");
                        e->Severity = LokiSeverityNone;
                        e->IsSuspicious = FALSE;
                        e->RiskText = PhCreateString(L"Cached Domain");
                        e->Name = PhCreateString(cur->pszName);
                        e->SignerText = PhCreateString(L"-");
                        e->Path = PhCreateString(L"DNS Client Resolver Cache");
                        e->Details = PhFormatString(L"Domain: %s | RecordType: %u | Flags: 0x%lX", cur->pszName, cur->wType, cur->dwFlags);
                        PhAddItemList(Results, e);
                        dnsCount++;
                    }
                }
            }
        }
        FreeLibrary(hDnsApi);
    }

    // 4. LocalMachine ROOT Certificate Store (detect non-Microsoft MITM / rogue root CAs)
    hCrypt32 = LoadLibraryW(L"crypt32.dll");
    if (hCrypt32)
    {
        PFN_CertOpenSystemStoreW pOpen = (PFN_CertOpenSystemStoreW)GetProcAddress(hCrypt32, "CertOpenSystemStoreW");
        PFN_CertEnumCertificatesInStore pEnum = (PFN_CertEnumCertificatesInStore)GetProcAddress(hCrypt32, "CertEnumCertificatesInStore");
        PFN_CertGetNameStringW pName = (PFN_CertGetNameStringW)GetProcAddress(hCrypt32, "CertGetNameStringW");
        PFN_CertCloseStore pClose = (PFN_CertCloseStore)GetProcAddress(hCrypt32, "CertCloseStore");

        if (pOpen && pEnum && pName && pClose)
        {
            HCERTSTORE hStore = pOpen(0, L"ROOT");
            if (hStore)
            {
                PCCERT_CONTEXT cert = NULL;
                while ((cert = pEnum(hStore, cert)) != NULL)
                {
                    WCHAR subj[256] = L"";
                    BOOLEAN isStdVendor = FALSE;
                    PH_STRINGREF sr;
                    static CONST PH_STRINGREF knownVendors[] =
                    {
                        PH_STRINGREF_INIT(L"Microsoft"),
                        PH_STRINGREF_INIT(L"DigiCert"),
                        PH_STRINGREF_INIT(L"GlobalSign"),
                        PH_STRINGREF_INIT(L"Sectigo"),
                        PH_STRINGREF_INIT(L"COMODO"),
                        PH_STRINGREF_INIT(L"Entrust"),
                        PH_STRINGREF_INIT(L"VeriSign"),
                        PH_STRINGREF_INIT(L"Go Daddy"),
                        PH_STRINGREF_INIT(L"Thawte"),
                        PH_STRINGREF_INIT(L"USERTrust"),
                        PH_STRINGREF_INIT(L"Starfield"),
                        PH_STRINGREF_INIT(L"ISRG Root"),
                        PH_STRINGREF_INIT(L"Google Trust")
                    };

                    pName(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subj, RTL_NUMBER_OF(subj));
                    if (!subj[0])
                        continue;

                    PhInitializeStringRefLongHint(&sr, subj);
                    for (ULONG k = 0; k < RTL_NUMBER_OF(knownVendors); k++)
                    {
                        if (PhFindStringInStringRef(&sr, (PPH_STRINGREF)&knownVendors[k], TRUE) != SIZE_MAX)
                        {
                            isStdVendor = TRUE;
                            break;
                        }
                    }

                    if (!isStdVendor)
                    {
                        PLOKI_DEFENSE_ENTRY e = PhAllocateZero(sizeof(LOKI_DEFENSE_ENTRY));
                        e->Category = LokiDefCatNetSurface;
                        e->CategoryName = PhCreateString(L"Root CA Cert");
                        e->IsSuspicious = TRUE;
                        e->Severity = LokiSeverityWarning;
                        e->RiskText = PhCreateString(L"NON-STD ROOT CA");
                        e->Name = PhCreateString(subj);
                        e->SignerText = PhCreateString(L"LocalMachine\\ROOT");
                        e->Path = PhCreateString(L"Cert:\\LocalMachine\\Root");
                        e->Details = PhFormatString(L"Non-standard Trusted Root Certificate installed: %s", subj);
                        PhAddItemList(Results, e);
                    }
                }
                pClose(hStore, 0);
            }
        }
        FreeLibrary(hCrypt32);
    }
}

static NTSTATUS NTAPI LokipDefenseScanWorker(
    _In_ PVOID Parameter
    )
{
    HWND notifyHwnd = (HWND)Parameter;
    PPH_LIST results = PhCreateList(256);
    PPH_LIST cache = PhCreateList(128);
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    LokipAuditKernelDrivers(results, cache);
    LokipAuditUnsignedDlls(results, cache);
    LokipAuditNamedPipes(results);
    LokipAuditLsaAndHooks(results, cache);
    LokipAuditHostsDnsProxyAndCerts(results);

    for (ULONG i = 0; i < cache->Count; i++)
    {
        PLOKI_DF_CACHE_ITEM c = cache->Items[i];
        PhClearReference(&c->PathLower);
        PhClearReference(&c->SignerText);
        PhClearReference(&c->Sha256Text);
        PhFree(c);
    }
    PhDereferenceObject(cache);

    if (IsWindow(notifyHwnd))
        PostMessageW(notifyHwnd, WM_LOKI_DEFENSE_DONE, 0, (LPARAM)results);
    else
        LokipFreeDefenseList(results);

    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

static PCWSTR LokipDfColText(
    _In_ PLOKI_DEFENSE_ENTRY E,
    _In_ ULONG Col,
    _Out_writes_(BufChars) PWSTR Buf,
    _In_ ULONG BufChars
    )
{
    switch (Col)
    {
    case DF_COL_CATEGORY: return PhGetStringOrEmpty(E->CategoryName);
    case DF_COL_RISK:     return PhGetStringOrEmpty(E->RiskText);
    case DF_COL_NAME:     return PhGetStringOrEmpty(E->Name);
    case DF_COL_PID:
        if (E->ProcessId)
            PhPrintUInt32(Buf, HandleToUlong(E->ProcessId));
        else
            wcscpy_s(Buf, BufChars, L"-");
        return Buf;
    case DF_COL_SIGNER:   return PhGetStringOrEmpty(E->SignerText);
    case DF_COL_PATH:     return PhGetStringOrEmpty(E->Path);
    case DF_COL_DETAILS:  return PhGetStringOrEmpty(E->Details);
    default:              return L"";
    }
}

static BOOLEAN LokipDfTextContainsI(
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

static BOOLEAN LokipDfMatchesToken(
    _In_ PLOKI_DEFENSE_ENTRY E,
    _In_ PCPH_STRINGREF Token
    )
{
    WCHAR buf[32];
    PH_STRINGREF prefix, value;

    if (!Token || Token->Length == 0)
        return TRUE;

    if (PhSplitStringRefAtChar(Token, L':', &prefix, &value) && value.Length > 0)
    {
        LONG targetCol = -1;
        if (PhEqualStringRef2(&prefix, L"cat", TRUE) || PhEqualStringRef2(&prefix, L"category", TRUE)) targetCol = DF_COL_CATEGORY;
        else if (PhEqualStringRef2(&prefix, L"risk", TRUE) || PhEqualStringRef2(&prefix, L"status", TRUE)) targetCol = DF_COL_RISK;
        else if (PhEqualStringRef2(&prefix, L"name", TRUE)) targetCol = DF_COL_NAME;
        else if (PhEqualStringRef2(&prefix, L"pid", TRUE)) targetCol = DF_COL_PID;
        else if (PhEqualStringRef2(&prefix, L"signer", TRUE)) targetCol = DF_COL_SIGNER;
        else if (PhEqualStringRef2(&prefix, L"path", TRUE)) targetCol = DF_COL_PATH;
        else if (PhEqualStringRef2(&prefix, L"details", TRUE)) targetCol = DF_COL_DETAILS;
        if (targetCol >= 0)
            return LokipDfTextContainsI(LokipDfColText(E, (ULONG)targetCol, buf, RTL_NUMBER_OF(buf)), &value);
    }

    return LokipDfTextContainsI(LokipDfColText(E, DF_COL_PID, buf, RTL_NUMBER_OF(buf)), Token) ||
        (E->CategoryName && PhFindStringInStringRef(&E->CategoryName->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (E->RiskText && PhFindStringInStringRef(&E->RiskText->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (E->Name && PhFindStringInStringRef(&E->Name->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (E->SignerText && PhFindStringInStringRef(&E->SignerText->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (E->Path && PhFindStringInStringRef(&E->Path->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (E->Details && PhFindStringInStringRef(&E->Details->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX);
}

static BOOLEAN LokipDfMatchesFilter(
    _In_ PLOKI_DEFENSE_ENTRY E,
    _In_opt_ PPH_STRING FilterText
    )
{
    PH_STRINGREF remaining, token;

    if (PhIsNullOrEmptyString(FilterText))
        return TRUE;

    remaining = FilterText->sr;
    while (remaining.Length != 0)
    {
        PhSplitStringRefAtChar(&remaining, L' ', &token, &remaining);
        if (token.Length == 0)
            continue;
        if (token.Buffer[0] == L'!' && token.Length > sizeof(WCHAR))
        {
            PH_STRINGREF neg = { token.Length - sizeof(WCHAR), token.Buffer + 1 };
            if (LokipDfMatchesToken(E, &neg))
                return FALSE;
        }
        else if (!LokipDfMatchesToken(E, &token))
        {
            return FALSE;
        }
    }
    return TRUE;
}

static int __cdecl LokipDfCompareEntries(
    void *ContextPtr,
    const void *Elem1,
    const void *Elem2
    )
{
    PLOKI_DEFENSE_CTX ctx = ContextPtr;
    PLOKI_DEFENSE_ENTRY a = *(PLOKI_DEFENSE_ENTRY *)Elem1;
    PLOKI_DEFENSE_ENTRY b = *(PLOKI_DEFENSE_ENTRY *)Elem2;
    WCHAR bufA[32], bufB[32];
    int cmp = 0;

    if (ctx->SortColumn == DF_COL_RISK)
    {
        cmp = (a->Severity < b->Severity) ? -1 : (a->Severity > b->Severity ? 1 : 0);
        if (cmp == 0 && a->IsSuspicious != b->IsSuspicious)
            cmp = a->IsSuspicious ? 1 : -1;
    }
    else if (ctx->SortColumn == DF_COL_PID)
    {
        ULONG pa = HandleToUlong(a->ProcessId);
        ULONG pb = HandleToUlong(b->ProcessId);
        cmp = (pa < pb) ? -1 : (pa > pb ? 1 : 0);
    }

    if (cmp == 0)
    {
        cmp = _wcsicmp(
            LokipDfColText(a, (ULONG)ctx->SortColumn, bufA, RTL_NUMBER_OF(bufA)),
            LokipDfColText(b, (ULONG)ctx->SortColumn, bufB, RTL_NUMBER_OF(bufB))
            );
    }

    return ctx->SortDescending ? -cmp : cmp;
}

static VOID LokipDfUpdateSortArrow(
    _In_ PLOKI_DEFENSE_CTX Context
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

static VOID LokipPopulateDefenseList(
    _In_ PLOKI_DEFENSE_CTX Context
    )
{
    ULONG suspCount = 0;
    WCHAR pidBuf[32];

    PhClearReference(&Context->VisibleEntries);
    Context->VisibleEntries = PhCreateList(128);

    if (Context->AllEntries)
    {
        for (ULONG i = 0; i < Context->AllEntries->Count; i++)
        {
            PLOKI_DEFENSE_ENTRY e = Context->AllEntries->Items[i];
            if (Context->CategoryFilter != LokiDefCatAll && (ULONG)e->Category != Context->CategoryFilter)
                continue;
            if (Context->SuspiciousOnly && !e->IsSuspicious && e->Severity == LokiSeverityNone)
                continue;
            if (!LokipDfMatchesFilter(e, Context->FilterText))
                continue;
            if (e->IsSuspicious || e->Severity != LokiSeverityNone)
                suspCount++;
            PhAddItemList(Context->VisibleEntries, e);
        }
    }

    if (Context->VisibleEntries->Count > 1 && Context->SortColumn >= 0)
        qsort_s(Context->VisibleEntries->Items, Context->VisibleEntries->Count, sizeof(PVOID), LokipDfCompareEntries, Context);

    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(Context->ListViewHandle);

    for (ULONG i = 0; i < Context->VisibleEntries->Count; i++)
    {
        PLOKI_DEFENSE_ENTRY e = Context->VisibleEntries->Items[i];
        INT idx = PhAddListViewItem(Context->ListViewHandle, MAXINT, PhGetStringOrEmpty(e->CategoryName), e);
        if (e->ProcessId)
            PhPrintUInt32(pidBuf, HandleToUlong(e->ProcessId));
        else
            wcscpy_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"-");

        PhSetListViewSubItem(Context->ListViewHandle, idx, DF_COL_RISK, PhGetStringOrEmpty(e->RiskText));
        PhSetListViewSubItem(Context->ListViewHandle, idx, DF_COL_NAME, PhGetStringOrEmpty(e->Name));
        PhSetListViewSubItem(Context->ListViewHandle, idx, DF_COL_PID, pidBuf);
        PhSetListViewSubItem(Context->ListViewHandle, idx, DF_COL_SIGNER, PhGetStringOrEmpty(e->SignerText));
        PhSetListViewSubItem(Context->ListViewHandle, idx, DF_COL_PATH, PhGetStringOrEmpty(e->Path));
        PhSetListViewSubItem(Context->ListViewHandle, idx, DF_COL_DETAILS, PhGetStringOrEmpty(e->Details));
    }

    LokipDfUpdateSortArrow(Context);
    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, TRUE, 0);

    {
        PPH_STRING status = PhFormatString(
            LOKI_STR(
                L"Showing %lu items (%lu suspicious/review) out of %lu audited server objects.",
                L"Đang hiện %lu mục (%lu mục nghi ngờ/cần rà soát) trên tổng %lu đối tượng máy chủ đã kiểm tra."
                ),
            Context->VisibleEntries->Count,
            suspCount,
            Context->AllEntries ? Context->AllEntries->Count : 0
            );
        PhSetDialogItemText(Context->WindowHandle, IDC_DF_STATUS, status->Buffer);
        PhDereferenceObject(status);
    }
}

static VOID LokipDfShowHeaderMenu(
    _In_ PLOKI_DEFENSE_CTX Context,
    _In_ LONG Column,
    _In_ POINT ScreenPoint
    )
{
    static CONST PCWSTR colPrefixes[] = { L"cat:", L"risk:", L"name:", L"pid:", L"signer:", L"path:", L"details:" };
    HMENU menu;
    PPH_LIST distinct;
    WCHAR buf[32];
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
            PCWSTR val = LokipDfColText(Context->AllEntries->Items[i], (ULONG)Column, buf, RTL_NUMBER_OF(buf));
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
        LokipPopulateDefenseList(Context);
    }
    else if (cmd == 3)
    {
        PhSetDialogItemText(Context->WindowHandle, IDC_DF_FILTER_TEXT, L"");
        PhClearReference(&Context->FilterText);
        LokipPopulateDefenseList(Context);
    }
    else if (cmd >= 100 && (ULONG)(cmd - 100) < distinct->Count)
    {
        PPH_STRING val = distinct->Items[cmd - 100];
        PPH_STRING expr = PhFormatString(L"%s%s", colPrefixes[Column], val->Buffer);
        PhSetDialogItemText(Context->WindowHandle, IDC_DF_FILTER_TEXT, expr->Buffer);
        PhMoveReference(&Context->FilterText, expr);
        LokipPopulateDefenseList(Context);
    }

    for (ULONG i = 0; i < distinct->Count; i++)
        PhDereferenceObject(distinct->Items[i]);
    PhDereferenceObject(distinct);
}

static PLOKI_DEFENSE_ENTRY LokipGetSelectedDefenseEntry(
    _In_ PLOKI_DEFENSE_CTX Context
    )
{
    LONG idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED | LVNI_FOCUSED);
    PVOID param = NULL;
    if (idx == INT_ERROR)
        idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED);
    if (idx != INT_ERROR && PhGetListViewItemParam(Context->ListViewHandle, idx, &param))
        return (PLOKI_DEFENSE_ENTRY)param;
    return NULL;
}

static VOID LokipStartDefenseScan(
    _In_ PLOKI_DEFENSE_CTX Context
    )
{
    HANDLE hThread;
    if (Context->Loading)
        return;

    Context->Loading = TRUE;
    EnableWindow(GetDlgItem(Context->WindowHandle, IDC_DF_REFRESH), FALSE);
    PhSetDialogItemText(Context->WindowHandle, IDC_DF_STATUS, LOKI_STR(
        L"Auditing Kernel Drivers, Process DLLs, Named Pipes, LSA Packages, Hosts, DNS Cache & Root Certificates...",
        L"Đang kiểm tra Driver kernel, DLL nạp vào tiến trình, Named Pipe, LSA/AppInit, Hosts, DNS Cache & Root CA..."
        ));

    hThread = PhCreateThread(0, LokipDefenseScanWorker, Context->WindowHandle);
    if (hThread)
        NtClose(hThread);
}

static VOID LokipDefenseExportCsv(
    _In_ PLOKI_DEFENSE_CTX Context
    )
{
    static PH_FILETYPE_FILTER filters[] =
    {
        { L"CSV files (*.csv)", L"*.csv" },
        { L"All files (*.*)", L"*.*" }
    };
    PVOID fileDialog;
    PPH_STRING fileName;
    PPH_FILE_STREAM fs = NULL;

    if (!Context->VisibleEntries || Context->VisibleEntries->Count == 0)
        return;

    fileDialog = PhCreateSaveFileDialog();
    PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));
    PhSetFileDialogFileName(fileDialog, L"LokiServerAudit.csv");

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

    if (NT_SUCCESS(PhCreateFileStream(&fs, fileName->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
    {
        static CONST BYTE bom[] = { 0xEF, 0xBB, 0xBF };
        static CONST PH_STRINGREF hdr = PH_STRINGREF_INIT(L"Category,Risk,Name,PID,Signer,Path,SHA256,Details\r\n");
        PhWriteFileStream(fs, (PVOID)bom, sizeof(bom));
        PhWriteStringAsUtf8FileStream(fs, (PPH_STRINGREF)&hdr);

        for (ULONG i = 0; i < Context->VisibleEntries->Count; i++)
        {
            PLOKI_DEFENSE_ENTRY e = Context->VisibleEntries->Items[i];
            PPH_STRING line = PhFormatString(
                L"\"%s\",\"%s\",\"%s\",%lu,\"%s\",\"%s\",\"%s\",\"%s\"\r\n",
                PhGetStringOrEmpty(e->CategoryName),
                PhGetStringOrEmpty(e->RiskText),
                PhGetStringOrEmpty(e->Name),
                HandleToUlong(e->ProcessId),
                PhGetStringOrEmpty(e->SignerText),
                PhGetStringOrEmpty(e->Path),
                PhGetStringOrEmpty(e->Sha256Text),
                PhGetStringOrEmpty(e->Details)
                );
            PhWriteStringAsUtf8FileStream(fs, &line->sr);
            PhDereferenceObject(line);
        }
        PhDereferenceObject(fs);
    }

    PhDereferenceObject(fileName);
}

static VOID LokipDefenseApplyLanguage(
    _In_ HWND WindowHandle
    )
{
    SetWindowTextW(WindowHandle, LOKI_STR(L"Loki Scanner - Server Security Surface & Module Audit", L"Loki Scanner - Kiểm tra Bề mặt Hệ thống & Module"));
    LokiApplyDialogText(WindowHandle, IDC_DF_SUSPICIOUS_ONLY, L"Suspicious only", L"Chỉ mục nghi ngờ");
    LokiApplyDialogText(WindowHandle, IDC_DF_REFRESH, L"Scan Audit", L"Kiểm tra lại");
    LokiApplyDialogText(WindowHandle, IDC_DF_EXPORT, L"Export CSV...", L"Xuất CSV...");
    LokiApplyDialogText(WindowHandle, IDC_DF_GOTO, L"Go to Process", L"Đi tới Tiến trình");
    LokiApplyDialogText(WindowHandle, IDC_DF_OPEN_LOC, L"Open Loc", L"Mở thư mục");
    LokiApplyDialogText(WindowHandle, IDC_DF_REGEDIT, L"RegEdit", L"RegEdit");
    LokiApplyDialogText(WindowHandle, IDC_DF_CHECK_VT, L"VirusTotal", L"VirusTotal");
    LokiApplyDialogText(WindowHandle, IDC_DF_COPY_SHA256, L"Copy SHA-256", L"Chép SHA-256");
    LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");
    Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_DF_FILTER_TEXT),
        LOKI_STR(L"Filter cat:, risk:, name:, pid:, signer:, path: or !exclude...", L"Lọc theo cat:, risk:, name:, pid:, signer:, path: hoặc !loại_trừ..."));
}

static INT_PTR CALLBACK LokipDefenseDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_DEFENSE_CTX context;

    if (WindowMessage == WM_INITDIALOG)
    {
        context = PhAllocateZero(sizeof(LOKI_DEFENSE_CTX));
        context->WindowHandle = WindowHandle;
        context->ParentWindowHandle = (HWND)lParam;
        context->SortColumn = DF_COL_RISK;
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
            HWND combo = GetDlgItem(WindowHandle, IDC_DF_CAT_COMBO);
            context->ListViewHandle = GetDlgItem(WindowHandle, IDC_DF_LIST);

            PhSetApplicationWindowIcon(WindowHandle);
            PhSetListViewStyle(context->ListViewHandle, FALSE, TRUE);
            PhSetControlTheme(context->ListViewHandle, L"explorer");

            PhAddListViewColumn(context->ListViewHandle, DF_COL_CATEGORY, DF_COL_CATEGORY, DF_COL_CATEGORY, LVCFMT_LEFT, 96, L"Category");
            PhAddListViewColumn(context->ListViewHandle, DF_COL_RISK, DF_COL_RISK, DF_COL_RISK, LVCFMT_LEFT, 128, L"Risk / Status");
            PhAddListViewColumn(context->ListViewHandle, DF_COL_NAME, DF_COL_NAME, DF_COL_NAME, LVCFMT_LEFT, 145, L"Name / Entry");
            PhAddListViewColumn(context->ListViewHandle, DF_COL_PID, DF_COL_PID, DF_COL_PID, LVCFMT_RIGHT, 52, L"PID");
            PhAddListViewColumn(context->ListViewHandle, DF_COL_SIGNER, DF_COL_SIGNER, DF_COL_SIGNER, LVCFMT_LEFT, 130, L"Signer");
            PhAddListViewColumn(context->ListViewHandle, DF_COL_PATH, DF_COL_PATH, DF_COL_PATH, LVCFMT_LEFT, 220, L"Path / Endpoint");
            PhAddListViewColumn(context->ListViewHandle, DF_COL_DETAILS, DF_COL_DETAILS, DF_COL_DETAILS, LVCFMT_LEFT, 240, L"Details");
            PhSetExtendedListView(context->ListViewHandle);

            ComboBox_AddString(combo, LOKI_STR(L"All Surface Items", L"Tất cả bề mặt kiểm tra"));
            ComboBox_AddString(combo, LOKI_STR(L"Kernel Drivers", L"Kernel Drivers"));
            ComboBox_AddString(combo, LOKI_STR(L"Loaded Unsigned DLLs", L"DLL chưa ký trong tiến trình"));
            ComboBox_AddString(combo, LOKI_STR(L"Named Pipes (C2/Lateral)", L"Named Pipes (C2 / Di chuyển ngang)"));
            ComboBox_AddString(combo, LOKI_STR(L"LSA / AppInit / PrintMon", L"LSA / AppInit / Print Monitor"));
            ComboBox_AddString(combo, LOKI_STR(L"Hosts / DNS / Proxy / Root CA", L"Hosts / DNS Cache / Proxy / Root CA"));
            ComboBox_SetCurSel(combo, 0);

            PhInitializeLayoutManager(&context->LayoutManager, WindowHandle);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_FILTER_TEXT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_REFRESH), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_EXPORT), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, context->ListViewHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_DETAIL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_GOTO), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_OPEN_LOC), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_REGEDIT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_CHECK_VT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_COPY_SHA256), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_DF_STATUS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhCenterWindow(WindowHandle, context->ParentWindowHandle);
            LokipDefenseApplyLanguage(WindowHandle);
            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
            LokipStartDefenseScan(context);
        }
        break;
    case WM_DESTROY:
        LokiDefenseDialogHandle = NULL;
        PhDeleteLayoutManager(&context->LayoutManager);
        PhClearReference(&context->VisibleEntries);
        LokipFreeDefenseList(context->AllEntries);
        PhClearReference(&context->FilterText);
        PhRemoveWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
        PhFree(context);
        PostQuitMessage(0);
        break;
    case WM_CLOSE:
        DestroyWindow(WindowHandle);
        break;
    case WM_SIZE:
        PhLayoutManagerLayout(&context->LayoutManager);
        break;
    case WM_PH_SHOW_DIALOG:
        {
            PPH_STRING initFilter = (PPH_STRING)lParam;
            if (initFilter)
            {
                PhMoveReference(&context->FilterText, initFilter);
                PhSetDialogItemText(WindowHandle, IDC_DF_FILTER_TEXT, context->FilterText->Buffer);
            }
            LokipDefenseApplyLanguage(WindowHandle);
            ShowWindow(WindowHandle, IsMinimized(WindowHandle) ? SW_RESTORE : SW_SHOW);
            SetForegroundWindow(WindowHandle);
            if (context->AllEntries)
                LokipPopulateDefenseList(context);
        }
        break;
    case WM_LOKI_DEFENSE_DONE:
        context->Loading = FALSE;
        EnableWindow(GetDlgItem(WindowHandle, IDC_DF_REFRESH), TRUE);
        LokipFreeDefenseList(context->AllEntries);
        context->AllEntries = (PPH_LIST)lParam;
        LokipPopulateDefenseList(context);
        break;
    case WM_COMMAND:
        switch (GET_WM_COMMAND_ID(wParam, lParam))
        {
        case IDCANCEL:
        case IDOK:
            DestroyWindow(WindowHandle);
            break;
        case IDC_DF_REFRESH:
            LokipStartDefenseScan(context);
            break;
        case IDC_DF_CAT_COMBO:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                context->CategoryFilter = (ULONG)ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_DF_CAT_COMBO));
                LokipPopulateDefenseList(context);
            }
            break;
        case IDC_DF_SUSPICIOUS_ONLY:
            context->SuspiciousOnly = Button_GetCheck(GetDlgItem(WindowHandle, IDC_DF_SUSPICIOUS_ONLY)) == BST_CHECKED;
            LokipPopulateDefenseList(context);
            break;
        case IDC_DF_FILTER_TEXT:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == EN_CHANGE)
            {
                PhMoveReference(&context->FilterText, PhGetWindowText(GetDlgItem(WindowHandle, IDC_DF_FILTER_TEXT)));
                LokipPopulateDefenseList(context);
            }
            break;
        case IDC_DF_GOTO:
            {
                PLOKI_DEFENSE_ENTRY e = LokipGetSelectedDefenseEntry(context);
                PPH_PROCESS_NODE node;
                if (e && e->ProcessId && (node = PhFindProcessNode(e->ProcessId)))
                {
                    SystemInformer_SelectTabPage(0);
                    SystemInformer_SelectProcessNode(node);
                    if (SystemInformer_GetWindowHandle())
                        SetForegroundWindow(SystemInformer_GetWindowHandle());
                }
            }
            break;
        case IDC_DF_OPEN_LOC:
            {
                PLOKI_DEFENSE_ENTRY e = LokipGetSelectedDefenseEntry(context);
                if (e && e->Path && PhDoesFileExistWin32(e->Path->Buffer))
                    PhShellExploreFile(WindowHandle, e->Path->Buffer);
            }
            break;
        case IDC_DF_REGEDIT:
            {
                PLOKI_DEFENSE_ENTRY e = LokipGetSelectedDefenseEntry(context);
                if (e && e->RegKeyPath)
                {
                    PCWSTR sub = NULL;
                    PCWSTR rootName = NULL;
                    if (wcsncmp(e->RegKeyPath->Buffer, L"HKLM\\", 5) == 0)
                    {
                        rootName = L"HKEY_LOCAL_MACHINE\\";
                        sub = e->RegKeyPath->Buffer + 5;
                    }
                    else if (wcsncmp(e->RegKeyPath->Buffer, L"HKCU\\", 5) == 0)
                    {
                        rootName = L"HKEY_CURRENT_USER\\";
                        sub = e->RegKeyPath->Buffer + 5;
                    }
                    if (rootName && sub)
                    {
                        HKEY regEditKey = NULL;
                        PPH_STRING lastKey = PhFormatString(L"%s%s", rootName, sub);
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
            }
            break;
        case IDC_DF_CHECK_VT:
            {
                PLOKI_DEFENSE_ENTRY e = LokipGetSelectedDefenseEntry(context);
                if (e && e->Path && PhDoesFileExistWin32(e->Path->Buffer))
                {
                    PPH_STRING sha = e->Sha256Text ? PhReferenceObject(e->Sha256Text) : NULL;
                    if (!sha)
                        LokiComputeFileSha256(e->Path->Buffer, &sha);
                    if (sha)
                    {
                        PPH_STRING url = PhFormatString(L"https://www.virustotal.com/gui/file/%s", sha->Buffer);
                        PhShellExecute(WindowHandle, url->Buffer, NULL);
                        PhDereferenceObject(url);
                        PhDereferenceObject(sha);
                    }
                }
            }
            break;
        case IDC_DF_COPY_SHA256:
            {
                PLOKI_DEFENSE_ENTRY e = LokipGetSelectedDefenseEntry(context);
                if (e && e->Path && PhDoesFileExistWin32(e->Path->Buffer))
                {
                    PPH_STRING sha = e->Sha256Text ? PhReferenceObject(e->Sha256Text) : NULL;
                    if (!sha)
                        LokiComputeFileSha256(e->Path->Buffer, &sha);
                    if (sha)
                    {
                        LokiCopyTextToClipboard(WindowHandle, sha->Buffer);
                        PhShowInformation2(WindowHandle, L"Loki Scanner", L"SHA-256 copied:\r\n%s", sha->Buffer);
                        PhDereferenceObject(sha);
                    }
                }
            }
            break;
        case IDC_DF_EXPORT:
            LokipDefenseExportCsv(context);
            break;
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
                    LokipDfShowHeaderMenu(context, hti.iItem, pt);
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
                        context->SortDescending = (nm->iSubItem == DF_COL_RISK);
                    }
                    LokipPopulateDefenseList(context);
                }
                else if (hdr->code == LVN_ITEMCHANGED)
                {
                    PLOKI_DEFENSE_ENTRY e = LokipGetSelectedDefenseEntry(context);
                    if (e)
                    {
                        PPH_STRING txt = PhFormatString(
                            L"Category: %s  |  Risk: %s  |  PID: %lu\r\n"
                            L"Name: %s  |  Signer: %s\r\n"
                            L"Path: %s\r\n"
                            L"Registry: %s  |  SHA-256: %s\r\n"
                            L"Details: %s",
                            PhGetStringOrEmpty(e->CategoryName),
                            PhGetStringOrEmpty(e->RiskText),
                            HandleToUlong(e->ProcessId),
                            PhGetStringOrEmpty(e->Name),
                            PhGetStringOrEmpty(e->SignerText),
                            PhGetStringOrEmpty(e->Path),
                            e->RegKeyPath ? e->RegKeyPath->Buffer : L"-",
                            e->Sha256Text ? e->Sha256Text->Buffer : L"-",
                            PhGetStringOrEmpty(e->Details)
                            );
                        PhSetDialogItemText(WindowHandle, IDC_DF_DETAIL, txt->Buffer);
                        PhDereferenceObject(txt);
                    }
                    else
                    {
                        PhSetDialogItemText(WindowHandle, IDC_DF_DETAIL, L"");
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
                        PLOKI_DEFENSE_ENTRY e = (PLOKI_DEFENSE_ENTRY)lvcd->nmcd.lItemlParam;
                        if (e && e->Severity == LokiSeverityAlert)
                        {
                            lvcd->clrTextBk = RGB(255, 204, 204);
                            lvcd->clrText = RGB(0, 0, 0);
                            SetWindowLongPtr(WindowHandle, DWLP_MSGRESULT, CDRF_NEWFONT);
                            return TRUE;
                        }
                        if (e && (e->IsSuspicious || e->Severity == LokiSeverityWarning))
                        {
                            lvcd->clrTextBk = RGB(255, 238, 190);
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

typedef struct _LOKI_DEFENSE_THREAD_START
{
    HWND ParentWindowHandle;
    PPH_STRING InitialFilter;
} LOKI_DEFENSE_THREAD_START, *PLOKI_DEFENSE_THREAD_START;

static NTSTATUS NTAPI LokipDefenseDialogThread(
    _In_ PVOID Parameter
    )
{
    PLOKI_DEFENSE_THREAD_START start = Parameter;
    BOOL result;
    MSG message;
    HWND dlgHandle;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    dlgHandle = PhCreateDialog(
        PluginInstance->DllBase,
        MAKEINTRESOURCE(IDD_LOKIDEFENSE),
        NULL,
        LokipDefenseDlgProc,
        start->ParentWindowHandle
        );

    LokiDefenseDialogHandle = dlgHandle;
    PhSetEvent(&LokiDefenseInitEvent);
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

VOID LokiDefenseShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialFilterText
    )
{
    PPH_STRING filterCopy = (InitialFilterText && InitialFilterText[0]) ? PhCreateString(InitialFilterText) : NULL;

    if (!LokiDefenseDialogHandle)
    {
        PLOKI_DEFENSE_THREAD_START start = PhAllocateZero(sizeof(LOKI_DEFENSE_THREAD_START));
        if (LokiDefenseThreadHandle)
        {
            NtClose(LokiDefenseThreadHandle);
            LokiDefenseThreadHandle = NULL;
        }
        start->ParentWindowHandle = ParentWindowHandle ? ParentWindowHandle : SystemInformer_GetWindowHandle();
        start->InitialFilter = filterCopy;

        PhResetEvent(&LokiDefenseInitEvent);
        LokiDefenseThreadHandle = PhCreateThread(0, LokipDefenseDialogThread, start);
        PhWaitForEvent(&LokiDefenseInitEvent, NULL);
    }
    else
    {
        PostMessageW(LokiDefenseDialogHandle, WM_PH_SHOW_DIALOG, 0, (LPARAM)filterCopy);
    }
}

VOID LokiDefenseInitialize(
    VOID
    )
{
    LokiExtAlertStopping = FALSE;
    if (!LokiExtAlertEvent)
        LokiExtAlertEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!LokiExtAlertThread)
        LokiExtAlertThread = PhCreateThread(0, LokipExtAlertWorkerThread, NULL);
}

VOID LokiDefenseUninitialize(
    VOID
    )
{
    LokiExtAlertStopping = TRUE;
    if (LokiExtAlertEvent)
        SetEvent(LokiExtAlertEvent);
    if (LokiExtAlertThread)
    {
        WaitForSingleObject(LokiExtAlertThread, 3000);
        NtClose(LokiExtAlertThread);
        LokiExtAlertThread = NULL;
    }
    if (LokiExtAlertEvent)
    {
        CloseHandle(LokiExtAlertEvent);
        LokiExtAlertEvent = NULL;
    }

    PhAcquireQueuedLockExclusive(&LokiExtAlertLock);
    if (LokiExtAlertQueue)
    {
        for (ULONG i = 0; i < LokiExtAlertQueue->Count; i++)
            LokipFreeExtAlertItem(LokiExtAlertQueue->Items[i]);
        PhDereferenceObject(LokiExtAlertQueue);
        LokiExtAlertQueue = NULL;
    }
    if (LokiExtAlertDedup)
    {
        for (ULONG i = 0; i < LokiExtAlertDedup->Count; i++)
        {
            PLOKI_ALERT_DEDUP_ENTRY d = LokiExtAlertDedup->Items[i];
            PhClearReference(&d->Key);
            PhFree(d);
        }
        PhDereferenceObject(LokiExtAlertDedup);
        LokiExtAlertDedup = NULL;
    }
    PhReleaseQueuedLockExclusive(&LokiExtAlertLock);
}
