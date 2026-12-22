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
#include <json.h>
#include <ws2tcpip.h>

#define NI_COL_PID 0
#define NI_COL_PROCESS 1
#define NI_COL_REMOTE_IP 2
#define NI_COL_PORT 3
#define NI_COL_INTEL 4

typedef struct _LOKI_SMART_QUERY
{
    BOOLEAN HasSmartSyntax;
    BOOLEAN RequireUnsigned;
    BOOLEAN RequireSigned;
    BOOLEAN RequireAlert;
    BOOLEAN RequireNetAny;
    BOOLEAN RequireNetEstab;
    BOOLEAN RequireNetListen;
    BOOLEAN RequireElevated;
    BOOLEAN RequirePacked;
    PPH_LIST PathFilters;
    PPH_LIST CmdFilters;
    PPH_LIST ExcludeTerms;
    PPH_LIST IncludeTerms;
} LOKI_SMART_QUERY, *PLOKI_SMART_QUERY;

typedef enum _LOKI_INTEL_STATE
{
    LokiIntelPending = 0,
    LokiIntelReady = 1,
    LokiIntelFailed = 2,
    LokiIntelPrivate = 3
} LOKI_INTEL_STATE;

typedef struct _LOKI_IP_INTEL_ENTRY
{
    PPH_STRING IpAddress;
    LOKI_INTEL_STATE State;
    BOOLEAN IsRisky;
    PPH_STRING Country;
    PPH_STRING CountryCode;
    PPH_STRING Isp;
    PPH_STRING AsInfo;
    BOOLEAN IsProxy;
    BOOLEAN IsHosting;
    LONG VtMalicious;
    LONG VtSuspicious;
    LONG AbuseConfidence;
    LONG AbuseReports;
    PPH_STRING SummaryText;
    PPH_STRING DetailText;
} LOKI_IP_INTEL_ENTRY, *PLOKI_IP_INTEL_ENTRY;

typedef struct _LOKI_NET_PID_FLAGS
{
    HANDLE ProcessId;
    BOOLEAN HasAny;
    BOOLEAN HasEstab;
    BOOLEAN HasListen;
} LOKI_NET_PID_FLAGS, *PLOKI_NET_PID_FLAGS;

typedef struct _LOKI_NETINTEL_DLG_CTX
{
    HWND WindowHandle;
    HWND ParentWindowHandle;
    HWND ListViewHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_STRING CurrentIp;
} LOKI_NETINTEL_DLG_CTX, *PLOKI_NETINTEL_DLG_CTX;

static PH_QUEUED_LOCK LokiSmartLock = PH_QUEUED_LOCK_INIT;
static LOKI_SMART_QUERY LokiSmartQuery = { 0 };
static ULONG64 LokiNetCacheTick = 0;
static PPH_LIST LokiNetPidFlags = NULL;

static PH_QUEUED_LOCK LokiIntelLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiIntelList = NULL;
static PPH_LIST LokiIntelQueue = NULL;
static HANDLE LokiIntelEvent = NULL;
static HANDLE LokiIntelWorkerThread = NULL;
static BOOLEAN LokiIntelStopping = FALSE;

static HWND LokiNetIntelDialogHandle = NULL;
static HANDLE LokiNetIntelThreadHandle = NULL;
static PH_EVENT LokiNetIntelInitEvent = PH_EVENT_INIT;

static VOID LokipFreeStringList(
    _Inout_ PPH_LIST *List
    )
{
    if (!List || !*List)
        return;

    for (ULONG i = 0; i < (*List)->Count; i++)
        PhDereferenceObject((*List)->Items[i]);

    PhDereferenceObject(*List);
    *List = NULL;
}

static VOID LokipClearSmartQuery(
    _Inout_ PLOKI_SMART_QUERY Q
    )
{
    Q->HasSmartSyntax = FALSE;
    Q->RequireUnsigned = FALSE;
    Q->RequireSigned = FALSE;
    Q->RequireAlert = FALSE;
    Q->RequireNetAny = FALSE;
    Q->RequireNetEstab = FALSE;
    Q->RequireNetListen = FALSE;
    Q->RequireElevated = FALSE;
    Q->RequirePacked = FALSE;
    LokipFreeStringList(&Q->PathFilters);
    LokipFreeStringList(&Q->CmdFilters);
    LokipFreeStringList(&Q->ExcludeTerms);
    LokipFreeStringList(&Q->IncludeTerms);
}

VOID LokiNetIntelUpdateSearchString(
    _In_opt_ PCWSTR SearchString
    )
{
    LOKI_SMART_QUERY next = { 0 };
    PCWSTR p;

    if (SearchString && SearchString[0])
    {
        next.PathFilters = PhCreateList(2);
        next.CmdFilters = PhCreateList(2);
        next.ExcludeTerms = PhCreateList(2);
        next.IncludeTerms = PhCreateList(4);

        p = SearchString;
        while (*p)
        {
            WCHAR tokBuf[256];
            ULONG len = 0;

            while (*p == L' ' || *p == L'\t')
                p++;
            if (!*p)
                break;

            while (*p && *p != L' ' && *p != L'\t' && len < RTL_NUMBER_OF(tokBuf) - 1)
                tokBuf[len++] = *p++;
            tokBuf[len] = L'\0';

            if (_wcsicmp(tokBuf, L"!signed") == 0 || _wcsicmp(tokBuf, L"unsigned") == 0)
            {
                next.RequireUnsigned = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsicmp(tokBuf, L"signed") == 0)
            {
                next.RequireSigned = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsicmp(tokBuf, L"alert") == 0 || _wcsicmp(tokBuf, L"loki") == 0 || _wcsicmp(tokBuf, L"anomaly") == 0)
            {
                next.RequireAlert = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsicmp(tokBuf, L"net") == 0)
            {
                next.RequireNetAny = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsicmp(tokBuf, L"net:established") == 0 || _wcsicmp(tokBuf, L"net:estab") == 0)
            {
                next.RequireNetEstab = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsicmp(tokBuf, L"net:listen") == 0)
            {
                next.RequireNetListen = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsicmp(tokBuf, L"elevated") == 0)
            {
                next.RequireElevated = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsicmp(tokBuf, L"packed") == 0)
            {
                next.RequirePacked = TRUE;
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsnicmp(tokBuf, L"path:", 5) == 0 && tokBuf[5])
            {
                PhAddItemList(next.PathFilters, PhCreateString(tokBuf + 5));
                next.HasSmartSyntax = TRUE;
            }
            else if (_wcsnicmp(tokBuf, L"cmd:", 4) == 0 && tokBuf[4])
            {
                PhAddItemList(next.CmdFilters, PhCreateString(tokBuf + 4));
                next.HasSmartSyntax = TRUE;
            }
            else if (tokBuf[0] == L'-' && tokBuf[1])
            {
                PhAddItemList(next.ExcludeTerms, PhCreateString(tokBuf + 1));
                next.HasSmartSyntax = TRUE;
            }
            else
            {
                PhAddItemList(next.IncludeTerms, PhCreateString(tokBuf));
            }
        }
    }

    PhAcquireQueuedLockExclusive(&LokiSmartLock);
    LokipClearSmartQuery(&LokiSmartQuery);
    LokiSmartQuery = next;
    PhReleaseQueuedLockExclusive(&LokiSmartLock);
}

BOOLEAN LokiSmartFilterHasSyntax(
    VOID
    )
{
    BOOLEAN has;
    PhAcquireQueuedLockShared(&LokiSmartLock);
    has = LokiSmartQuery.HasSmartSyntax;
    PhReleaseQueuedLockShared(&LokiSmartLock);
    return has;
}

static VOID LokipRefreshNetPidCacheIfNeeded(
    VOID
    )
{
    ULONG64 now = NtGetTickCount64();
    PPH_NETWORK_ITEM *items = NULL;
    ULONG count = 0;

    if (LokiNetPidFlags && (now - LokiNetCacheTick) < 350)
        return;

    LokiNetCacheTick = now;

    if (!LokiNetPidFlags)
        LokiNetPidFlags = PhCreateList(32);
    else
    {
        for (ULONG i = 0; i < LokiNetPidFlags->Count; i++)
            PhFree(LokiNetPidFlags->Items[i]);
        PhClearList(LokiNetPidFlags);
    }

    PhEnumNetworkItems(&items, &count);
    if (items)
    {
        for (ULONG i = 0; i < count; i++)
        {
            PPH_NETWORK_ITEM ni = items[i];
            PLOKI_NET_PID_FLAGS entry = NULL;

            if (!ni->ProcessId)
                continue;

            for (ULONG j = 0; j < LokiNetPidFlags->Count; j++)
            {
                PLOKI_NET_PID_FLAGS cand = LokiNetPidFlags->Items[j];
                if (cand->ProcessId == ni->ProcessId)
                {
                    entry = cand;
                    break;
                }
            }

            if (!entry)
            {
                entry = PhAllocateZero(sizeof(LOKI_NET_PID_FLAGS));
                entry->ProcessId = ni->ProcessId;
                PhAddItemList(LokiNetPidFlags, entry);
            }

            entry->HasAny = TRUE;
            if (ni->ProtocolType & PH_PROTOCOL_TYPE_TCP)
            {
                if (ni->State == MIB_TCP_STATE_ESTAB)
                    entry->HasEstab = TRUE;
                else if (ni->State == MIB_TCP_STATE_LISTEN)
                    entry->HasListen = TRUE;
            }
        }

        PhDereferenceObjects(items, count);
        PhFree(items);
    }
}

static BOOLEAN LokipProcessMatchesTerm(
    _In_ PPH_PROCESS_ITEM Proc,
    _In_ PPH_STRING Term
    )
{
    PH_STRINGREF pidRef;

    if (Proc->ProcessName && PhFindStringInStringRef(&Proc->ProcessName->sr, &Term->sr, TRUE) != SIZE_MAX)
        return TRUE;
    if (Proc->FileName && PhFindStringInStringRef(&Proc->FileName->sr, &Term->sr, TRUE) != SIZE_MAX)
        return TRUE;
    if (Proc->CommandLine && PhFindStringInStringRef(&Proc->CommandLine->sr, &Term->sr, TRUE) != SIZE_MAX)
        return TRUE;
    if (Proc->UserName && PhFindStringInStringRef(&Proc->UserName->sr, &Term->sr, TRUE) != SIZE_MAX)
        return TRUE;
    if (Proc->VerifySignerName && PhFindStringInStringRef(&Proc->VerifySignerName->sr, &Term->sr, TRUE) != SIZE_MAX)
        return TRUE;

    PhInitializeStringRefLongHint(&pidRef, Proc->ProcessIdString);
    if (PhFindStringInStringRef(&pidRef, &Term->sr, TRUE) != SIZE_MAX)
        return TRUE;

    return FALSE;
}

BOOLEAN LokiSmartFilterMatchesProcessNode(
    _In_ PPH_PROCESS_NODE ProcessNode
    )
{
    PPH_PROCESS_ITEM proc = ProcessNode->ProcessItem;
    BOOLEAN matched = TRUE;

    PhAcquireQueuedLockShared(&LokiSmartLock);

    if (!LokiSmartQuery.HasSmartSyntax)
    {
        PhReleaseQueuedLockShared(&LokiSmartLock);
        return TRUE;
    }

    if (LokiSmartQuery.RequireUnsigned && proc->VerifyResult == VrTrusted)
        matched = FALSE;

    if (matched && LokiSmartQuery.RequireSigned && proc->VerifyResult != VrTrusted)
        matched = FALSE;

    if (matched && LokiSmartQuery.RequireElevated && !proc->IsElevated)
        matched = FALSE;

    if (matched && LokiSmartQuery.RequirePacked && !proc->IsPacked)
        matched = FALSE;

    if (matched && LokiSmartQuery.RequireAlert)
    {
        LOKI_SEVERITY sev = LokiSeverityNone;
        if (!LokiQueryProcessSummary(proc, &sev, NULL) || sev == LokiSeverityNone)
            matched = FALSE;
    }

    if (matched && (LokiSmartQuery.RequireNetAny || LokiSmartQuery.RequireNetEstab || LokiSmartQuery.RequireNetListen))
    {
        PLOKI_NET_PID_FLAGS nf = NULL;
        LokipRefreshNetPidCacheIfNeeded();

        for (ULONG i = 0; i < LokiNetPidFlags->Count; i++)
        {
            PLOKI_NET_PID_FLAGS cand = LokiNetPidFlags->Items[i];
            if (cand->ProcessId == proc->ProcessId)
            {
                nf = cand;
                break;
            }
        }

        if (!nf)
            matched = FALSE;
        else if (LokiSmartQuery.RequireNetEstab && !nf->HasEstab)
            matched = FALSE;
        else if (LokiSmartQuery.RequireNetListen && !nf->HasListen)
            matched = FALSE;
    }

    if (matched && LokiSmartQuery.PathFilters)
    {
        for (ULONG i = 0; i < LokiSmartQuery.PathFilters->Count; i++)
        {
            PPH_STRING pf = LokiSmartQuery.PathFilters->Items[i];
            if (!proc->FileName || PhFindStringInStringRef(&proc->FileName->sr, &pf->sr, TRUE) == SIZE_MAX)
            {
                matched = FALSE;
                break;
            }
        }
    }

    if (matched && LokiSmartQuery.CmdFilters)
    {
        for (ULONG i = 0; i < LokiSmartQuery.CmdFilters->Count; i++)
        {
            PPH_STRING cf = LokiSmartQuery.CmdFilters->Items[i];
            if (!proc->CommandLine || PhFindStringInStringRef(&proc->CommandLine->sr, &cf->sr, TRUE) == SIZE_MAX)
            {
                matched = FALSE;
                break;
            }
        }
    }

    if (matched && LokiSmartQuery.ExcludeTerms)
    {
        for (ULONG i = 0; i < LokiSmartQuery.ExcludeTerms->Count; i++)
        {
            PPH_STRING ex = LokiSmartQuery.ExcludeTerms->Items[i];
            if (LokipProcessMatchesTerm(proc, ex))
            {
                matched = FALSE;
                break;
            }
        }
    }

    if (matched && LokiSmartQuery.IncludeTerms)
    {
        for (ULONG i = 0; i < LokiSmartQuery.IncludeTerms->Count; i++)
        {
            PPH_STRING inc = LokiSmartQuery.IncludeTerms->Items[i];
            if (!LokipProcessMatchesTerm(proc, inc))
            {
                matched = FALSE;
                break;
            }
        }
    }

    PhReleaseQueuedLockShared(&LokiSmartLock);
    return matched;
}

// ---------- GeoIP & Network Threat Intelligence ----------

static VOID LokipFreeIpIntelEntry(
    _In_ PLOKI_IP_INTEL_ENTRY Entry
    )
{
    PhClearReference(&Entry->IpAddress);
    PhClearReference(&Entry->Country);
    PhClearReference(&Entry->CountryCode);
    PhClearReference(&Entry->Isp);
    PhClearReference(&Entry->AsInfo);
    PhClearReference(&Entry->SummaryText);
    PhClearReference(&Entry->DetailText);
    PhFree(Entry);
}

static BOOLEAN LokipIsPublicIpString(
    _In_ PCWSTR IpStr
    )
{
    struct in_addr v4;
    struct in6_addr v6;

    if (!IpStr || !IpStr[0])
        return FALSE;

    if (InetPtonW(AF_INET, IpStr, &v4) == 1)
    {
        ULONG addr = ntohl(v4.s_addr);
        BYTE b1 = (BYTE)(addr >> 24);
        BYTE b2 = (BYTE)(addr >> 16);

        if (b1 == 0 || b1 == 10 || b1 == 127)
            return FALSE;
        if (b1 == 100 && b2 >= 64 && b2 <= 127) // CGNAT
            return FALSE;
        if (b1 == 169 && b2 == 254)
            return FALSE;
        if (b1 == 172 && b2 >= 16 && b2 <= 31)
            return FALSE;
        if (b1 == 192 && b2 == 168)
            return FALSE;
        if (b1 >= 224)
            return FALSE;
        return TRUE;
    }

    if (InetPtonW(AF_INET6, IpStr, &v6) == 1)
    {
        if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_LOOPBACK(&v6) ||
            IN6_IS_ADDR_LINKLOCAL(&v6) || IN6_IS_ADDR_MULTICAST(&v6))
            return FALSE;
        if ((v6.s6_addr[0] & 0xFE) == 0xFC) // ULA fc00::/7
            return FALSE;
        return TRUE;
    }

    return FALSE;
}

static PPH_BYTES LokipHttpGetJsonSync(
    _In_ PCWSTR Server,
    _In_ USHORT Port,
    _In_ PCWSTR Path,
    _In_ BOOLEAN Secure,
    _In_opt_ PCWSTR ExtraHeaders
    )
{
    PPH_HTTP_CONTEXT httpCtx = NULL;
    PPH_BYTES body = NULL;

    if (!NT_SUCCESS(PhHttpInitialize(&httpCtx)) || !httpCtx)
        return NULL;

    if (NT_SUCCESS(PhHttpConnect(httpCtx, Server, Port)) &&
        NT_SUCCESS(PhHttpBeginRequest(httpCtx, L"GET", Path, Secure ? PH_HTTP_FLAG_SECURE : 0)) &&
        NT_SUCCESS(PhHttpSendRequest(
            httpCtx,
            ExtraHeaders,
            ExtraHeaders ? (ULONG)wcslen(ExtraHeaders) : 0,
            PH_HTTP_NO_REQUEST_DATA,
            0,
            0
            )) &&
        NT_SUCCESS(PhHttpReceiveResponse(httpCtx)) &&
        NT_SUCCESS(PhHttpQueryResponseStatus(httpCtx)))
    {
        PhHttpDownloadString(httpCtx, FALSE, (PVOID *)&body);
    }

    PhHttpDestroy(httpCtx);
    return body;
}

static VOID LokipQueryIpIntelSync(
    _In_ PCWSTR IpAddress,
    _In_ BOOLEAN IncludeApiKeys
    )
{
    PPH_BYTES resp = NULL;
    PPH_STRING country = NULL;
    PPH_STRING cc = NULL;
    PPH_STRING isp = NULL;
    PPH_STRING asInfo = NULL;
    BOOLEAN isProxy = FALSE;
    BOOLEAN isHosting = FALSE;
    LONG vtMal = -1;
    LONG vtSusp = -1;
    LONG abuseScore = -1;
    LONG abuseReps = -1;
    BOOLEAN gotGeo = FALSE;
    BOOLEAN risky = FALSE;

    // 1. GeoIP via ip-api.com (no key required)
    {
        PPH_STRING path = PhFormatString(L"/json/%s?fields=status,country,countryCode,isp,as,proxy,hosting", IpAddress);
        resp = LokipHttpGetJsonSync(L"ip-api.com", PH_HTTP_DEFAULT_HTTP_PORT, path->Buffer, FALSE, NULL);
        PhDereferenceObject(path);

        if (resp && resp->Length > 0 && resp->Buffer)
        {
            PVOID root = NULL;
            if (NT_SUCCESS(PhCreateJsonParser(&root, resp->Buffer)) && root)
            {
                PPH_STRING statusStr = PhGetJsonValueAsString(root, "status");
                if (statusStr && PhEqualString2(statusStr, L"success", TRUE))
                {
                    gotGeo = TRUE;
                    country = PhGetJsonValueAsString(root, "country");
                    cc = PhGetJsonValueAsString(root, "countryCode");
                    isp = PhGetJsonValueAsString(root, "isp");
                    asInfo = PhGetJsonValueAsString(root, "as");
                    isProxy = !!PhGetJsonObjectBool(root, "proxy");
                    isHosting = !!PhGetJsonObjectBool(root, "hosting");
                }
                PhClearReference(&statusStr);
                PhFreeJsonObject(root);
            }
        }
        PhClearReference(&resp);
    }

    // 2. Optional VirusTotal API v3
    if (IncludeApiKeys)
    {
        PPH_STRING vtKey = PhGetStringSetting(SETTING_NAME_VT_API_KEY);
        if (!PhIsNullOrEmptyString(vtKey))
        {
            PPH_STRING path = PhFormatString(L"/api/v3/ip_addresses/%s", IpAddress);
            PPH_STRING hdr = PhFormatString(L"x-apikey: %s\r\n", vtKey->Buffer);
            resp = LokipHttpGetJsonSync(L"www.virustotal.com", PH_HTTP_DEFAULT_HTTPS_PORT, path->Buffer, TRUE, hdr->Buffer);
            PhDereferenceObject(hdr);
            PhDereferenceObject(path);

            if (resp && resp->Length > 0 && resp->Buffer)
            {
                PVOID root = NULL;
                if (NT_SUCCESS(PhCreateJsonParser(&root, resp->Buffer)) && root)
                {
                    PVOID dataObj = PhGetJsonObject(root, "data");
                    PVOID attrObj = dataObj ? PhGetJsonObject(dataObj, "attributes") : NULL;
                    PVOID statsObj = attrObj ? PhGetJsonObject(attrObj, "last_analysis_stats") : NULL;
                    if (statsObj)
                    {
                        vtMal = (LONG)PhGetJsonValueAsInt64(statsObj, "malicious");
                        vtSusp = (LONG)PhGetJsonValueAsInt64(statsObj, "suspicious");
                        if (vtMal > 0 || vtSusp > 1)
                            risky = TRUE;
                    }
                    PhFreeJsonObject(root);
                }
            }
            PhClearReference(&resp);
        }
        PhClearReference(&vtKey);
    }

    // 3. Optional AbuseIPDB API v2
    if (IncludeApiKeys)
    {
        PPH_STRING abuseKey = PhGetStringSetting(SETTING_NAME_ABUSEIPDB_KEY);
        if (!PhIsNullOrEmptyString(abuseKey))
        {
            PPH_STRING path = PhFormatString(L"/api/v2/check?ipAddress=%s&maxAgeInDays=90", IpAddress);
            PPH_STRING hdr = PhFormatString(L"Key: %s\r\nAccept: application/json\r\n", abuseKey->Buffer);
            resp = LokipHttpGetJsonSync(L"api.abuseipdb.com", PH_HTTP_DEFAULT_HTTPS_PORT, path->Buffer, TRUE, hdr->Buffer);
            PhDereferenceObject(hdr);
            PhDereferenceObject(path);

            if (resp && resp->Length > 0 && resp->Buffer)
            {
                PVOID root = NULL;
                if (NT_SUCCESS(PhCreateJsonParser(&root, resp->Buffer)) && root)
                {
                    PVOID dataObj = PhGetJsonObject(root, "data");
                    if (dataObj)
                    {
                        abuseScore = (LONG)PhGetJsonValueAsInt64(dataObj, "abuseConfidenceScore");
                        abuseReps = (LONG)PhGetJsonValueAsInt64(dataObj, "totalReports");
                        if (abuseScore >= 25)
                            risky = TRUE;
                    }
                    PhFreeJsonObject(root);
                }
            }
            PhClearReference(&resp);
        }
        PhClearReference(&abuseKey);
    }

    if (isProxy)
        risky = TRUE;

    PhAcquireQueuedLockExclusive(&LokiIntelLock);
    if (LokiIntelList)
    {
        for (ULONG i = 0; i < LokiIntelList->Count; i++)
        {
            PLOKI_IP_INTEL_ENTRY e = LokiIntelList->Items[i];
            if (PhEqualString2(e->IpAddress, IpAddress, TRUE))
            {
                e->State = gotGeo ? LokiIntelReady : LokiIntelFailed;
                e->IsRisky = risky;
                PhMoveReference(&e->Country, country ? PhReferenceObject(country) : NULL);
                PhMoveReference(&e->CountryCode, cc ? PhReferenceObject(cc) : NULL);
                PhMoveReference(&e->Isp, isp ? PhReferenceObject(isp) : NULL);
                PhMoveReference(&e->AsInfo, asInfo ? PhReferenceObject(asInfo) : NULL);
                e->IsProxy = isProxy;
                e->IsHosting = isHosting;
                if (vtMal >= 0) e->VtMalicious = vtMal;
                if (vtSusp >= 0) e->VtSuspicious = vtSusp;
                if (abuseScore >= 0) e->AbuseConfidence = abuseScore;
                if (abuseReps >= 0) e->AbuseReports = abuseReps;

                if (gotGeo)
                {
                    PhMoveReference(&e->SummaryText, PhFormatString(
                        L"[%s] %s%s%s",
                        cc ? cc->Buffer : L"??",
                        isp ? isp->Buffer : (country ? country->Buffer : L""),
                        isProxy ? L" [PROXY/VPN]" : (isHosting ? L" [HOST]" : L""),
                        risky ? L" [!RISK]" : L""
                        ));
                }
                else
                {
                    PhMoveReference(&e->SummaryText, PhCreateString(L"GeoIP N/A"));
                }

                PhMoveReference(&e->DetailText, PhFormatString(
                    L"IP Address: %s\r\n"
                    L"Country: %s (%s)\r\n"
                    L"ISP: %s\r\n"
                    L"ASN: %s\r\n"
                    L"Flags: Proxy/VPN=%s | Hosting/DC=%s\r\n"
                    L"VirusTotal: Malicious=%ld, Suspicious=%ld\r\n"
                    L"AbuseIPDB: Confidence=%ld%%, Reports=%ld",
                    IpAddress,
                    country ? country->Buffer : L"-",
                    cc ? cc->Buffer : L"-",
                    isp ? isp->Buffer : L"-",
                    asInfo ? asInfo->Buffer : L"-",
                    isProxy ? L"YES" : L"No",
                    isHosting ? L"YES" : L"No",
                    e->VtMalicious,
                    e->VtSuspicious,
                    e->AbuseConfidence,
                    e->AbuseReports
                    ));
                break;
            }
        }
    }
    PhReleaseQueuedLockExclusive(&LokiIntelLock);

    PhClearReference(&country);
    PhClearReference(&cc);
    PhClearReference(&isp);
    PhClearReference(&asInfo);

    if (LokiNetIntelDialogHandle)
        PostMessageW(LokiNetIntelDialogHandle, WM_LOKI_NETINTEL_UPDATED, 0, 0);
}

static NTSTATUS NTAPI LokipIntelWorkerThread(
    _In_ PVOID Parameter
    )
{
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    while (!LokiIntelStopping)
    {
        PPH_STRING nextIp = NULL;

        WaitForSingleObject(LokiIntelEvent, 1500);
        if (LokiIntelStopping)
            break;

        while (!LokiIntelStopping)
        {
            nextIp = NULL;
            PhAcquireQueuedLockExclusive(&LokiIntelLock);
            if (LokiIntelQueue && LokiIntelQueue->Count > 0)
            {
                nextIp = LokiIntelQueue->Items[0];
                PhRemoveItemList(LokiIntelQueue, 0);
            }
            PhReleaseQueuedLockExclusive(&LokiIntelLock);

            if (!nextIp)
                break;

            LokipQueryIpIntelSync(nextIp->Buffer, FALSE);
            PhDereferenceObject(nextIp);
            PhDrainAutoPool(&autoPool);
        }
    }

    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

VOID LokiNetIntelInitialize(
    VOID
    )
{
    PhAcquireQueuedLockExclusive(&LokiIntelLock);
    if (!LokiIntelList)
        LokiIntelList = PhCreateList(32);
    if (!LokiIntelQueue)
        LokiIntelQueue = PhCreateList(16);
    LokiIntelStopping = FALSE;
    if (!LokiIntelEvent)
        LokiIntelEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!LokiIntelWorkerThread)
        LokiIntelWorkerThread = PhCreateThread(0, LokipIntelWorkerThread, NULL);
    PhReleaseQueuedLockExclusive(&LokiIntelLock);
}

VOID LokiNetIntelUninitialize(
    VOID
    )
{
    if (LokiNetIntelDialogHandle)
        SendMessageW(LokiNetIntelDialogHandle, WM_CLOSE, 0, 0);

    if (LokiNetIntelThreadHandle)
    {
        NtWaitForSingleObject(LokiNetIntelThreadHandle, FALSE, NULL);
        NtClose(LokiNetIntelThreadHandle);
        LokiNetIntelThreadHandle = NULL;
    }

    LokiIntelStopping = TRUE;
    if (LokiIntelEvent)
        SetEvent(LokiIntelEvent);

    if (LokiIntelWorkerThread)
    {
        NtWaitForSingleObject(LokiIntelWorkerThread, FALSE, NULL);
        NtClose(LokiIntelWorkerThread);
        LokiIntelWorkerThread = NULL;
    }

    if (LokiIntelEvent)
    {
        CloseHandle(LokiIntelEvent);
        LokiIntelEvent = NULL;
    }

    PhAcquireQueuedLockExclusive(&LokiIntelLock);
    if (LokiIntelList)
    {
        for (ULONG i = 0; i < LokiIntelList->Count; i++)
            LokipFreeIpIntelEntry(LokiIntelList->Items[i]);
        PhDereferenceObject(LokiIntelList);
        LokiIntelList = NULL;
    }
    LokipFreeStringList(&LokiIntelQueue);
    PhReleaseQueuedLockExclusive(&LokiIntelLock);

    PhAcquireQueuedLockExclusive(&LokiSmartLock);
    LokipClearSmartQuery(&LokiSmartQuery);
    if (LokiNetPidFlags)
    {
        for (ULONG i = 0; i < LokiNetPidFlags->Count; i++)
            PhFree(LokiNetPidFlags->Items[i]);
        PhDereferenceObject(LokiNetPidFlags);
        LokiNetPidFlags = NULL;
    }
    PhReleaseQueuedLockExclusive(&LokiSmartLock);
}

static VOID LokipQueueIpIfUnknown(
    _In_ PCWSTR IpStr
    )
{
    BOOLEAN found = FALSE;

    if (!IpStr || !IpStr[0] || !PhGetIntegerSetting(SETTING_NAME_NETINTEL_GEOIP))
        return;

    if (!LokipIsPublicIpString(IpStr))
        return;

    PhAcquireQueuedLockExclusive(&LokiIntelLock);
    if (LokiIntelList)
    {
        for (ULONG i = 0; i < LokiIntelList->Count; i++)
        {
            PLOKI_IP_INTEL_ENTRY e = LokiIntelList->Items[i];
            if (PhEqualString2(e->IpAddress, IpStr, TRUE))
            {
                found = TRUE;
                break;
            }
        }

        if (!found)
        {
            PLOKI_IP_INTEL_ENTRY e = PhAllocateZero(sizeof(LOKI_IP_INTEL_ENTRY));
            e->IpAddress = PhCreateString(IpStr);
            e->State = LokiIntelPending;
            e->VtMalicious = -1;
            e->VtSuspicious = -1;
            e->AbuseConfidence = -1;
            e->AbuseReports = -1;
            e->SummaryText = PhCreateString(L"Resolving...");
            PhAddItemList(LokiIntelList, e);

            if (LokiIntelQueue && LokiIntelQueue->Count < 128)
            {
                PhAddItemList(LokiIntelQueue, PhCreateString(IpStr));
                if (LokiIntelEvent)
                    SetEvent(LokiIntelEvent);
            }
        }
    }
    PhReleaseQueuedLockExclusive(&LokiIntelLock);
}

VOID LokiNetIntelOnNetworkItem(
    _In_ PPH_NETWORK_ITEM NetworkItem
    )
{
    if (!NetworkItem || PhIsNullOrEmptyString(NetworkItem->RemoteAddressString))
        return;

    LokipQueueIpIfUnknown(NetworkItem->RemoteAddressString->Buffer);
}

_Success_(return)
BOOLEAN LokiNetIntelGetSummaryForIp(
    _In_ PCWSTR IpString,
    _Out_ PPH_STRING *SummaryText,
    _Out_opt_ PBOOLEAN IsRisky
    )
{
    BOOLEAN found = FALSE;

    *SummaryText = NULL;
    if (IsRisky)
        *IsRisky = FALSE;

    if (!IpString || !IpString[0])
        return FALSE;

    if (!LokipIsPublicIpString(IpString))
    {
        *SummaryText = PhCreateString(L"Local / Private");
        return TRUE;
    }

    LokipQueueIpIfUnknown(IpString);

    PhAcquireQueuedLockShared(&LokiIntelLock);
    if (LokiIntelList)
    {
        for (ULONG i = 0; i < LokiIntelList->Count; i++)
        {
            PLOKI_IP_INTEL_ENTRY e = LokiIntelList->Items[i];
            if (PhEqualString2(e->IpAddress, IpString, TRUE))
            {
                if (e->SummaryText)
                    *SummaryText = PhReferenceObject(e->SummaryText);
                if (IsRisky)
                    *IsRisky = e->IsRisky;
                found = (*SummaryText != NULL);
                break;
            }
        }
    }
    PhReleaseQueuedLockShared(&LokiIntelLock);

    return found;
}

static PPH_STRING LokipGetIpDetailText(
    _In_ PCWSTR IpString
    )
{
    PPH_STRING txt = NULL;

    PhAcquireQueuedLockShared(&LokiIntelLock);
    if (LokiIntelList)
    {
        for (ULONG i = 0; i < LokiIntelList->Count; i++)
        {
            PLOKI_IP_INTEL_ENTRY e = LokiIntelList->Items[i];
            if (PhEqualString2(e->IpAddress, IpString, TRUE))
            {
                if (e->DetailText)
                    txt = PhReferenceObject(e->DetailText);
                break;
            }
        }
    }
    PhReleaseQueuedLockShared(&LokiIntelLock);

    return txt;
}

static VOID LokipPopulateNetIntelConns(
    _In_ PLOKI_NETINTEL_DLG_CTX Context
    )
{
    PPH_NETWORK_ITEM *items = NULL;
    ULONG count = 0;

    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(Context->ListViewHandle);

    PhEnumNetworkItems(&items, &count);
    if (items)
    {
        for (ULONG i = 0; i < count; i++)
        {
            PPH_NETWORK_ITEM ni = items[i];
            WCHAR pidBuf[32];
            PPH_STRING intel = NULL;
            INT idx;

            if (PhIsNullOrEmptyString(ni->RemoteAddressString))
                continue;
            if (!LokipIsPublicIpString(ni->RemoteAddressString->Buffer))
                continue;

            LokiNetIntelGetSummaryForIp(ni->RemoteAddressString->Buffer, &intel, NULL);
            swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(ni->ProcessId));

            idx = PhAddListViewItem(Context->ListViewHandle, MAXINT, pidBuf, PhCreateString(ni->RemoteAddressString->Buffer));
            PhSetListViewSubItem(Context->ListViewHandle, idx, NI_COL_PROCESS, PhGetStringOrEmpty(ni->ProcessName));
            PhSetListViewSubItem(Context->ListViewHandle, idx, NI_COL_REMOTE_IP, ni->RemoteAddressString->Buffer);
            PhSetListViewSubItem(Context->ListViewHandle, idx, NI_COL_PORT, ni->RemotePortString);
            PhSetListViewSubItem(Context->ListViewHandle, idx, NI_COL_INTEL, intel ? intel->Buffer : L"Resolving...");
            PhClearReference(&intel);
        }

        PhDereferenceObjects(items, count);
        PhFree(items);
    }

    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, TRUE, 0);
}

static VOID LokipClearNetIntelListParams(
    _In_ HWND ListViewHandle
    )
{
    int cnt = ListView_GetItemCount(ListViewHandle);
    for (int i = 0; i < cnt; i++)
    {
        PVOID param = NULL;
        if (PhGetListViewItemParam(ListViewHandle, i, &param) && param)
            PhDereferenceObject((PPH_STRING)param);
    }
    ListView_DeleteAllItems(ListViewHandle);
}

static NTSTATUS NTAPI LokipOnDemandIpLookupThread(
    _In_ PVOID Parameter
    )
{
    PPH_STRING ip = Parameter;
    PLOKI_IP_INTEL_ENTRY existing = NULL;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    PhAcquireQueuedLockExclusive(&LokiIntelLock);
    if (LokiIntelList)
    {
        for (ULONG i = 0; i < LokiIntelList->Count; i++)
        {
            PLOKI_IP_INTEL_ENTRY e = LokiIntelList->Items[i];
            if (PhEqualString2(e->IpAddress, ip->Buffer, TRUE))
            {
                existing = e;
                break;
            }
        }
        if (!existing)
        {
            existing = PhAllocateZero(sizeof(LOKI_IP_INTEL_ENTRY));
            existing->IpAddress = PhCreateString(ip->Buffer);
            existing->State = LokiIntelPending;
            existing->VtMalicious = -1;
            existing->VtSuspicious = -1;
            existing->AbuseConfidence = -1;
            existing->AbuseReports = -1;
            existing->SummaryText = PhCreateString(L"Querying...");
            PhAddItemList(LokiIntelList, existing);
        }
    }
    PhReleaseQueuedLockExclusive(&LokiIntelLock);

    LokipQueryIpIntelSync(ip->Buffer, TRUE);
    PhDereferenceObject(ip);
    PhDeleteAutoPool(&autoPool);
    return STATUS_SUCCESS;
}

static VOID LokipNetIntelApplyLanguage(
    _In_ HWND WindowHandle
    )
{
    SetWindowTextW(WindowHandle, LOKI_STR(L"Loki Scanner - Network GeoIP & Threat Intelligence", L"Loki Scanner - Tình báo Mạng GeoIP & Kiểm tra IP"));
    LokiApplyDialogText(WindowHandle, IDC_NI_IP_LABEL, L"Remote IP:", L"IP đích:");
    LokiApplyDialogText(WindowHandle, IDC_NI_LOOKUP, L"Lookup Intel", L"Tra cứu Intel");
    LokiApplyDialogText(WindowHandle, IDC_NI_CHECK_VT_WEB, L"VirusTotal IP", L"VirusTotal IP");
    LokiApplyDialogText(WindowHandle, IDC_NI_CHECK_ABUSE_WEB, L"AbuseIPDB", L"AbuseIPDB");
    LokiApplyDialogText(WindowHandle, IDC_NI_BLOCK_IP, L"Block IP Firewall", L"Chặn IP Firewall");
    LokiApplyDialogText(WindowHandle, IDC_NI_REFRESH_CONNS, L"Refresh Active", L"Làm mới");
    LokiApplyDialogText(WindowHandle, IDC_NI_STATUS,
        L"Select a connection below or enter a public IP to inspect GeoIP/ASN/VirusTotal/AbuseIPDB.",
        L"Chọn một kết nối bên dưới hoặc nhập IP công cộng để kiểm tra GeoIP/ASN/VirusTotal/AbuseIPDB.");
    LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");
}

static INT_PTR CALLBACK LokipNetIntelDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_NETINTEL_DLG_CTX context;

    if (WindowMessage == WM_INITDIALOG)
    {
        context = PhAllocateZero(sizeof(LOKI_NETINTEL_DLG_CTX));
        context->WindowHandle = WindowHandle;
        context->ParentWindowHandle = (HWND)lParam;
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
            context->ListViewHandle = GetDlgItem(WindowHandle, IDC_NI_LIST);
            PhSetApplicationWindowIcon(WindowHandle);
            PhSetListViewStyle(context->ListViewHandle, FALSE, TRUE);
            PhSetControlTheme(context->ListViewHandle, L"explorer");

            PhAddListViewColumn(context->ListViewHandle, NI_COL_PID, NI_COL_PID, NI_COL_PID, LVCFMT_RIGHT, 55, L"PID");
            PhAddListViewColumn(context->ListViewHandle, NI_COL_PROCESS, NI_COL_PROCESS, NI_COL_PROCESS, LVCFMT_LEFT, 130, L"Process");
            PhAddListViewColumn(context->ListViewHandle, NI_COL_REMOTE_IP, NI_COL_REMOTE_IP, NI_COL_REMOTE_IP, LVCFMT_LEFT, 135, L"Remote IP");
            PhAddListViewColumn(context->ListViewHandle, NI_COL_PORT, NI_COL_PORT, NI_COL_PORT, LVCFMT_RIGHT, 60, L"Port");
            PhAddListViewColumn(context->ListViewHandle, NI_COL_INTEL, NI_COL_INTEL, NI_COL_INTEL, LVCFMT_LEFT, 260, L"GeoIP / ASN / Threat Intel");
            PhSetExtendedListView(context->ListViewHandle);

            PhInitializeLayoutManager(&context->LayoutManager, WindowHandle);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_NI_REFRESH_CONNS), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, context->ListViewHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_NI_DETAIL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_NI_STATUS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhCenterWindow(WindowHandle, context->ParentWindowHandle);
            LokipNetIntelApplyLanguage(WindowHandle);
            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
            LokipPopulateNetIntelConns(context);
        }
        break;
    case WM_DESTROY:
        {
            LokiNetIntelDialogHandle = NULL;
            LokipClearNetIntelListParams(context->ListViewHandle);
            PhDeleteLayoutManager(&context->LayoutManager);
            PhClearReference(&context->CurrentIp);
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
        {
            PPH_STRING initIp = (PPH_STRING)lParam;
            LokipNetIntelApplyLanguage(WindowHandle);
            if (initIp)
            {
                PhSetDialogItemText(WindowHandle, IDC_NI_IP_EDIT, initIp->Buffer);
                PhMoveReference(&context->CurrentIp, initIp);
                HANDLE th = PhCreateThread(0, LokipOnDemandIpLookupThread, PhCreateString(initIp->Buffer));
                if (th) NtClose(th);
            }
            if (IsMinimized(WindowHandle))
                ShowWindow(WindowHandle, SW_RESTORE);
            else
                ShowWindow(WindowHandle, SW_SHOW);
            SetForegroundWindow(WindowHandle);
            LokipClearNetIntelListParams(context->ListViewHandle);
            LokipPopulateNetIntelConns(context);
        }
        break;
    case WM_LOKI_NETINTEL_UPDATED:
        {
            LokipClearNetIntelListParams(context->ListViewHandle);
            LokipPopulateNetIntelConns(context);
            if (!PhIsNullOrEmptyString(context->CurrentIp))
            {
                PPH_STRING det = LokipGetIpDetailText(context->CurrentIp->Buffer);
                if (det)
                {
                    PhSetDialogItemText(WindowHandle, IDC_NI_DETAIL, det->Buffer);
                    PhDereferenceObject(det);
                }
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
        case IDC_NI_REFRESH_CONNS:
            LokipClearNetIntelListParams(context->ListViewHandle);
            LokipPopulateNetIntelConns(context);
            break;
        case IDC_NI_LOOKUP:
            {
                PPH_STRING ip = PhGetWindowText(GetDlgItem(WindowHandle, IDC_NI_IP_EDIT));
                if (!PhIsNullOrEmptyString(ip))
                {
                    PhMoveReference(&context->CurrentIp, PhReferenceObject(ip));
                    HANDLE th = PhCreateThread(0, LokipOnDemandIpLookupThread, PhCreateString(ip->Buffer));
                    if (th) NtClose(th);
                    PhSetDialogItemText(WindowHandle, IDC_NI_STATUS, L"Querying GeoIP, VirusTotal API & AbuseIPDB API...");
                }
                PhClearReference(&ip);
            }
            break;
        case IDC_NI_CHECK_VT_WEB:
            {
                PPH_STRING ip = PhGetWindowText(GetDlgItem(WindowHandle, IDC_NI_IP_EDIT));
                if (!PhIsNullOrEmptyString(ip))
                {
                    PPH_STRING url = PhFormatString(L"https://www.virustotal.com/gui/ip-address/%s", ip->Buffer);
                    PhShellExecute(WindowHandle, url->Buffer, NULL);
                    PhDereferenceObject(url);
                }
                PhClearReference(&ip);
            }
            break;
        case IDC_NI_CHECK_ABUSE_WEB:
            {
                PPH_STRING ip = PhGetWindowText(GetDlgItem(WindowHandle, IDC_NI_IP_EDIT));
                if (!PhIsNullOrEmptyString(ip))
                {
                    PPH_STRING url = PhFormatString(L"https://www.abuseipdb.com/check/%s", ip->Buffer);
                    PhShellExecute(WindowHandle, url->Buffer, NULL);
                    PhDereferenceObject(url);
                }
                PhClearReference(&ip);
            }
            break;
        case IDC_NI_BLOCK_IP:
            {
                PPH_STRING ip = PhGetWindowText(GetDlgItem(WindowHandle, IDC_NI_IP_EDIT));
                if (!PhIsNullOrEmptyString(ip))
                {
                    BOOLEAN blocked = FALSE;
                    PPH_STRING err = NULL;
                    LokiFirewallIsRemoteIpBlocked(ip->Buffer, &blocked);

                    if (PhShowConfirmMessage(
                        WindowHandle,
                        blocked ? L"unblock remote IP in Windows Firewall" : L"block remote IP in Windows Firewall",
                        ip->Buffer,
                        NULL,
                        FALSE
                        ))
                    {
                        if (LokiFirewallBlockRemoteIp(ip->Buffer, !blocked, &err))
                        {
                            PhShowInformation2(WindowHandle, L"Windows Firewall", L"%s %s.",
                                !blocked ? L"Blocked IP:" : L"Unblocked IP:", ip->Buffer);
                        }
                        else if (err)
                        {
                            PhShowError2(WindowHandle, L"Windows Firewall", L"%s", err->Buffer);
                            PhDereferenceObject(err);
                        }
                    }
                }
                PhClearReference(&ip);
            }
            break;
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR hdr = (LPNMHDR)lParam;
            if (hdr->hwndFrom == context->ListViewHandle && hdr->code == LVN_ITEMCHANGED)
            {
                LONG idx = PhFindListViewItemByFlags(context->ListViewHandle, INT_ERROR, LVNI_SELECTED | LVNI_FOCUSED);
                PVOID param = NULL;
                if (idx != INT_ERROR && PhGetListViewItemParam(context->ListViewHandle, idx, &param) && param)
                {
                    PPH_STRING ip = (PPH_STRING)param;
                    PPH_STRING det;
                    PhSetDialogItemText(WindowHandle, IDC_NI_IP_EDIT, ip->Buffer);
                    PhMoveReference(&context->CurrentIp, PhCreateString(ip->Buffer));
                    det = LokipGetIpDetailText(ip->Buffer);
                    PhSetDialogItemText(WindowHandle, IDC_NI_DETAIL, det ? det->Buffer : L"Resolving GeoIP...");
                    PhClearReference(&det);
                }
            }
        }
        break;
    }

    return FALSE;
}

typedef struct _LOKI_NI_THREAD_START
{
    HWND ParentWindowHandle;
    PPH_STRING InitialIp;
} LOKI_NI_THREAD_START, *PLOKI_NI_THREAD_START;

static NTSTATUS NTAPI LokipNetIntelDialogThread(
    _In_ PVOID Parameter
    )
{
    PLOKI_NI_THREAD_START start = Parameter;
    BOOL result;
    MSG message;
    HWND dlgHandle;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    dlgHandle = PhCreateDialog(
        PluginInstance->DllBase,
        MAKEINTRESOURCE(IDD_LOKINETINTEL),
        NULL,
        LokipNetIntelDlgProc,
        start->ParentWindowHandle
        );

    LokiNetIntelDialogHandle = dlgHandle;
    PhSetEvent(&LokiNetIntelInitEvent);
    PostMessageW(dlgHandle, WM_PH_SHOW_DIALOG, 0, (LPARAM)start->InitialIp);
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

VOID LokiNetIntelShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialIp
    )
{
    PPH_STRING ipCopy = (InitialIp && InitialIp[0]) ? PhCreateString(InitialIp) : NULL;

    if (!LokiNetIntelDialogHandle)
    {
        PLOKI_NI_THREAD_START start;
        if (LokiNetIntelThreadHandle)
        {
            NtClose(LokiNetIntelThreadHandle);
            LokiNetIntelThreadHandle = NULL;
        }
        start = PhAllocateZero(sizeof(LOKI_NI_THREAD_START));
        start->ParentWindowHandle = ParentWindowHandle ? ParentWindowHandle : SystemInformer_GetWindowHandle();
        start->InitialIp = ipCopy;

        PhResetEvent(&LokiNetIntelInitEvent);
        LokiNetIntelThreadHandle = PhCreateThread(0, LokipNetIntelDialogThread, start);
        PhWaitForEvent(&LokiNetIntelInitEvent, NULL);
    }
    else
    {
        PostMessageW(LokiNetIntelDialogHandle, WM_PH_SHOW_DIALOG, 0, (LPARAM)ipCopy);
    }
}
