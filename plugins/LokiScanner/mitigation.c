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
#include <netfw.h>
#include <tlhelp32.h>

static PPH_STRING LokipComputeShortHashTag(
    _In_ PCWSTR Input
    )
{
    PH_HASH_CONTEXT ctx;
    UCHAR digest[PH_HASH_SHA256_LENGTH];
    PPH_STRING hex = NULL;
    WCHAR shortTag[17];

    if (NT_SUCCESS(PhInitializeHash(&ctx, Sha256HashAlgorithm)))
    {
        PhUpdateHash(&ctx, (PVOID)Input, (SIZE_T)(wcslen(Input) * sizeof(WCHAR)));
        if (NT_SUCCESS(PhFinalHash(&ctx, digest, sizeof(digest), NULL)))
            hex = PhBufferToHexString(digest, sizeof(digest));
    }

    if (hex && hex->Length >= 16 * sizeof(WCHAR))
    {
        wcsncpy_s(shortTag, RTL_NUMBER_OF(shortTag), hex->Buffer, 16);
        shortTag[16] = L'\0';
        PhDereferenceObject(hex);
        return PhCreateString(shortTag);
    }

    PhClearReference(&hex);
    return PhCreateString(L"RULE");
}

static PPH_STRING LokipMakeProcessFwRuleName(
    _In_ PCWSTR ExePath,
    _In_ PCWSTR DirectionSuffix
    )
{
    PPH_STRING tag = LokipComputeShortHashTag(ExePath);
    PCWSTR base = wcsrchr(ExePath, L'\\');
    base = base ? (base + 1) : ExePath;
    PPH_STRING name = PhFormatString(L"LokiScanner_Isolate_%s_%s_%s", base, tag->Buffer, DirectionSuffix);
    PhDereferenceObject(tag);
    return name;
}

static PPH_STRING LokipMakeIpFwRuleName(
    _In_ PCWSTR RemoteIp,
    _In_ PCWSTR DirectionSuffix
    )
{
    PPH_STRING safe = PhCreateString(RemoteIp);
    for (SIZE_T i = 0; i < safe->Length / sizeof(WCHAR); i++)
    {
        if (safe->Buffer[i] == L':' || safe->Buffer[i] == L'/' || safe->Buffer[i] == L' ')
            safe->Buffer[i] = L'_';
    }
    PPH_STRING name = PhFormatString(L"LokiScanner_BlockIP_%s_%s", safe->Buffer, DirectionSuffix);
    PhDereferenceObject(safe);
    return name;
}

static HRESULT LokipOpenFirewallRules(
    _Out_ INetFwPolicy2 **PolicyOut,
    _Out_ INetFwRules **RulesOut
    )
{
    HRESULT hr;
    INetFwPolicy2 *policy = NULL;
    INetFwRules *rules = NULL;

    *PolicyOut = NULL;
    *RulesOut = NULL;

    hr = CoCreateInstance(
        &CLSID_NetFwPolicy2,
        NULL,
        CLSCTX_INPROC_SERVER,
        &IID_INetFwPolicy2,
        (PVOID *)&policy
        );
    if (FAILED(hr) || !policy)
        return FAILED(hr) ? hr : E_FAIL;

    hr = INetFwPolicy2_get_Rules(policy, &rules);
    if (FAILED(hr) || !rules)
    {
        INetFwPolicy2_Release(policy);
        return FAILED(hr) ? hr : E_FAIL;
    }

    *PolicyOut = policy;
    *RulesOut = rules;
    return S_OK;
}

static BOOLEAN LokipFwRuleExists(
    _In_ INetFwRules *Rules,
    _In_ PCWSTR RuleName
    )
{
    BSTR bstrName = SysAllocString(RuleName);
    INetFwRule *rule = NULL;
    BOOLEAN exists = FALSE;

    if (bstrName)
    {
        if (SUCCEEDED(INetFwRules_Item(Rules, bstrName, &rule)) && rule)
        {
            exists = TRUE;
            INetFwRule_Release(rule);
        }
        SysFreeString(bstrName);
    }

    return exists;
}

static VOID LokipFwRemoveRuleIfExists(
    _In_ INetFwRules *Rules,
    _In_ PCWSTR RuleName
    )
{
    BSTR bstrName = SysAllocString(RuleName);
    if (bstrName)
    {
        INetFwRules_Remove(Rules, bstrName);
        SysFreeString(bstrName);
    }
}

static HRESULT LokipFwAddAppBlockRule(
    _In_ INetFwRules *Rules,
    _In_ PCWSTR RuleName,
    _In_ PCWSTR ExePath,
    _In_ NET_FW_RULE_DIRECTION Direction
    )
{
    INetFwRule *rule = NULL;
    HRESULT hr;
    BSTR bName = NULL, bDesc = NULL, bApp = NULL, bGroup = NULL;

    LokipFwRemoveRuleIfExists(Rules, RuleName);

    hr = CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (PVOID *)&rule);
    if (FAILED(hr) || !rule)
        return FAILED(hr) ? hr : E_FAIL;

    bName = SysAllocString(RuleName);
    bDesc = SysAllocString(L"Process network isolation created by System Informer LokiScanner.");
    bApp = SysAllocString(ExePath);
    bGroup = SysAllocString(L"System Informer LokiScanner Isolation");

    INetFwRule_put_Name(rule, bName);
    INetFwRule_put_Description(rule, bDesc);
    INetFwRule_put_ApplicationName(rule, bApp);
    INetFwRule_put_Grouping(rule, bGroup);
    INetFwRule_put_Action(rule, NET_FW_ACTION_BLOCK);
    INetFwRule_put_Direction(rule, Direction);
    INetFwRule_put_Profiles(rule, NET_FW_PROFILE2_ALL);
    INetFwRule_put_Enabled(rule, VARIANT_TRUE);

    hr = INetFwRules_Add(Rules, rule);

    if (bName) SysFreeString(bName);
    if (bDesc) SysFreeString(bDesc);
    if (bApp) SysFreeString(bApp);
    if (bGroup) SysFreeString(bGroup);
    INetFwRule_Release(rule);

    return hr;
}

static HRESULT LokipFwAddRemoteIpBlockRule(
    _In_ INetFwRules *Rules,
    _In_ PCWSTR RuleName,
    _In_ PCWSTR RemoteIp,
    _In_ NET_FW_RULE_DIRECTION Direction
    )
{
    INetFwRule *rule = NULL;
    HRESULT hr;
    BSTR bName = NULL, bDesc = NULL, bIp = NULL, bGroup = NULL;

    LokipFwRemoveRuleIfExists(Rules, RuleName);

    hr = CoCreateInstance(&CLSID_NetFwRule, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (PVOID *)&rule);
    if (FAILED(hr) || !rule)
        return FAILED(hr) ? hr : E_FAIL;

    bName = SysAllocString(RuleName);
    bDesc = SysAllocString(L"Remote IP block created by System Informer LokiScanner.");
    bIp = SysAllocString(RemoteIp);
    bGroup = SysAllocString(L"System Informer LokiScanner IP Block");

    INetFwRule_put_Name(rule, bName);
    INetFwRule_put_Description(rule, bDesc);
    INetFwRule_put_RemoteAddresses(rule, bIp);
    INetFwRule_put_Grouping(rule, bGroup);
    INetFwRule_put_Action(rule, NET_FW_ACTION_BLOCK);
    INetFwRule_put_Direction(rule, Direction);
    INetFwRule_put_Profiles(rule, NET_FW_PROFILE2_ALL);
    INetFwRule_put_Enabled(rule, VARIANT_TRUE);

    hr = INetFwRules_Add(Rules, rule);

    if (bName) SysFreeString(bName);
    if (bDesc) SysFreeString(bDesc);
    if (bIp) SysFreeString(bIp);
    if (bGroup) SysFreeString(bGroup);
    INetFwRule_Release(rule);

    return hr;
}

_Success_(return)
BOOLEAN LokiFirewallIsProcessBlocked(
    _In_ PCWSTR ExePath,
    _Out_opt_ PBOOLEAN HasBlockRule
    )
{
    HRESULT hrCom;
    INetFwPolicy2 *policy = NULL;
    INetFwRules *rules = NULL;
    PPH_STRING outName;
    BOOLEAN blocked = FALSE;

    if (HasBlockRule)
        *HasBlockRule = FALSE;

    if (!ExePath || !ExePath[0])
        return FALSE;

    hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (SUCCEEDED(LokipOpenFirewallRules(&policy, &rules)))
    {
        outName = LokipMakeProcessFwRuleName(ExePath, L"OUT");
        blocked = LokipFwRuleExists(rules, outName->Buffer);
        PhDereferenceObject(outName);
        INetFwRules_Release(rules);
        INetFwPolicy2_Release(policy);
    }
    if (SUCCEEDED(hrCom))
        CoUninitialize();

    if (HasBlockRule)
        *HasBlockRule = blocked;

    return TRUE;
}

_Success_(return)
BOOLEAN LokiFirewallIsolateProcess(
    _In_ PCWSTR ExePath,
    _In_ BOOLEAN EnableBlock,
    _Out_opt_ PPH_STRING *ErrorMessage
    )
{
    HRESULT hrCom;
    HRESULT hr = S_OK;
    INetFwPolicy2 *policy = NULL;
    INetFwRules *rules = NULL;
    PPH_STRING outName;
    PPH_STRING inName;

    if (ErrorMessage)
        *ErrorMessage = NULL;

    if (!ExePath || !ExePath[0])
        return FALSE;

    hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    hr = LokipOpenFirewallRules(&policy, &rules);

    if (SUCCEEDED(hr))
    {
        outName = LokipMakeProcessFwRuleName(ExePath, L"OUT");
        inName = LokipMakeProcessFwRuleName(ExePath, L"IN");

        if (EnableBlock)
        {
            hr = LokipFwAddAppBlockRule(rules, outName->Buffer, ExePath, NET_FW_RULE_DIR_OUT);
            if (SUCCEEDED(hr))
                hr = LokipFwAddAppBlockRule(rules, inName->Buffer, ExePath, NET_FW_RULE_DIR_IN);
        }
        else
        {
            LokipFwRemoveRuleIfExists(rules, outName->Buffer);
            LokipFwRemoveRuleIfExists(rules, inName->Buffer);
        }

        PhDereferenceObject(outName);
        PhDereferenceObject(inName);
        INetFwRules_Release(rules);
        INetFwPolicy2_Release(policy);
    }

    if (SUCCEEDED(hrCom))
        CoUninitialize();

    if (FAILED(hr))
    {
        if (ErrorMessage)
            *ErrorMessage = PhFormatString(L"Windows Firewall COM failed (HRESULT 0x%08X). Ensure Administrator privileges and Windows Firewall service is running.", hr);
        return FALSE;
    }

    return TRUE;
}

_Success_(return)
BOOLEAN LokiFirewallIsRemoteIpBlocked(
    _In_ PCWSTR RemoteIp,
    _Out_opt_ PBOOLEAN HasBlockRule
    )
{
    HRESULT hrCom;
    INetFwPolicy2 *policy = NULL;
    INetFwRules *rules = NULL;
    PPH_STRING outName;
    BOOLEAN blocked = FALSE;

    if (HasBlockRule)
        *HasBlockRule = FALSE;

    if (!RemoteIp || !RemoteIp[0])
        return FALSE;

    hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    if (SUCCEEDED(LokipOpenFirewallRules(&policy, &rules)))
    {
        outName = LokipMakeIpFwRuleName(RemoteIp, L"OUT");
        blocked = LokipFwRuleExists(rules, outName->Buffer);
        PhDereferenceObject(outName);
        INetFwRules_Release(rules);
        INetFwPolicy2_Release(policy);
    }
    if (SUCCEEDED(hrCom))
        CoUninitialize();

    if (HasBlockRule)
        *HasBlockRule = blocked;

    return TRUE;
}

_Success_(return)
BOOLEAN LokiFirewallBlockRemoteIp(
    _In_ PCWSTR RemoteIp,
    _In_ BOOLEAN EnableBlock,
    _Out_opt_ PPH_STRING *ErrorMessage
    )
{
    HRESULT hrCom;
    HRESULT hr;
    INetFwPolicy2 *policy = NULL;
    INetFwRules *rules = NULL;
    PPH_STRING outName;
    PPH_STRING inName;

    if (ErrorMessage)
        *ErrorMessage = NULL;

    if (!RemoteIp || !RemoteIp[0])
        return FALSE;

    hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    hr = LokipOpenFirewallRules(&policy, &rules);

    if (SUCCEEDED(hr))
    {
        outName = LokipMakeIpFwRuleName(RemoteIp, L"OUT");
        inName = LokipMakeIpFwRuleName(RemoteIp, L"IN");

        if (EnableBlock)
        {
            hr = LokipFwAddRemoteIpBlockRule(rules, outName->Buffer, RemoteIp, NET_FW_RULE_DIR_OUT);
            if (SUCCEEDED(hr))
                hr = LokipFwAddRemoteIpBlockRule(rules, inName->Buffer, RemoteIp, NET_FW_RULE_DIR_IN);
        }
        else
        {
            LokipFwRemoveRuleIfExists(rules, outName->Buffer);
            LokipFwRemoveRuleIfExists(rules, inName->Buffer);
        }

        PhDereferenceObject(outName);
        PhDereferenceObject(inName);
        INetFwRules_Release(rules);
        INetFwPolicy2_Release(policy);
    }

    if (SUCCEEDED(hrCom))
        CoUninitialize();

    if (FAILED(hr))
    {
        if (ErrorMessage)
            *ErrorMessage = PhFormatString(L"Windows Firewall IP block failed (HRESULT 0x%08X).", hr);
        return FALSE;
    }

    return TRUE;
}

static VOID LokipAppendHtmlEscaped(
    _Inout_ PPH_STRING_BUILDER Sb,
    _In_opt_ PCWSTR Text
    )
{
    if (!Text)
        return;

    for (PCWSTR p = Text; *p; p++)
    {
        switch (*p)
        {
        case L'&': PhAppendStringBuilder2(Sb, L"&amp;"); break;
        case L'<': PhAppendStringBuilder2(Sb, L"&lt;"); break;
        case L'>': PhAppendStringBuilder2(Sb, L"&gt;"); break;
        case L'"': PhAppendStringBuilder2(Sb, L"&quot;"); break;
        default: PhAppendCharStringBuilder(Sb, *p); break;
        }
    }
}

VOID LokiExportIncidentReportDialog(
    _In_ HWND WindowHandle,
    _In_opt_ HANDLE TargetProcessId,
    _In_opt_ PCWSTR TargetProcessName,
    _In_opt_ PCWSTR TargetPath
    )
{
    static PH_FILETYPE_FILTER filters[] =
    {
        { L"HTML Incident Report (*.html)", L"*.html" },
        { L"All files (*.*)", L"*.*" }
    };
    PVOID fileDialog;
    PPH_STRING fileName;
    PPH_STRING defaultName;
    PPH_FILE_STREAM fileStream = NULL;
    PH_STRING_BUILDER sb;
    WCHAR compName[MAX_COMPUTERNAME_LENGTH + 1] = L"";
    DWORD compLen = RTL_NUMBER_OF(compName);
    SYSTEMTIME st;
    PPH_PROCESS_ITEM procItem = NULL;
    PPH_STRING resolvedWin32Path = NULL;
    PPH_STRING sha256 = NULL;
    PPH_STRING signerText = NULL;
    VERIFY_RESULT verifyRes = VrUnknown;
    BOOLEAN trusted = FALSE;
    BOOLEAN fwBlocked = FALSE;

    GetComputerNameW(compName, &compLen);
    GetLocalTime(&st);

    if (TargetProcessId)
    {
        procItem = PhReferenceProcessItem(TargetProcessId);
        defaultName = PhFormatString(
            L"IncidentReport_%s_PID%lu.html",
            TargetProcessName && TargetProcessName[0] ? TargetProcessName : L"Process",
            HandleToUlong(TargetProcessId)
            );
    }
    else
    {
        defaultName = PhFormatString(L"IncidentReport_%s_%04u%02u%02u.html", compName, st.wYear, st.wMonth, st.wDay);
    }

    fileDialog = PhCreateSaveFileDialog();
    PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));
    PhSetFileDialogFileName(fileDialog, defaultName->Buffer);
    PhDereferenceObject(defaultName);

    if (!PhShowFileDialog(WindowHandle, fileDialog))
    {
        PhFreeFileDialog(fileDialog);
        if (procItem) PhDereferenceObject(procItem);
        return;
    }

    fileName = PhGetFileDialogFileName(fileDialog);
    PhFreeFileDialog(fileDialog);
    if (PhIsNullOrEmptyString(fileName))
    {
        PhClearReference(&fileName);
        if (procItem) PhDereferenceObject(procItem);
        return;
    }

    if (procItem && !PhIsNullOrEmptyString(procItem->FileName))
        resolvedWin32Path = LokiNtPathToWin32Path(procItem->FileName);
    else if (TargetPath && TargetPath[0])
        resolvedWin32Path = PhCreateString(TargetPath);

    if (resolvedWin32Path && PhDoesFileExistWin32(resolvedWin32Path->Buffer))
    {
        LokiResolvePathSignature(resolvedWin32Path->Buffer, &verifyRes, &trusted, &signerText);
        LokiComputeFileSha256(resolvedWin32Path->Buffer, &sha256);
        LokiFirewallIsProcessBlocked(resolvedWin32Path->Buffer, &fwBlocked);
    }

    PhInitializeStringBuilder(&sb, 8192);
    PhAppendStringBuilder2(&sb,
        L"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>LokiScanner Incident Report</title>"
        L"<style>body{font-family:Segoe UI,Arial,sans-serif;background:#111827;color:#e5e7eb;margin:24px;line-height:1.45;}"
        L"h1,h2{color:#60a5fa;}table{border-collapse:collapse;width:100%;margin-bottom:20px;background:#1f2937;}"
        L"th,td{border:1px solid #374151;padding:6px 10px;text-align:left;font-size:13px;word-break:break-word;}"
        L"th{background:#0f172a;color:#93c5fd;}.alert{background:#7f1d1d;color:#fecaca;}.warn{background:#78350f;color:#fde68a;}"
        L"code{background:#0f172a;padding:2px 5px;border-radius:4px;}</style></head><body>"
        );

    PhAppendFormatStringBuilder(
        &sb,
        LOKI_STR(
            L"<h1>LokiScanner Incident Investigation Report</h1>"
            L"<p><b>Host:</b> %s &nbsp;|&nbsp; <b>Generated:</b> %04u-%02u-%02u %02u:%02u:%02u</p>",
            L"<h1>Báo cáo điều tra sự cố LokiScanner</h1>"
            L"<p><b>Máy chủ:</b> %s &nbsp;|&nbsp; <b>Thời điểm tạo:</b> %04u-%02u-%02u %02u:%02u:%02u</p>"
            ),
        compName,
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
        );

    if (TargetProcessId || resolvedWin32Path)
    {
        PhAppendStringBuilder2(&sb, LOKI_STR(L"<h2>Target Process Evidence</h2><table>", L"<h2>Bằng chứng tiến trình mục tiêu</h2><table>"));
        PhAppendFormatStringBuilder(&sb, L"<tr><th>PID</th><td>%lu</td></tr>", HandleToUlong(TargetProcessId));
        PhAppendFormatStringBuilder(&sb, L"<tr><th>Process Name</th><td>");
        LokipAppendHtmlEscaped(&sb, procItem && procItem->ProcessName ? procItem->ProcessName->Buffer : TargetProcessName);
        PhAppendStringBuilder2(&sb, L"</td></tr>");
        PhAppendFormatStringBuilder(&sb, L"<tr><th>PPID</th><td>%lu</td></tr>", procItem ? HandleToUlong(procItem->ParentProcessId) : 0);
        PhAppendFormatStringBuilder(&sb, L"<tr><th>User</th><td>");
        LokipAppendHtmlEscaped(&sb, procItem && procItem->UserName ? procItem->UserName->Buffer : L"-");
        PhAppendStringBuilder2(&sb, L"</td></tr>");
        PhAppendFormatStringBuilder(&sb, L"<tr><th>Image Path</th><td><code>");
        LokipAppendHtmlEscaped(&sb, resolvedWin32Path ? resolvedWin32Path->Buffer : L"-");
        PhAppendStringBuilder2(&sb, L"</code></td></tr>");
        PhAppendFormatStringBuilder(&sb, L"<tr><th>Command Line</th><td><code>");
        LokipAppendHtmlEscaped(&sb, procItem && procItem->CommandLine ? procItem->CommandLine->Buffer : L"-");
        PhAppendStringBuilder2(&sb, L"</code></td></tr>");
        PhAppendFormatStringBuilder(&sb, L"<tr><th>Digital Signature</th><td>");
        LokipAppendHtmlEscaped(&sb, signerText ? signerText->Buffer : L"-");
        PhAppendStringBuilder2(&sb, L"</td></tr>");
        PhAppendFormatStringBuilder(&sb, L"<tr><th>SHA-256</th><td><code>");
        LokipAppendHtmlEscaped(&sb, sha256 ? sha256->Buffer : L"-");
        PhAppendStringBuilder2(&sb, L"</code></td></tr>");
        PhAppendFormatStringBuilder(&sb, L"<tr><th>Firewall Isolated</th><td>%s</td></tr></table>", fwBlocked ? L"YES (Blocked)" : L"No");
    }

    // Findings table (Loki + Anomalies)
    {
        PPH_LIST lokiFindings = LokiAcquireFindingsSnapshot();
        PPH_LIST anomFindings = LokiAnomalyAcquireFindingsSnapshot();

        PhAppendStringBuilder2(&sb, L"<h2>Loki &amp; Anomaly Detections</h2><table><tr><th>Severity</th><th>PID</th><th>Process</th><th>Signer</th><th>Rule / Detection</th><th>Details</th></tr>");

        for (ULONG pass = 0; pass < 2; pass++)
        {
            PPH_LIST list = (pass == 0) ? lokiFindings : anomFindings;
            if (!list) continue;

            for (ULONG i = 0; i < list->Count; i++)
            {
                PLOKI_FINDING f = list->Items[i];
                if (TargetProcessId && f->ProcessId != TargetProcessId)
                    continue;

                PhAppendFormatStringBuilder(&sb, L"<tr class=\"%s\"><td>%s</td><td>%lu</td><td>",
                    f->Severity == LokiSeverityAlert ? L"alert" : L"warn",
                    f->Severity == LokiSeverityAlert ? L"ALERT" : L"WARNING",
                    HandleToUlong(f->ProcessId));
                LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(f->ProcessName));
                PhAppendStringBuilder2(&sb, L"</td><td>");
                LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(f->SignerText));
                PhAppendStringBuilder2(&sb, L"</td><td>");
                LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(f->RuleSummary));
                PhAppendStringBuilder2(&sb, L"</td><td>");
                LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(f->Details));
                PhAppendStringBuilder2(&sb, L"</td></tr>");
            }
        }

        PhAppendStringBuilder2(&sb, L"</table>");
        LokiReleaseFindingsSnapshot(lokiFindings);
        LokiReleaseFindingsSnapshot(anomFindings);
    }

    // Network Connections
    if (TargetProcessId)
    {
        PPH_NETWORK_ITEM *netItems = NULL;
        ULONG netCount = 0;

        PhAppendStringBuilder2(&sb, L"<h2>Active Network Connections</h2><table><tr><th>Proto</th><th>Local</th><th>Remote</th><th>Intel / GeoIP</th></tr>");
        PhEnumNetworkItemsByProcessId(TargetProcessId, &netItems, &netCount);
        if (netItems)
        {
            for (ULONG i = 0; i < netCount; i++)
            {
                PPH_NETWORK_ITEM ni = netItems[i];
                PPH_STRING intel = NULL;

                if (!PhIsNullOrEmptyString(ni->RemoteAddressString))
                    LokiNetIntelGetSummaryForIp(ni->RemoteAddressString->Buffer, &intel, NULL);

                PhAppendFormatStringBuilder(&sb, L"<tr><td>0x%X</td><td>", ni->ProtocolType);
                LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(ni->LocalAddressString));
                PhAppendFormatStringBuilder(&sb, L":%s</td><td>", ni->LocalPortString);
                LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(ni->RemoteAddressString));
                PhAppendFormatStringBuilder(&sb, L":%s</td><td>", ni->RemotePortString);
                LokipAppendHtmlEscaped(&sb, intel ? intel->Buffer : L"-");
                PhAppendStringBuilder2(&sb, L"</td></tr>");
                PhClearReference(&intel);
            }
            PhDereferenceObjects(netItems, netCount);
            PhFree(netItems);
        }
        PhAppendStringBuilder2(&sb, L"</table>");
    }

    // Loaded Modules
    if (TargetProcessId)
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, HandleToUlong(TargetProcessId));
        PhAppendStringBuilder2(&sb, L"<h2>Loaded Modules (DLLs)</h2><table><tr><th>Module</th><th>Base</th><th>Size</th><th>Path</th></tr>");
        if (snap != INVALID_HANDLE_VALUE)
        {
            MODULEENTRY32W me = { sizeof(MODULEENTRY32W) };
            if (Module32FirstW(snap, &me))
            {
                do
                {
                    PhAppendStringBuilder2(&sb, L"<tr><td>");
                    LokipAppendHtmlEscaped(&sb, me.szModule);
                    PhAppendFormatStringBuilder(&sb, L"</td><td>0x%p</td><td>%lu KB</td><td>", me.modBaseAddr, me.modBaseSize / 1024);
                    LokipAppendHtmlEscaped(&sb, me.szExePath);
                    PhAppendStringBuilder2(&sb, L"</td></tr>");
                } while (Module32NextW(snap, &me));
            }
            CloseHandle(snap);
        }
        PhAppendStringBuilder2(&sb, L"</table>");
    }

    // Recent Timeline Events
    {
        PPH_LIST events = LokiTimelineQueryProcessEvents(TargetProcessId, 200);
        PhAppendStringBuilder2(&sb, L"<h2>Recent Activity Timeline</h2><table><tr><th>Time</th><th>PID</th><th>Process</th><th>Details</th></tr>");
        for (ULONG i = 0; i < events->Count; i++)
        {
            PLOKI_TIMELINE_EVENT ev = events->Items[i];
            PhAppendStringBuilder2(&sb, L"<tr><td>");
            LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(ev->TimeText));
            PhAppendFormatStringBuilder(&sb, L"</td><td>%lu</td><td>", HandleToUlong(ev->ProcessId));
            LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(ev->ProcessName));
            PhAppendStringBuilder2(&sb, L"</td><td>");
            LokipAppendHtmlEscaped(&sb, PhGetStringOrEmpty(ev->Details));
            PhAppendStringBuilder2(&sb, L"</td></tr>");
        }
        PhAppendStringBuilder2(&sb, L"</table>");
        LokiTimelineReleaseEvents(events);
    }

    PhAppendStringBuilder2(&sb, L"</body></html>");

    if (NT_SUCCESS(PhCreateFileStream(&fileStream, fileName->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
    {
        PhWriteStringAsUtf8FileStream(fileStream, &sb.String->sr);
        PhDereferenceObject(fileStream);
        PhShowInformation2(WindowHandle, L"Incident Report", L"Saved incident report to:\r\n%s", fileName->Buffer);
    }
    else
    {
        PhShowError2(WindowHandle, L"Incident Report", L"Unable to write report file:\r\n%s", fileName->Buffer);
    }

    PhDeleteStringBuilder(&sb);
    PhDereferenceObject(fileName);
    PhClearReference(&resolvedWin32Path);
    PhClearReference(&sha256);
    PhClearReference(&signerText);
    if (procItem) PhDereferenceObject(procItem);
}
