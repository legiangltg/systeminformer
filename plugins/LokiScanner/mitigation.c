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
#include <shlobj.h>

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
        PhUpdateHash(&ctx, (PVOID)Input, (ULONG)(wcslen(Input) * sizeof(WCHAR)));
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

    // Sysmon Background Alerts
    {
        PPH_LIST smEvents = LokiSysmonQueryProcessEvents(TargetProcessId, TargetProcessName, 100);
        PhAppendStringBuilder2(&sb, L"<h2>Sysmon Security Alerts (Recent)</h2><table><tr><th>Sysmon Event Summary</th></tr>");
        if (smEvents->Count == 0)
        {
            PhAppendStringBuilder2(&sb, L"<tr><td>(No cached Sysmon alert events matched)</td></tr>");
        }
        else
        {
            for (ULONG i = 0; i < smEvents->Count; i++)
            {
                PPH_STRING row = smEvents->Items[i];
                PhAppendStringBuilder2(&sb, L"<tr><td>");
                LokipAppendHtmlEscaped(&sb, row->Buffer);
                PhAppendStringBuilder2(&sb, L"</td></tr>");
            }
        }
        PhAppendStringBuilder2(&sb, L"</table>");
        LokiSysmonReleaseProcessEventStrings(smEvents);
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

// ============================================================================
// Process Full Minidump & Private RWX Memory Dumper
// ============================================================================

typedef BOOL (WINAPI *PFN_MiniDumpWriteDump)(
    HANDLE hProcess,
    DWORD ProcessId,
    HANDLE hFile,
    ULONG DumpType,
    PVOID ExceptionParam,
    PVOID UserStreamParam,
    PVOID CallbackParam
    );

VOID LokiDumpProcessMemoryDialog(
    _In_ HWND WindowHandle,
    _In_ HANDLE ProcessId,
    _In_opt_ PCWSTR ProcessName,
    _In_ BOOLEAN RwxOnly
    )
{
    HANDLE processHandle = NULL;
    NTSTATUS status;
    PCWSTR procLabel = (ProcessName && ProcessName[0]) ? ProcessName : L"process";

    if (!ProcessId || HandleToUlong(ProcessId) <= 4)
    {
        PhShowError2(WindowHandle, L"Memory Dump", L"%s", L"Cannot dump System / Idle process.");
        return;
    }

    if (!RwxOnly)
    {
        static PH_FILETYPE_FILTER filters[] =
        {
            { L"Minidump files (*.dmp)", L"*.dmp" },
            { L"All files (*.*)", L"*.*" }
        };
        PVOID fileDialog = PhCreateSaveFileDialog();
        PPH_STRING defName = PhFormatString(L"%s_PID%lu.dmp", procLabel, HandleToUlong(ProcessId));
        PPH_STRING fileName;
        HMODULE dbghelp;
        PFN_MiniDumpWriteDump pMiniDumpWriteDump;

        PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));
        PhSetFileDialogFileName(fileDialog, defName->Buffer);
        PhDereferenceObject(defName);

        if (!PhShowFileDialog(WindowHandle, fileDialog))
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

        dbghelp = LoadLibraryW(L"dbghelp.dll");
        pMiniDumpWriteDump = dbghelp ? (PFN_MiniDumpWriteDump)GetProcAddress(dbghelp, "MiniDumpWriteDump") : NULL;
        if (!pMiniDumpWriteDump)
        {
            if (dbghelp) FreeLibrary(dbghelp);
            PhDereferenceObject(fileName);
            PhShowError2(WindowHandle, L"Memory Dump", L"%s", L"dbghelp.dll / MiniDumpWriteDump unavailable.");
            return;
        }

        status = PhOpenProcess(&processHandle, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, ProcessId);
        if (NT_SUCCESS(status))
        {
            HANDLE hFile = CreateFileW(fileName->Buffer, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hFile != INVALID_HANDLE_VALUE)
            {
                // MiniDumpWithFullMemory = 0x2 | MiniDumpWithHandleData = 0x4 | MiniDumpWithThreadInfo = 0x1000
                BOOL ok = pMiniDumpWriteDump(processHandle, HandleToUlong(ProcessId), hFile, 0x00001006, NULL, NULL, NULL);
                DWORD err = ok ? 0 : GetLastError();
                CloseHandle(hFile);
                if (ok)
                {
                    PhShowInformation2(WindowHandle, L"Memory Dump", L"Saved full minidump to:\r\n%s", fileName->Buffer);
                }
                else
                {
                    DeleteFileW(fileName->Buffer);
                    PhShowError2(WindowHandle, L"Memory Dump", L"MiniDumpWriteDump failed (Error %lu).", err);
                }
            }
            NtClose(processHandle);
        }
        else
        {
            PhShowStatus(WindowHandle, L"Unable to open target process for dump.", status, 0);
        }

        FreeLibrary(dbghelp);
        PhDereferenceObject(fileName);
    }
    else
    {
        PVOID folderDlg = PhCreateOpenFileDialog();
        PPH_STRING outFolder;
        SYSTEMTIME st;

        PhSetFileDialogOptions(folderDlg, PhGetFileDialogOptions(folderDlg) | PH_FILEDIALOG_PICKFOLDERS);
        if (!PhShowFileDialog(WindowHandle, folderDlg))
        {
            PhFreeFileDialog(folderDlg);
            return;
        }
        outFolder = PhGetFileDialogFileName(folderDlg);
        PhFreeFileDialog(folderDlg);
        if (PhIsNullOrEmptyString(outFolder))
        {
            PhClearReference(&outFolder);
            return;
        }

        status = PhOpenProcess(&processHandle, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, ProcessId);
        if (NT_SUCCESS(status))
        {
            GetLocalTime(&st);
            PPH_STRING subDir = PhFormatString(L"%s\\RWX_%s_PID%lu_%04u%02u%02u_%02u%02u%02u",
                outFolder->Buffer, procLabel, HandleToUlong(ProcessId),
                st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            PhCreateDirectoryWin32(&subDir->sr);

            MEMORY_BASIC_INFORMATION mbi;
            PVOID address = NULL;
            ULONG dumped = 0;
            ULONG iter = 0;
            SIZE_T totalBytes = 0;
            PH_STRING_BUILDER manifest;
            PhInitializeStringBuilder(&manifest, 512);
            PhAppendFormatStringBuilder(&manifest, L"Process: %s (PID %lu)\r\n", procLabel, HandleToUlong(ProcessId));

            while (iter < 4096 && VirtualQueryEx(processHandle, address, &mbi, sizeof(mbi)) == sizeof(mbi))
            {
                if (mbi.State == MEM_COMMIT &&
                    mbi.Type == MEM_PRIVATE &&
                    mbi.Protect == PAGE_EXECUTE_READWRITE &&
                    mbi.RegionSize >= 4096 &&
                    mbi.RegionSize <= 64 * 1024 * 1024)
                {
                    PBYTE buf = PhAllocate((SIZE_T)mbi.RegionSize);
                    SIZE_T bytesRead = 0;
                    if (ReadProcessMemory(processHandle, mbi.BaseAddress, buf, mbi.RegionSize, &bytesRead) && bytesRead > 0)
                    {
                        PPH_STRING binPath = PhFormatString(L"%s\\region_0x%p_%I64uKB.bin",
                            subDir->Buffer, mbi.BaseAddress, (ULONG64)(bytesRead / 1024));
                        HANDLE hf = CreateFileW(binPath->Buffer, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                        if (hf != INVALID_HANDLE_VALUE)
                        {
                            DWORD written = 0;
                            WriteFile(hf, buf, (DWORD)bytesRead, &written, NULL);
                            CloseHandle(hf);
                            dumped++;
                            totalBytes += bytesRead;
                            PhAppendFormatStringBuilder(&manifest, L"Base=0x%p Size=%I64u File=%s\r\n",
                                mbi.BaseAddress, (ULONG64)bytesRead, binPath->Buffer);
                        }
                        PhDereferenceObject(binPath);
                    }
                    PhFree(buf);
                }

                if ((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize <= (ULONG_PTR)address)
                    break;
                address = (PVOID)((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize);
                iter++;
            }

            {
                PPH_STRING manPath = PhConcatStringRefZ(&subDir->sr, L"\\manifest.txt");
                PPH_FILE_STREAM fs = NULL;
                if (NT_SUCCESS(PhCreateFileStream(&fs, manPath->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
                {
                    PhWriteStringAsUtf8FileStream(fs, &manifest.String->sr);
                    PhDereferenceObject(fs);
                }
                PhDereferenceObject(manPath);
            }

            PhDeleteStringBuilder(&manifest);
            NtClose(processHandle);

            PhShowInformation2(WindowHandle, L"RWX Memory Dump",
                L"Dumped %lu Private RWX region(s) (%I64u KB) to:\r\n%s",
                dumped, (ULONG64)(totalBytes / 1024), subDir->Buffer);
            PhDereferenceObject(subDir);
        }
        else
        {
            PhShowStatus(WindowHandle, L"Unable to open process for RWX dump.", status, 0);
        }

        PhDereferenceObject(outFolder);
    }
}

// ============================================================================
// DFIR Evidence Bundle Exporter
// ============================================================================

VOID LokiExportDfirBundleDialog(
    _In_ HWND WindowHandle,
    _In_opt_ HANDLE TargetProcessId,
    _In_opt_ PCWSTR TargetProcessName,
    _In_opt_ PCWSTR TargetPath
    )
{
    PVOID folderDlg = PhCreateOpenFileDialog();
    PPH_STRING baseDir;
    WCHAR compName[MAX_COMPUTERNAME_LENGTH + 1] = L"HOST";
    DWORD compLen = RTL_NUMBER_OF(compName);
    SYSTEMTIME st;
    PPH_STRING bundleDir;
    PPH_FILE_STREAM fs = NULL;

    PhSetFileDialogOptions(folderDlg, PhGetFileDialogOptions(folderDlg) | PH_FILEDIALOG_PICKFOLDERS);
    if (!PhShowFileDialog(WindowHandle, folderDlg))
    {
        PhFreeFileDialog(folderDlg);
        return;
    }
    baseDir = PhGetFileDialogFileName(folderDlg);
    PhFreeFileDialog(folderDlg);
    if (PhIsNullOrEmptyString(baseDir))
    {
        PhClearReference(&baseDir);
        return;
    }

    GetComputerNameW(compName, &compLen);
    GetLocalTime(&st);

    bundleDir = PhFormatString(L"%s\\DFIR_Bundle_%s_%04u%02u%02u_%02u%02u%02u",
        baseDir->Buffer, compName, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    PhCreateDirectoryWin32(&bundleDir->sr);

    // 1. Loki + Anomaly Findings CSV
    {
        PPH_STRING path = PhConcatStringRefZ(&bundleDir->sr, L"\\LokiAndAnomalyFindings.csv");
        if (NT_SUCCESS(PhCreateFileStream(&fs, path->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
        {
            static const BYTE bom[] = { 0xEF, 0xBB, 0xBF };
            static const PH_STRINGREF hdr = PH_STRINGREF_INIT(L"Severity,PID,Process,Rule,TargetPath,Details\r\n");
            PPH_LIST loki = LokiAcquireFindingsSnapshot();
            PPH_LIST anom = LokiAnomalyAcquireFindingsSnapshot();

            PhWriteFileStream(fs, (PVOID)bom, sizeof(bom));
            PhWriteStringAsUtf8FileStream(fs, (PPH_STRINGREF)&hdr);

            for (ULONG pass = 0; pass < 2; pass++)
            {
                PPH_LIST list = (pass == 0) ? loki : anom;
                if (!list) continue;
                for (ULONG i = 0; i < list->Count; i++)
                {
                    PLOKI_FINDING f = list->Items[i];
                    PPH_STRING line = PhFormatString(L"\"%s\",%lu,\"%s\",\"%s\",\"%s\",\"%s\"\r\n",
                        f->Severity == LokiSeverityAlert ? L"ALERT" : L"WARNING",
                        HandleToUlong(f->ProcessId),
                        PhGetStringOrEmpty(f->ProcessName),
                        PhGetStringOrEmpty(f->RuleSummary),
                        PhGetStringOrEmpty(f->TargetPath),
                        PhGetStringOrEmpty(f->Details));
                    PhWriteStringAsUtf8FileStream(fs, &line->sr);
                    PhDereferenceObject(line);
                }
            }
            LokiReleaseFindingsSnapshot(loki);
            LokiReleaseFindingsSnapshot(anom);
            PhDereferenceObject(fs);
        }
        PhDereferenceObject(path);
    }

    // 2. Sysmon Watcher Alerts CSV
    {
        PPH_STRING path = PhConcatStringRefZ(&bundleDir->sr, L"\\SysmonWatcherAlerts.csv");
        if (NT_SUCCESS(PhCreateFileStream(&fs, path->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
        {
            static const BYTE bom[] = { 0xEF, 0xBB, 0xBF };
            PhWriteFileStream(fs, (PVOID)bom, sizeof(bom));
            LokiSysmonExportWatcherCsvToStream(fs);
            PhDereferenceObject(fs);
        }
        PhDereferenceObject(path);
    }

    // 3. Activity Timeline CSV
    {
        PPH_STRING path = PhConcatStringRefZ(&bundleDir->sr, L"\\Timeline.csv");
        if (NT_SUCCESS(PhCreateFileStream(&fs, path->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
        {
            static const BYTE bom[] = { 0xEF, 0xBB, 0xBF };
            static const PH_STRINGREF hdr = PH_STRINGREF_INIT(L"Time,PID,Process,Details\r\n");
            PPH_LIST events = LokiTimelineQueryProcessEvents(TargetProcessId, 2000);
            PhWriteFileStream(fs, (PVOID)bom, sizeof(bom));
            PhWriteStringAsUtf8FileStream(fs, (PPH_STRINGREF)&hdr);
            for (ULONG i = 0; i < events->Count; i++)
            {
                PLOKI_TIMELINE_EVENT ev = events->Items[i];
                PPH_STRING line = PhFormatString(L"\"%s\",%lu,\"%s\",\"%s\"\r\n",
                    PhGetStringOrEmpty(ev->TimeText),
                    HandleToUlong(ev->ProcessId),
                    PhGetStringOrEmpty(ev->ProcessName),
                    PhGetStringOrEmpty(ev->Details));
                PhWriteStringAsUtf8FileStream(fs, &line->sr);
                PhDereferenceObject(line);
            }
            LokiTimelineReleaseEvents(events);
            PhDereferenceObject(fs);
        }
        PhDereferenceObject(path);
    }

    // 4. Bundle Summary
    {
        PPH_STRING path = PhConcatStringRefZ(&bundleDir->sr, L"\\BundleSummary.txt");
        if (NT_SUCCESS(PhCreateFileStream(&fs, path->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
        {
            PPH_STRING txt = PhFormatString(
                L"LokiScanner DFIR Evidence Bundle\r\nHost: %s\r\nTimestamp: %04u-%02u-%02u %02u:%02u:%02u\r\n"
                L"Target PID: %lu\r\nTarget Process: %s\r\nTarget Path: %s\r\n"
                L"Files included: LokiAndAnomalyFindings.csv, SysmonWatcherAlerts.csv, Timeline.csv\r\n",
                compName, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                HandleToUlong(TargetProcessId),
                TargetProcessName ? TargetProcessName : L"(All)",
                TargetPath ? TargetPath : L"(All)");
            PhWriteStringAsUtf8FileStream(fs, &txt->sr);
            PhDereferenceObject(txt);
            PhDereferenceObject(fs);
        }
        PhDereferenceObject(path);
    }

    PhShowInformation2(WindowHandle, L"DFIR Evidence Bundle",
        LOKI_STR(L"Saved DFIR evidence bundle to:\r\n%s", L"Đã xuất gói bằng chứng DFIR tại:\r\n%s"),
        bundleDir->Buffer);
    PhShellExecute(WindowHandle, bundleDir->Buffer, NULL);

    PhDereferenceObject(bundleDir);
    PhDereferenceObject(baseDir);
}

// ============================================================================
// Quarantine Manager (List / Restore / Permanent Delete)
// ============================================================================

PPH_STRING LokiGetQuarantineDirectory(
    VOID
    )
{
    PPH_STRING custom = PhGetStringSetting(SETTING_NAME_QUARANTINE_DIR);
    PPH_STRING lokiPath;
    PPH_STRING baseDir = NULL;
    PPH_STRING qDir;

    if (!PhIsNullOrEmptyString(custom))
    {
        PhCreateDirectoryWin32(&custom->sr);
        return custom;
    }
    PhClearReference(&custom);

    lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
    if (!PhIsNullOrEmptyString(lokiPath))
        baseDir = PhGetBaseDirectory(lokiPath);
    PhClearReference(&lokiPath);

    if (PhIsNullOrEmptyString(baseDir))
    {
        WCHAR progData[MAX_PATH];
        if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_COMMON_APPDATA, NULL, 0, progData)))
            baseDir = PhFormatString(L"%s\\LokiScanner", progData);
        else
            baseDir = PhCreateString(L"C:\\LokiScanner");
    }

    qDir = PhConcatStringRefZ(&baseDir->sr, L"\\Quarantine");
    PhCreateDirectoryWin32(&baseDir->sr);
    PhCreateDirectoryWin32(&qDir->sr);
    PhDereferenceObject(baseDir);
    return qDir;
}

VOID LokiWriteQuarantineMeta(
    _In_ PCWSTR QuarantineFilePath,
    _In_ PCWSTR OriginalPath,
    _In_opt_ PCWSTR RuleSummary,
    _In_opt_ PCWSTR Sha256
    )
{
    PPH_STRING metaPath = PhFormatString(L"%s.meta", QuarantineFilePath);
    PPH_FILE_STREAM fs = NULL;
    SYSTEMTIME st;

    GetLocalTime(&st);
    if (NT_SUCCESS(PhCreateFileStream(&fs, metaPath->Buffer, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_OVERWRITE_IF, 0)))
    {
        PPH_STRING body = PhFormatString(
            L"OriginalPath=%s\r\nTimestamp=%04u-%02u-%02u %02u:%02u:%02u\r\nRule=%s\r\nSHA256=%s\r\n",
            OriginalPath,
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
            RuleSummary ? RuleSummary : L"-",
            Sha256 ? Sha256 : L"-");
        PhWriteStringAsUtf8FileStream(fs, &body->sr);
        PhDereferenceObject(body);
        PhDereferenceObject(fs);
    }
    PhDereferenceObject(metaPath);
}

typedef struct _LOKI_QR_ENTRY
{
    PPH_STRING FileName;
    PPH_STRING QuarantinePath;
    PPH_STRING MetaPath;
    PPH_STRING OriginalPath;
    PPH_STRING Timestamp;
    PPH_STRING Rule;
    PPH_STRING Sha256;
    ULONG64 SizeBytes;
} LOKI_QR_ENTRY, *PLOKI_QR_ENTRY;

typedef struct _LOKI_QR_CTX
{
    HWND WindowHandle;
    HWND ListViewHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_LIST Entries;
} LOKI_QR_CTX, *PLOKI_QR_CTX;

static VOID LokipFreeQuarantineEntries(
    _Inout_ PLOKI_QR_CTX Context
    )
{
    if (!Context->Entries)
        return;
    for (ULONG i = 0; i < Context->Entries->Count; i++)
    {
        PLOKI_QR_ENTRY e = Context->Entries->Items[i];
        PhClearReference(&e->FileName);
        PhClearReference(&e->QuarantinePath);
        PhClearReference(&e->MetaPath);
        PhClearReference(&e->OriginalPath);
        PhClearReference(&e->Timestamp);
        PhClearReference(&e->Rule);
        PhClearReference(&e->Sha256);
        PhFree(e);
    }
    PhDereferenceObject(Context->Entries);
    Context->Entries = NULL;
}

static VOID LokipLoadQuarantineMeta(
    _Inout_ PLOKI_QR_ENTRY Entry
    )
{
    HANDLE hFile = NULL;
    if (!NT_SUCCESS(PhCreateFileWin32(&hFile, Entry->MetaPath->Buffer, FILE_GENERIC_READ, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE)))
        return;

    {
        PH_BYTES_BUILDER bb;
        IO_STATUS_BLOCK isb;
        CHAR buf[2048];
        PhInitializeBytesBuilder(&bb, 512);
        while (NT_SUCCESS(NtReadFile(hFile, NULL, NULL, NULL, &isb, buf, sizeof(buf), NULL, NULL)) && isb.Information > 0)
            PhAppendBytesBuilderEx(&bb, buf, (SIZE_T)isb.Information, 0, NULL);
        NtClose(hFile);

        if (bb.Bytes->Length > 0)
        {
            PPH_STRING text = PhConvertUtf8ToUtf16Ex(bb.Bytes->Buffer, bb.Bytes->Length);
            if (text)
            {
                PH_STRINGREF rem = text->sr;
                PH_STRINGREF line;
                PH_STRINGREF trim = PH_STRINGREF_INIT(L" \t\r\n");
                while (rem.Length > 0)
                {
                    PH_STRINGREF k, v;
                    PhSplitStringRefAtChar(&rem, L'\n', &line, &rem);
                    PhTrimStringRef(&line, &trim, 0);
                    if (PhSplitStringRefAtChar(&line, L'=', &k, &v))
                    {
                        if (PhEqualStringRef2(&k, L"OriginalPath", TRUE))
                            PhMoveReference(&Entry->OriginalPath, PhCreateString2(&v));
                        else if (PhEqualStringRef2(&k, L"Timestamp", TRUE))
                            PhMoveReference(&Entry->Timestamp, PhCreateString2(&v));
                        else if (PhEqualStringRef2(&k, L"Rule", TRUE))
                            PhMoveReference(&Entry->Rule, PhCreateString2(&v));
                        else if (PhEqualStringRef2(&k, L"SHA256", TRUE))
                            PhMoveReference(&Entry->Sha256, PhCreateString2(&v));
                    }
                }
                PhDereferenceObject(text);
            }
        }
        PhDeleteBytesBuilder(&bb);
    }
}

static VOID LokipPopulateQuarantineList(
    _In_ PLOKI_QR_CTX Context
    )
{
    PPH_STRING qDir = LokiGetQuarantineDirectory();
    PPH_STRING pattern = PhConcatStringRefZ(&qDir->sr, L"\\*.quarantine");
    WIN32_FIND_DATAW fd;
    HANDLE hFind;

    LokipFreeQuarantineEntries(Context);
    Context->Entries = PhCreateList(16);
    ListView_DeleteAllItems(Context->ListViewHandle);

    hFind = FindFirstFileW(pattern->Buffer, &fd);
    if (hFind != INVALID_HANDLE_VALUE)
    {
        do
        {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;

            PLOKI_QR_ENTRY e = PhAllocateZero(sizeof(LOKI_QR_ENTRY));
            e->FileName = PhCreateString(fd.cFileName);
            e->QuarantinePath = PhFormatString(L"%s\\%s", qDir->Buffer, fd.cFileName);
            e->MetaPath = PhFormatString(L"%s.meta", e->QuarantinePath->Buffer);
            e->SizeBytes = ((ULONG64)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            LokipLoadQuarantineMeta(e);
            if (!e->OriginalPath) e->OriginalPath = PhCreateString(L"(unknown original path)");
            if (!e->Timestamp) e->Timestamp = PhCreateString(L"-");
            if (!e->Rule) e->Rule = PhCreateString(L"-");
            if (!e->Sha256) e->Sha256 = PhCreateString(L"-");

            {
                WCHAR szBuf[32];
                INT idx;
                swprintf_s(szBuf, RTL_NUMBER_OF(szBuf), L"%llu KB", (unsigned long long)((e->SizeBytes + 1023) / 1024));
                idx = PhAddListViewItem(Context->ListViewHandle, MAXINT, e->FileName->Buffer, e);
                PhSetListViewSubItem(Context->ListViewHandle, idx, 1, e->Timestamp->Buffer);
                PhSetListViewSubItem(Context->ListViewHandle, idx, 2, szBuf);
                PhSetListViewSubItem(Context->ListViewHandle, idx, 3, e->OriginalPath->Buffer);
                PhSetListViewSubItem(Context->ListViewHandle, idx, 4, e->Rule->Buffer);
            }
            PhAddItemList(Context->Entries, e);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    {
        PPH_STRING st = PhFormatString(LOKI_STR(L"Quarantine (%s): %lu item(s)", L"Cách ly (%s): %lu tệp"),
            qDir->Buffer, Context->Entries->Count);
        PhSetDialogItemText(Context->WindowHandle, IDC_QR_STATUS, st->Buffer);
        PhDereferenceObject(st);
    }

    PhDereferenceObject(pattern);
    PhDereferenceObject(qDir);
}

static PLOKI_QR_ENTRY LokipGetSelectedQuarantineEntry(
    _In_ PLOKI_QR_CTX Context
    )
{
    LONG idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED | LVNI_FOCUSED);
    PVOID param = NULL;
    if (idx == INT_ERROR)
        idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED);
    if (idx != INT_ERROR && PhGetListViewItemParam(Context->ListViewHandle, idx, &param))
        return (PLOKI_QR_ENTRY)param;
    return NULL;
}

static INT_PTR CALLBACK LokipQuarantineDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_QR_CTX ctx;
    if (WindowMessage == WM_INITDIALOG)
    {
        ctx = PhAllocateZero(sizeof(LOKI_QR_CTX));
        ctx->WindowHandle = WindowHandle;
        PhSetWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT, ctx);
    }
    else
    {
        ctx = PhGetWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
    }
    if (!ctx) return FALSE;

    switch (WindowMessage)
    {
    case WM_INITDIALOG:
        {
            ctx->ListViewHandle = GetDlgItem(WindowHandle, IDC_QR_LIST);
            PhSetApplicationWindowIcon(WindowHandle);
            PhSetListViewStyle(ctx->ListViewHandle, FALSE, TRUE);
            PhSetControlTheme(ctx->ListViewHandle, L"explorer");
            PhAddListViewColumn(ctx->ListViewHandle, 0, 0, 0, LVCFMT_LEFT, 140, L"Quarantined File");
            PhAddListViewColumn(ctx->ListViewHandle, 1, 1, 1, LVCFMT_LEFT, 120, L"Timestamp");
            PhAddListViewColumn(ctx->ListViewHandle, 2, 2, 2, LVCFMT_RIGHT, 65, L"Size");
            PhAddListViewColumn(ctx->ListViewHandle, 3, 3, 3, LVCFMT_LEFT, 210, L"Original Path");
            PhAddListViewColumn(ctx->ListViewHandle, 4, 4, 4, LVCFMT_LEFT, 130, L"Rule");
            PhSetExtendedListView(ctx->ListViewHandle);

            SetWindowTextW(WindowHandle, LOKI_STR(L"Loki Scanner - Quarantine Manager", L"Loki Scanner - Quản lý Tệp Cách ly"));
            LokiApplyDialogText(WindowHandle, IDC_QR_REFRESH, L"Refresh", L"Làm mới");
            LokiApplyDialogText(WindowHandle, IDC_QR_RESTORE, L"Restore...", L"Khôi phục...");
            LokiApplyDialogText(WindowHandle, IDC_QR_DELETE, L"Delete Permanently...", L"Xóa vĩnh viễn...");
            LokiApplyDialogText(WindowHandle, IDC_QR_OPEN_DIR, L"Open Quarantine Dir", L"Mở thư mục cách ly");
            LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");

            PhInitializeLayoutManager(&ctx->LayoutManager, WindowHandle);
            PhAddLayoutItem(&ctx->LayoutManager, ctx->ListViewHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_QR_DETAIL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_QR_REFRESH), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_QR_RESTORE), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_QR_DELETE), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_QR_OPEN_DIR), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&ctx->LayoutManager, GetDlgItem(WindowHandle, IDC_QR_STATUS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhCenterWindow(WindowHandle, (HWND)lParam);
            LokipPopulateQuarantineList(ctx);
            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
        }
        return TRUE;
    case WM_DESTROY:
        PhDeleteLayoutManager(&ctx->LayoutManager);
        LokipFreeQuarantineEntries(ctx);
        PhRemoveWindowContext(WindowHandle, PH_WINDOW_CONTEXT_DEFAULT);
        PhFree(ctx);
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
        case IDC_QR_REFRESH:
            LokipPopulateQuarantineList(ctx);
            break;
        case IDC_QR_OPEN_DIR:
            {
                PPH_STRING dir = LokiGetQuarantineDirectory();
                PhShellExecute(WindowHandle, dir->Buffer, NULL);
                PhDereferenceObject(dir);
            }
            break;
        case IDC_QR_RESTORE:
            {
                PLOKI_QR_ENTRY e = LokipGetSelectedQuarantineEntry(ctx);
                if (!e || PhEqualString2(e->OriginalPath, L"(unknown original path)", FALSE))
                    break;
                if (PhShowConfirmMessage(WindowHandle, L"restore quarantined file to", e->OriginalPath->Buffer, NULL, FALSE))
                {
                    PPH_STRING parentDir = PhGetBaseDirectory(e->OriginalPath);
                    NTSTATUS st;
                    if (!PhIsNullOrEmptyString(parentDir))
                        PhCreateDirectoryWin32(&parentDir->sr);
                    PhClearReference(&parentDir);
                    st = PhMoveFileWin32(e->QuarantinePath->Buffer, e->OriginalPath->Buffer, TRUE);
                    if (NT_SUCCESS(st))
                    {
                        PhDeleteFileWin32(e->MetaPath->Buffer);
                        LokipPopulateQuarantineList(ctx);
                    }
                    else
                    {
                        PhShowError2(WindowHandle, L"Quarantine Restore", L"Unable to restore file (0x%08lX).", st);
                    }
                }
            }
            break;
        case IDC_QR_DELETE:
            {
                PLOKI_QR_ENTRY e = LokipGetSelectedQuarantineEntry(ctx);
                if (!e) break;
                if (PhShowConfirmMessage(WindowHandle, L"permanently delete", e->QuarantinePath->Buffer, NULL, TRUE))
                {
                    PhDeleteFileWin32(e->QuarantinePath->Buffer);
                    PhDeleteFileWin32(e->MetaPath->Buffer);
                    LokipPopulateQuarantineList(ctx);
                }
            }
            break;
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR hdr = (LPNMHDR)lParam;
            if (hdr->hwndFrom == ctx->ListViewHandle && hdr->code == LVN_ITEMCHANGED)
            {
                PLOKI_QR_ENTRY e = LokipGetSelectedQuarantineEntry(ctx);
                if (e)
                {
                    PPH_STRING txt = PhFormatString(
                        L"Original Path: %s\r\nQuarantine Path: %s\r\nTimestamp: %s  |  Rule: %s\r\nSHA-256: %s",
                        e->OriginalPath->Buffer, e->QuarantinePath->Buffer,
                        e->Timestamp->Buffer, e->Rule->Buffer, e->Sha256->Buffer);
                    PhSetDialogItemText(WindowHandle, IDC_QR_DETAIL, txt->Buffer);
                    PhDereferenceObject(txt);
                }
                else
                {
                    PhSetDialogItemText(WindowHandle, IDC_QR_DETAIL, L"");
                }
            }
        }
        break;
    }
    return FALSE;
}

VOID LokiQuarantineShowDialog(
    _In_opt_ HWND ParentWindowHandle
    )
{
    DialogBoxParamW(
        PluginInstance->DllBase,
        MAKEINTRESOURCEW(IDD_LOKIQUARANTINE),
        ParentWindowHandle ? ParentWindowHandle : SystemInformer_GetWindowHandle(),
        LokipQuarantineDlgProc,
        (LPARAM)(ParentWindowHandle ? ParentWindowHandle : SystemInformer_GetWindowHandle())
        );
}
