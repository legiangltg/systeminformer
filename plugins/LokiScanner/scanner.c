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

static PH_QUEUED_LOCK LokiLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiFindingsList = NULL;
static PPH_LIST LokiProcessSummaryList = NULL;
static HANDLE LokiScanThreadHandle = NULL;
static HANDLE LokiChildProcessHandle = NULL;
static BOOLEAN LokiScanRunning = FALSE;
static BOOLEAN LokiStopRequested = FALSE;
static ULONG LokiAlertCount = 0;
static ULONG LokiWarningCount = 0;
static BOOLEAN LokiAdminWarningSeen = FALSE;
static PPH_STRING LokiStatusText = NULL;
static HWND LokiNotifyDialogHandle = NULL;

typedef struct _LOKI_PID_ENTRY
{
    HANDLE ProcessId;
    LOKI_PROCESS_SUMMARY Summary;
} LOKI_PID_ENTRY, *PLOKI_PID_ENTRY;

static VOID LokipTrimStringRef(
    _Inout_ PPH_STRINGREF String,
    _In_ PCWSTR CharSet
    )
{
    PH_STRINGREF charSetRef;

    PhInitializeStringRefLongHint(&charSetRef, CharSet);
    PhTrimStringRef(String, &charSetRef, 0);
}

static VOID LokipFreeFinding(
    _In_ PLOKI_FINDING Finding
    )
{
    PhClearReference(&Finding->Timestamp);
    PhClearReference(&Finding->ProcessName);
    PhClearReference(&Finding->SignerText);
    PhClearReference(&Finding->RuleSummary);
    PhClearReference(&Finding->TargetPath);
    PhClearReference(&Finding->Details);
    PhClearReference(&Finding->RawLine);
    PhFree(Finding);
}

static PPH_STRING LokipFormatSignerText(
    _In_ VERIFY_RESULT VerifyResult,
    _In_opt_ PPH_STRING SignerName
    )
{
    switch (VerifyResult)
    {
    case VrTrusted:
        if (!PhIsNullOrEmptyString(SignerName))
            return PhReferenceObject(SignerName);
        return PhCreateString(L"Verified");
    case VrNoSignature:
        return PhCreateString(L"Unsigned");
    case VrExpired:
        if (!PhIsNullOrEmptyString(SignerName))
            return PhFormatString(L"%s (Expired)", SignerName->Buffer);
        return PhCreateString(L"Expired");
    case VrRevoked:
        return PhCreateString(L"Revoked");
    case VrDistrust:
        return PhCreateString(L"Distrusted");
    case VrSecuritySettings:
        return PhCreateString(L"SecuritySettings");
    case VrBadSignature:
        return PhCreateString(L"BadSignature");
    default:
        return PhCreateString(L"Unknown");
    }
}

VOID LokiScannerInitialize(
    VOID
    )
{
    PhAcquireQueuedLockExclusive(&LokiLock);

    if (!LokiFindingsList)
        LokiFindingsList = PhCreateList(16);

    if (!LokiProcessSummaryList)
        LokiProcessSummaryList = PhCreateList(16);

    PhMoveReference(&LokiStatusText, PhCreateString(L"Ready."));

    PhReleaseQueuedLockExclusive(&LokiLock);
}

VOID LokiScannerUninitialize(
    VOID
    )
{
    LokiStopScan();

    if (LokiScanThreadHandle)
    {
        NtWaitForSingleObject(LokiScanThreadHandle, FALSE, NULL);
        NtClose(LokiScanThreadHandle);
        LokiScanThreadHandle = NULL;
    }

    PhAcquireQueuedLockExclusive(&LokiLock);

    if (LokiFindingsList)
    {
        for (ULONG i = 0; i < LokiFindingsList->Count; i++)
            LokipFreeFinding(LokiFindingsList->Items[i]);

        PhDereferenceObject(LokiFindingsList);
        LokiFindingsList = NULL;
    }

    if (LokiProcessSummaryList)
    {
        for (ULONG i = 0; i < LokiProcessSummaryList->Count; i++)
        {
            PLOKI_PID_ENTRY entry = LokiProcessSummaryList->Items[i];
            PhClearReference(&entry->Summary.SummaryText);
            PhFree(entry);
        }

        PhDereferenceObject(LokiProcessSummaryList);
        LokiProcessSummaryList = NULL;
    }

    PhClearReference(&LokiStatusText);

    PhReleaseQueuedLockExclusive(&LokiLock);
}

VOID LokiRegisterDialogHandle(
    _In_opt_ HWND WindowHandle
    )
{
    PhAcquireQueuedLockExclusive(&LokiLock);
    LokiNotifyDialogHandle = WindowHandle;
    PhReleaseQueuedLockExclusive(&LokiLock);
}

BOOLEAN LokiIsScanRunning(
    VOID
    )
{
    BOOLEAN running;

    PhAcquireQueuedLockShared(&LokiLock);
    running = LokiScanRunning;
    PhReleaseQueuedLockShared(&LokiLock);

    return running;
}

BOOLEAN LokiIsPathValid(
    _In_opt_ PPH_STRING Path
    )
{
    if (PhIsNullOrEmptyString(Path))
        return FALSE;

    return PhDoesFileExistWin32(Path->Buffer);
}

PPH_LIST LokiSplitPipeList(
    _In_opt_ PPH_STRING SettingValue
    )
{
    PPH_LIST list;
    PH_STRINGREF remaining;
    PH_STRINGREF part;

    list = PhCreateList(8);

    if (PhIsNullOrEmptyString(SettingValue))
        return list;

    remaining = SettingValue->sr;

    while (remaining.Length != 0)
    {
        PhSplitStringRefAtChar(&remaining, L'|', &part, &remaining);
        LokipTrimStringRef(&part, L" \t\r\n");

        if (part.Length != 0)
            PhAddItemList(list, PhCreateString2(&part));
    }

    return list;
}

PPH_STRING LokiJoinPipeList(
    _In_ PPH_LIST Items
    )
{
    PH_STRING_BUILDER sb;

    PhInitializeStringBuilder(&sb, 128);

    for (ULONG i = 0; i < Items->Count; i++)
    {
        PPH_STRING item = Items->Items[i];

        if (PhIsNullOrEmptyString(item))
            continue;

        if (sb.String->Length != 0)
            PhAppendCharStringBuilder(&sb, L'|');

        PhAppendStringBuilder(&sb, &item->sr);
    }

    return PhFinalStringBuilderString(&sb);
}

VOID LokiAddStringSettingItem(
    _In_ PCWSTR SettingName,
    _In_ PCWSTR Value
    )
{
    PPH_STRING current;
    PPH_LIST items;
    BOOLEAN exists = FALSE;
    PH_STRINGREF valueRef;

    PhInitializeStringRefLongHint(&valueRef, Value);
    LokipTrimStringRef(&valueRef, L" \t\r\n");

    if (valueRef.Length == 0)
        return;

    current = PhGetStringSetting(SettingName);
    items = LokiSplitPipeList(current);
    PhClearReference(&current);

    for (ULONG i = 0; i < items->Count; i++)
    {
        PPH_STRING existing = items->Items[i];

        if (PhEqualStringRef(&existing->sr, &valueRef, TRUE))
        {
            exists = TRUE;
            break;
        }
    }

    if (!exists)
    {
        PPH_STRING joined;

        PhAddItemList(items, PhCreateString2(&valueRef));
        joined = LokiJoinPipeList(items);
        PhSetStringSetting2(SettingName, &joined->sr);
        PhDereferenceObject(joined);
    }

    for (ULONG i = 0; i < items->Count; i++)
        PhDereferenceObject(items->Items[i]);

    PhDereferenceObject(items);
}

static BOOLEAN LokipLooksLikeRegex(
    _In_ PCPH_STRINGREF Text
    )
{
    SIZE_T charCount = Text->Length / sizeof(WCHAR);

    for (SIZE_T i = 0; i < charCount; i++)
    {
        WCHAR ch = Text->Buffer[i];

        if (ch == L'^' || ch == L'$' || ch == L'[' || ch == L']' || ch == L'*' || ch == L'?' || ch == L'|')
            return TRUE;

        if (ch == L'\\' && i + 1 < charCount && Text->Buffer[i + 1] == L'\\')
        {
            if (i > 0)
                return TRUE;
        }
    }

    return FALSE;
}

static PPH_STRING LokipConvertExcludeToRegex(
    _In_ PCPH_STRINGREF Pattern
    )
{
    PH_STRING_BUILDER sb;
    SIZE_T count;

    if (LokipLooksLikeRegex(Pattern))
        return PhCreateString2(Pattern);

    PhInitializeStringBuilder(&sb, Pattern->Length + 32);
    count = Pattern->Length / sizeof(WCHAR);

    while (count > 3 && Pattern->Buffer[count - 1] == L'\\')
        count--;

    for (SIZE_T i = 0; i < count; i++)
    {
        WCHAR ch = Pattern->Buffer[i];

        switch (ch)
        {
        case L'\\':
        case L'.':
        case L'+':
        case L'(':
        case L')':
        case L'[':
        case L']':
        case L'{':
        case L'}':
        case L'^':
        case L'$':
        case L'*':
        case L'?':
        case L'|':
            PhAppendCharStringBuilder(&sb, L'\\');
            PhAppendCharStringBuilder(&sb, ch);
            break;
        default:
            PhAppendCharStringBuilder(&sb, ch);
            break;
        }
    }

    return PhFinalStringBuilderString(&sb);
}

static VOID LokipSyncExcludesConfig(
    _In_ PPH_STRING LokiExePath
    )
{
    static CONST PCWSTR BeginMarker = L"# BEGIN SystemInformer LokiScanner Exclusions";
    static CONST PCWSTR EndMarker = L"# END SystemInformer LokiScanner Exclusions";
    PPH_STRING lokiDir;
    PPH_STRING configDir;
    PPH_STRING excludesPath;
    PPH_STRING excludeSetting;
    PPH_LIST excludeItems;
    PPH_STRING existingText = NULL;
    HANDLE fileHandle = NULL;
    PH_STRING_BUILDER outText;
    BOOLEAN inManagedBlock = FALSE;
    BOOLEAN hadManagedBlock = FALSE;

    lokiDir = PhGetBaseDirectory(LokiExePath);

    if (PhIsNullOrEmptyString(lokiDir))
        return;

    configDir = PhConcatStringRefZ(&lokiDir->sr, L"\\config");
    PhCreateDirectoryWin32(&configDir->sr);
    excludesPath = PhConcatStringRefZ(&configDir->sr, L"\\excludes.cfg");
    PhDereferenceObject(configDir);
    PhDereferenceObject(lokiDir);

    if (NT_SUCCESS(PhCreateFileWin32(
        &fileHandle,
        excludesPath->Buffer,
        FILE_GENERIC_READ,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        )))
    {
        PH_BYTES_BUILDER bytesBuilder;
        IO_STATUS_BLOCK isb;
        CHAR readBuf[4096];

        PhInitializeBytesBuilder(&bytesBuilder, 1024);

        while (NT_SUCCESS(NtReadFile(
            fileHandle,
            NULL,
            NULL,
            NULL,
            &isb,
            readBuf,
            sizeof(readBuf),
            NULL,
            NULL
            )) && isb.Information > 0)
        {
            PhAppendBytesBuilderEx(&bytesBuilder, readBuf, (SIZE_T)isb.Information, 0, NULL);
        }

        if (bytesBuilder.Bytes->Length > 0)
            existingText = PhConvertUtf8ToUtf16Ex(bytesBuilder.Bytes->Buffer, bytesBuilder.Bytes->Length);

        PhDeleteBytesBuilder(&bytesBuilder);
        NtClose(fileHandle);
        fileHandle = NULL;
    }

    excludeSetting = PhGetStringSetting(SETTING_NAME_EXCLUDE_FOLDERS);
    excludeItems = LokiSplitPipeList(excludeSetting);
    PhClearReference(&excludeSetting);

    if (excludeItems->Count == 0 && !existingText)
    {
        PhDereferenceObject(excludeItems);
        PhDereferenceObject(excludesPath);
        return;
    }

    PhInitializeStringBuilder(&outText, 512);

    if (existingText)
    {
        PH_STRINGREF remaining = existingText->sr;
        PH_STRINGREF line;

        while (remaining.Length != 0)
        {
            PhSplitStringRefAtChar(&remaining, L'\n', &line, &remaining);

            if (line.Length >= sizeof(WCHAR) && line.Buffer[(line.Length / sizeof(WCHAR)) - 1] == L'\r')
                line.Length -= sizeof(WCHAR);

            if (PhEqualStringRef2(&line, BeginMarker, FALSE))
            {
                inManagedBlock = TRUE;
                hadManagedBlock = TRUE;
                continue;
            }

            if (inManagedBlock)
            {
                if (PhEqualStringRef2(&line, EndMarker, FALSE))
                    inManagedBlock = FALSE;
                continue;
            }

            if (outText.String->Length != 0)
                PhAppendStringBuilder2(&outText, L"\r\n");

            if (line.Length != 0)
                PhAppendStringBuilder(&outText, &line);
        }

        PhDereferenceObject(existingText);
    }

    if (excludeItems->Count == 0 && !hadManagedBlock)
    {
        PhDeleteStringBuilder(&outText);
        PhDereferenceObject(excludeItems);
        PhDereferenceObject(excludesPath);
        return;
    }

    if (excludeItems->Count > 0)
    {
        if (outText.String->Length != 0)
            PhAppendStringBuilder2(&outText, L"\r\n");

        PhAppendStringBuilder2(&outText, BeginMarker);
        PhAppendStringBuilder2(&outText, L"\r\n");

        for (ULONG i = 0; i < excludeItems->Count; i++)
        {
            PPH_STRING item = excludeItems->Items[i];
            PPH_STRING regexW;

            regexW = LokipConvertExcludeToRegex(&item->sr);
            PhAppendStringBuilder(&outText, &regexW->sr);
            PhAppendStringBuilder2(&outText, L"\r\n");
            PhDereferenceObject(regexW);
        }

        PhAppendStringBuilder2(&outText, EndMarker);
        PhAppendStringBuilder2(&outText, L"\r\n");
    }
    else if (outText.String->Length != 0)
    {
        PhAppendStringBuilder2(&outText, L"\r\n");
    }

    if (NT_SUCCESS(PhCreateFileWin32(
        &fileHandle,
        excludesPath->Buffer,
        FILE_GENERIC_WRITE,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ,
        FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        )))
    {
        IO_STATUS_BLOCK isb;
        PPH_STRING finalText = PhFinalStringBuilderString(&outText);
        PPH_BYTES finalBytes = PhConvertUtf16ToUtf8Ex(finalText->Buffer, finalText->Length);

        NtWriteFile(
            fileHandle,
            NULL,
            NULL,
            NULL,
            &isb,
            finalBytes->Buffer,
            (ULONG)finalBytes->Length,
            NULL,
            NULL
            );

        PhDereferenceObject(finalBytes);
        PhDereferenceObject(finalText);
        NtClose(fileHandle);
    }
    else
    {
        PhDeleteStringBuilder(&outText);
    }

    for (ULONG i = 0; i < excludeItems->Count; i++)
        PhDereferenceObject(excludeItems->Items[i]);

    PhDereferenceObject(excludeItems);
    PhDereferenceObject(excludesPath);
}

static BOOLEAN LokipExtractKeyValue(
    _In_ PCPH_STRINGREF Text,
    _In_ PCWSTR Key,
    _Out_ PPH_STRING *Value
    )
{
    static CONST PCWSTR KnownKeys[] =
    {
        L"PID:", L"NAME:", L"OWNER:", L"CMD:", L"PATH:", L"FILE:",
        L"TYPE:", L"SCORE:", L"SOURCE:", L"MATCHES:", L"REASON_",
        L"DESCRIPTION:", L"SIZE:", L"MD5:", L"SHA1:", L"SHA256:",
        L"FIRST_BYTES:", L"CREATED:", L"MODIFIED:", L"ACCESSED:",
        L"IMPLANTED PE:", L"IMPLANTED SHC:", L"SCODEF:", L"CREDAT:"
    };
    PH_STRINGREF keyRef;
    ULONG_PTR pos;
    SIZE_T startIndex;
    SIZE_T totalChars;
    SIZE_T endIndex;

    *Value = NULL;
    PhInitializeStringRefLongHint(&keyRef, Key);

    pos = PhFindStringInStringRef(Text, &keyRef, TRUE);

    if (pos == SIZE_MAX)
        return FALSE;

    if (pos > 0 && Text->Buffer[pos - 1] != L' ' && Text->Buffer[pos - 1] != L'\t' && Text->Buffer[pos - 1] != L'(')
        return FALSE;

    startIndex = pos + (keyRef.Length / sizeof(WCHAR));
    totalChars = Text->Length / sizeof(WCHAR);

    while (startIndex < totalChars && (Text->Buffer[startIndex] == L' ' || Text->Buffer[startIndex] == L'\t'))
        startIndex++;

    if (startIndex >= totalChars)
        return FALSE;

    endIndex = totalChars;

    for (ULONG k = 0; k < RTL_NUMBER_OF(KnownKeys); k++)
    {
        PH_STRINGREF searchRef;
        PH_STRINGREF nextKeyRef;
        ULONG_PTR nextPos;

        if (_wcsicmp(KnownKeys[k], Key) == 0)
            continue;

        searchRef.Buffer = Text->Buffer + startIndex;
        searchRef.Length = (totalChars - startIndex) * sizeof(WCHAR);
        PhInitializeStringRefLongHint(&nextKeyRef, KnownKeys[k]);

        nextPos = PhFindStringInStringRef(&searchRef, &nextKeyRef, TRUE);

        if (nextPos != SIZE_MAX)
        {
            SIZE_T candidate = startIndex + nextPos;

            if (candidate > startIndex && (Text->Buffer[candidate - 1] == L' ' || Text->Buffer[candidate - 1] == L'\t'))
            {
                if (candidate < endIndex)
                    endIndex = candidate;
            }
        }
    }

    {
        PH_STRINGREF resultRef;

        resultRef.Buffer = Text->Buffer + startIndex;
        resultRef.Length = (endIndex - startIndex) * sizeof(WCHAR);
        LokipTrimStringRef(&resultRef, L" \t\r\n)");

        if (resultRef.Length == 0)
            return FALSE;

        *Value = PhCreateString2(&resultRef);
        return TRUE;
    }
}

static HANDLE LokipExtractPid(
    _In_ PCPH_STRINGREF Message
    )
{
    PPH_STRING pidStr = NULL;
    ULONG64 pidVal = 0;
    HANDLE result = NULL;

    if (LokipExtractKeyValue(Message, L"PID:", &pidStr))
    {
        PH_STRINGREF numRef = pidStr->sr;
        SIZE_T digitCount = 0;
        SIZE_T totalChars = numRef.Length / sizeof(WCHAR);

        while (digitCount < totalChars && numRef.Buffer[digitCount] >= L'0' && numRef.Buffer[digitCount] <= L'9')
            digitCount++;

        if (digitCount > 0)
        {
            numRef.Length = digitCount * sizeof(WCHAR);

            if (PhStringToInteger64(&numRef, 10, &pidVal) && pidVal > 0 && pidVal <= MAXULONG)
                result = UlongToHandle((ULONG)pidVal);
        }

        PhDereferenceObject(pidStr);
    }

    return result;
}

static BOOLEAN LokipExtractUlongKey(
    _In_ PCPH_STRINGREF Message,
    _In_ PCWSTR Key,
    _Out_ PULONG Value
    )
{
    PPH_STRING str = NULL;
    ULONG64 num = 0;
    BOOLEAN ok = FALSE;

    *Value = 0;

    if (LokipExtractKeyValue(Message, Key, &str))
    {
        PH_STRINGREF numRef = str->sr;
        SIZE_T digitCount = 0;
        SIZE_T totalChars = numRef.Length / sizeof(WCHAR);

        while (digitCount < totalChars && numRef.Buffer[digitCount] >= L'0' && numRef.Buffer[digitCount] <= L'9')
            digitCount++;

        if (digitCount > 0)
        {
            numRef.Length = digitCount * sizeof(WCHAR);

            if (PhStringToInteger64(&numRef, 10, &num) && num <= MAXULONG)
            {
                *Value = (ULONG)num;
                ok = TRUE;
            }
        }

        PhDereferenceObject(str);
    }

    return ok;
}

static VOID LokipExtractRuleSummary(
    _In_ PCPH_STRINGREF Message,
    _In_ LOKI_SEVERITY Severity,
    _Out_ PPH_STRING *RuleSummary,
    _Out_ PBOOLEAN IsShellcodeOnlyWarning
    )
{
    PPH_STRING val = NULL;
    ULONG_PTR pidPos;

    *RuleSummary = NULL;
    *IsShellcodeOnlyWarning = FALSE;

    if (PhFindStringInStringRefZ(Message, L"PE-Sieve reported implanted process", TRUE) != SIZE_MAX)
    {
        ULONG implantedPe = 0;
        ULONG implantedShc = 0;
        BOOLEAN hasPe = LokipExtractUlongKey(Message, L"IMPLANTED PE:", &implantedPe);
        BOOLEAN hasShc = LokipExtractUlongKey(Message, L"IMPLANTED SHC:", &implantedShc);

        if (hasPe || hasShc)
        {
            *RuleSummary = PhFormatString(L"PE-Sieve (PE: %lu, SHC: %lu)", implantedPe, implantedShc);

            if (Severity == LokiSeverityWarning && hasPe && implantedPe == 0)
                *IsShellcodeOnlyWarning = TRUE;
        }
        else
        {
            *RuleSummary = PhCreateString(L"PE-Sieve implanted process");
        }
        return;
    }

    if (LokipExtractKeyValue(Message, L"Yara Rule MATCH:", &val))
    {
        *RuleSummary = PhFormatString(L"YARA: %s", val->Buffer);
        PhDereferenceObject(val);
        return;
    }

    if (LokipExtractKeyValue(Message, L"REASON_1:", &val))
    {
        *RuleSummary = val;
        return;
    }

    if (PhFindStringInStringRefZ(Message, L"Too many matches on process memory", TRUE) != SIZE_MAX)
    {
        *RuleSummary = PhCreateString(L"Too many memory matches (likely FP)");
        return;
    }

    pidPos = PhFindStringInStringRefZ(Message, L"PID:", TRUE);
    if (pidPos != SIZE_MAX && pidPos > 0)
    {
        PH_STRINGREF prefix;
        prefix.Buffer = Message->Buffer;
        prefix.Length = pidPos * sizeof(WCHAR);
        LokipTrimStringRef(&prefix, L" \t\r\n");

        if (prefix.Length > 0)
        {
            *RuleSummary = PhCreateString2(&prefix);
            return;
        }
    }

    {
        PH_STRINGREF copyRef = *Message;
        if (copyRef.Length > 120 * sizeof(WCHAR))
            copyRef.Length = 120 * sizeof(WCHAR);
        *RuleSummary = PhCreateString2(&copyRef);
    }
}

static VOID LokipUpdateProcessSummaryLocked(
    _In_ PLOKI_FINDING Finding
    )
{
    PLOKI_PID_ENTRY entry = NULL;

    if (!Finding->ProcessId)
        return;

    for (ULONG i = 0; i < LokiProcessSummaryList->Count; i++)
    {
        PLOKI_PID_ENTRY candidate = LokiProcessSummaryList->Items[i];

        if (candidate->ProcessId == Finding->ProcessId)
        {
            entry = candidate;
            break;
        }
    }

    if (!entry)
    {
        entry = PhAllocateZero(sizeof(LOKI_PID_ENTRY));
        entry->ProcessId = Finding->ProcessId;
        entry->Summary.ProcessCreateTime = Finding->ProcessCreateTime;
        PhAddItemList(LokiProcessSummaryList, entry);
    }
    else if (Finding->ProcessCreateTime.QuadPart != 0)
    {
        entry->Summary.ProcessCreateTime = Finding->ProcessCreateTime;
    }

    if (Finding->Severity == LokiSeverityAlert)
        entry->Summary.AlertCount++;
    else if (Finding->Severity == LokiSeverityWarning)
        entry->Summary.WarningCount++;

    if (Finding->Severity > entry->Summary.MaxSeverity)
        entry->Summary.MaxSeverity = Finding->Severity;

    PhMoveReference(&entry->Summary.SummaryText, PhFormatString(
        L"%s (%luA/%luW)",
        entry->Summary.MaxSeverity == LokiSeverityAlert ? L"ALERT" : L"WARNING",
        entry->Summary.AlertCount,
        entry->Summary.WarningCount
        ));
}

static VOID LokipProcessOutputLine(
    _In_ PPH_STRING Line
    )
{
    PH_STRINGREF remaining;
    PH_STRINGREF timestampRef;
    PH_STRINGREF hostRef;
    PH_STRINGREF levelRef;
    PH_STRINGREF messageRef;
    LOKI_SEVERITY severity = LokiSeverityNone;
    HWND notifyWindowHandle;

    if (PhIsNullOrEmptyString(Line))
        return;

    remaining = Line->sr;
    LokipTrimStringRef(&remaining, L" \t\r\n");

    if (remaining.Length == 0)
        return;

    // Loki --csv outputs: TIMESTAMP,HOSTNAME,LEVEL,MESSAGE
    if (!PhSplitStringRefAtChar(&remaining, L',', &timestampRef, &remaining) ||
        !PhSplitStringRefAtChar(&remaining, L',', &hostRef, &remaining) ||
        !PhSplitStringRefAtChar(&remaining, L',', &levelRef, &messageRef))
    {
        PhAcquireQueuedLockExclusive(&LokiLock);
        PhMoveReference(&LokiStatusText, PhReferenceObject(Line));
        notifyWindowHandle = LokiNotifyDialogHandle;
        PhReleaseQueuedLockExclusive(&LokiLock);

        if (notifyWindowHandle)
            PostMessage(notifyWindowHandle, WM_LOKI_SCAN_PROGRESS, 0, 0);
        return;
    }

    LokipTrimStringRef(&levelRef, L" \t");
    LokipTrimStringRef(&messageRef, L" \t");

    if (PhEqualStringRef2(&levelRef, L"ALERT", TRUE))
        severity = LokiSeverityAlert;
    else if (PhEqualStringRef2(&levelRef, L"WARNING", TRUE))
        severity = LokiSeverityWarning;

    if (severity != LokiSeverityNone)
    {
        PLOKI_FINDING finding;
        PPH_PROCESS_ITEM processItem;

        finding = PhAllocateZero(sizeof(LOKI_FINDING));
        finding->Severity = severity;
        finding->Timestamp = PhCreateString2(&timestampRef);
        finding->ProcessId = LokipExtractPid(&messageRef);
        finding->RawLine = PhReferenceObject(Line);

        LokipExtractKeyValue(&messageRef, L"NAME:", &finding->ProcessName);

        if (!LokipExtractKeyValue(&messageRef, L"PATH:", &finding->TargetPath))
        {
            if (!LokipExtractKeyValue(&messageRef, L"FILE:", &finding->TargetPath))
                LokipExtractKeyValue(&messageRef, L"CMD:", &finding->TargetPath);
        }

        LokipExtractRuleSummary(&messageRef, severity, &finding->RuleSummary, &finding->IsShellcodeOnlyWarning);

        if (finding->ProcessId && (processItem = PhReferenceProcessItem(finding->ProcessId)))
        {
            finding->ProcessCreateTime = processItem->CreateTime;
            finding->VerifyResult = processItem->VerifyResult;

            if (PhIsNullOrEmptyString(finding->ProcessName) && processItem->ProcessName)
                finding->ProcessName = PhReferenceObject(processItem->ProcessName);

            if (PhIsNullOrEmptyString(finding->TargetPath) && processItem->FileName)
                finding->TargetPath = PhReferenceObject(processItem->FileName);

            if (finding->VerifyResult != VrUnknown)
                finding->SignerText = LokipFormatSignerText(finding->VerifyResult, processItem->VerifySignerName);

            PhDereferenceObject(processItem);
        }

        if (finding->VerifyResult == VrUnknown &&
            !PhIsNullOrEmptyString(finding->TargetPath) &&
            PhDoesFileExistWin32(finding->TargetPath->Buffer))
        {
            PPH_STRING signerName = NULL;
            finding->VerifyResult = PhVerifyFile(finding->TargetPath->Buffer, &signerName);
            PhMoveReference(&finding->SignerText, LokipFormatSignerText(finding->VerifyResult, signerName));
            PhClearReference(&signerName);
        }

        if (!finding->SignerText)
            finding->SignerText = LokipFormatSignerText(finding->VerifyResult, NULL);

        finding->IsSignedTrusted = (finding->VerifyResult == VrTrusted);

        if (PhIsNullOrEmptyString(finding->ProcessName))
            PhMoveReference(&finding->ProcessName, PhCreateString(finding->ProcessId ? L"(unknown)" : L"(File / Host)"));

        if (PhIsNullOrEmptyString(finding->TargetPath))
            PhMoveReference(&finding->TargetPath, PhCreateString(L""));

        finding->Details = PhCreateString2(&messageRef);

        PhAcquireQueuedLockExclusive(&LokiLock);

        PhAddItemList(LokiFindingsList, finding);
        LokipUpdateProcessSummaryLocked(finding);

        if (severity == LokiSeverityAlert)
            LokiAlertCount++;
        else
            LokiWarningCount++;

        PhMoveReference(&LokiStatusText, PhFormatString(
            L"Scanning... (%lu alerts, %lu warnings)",
            LokiAlertCount,
            LokiWarningCount
            ));

        notifyWindowHandle = LokiNotifyDialogHandle;

        PhReleaseQueuedLockExclusive(&LokiLock);

        LokiNotifyScanStateChanged();

        if (severity == LokiSeverityAlert)
        {
            LokiSendExternalAlert(
                LokiSeverityAlert,
                L"LokiScan",
                finding->ProcessId,
                finding->ProcessName ? finding->ProcessName->Buffer : NULL,
                finding->RuleSummary ? finding->RuleSummary->Buffer : NULL,
                finding->Details ? finding->Details->Buffer : NULL
                );
        }

        if (notifyWindowHandle)
            PostMessage(notifyWindowHandle, WM_LOKI_SCAN_FINDING, 0, 0);
    }
    else
    {
        BOOLEAN isAdminNotice = FALSE;

        if (PhFindStringInStringRefZ(&messageRef, L"no admin rights", TRUE) != SIZE_MAX ||
            PhFindStringInStringRefZ(&messageRef, L"Skipping process memory check", TRUE) != SIZE_MAX)
        {
            isAdminNotice = TRUE;
        }

        PhAcquireQueuedLockExclusive(&LokiLock);

        if (isAdminNotice)
            LokiAdminWarningSeen = TRUE;

        PhMoveReference(&LokiStatusText, PhCreateString2(&messageRef));
        notifyWindowHandle = LokiNotifyDialogHandle;

        PhReleaseQueuedLockExclusive(&LokiLock);

        if (notifyWindowHandle)
            PostMessage(notifyWindowHandle, WM_LOKI_SCAN_PROGRESS, 0, 0);
    }
}

static NTSTATUS LokipRunSingleCommand(
    _In_ PPH_STRING ExePath,
    _In_ PPH_STRING CommandLine,
    _In_ BOOLEAN ParseCsv
    )
{
    NTSTATUS status;
    SECURITY_ATTRIBUTES sa;
    HANDLE readPipe = NULL;
    HANDLE writePipe = NULL;
    STARTUPINFO startupInfo;
    HANDLE processHandle = NULL;
    PPH_STRING currentDir;
    CHAR buffer[4096];
    ULONG bytesRead = 0;
    PH_BYTES_BUILDER lineBuffer;

    memset(&sa, 0, sizeof(SECURITY_ATTRIBUTES));
    sa.nLength = sizeof(SECURITY_ATTRIBUTES);
    sa.bInheritHandle = TRUE;

    if (!CreatePipe(&readPipe, &writePipe, &sa, 0))
        return PhGetLastWin32ErrorAsNtStatus();

    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);

    memset(&startupInfo, 0, sizeof(STARTUPINFO));
    startupInfo.cb = sizeof(STARTUPINFO);
    startupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startupInfo.wShowWindow = SW_HIDE;
    startupInfo.hStdInput = NULL;
    startupInfo.hStdOutput = writePipe;
    startupInfo.hStdError = writePipe;

    currentDir = PhGetBaseDirectory(ExePath);

    status = PhCreateProcessWin32Ex(
        ExePath->Buffer,
        CommandLine->Buffer,
        NULL,
        PhGetString(currentDir),
        &startupInfo,
#ifdef PH_CREATE_PROCESS_NO_WINDOW
        PH_CREATE_PROCESS_INHERIT_HANDLES | PH_CREATE_PROCESS_NO_WINDOW,
#else
        PH_CREATE_PROCESS_INHERIT_HANDLES,
#endif
        NULL,
        NULL,
        &processHandle,
        NULL
        );

    PhClearReference(&currentDir);
    NtClose(writePipe);
    writePipe = NULL;

    if (!NT_SUCCESS(status))
    {
        NtClose(readPipe);
        return status;
    }

    PhAcquireQueuedLockExclusive(&LokiLock);
    LokiChildProcessHandle = processHandle;
    PhReleaseQueuedLockExclusive(&LokiLock);

    PhInitializeBytesBuilder(&lineBuffer, 512);

    while (ReadFile(readPipe, buffer, sizeof(buffer), &bytesRead, NULL) && bytesRead > 0)
    {
        for (ULONG i = 0; i < bytesRead; i++)
        {
            if (buffer[i] == '\n')
            {
                if (lineBuffer.Bytes->Length > 0 && lineBuffer.Bytes->Buffer[lineBuffer.Bytes->Length - 1] == '\r')
                    lineBuffer.Bytes->Length--;

                if (lineBuffer.Bytes->Length > 0)
                {
                    PPH_STRING lineW = PhConvertUtf8ToUtf16Ex(lineBuffer.Bytes->Buffer, lineBuffer.Bytes->Length);

                    if (lineW)
                    {
                        if (ParseCsv)
                        {
                            LokipProcessOutputLine(lineW);
                        }
                        else
                        {
                            HWND notifyWindowHandle;
                            PhAcquireQueuedLockExclusive(&LokiLock);
                            PhMoveReference(&LokiStatusText, PhReferenceObject(lineW));
                            notifyWindowHandle = LokiNotifyDialogHandle;
                            PhReleaseQueuedLockExclusive(&LokiLock);
                            if (notifyWindowHandle)
                                PostMessage(notifyWindowHandle, WM_LOKI_SCAN_PROGRESS, 0, 0);
                        }
                        PhDereferenceObject(lineW);
                    }
                }

                lineBuffer.Bytes->Length = 0;
            }
            else
            {
                PhAppendBytesBuilderEx(&lineBuffer, &buffer[i], 1, 0, NULL);
            }
        }

        if (LokiStopRequested)
            break;
    }

    if (lineBuffer.Bytes->Length > 0 && !LokiStopRequested)
    {
        if (lineBuffer.Bytes->Buffer[lineBuffer.Bytes->Length - 1] == '\r')
            lineBuffer.Bytes->Length--;

        if (lineBuffer.Bytes->Length > 0)
        {
            PPH_STRING lineW = PhConvertUtf8ToUtf16Ex(lineBuffer.Bytes->Buffer, lineBuffer.Bytes->Length);

            if (lineW)
            {
                if (ParseCsv)
                    LokipProcessOutputLine(lineW);
                PhDereferenceObject(lineW);
            }
        }
    }

    PhDeleteBytesBuilder(&lineBuffer);
    NtClose(readPipe);

    NtWaitForSingleObject(processHandle, FALSE, NULL);

    PhAcquireQueuedLockExclusive(&LokiLock);
    if (LokiChildProcessHandle == processHandle)
        LokiChildProcessHandle = NULL;
    PhReleaseQueuedLockExclusive(&LokiLock);

    NtClose(processHandle);

    return STATUS_SUCCESS;
}

static PPH_STRING LokipBuildBaseArgs(
    _In_ PPH_STRING LokiExePath
    )
{
    PH_STRING_BUILDER sb;
    ULONG maxWorkingSetMB;
    ULONG peSieveMode;
    PPH_STRING excludeProcSetting;
    PPH_LIST excludeProcs;

    PhInitializeStringBuilder(&sb, 256);
    PhAppendCharStringBuilder(&sb, L'"');
    PhAppendStringBuilder(&sb, &LokiExePath->sr);
    PhAppendStringBuilder2(&sb, L"\" --csv --dontwait --noindicator --nolog --allreasons");

    peSieveMode = PhGetIntegerSetting(SETTING_NAME_PESIEVE_MODE);
    if (peSieveMode == LOKI_PESIEVE_OFF)
        PhAppendStringBuilder2(&sb, L" --nopesieve");
    else if (peSieveMode == LOKI_PESIEVE_SHELLCODE)
        PhAppendStringBuilder2(&sb, L" --pesieveshellc");

    if (PhGetIntegerSetting(SETTING_NAME_INTENSE_SCAN))
        PhAppendStringBuilder2(&sb, L" --intense");

    maxWorkingSetMB = PhGetIntegerSetting(SETTING_NAME_MAX_WORKING_SET);
    if (maxWorkingSetMB > 0)
        PhAppendFormatStringBuilder(&sb, L" --maxworkingset %lu", maxWorkingSetMB);

    excludeProcSetting = PhGetStringSetting(SETTING_NAME_EXCLUDE_PROCESSES);
    excludeProcs = LokiSplitPipeList(excludeProcSetting);
    PhClearReference(&excludeProcSetting);

    for (ULONG i = 0; i < excludeProcs->Count; i++)
    {
        PPH_STRING procName = excludeProcs->Items[i];
        PhAppendStringBuilder2(&sb, L" --excludeprocess \"");
        PhAppendStringBuilder(&sb, &procName->sr);
        PhAppendCharStringBuilder(&sb, L'"');
        PhDereferenceObject(procName);
    }

    PhDereferenceObject(excludeProcs);

    return PhFinalStringBuilderString(&sb);
}

_Function_class_(USER_THREAD_START_ROUTINE)
static NTSTATUS NTAPI LokipScanThreadStart(
    _In_ PVOID Parameter
    )
{
    PPH_STRING lokiPath;
    PPH_STRING scanFoldersSetting;
    PPH_LIST scanFolders;
    PPH_STRING baseArgs;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG alerts = 0;
    ULONG warnings = 0;
    BOOLEAN stopped = FALSE;
    HWND activeDialog;

    lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
    scanFoldersSetting = PhGetStringSetting(SETTING_NAME_SCAN_FOLDERS);
    scanFolders = LokiSplitPipeList(scanFoldersSetting);
    PhClearReference(&scanFoldersSetting);

    LokipSyncExcludesConfig(lokiPath);
    baseArgs = LokipBuildBaseArgs(lokiPath);

    if (scanFolders->Count == 0)
    {
        PPH_STRING cmdLine = PhConcatStringRefZ(&baseArgs->sr, L" --nofilescan");
        status = LokipRunSingleCommand(lokiPath, cmdLine, TRUE);
        PhDereferenceObject(cmdLine);
    }
    else
    {
        for (ULONG i = 0; i < scanFolders->Count; i++)
        {
            PPH_STRING folder = scanFolders->Items[i];
            PH_STRING_BUILDER cmdSb;
            PPH_STRING cmdLine;

            if (LokiStopRequested)
                break;

            PhInitializeStringBuilder(&cmdSb, baseArgs->Length + folder->Length + 64);
            PhAppendStringBuilder(&cmdSb, &baseArgs->sr);

            if (i > 0)
                PhAppendStringBuilder2(&cmdSb, L" --noprocscan");

            PhAppendStringBuilder2(&cmdSb, L" -p \"");
            PhAppendStringBuilder(&cmdSb, &folder->sr);
            PhAppendCharStringBuilder(&cmdSb, L'"');

            cmdLine = PhFinalStringBuilderString(&cmdSb);
            status = LokipRunSingleCommand(lokiPath, cmdLine, TRUE);
            PhDereferenceObject(cmdLine);

            if (!NT_SUCCESS(status))
                break;
        }
    }

    for (ULONG i = 0; i < scanFolders->Count; i++)
        PhDereferenceObject(scanFolders->Items[i]);
    PhDereferenceObject(scanFolders);
    PhDereferenceObject(baseArgs);
    PhDereferenceObject(lokiPath);

    PhAcquireQueuedLockExclusive(&LokiLock);

    stopped = LokiStopRequested;
    LokiScanRunning = FALSE;
    LokiStopRequested = FALSE;
    alerts = LokiAlertCount;
    warnings = LokiWarningCount;
    activeDialog = LokiNotifyDialogHandle;

    if (!NT_SUCCESS(status))
    {
        PhMoveReference(&LokiStatusText, PhFormatString(
            L"Failed to launch Loki (NTSTATUS 0x%08lX).",
            status
            ));
    }
    else if (stopped)
    {
        PhMoveReference(&LokiStatusText, PhFormatString(
            L"Scan stopped by user. (%lu alerts, %lu warnings)",
            alerts,
            warnings
            ));
    }
    else
    {
        PhMoveReference(&LokiStatusText, PhFormatString(
            L"Scan completed: %lu alert(s), %lu warning(s).%s",
            alerts,
            warnings,
            LokiAdminWarningSeen ? L" [Not elevated: memory scan skipped]" : L""
            ));
    }

    PhReleaseQueuedLockExclusive(&LokiLock);

    LokiNotifyScanStateChanged();

    if (activeDialog)
        PostMessage(activeDialog, WM_LOKI_SCAN_FINISHED, (WPARAM)alerts, (LPARAM)warnings);

    return STATUS_SUCCESS;
}

_Function_class_(USER_THREAD_START_ROUTINE)
static NTSTATUS NTAPI LokipSingleTargetScanThreadStart(
    _In_ PVOID Parameter
    )
{
    PPH_STRING targetPath = (PPH_STRING)Parameter;
    PPH_STRING lokiPath;
    PPH_STRING baseArgs;
    PPH_STRING targetDir = NULL;
    PPH_STRING cmdLine;
    NTSTATUS status;
    BOOLEAN stopped;
    ULONG alerts;
    ULONG warnings;
    HWND activeDialog;

    lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
    if (!LokiIsPathValid(lokiPath))
    {
        PhClearReference(&lokiPath);
        PhDereferenceObject(targetPath);
        PhAcquireQueuedLockExclusive(&LokiLock);
        LokiScanRunning = FALSE;
        PhMoveReference(&LokiStatusText, PhCreateString(L"Loki executable path is not valid."));
        PhReleaseQueuedLockExclusive(&LokiLock);
        return STATUS_INVALID_PARAMETER;
    }

    LokipSyncExcludesConfig(lokiPath);
    baseArgs = LokipBuildBaseArgs(lokiPath);

    if (PhDoesFileExistWin32(targetPath->Buffer))
    {
        DWORD attrs = GetFileAttributesW(targetPath->Buffer);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY))
            targetDir = PhReferenceObject(targetPath);
        else
            targetDir = PhGetBaseDirectory(targetPath);
    }

    if (PhIsNullOrEmptyString(targetDir))
        targetDir = PhReferenceObject(targetPath);

    cmdLine = PhFormatString(L"%s --noprocscan -p \"%s\"", baseArgs->Buffer, targetDir->Buffer);
    status = LokipRunSingleCommand(lokiPath, cmdLine, TRUE);

    PhDereferenceObject(cmdLine);
    PhDereferenceObject(targetDir);
    PhDereferenceObject(baseArgs);
    PhDereferenceObject(lokiPath);
    PhDereferenceObject(targetPath);

    PhAcquireQueuedLockExclusive(&LokiLock);
    stopped = LokiStopRequested;
    LokiScanRunning = FALSE;
    LokiStopRequested = FALSE;
    alerts = LokiAlertCount;
    warnings = LokiWarningCount;
    activeDialog = LokiNotifyDialogHandle;
    if (!NT_SUCCESS(status))
        PhMoveReference(&LokiStatusText, PhFormatString(L"Failed to launch Loki target scan (0x%08lX).", status));
    else if (stopped)
        PhMoveReference(&LokiStatusText, PhFormatString(L"Target scan stopped. (%lu alerts, %lu warnings)", alerts, warnings));
    else
        PhMoveReference(&LokiStatusText, PhFormatString(L"Target scan completed: %lu alert(s), %lu warning(s).", alerts, warnings));
    PhReleaseQueuedLockExclusive(&LokiLock);

    LokiNotifyScanStateChanged();
    if (activeDialog)
        PostMessage(activeDialog, WM_LOKI_SCAN_FINISHED, (WPARAM)alerts, (LPARAM)warnings);

    return STATUS_SUCCESS;
}

_Function_class_(USER_THREAD_START_ROUTINE)
static NTSTATUS NTAPI LokipUpdateThreadStart(
    _In_ PVOID Parameter
    )
{
    PPH_STRING upgraderPath = (PPH_STRING)Parameter;
    PPH_STRING cmdLine;
    NTSTATUS status;
    BOOLEAN stopped;
    HWND activeDialog;

    cmdLine = PhFormatString(L"\"%s\" --sigsonly --nolog", upgraderPath->Buffer);
    status = LokipRunSingleCommand(upgraderPath, cmdLine, FALSE);
    PhDereferenceObject(cmdLine);
    PhDereferenceObject(upgraderPath);

    PhAcquireQueuedLockExclusive(&LokiLock);

    stopped = LokiStopRequested;
    LokiScanRunning = FALSE;
    LokiStopRequested = FALSE;
    activeDialog = LokiNotifyDialogHandle;

    if (!NT_SUCCESS(status))
        PhMoveReference(&LokiStatusText, PhFormatString(L"Failed to launch loki-upgrader.exe (0x%08lX).", status));
    else if (stopped)
        PhMoveReference(&LokiStatusText, PhCreateString(L"Signature update stopped by user."));
    else
        PhMoveReference(&LokiStatusText, PhCreateString(L"Signature update finished."));

    PhReleaseQueuedLockExclusive(&LokiLock);

    if (activeDialog)
        PostMessage(activeDialog, WM_LOKI_UPDATE_FINISHED, (WPARAM)status, 0);

    return STATUS_SUCCESS;
}

BOOLEAN LokiStartScan(
    _In_opt_ HWND NotifyWindowHandle,
    _Out_opt_ PPH_STRING *ErrorMessage
    )
{
    PPH_STRING lokiPath;
    HANDLE oldThread = NULL;

    if (ErrorMessage)
        *ErrorMessage = NULL;

    lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);

    if (!LokiIsPathValid(lokiPath))
    {
        PhClearReference(&lokiPath);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"Loki executable (loki.exe) path is not configured or does not exist. Configure it in Options.");

        return FALSE;
    }

    PhClearReference(&lokiPath);

    PhAcquireQueuedLockExclusive(&LokiLock);

    if (LokiScanRunning)
    {
        PhReleaseQueuedLockExclusive(&LokiLock);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"A Loki scan or update is already in progress.");

        return FALSE;
    }

    if (LokiScanThreadHandle)
    {
        oldThread = LokiScanThreadHandle;
        LokiScanThreadHandle = NULL;
    }

    if (LokiFindingsList)
    {
        for (ULONG i = 0; i < LokiFindingsList->Count; i++)
            LokipFreeFinding(LokiFindingsList->Items[i]);
        PhClearList(LokiFindingsList);
    }

    if (LokiProcessSummaryList)
    {
        for (ULONG i = 0; i < LokiProcessSummaryList->Count; i++)
        {
            PLOKI_PID_ENTRY entry = LokiProcessSummaryList->Items[i];
            PhClearReference(&entry->Summary.SummaryText);
            PhFree(entry);
        }
        PhClearList(LokiProcessSummaryList);
    }

    LokiAlertCount = 0;
    LokiWarningCount = 0;
    LokiAdminWarningSeen = FALSE;
    LokiStopRequested = FALSE;
    LokiScanRunning = TRUE;
    if (NotifyWindowHandle)
        LokiNotifyDialogHandle = NotifyWindowHandle;

    PhMoveReference(&LokiStatusText, PhCreateString(L"Starting Loki scan (loading YARA signatures)..."));

    PhReleaseQueuedLockExclusive(&LokiLock);

    if (oldThread)
    {
        NtWaitForSingleObject(oldThread, FALSE, NULL);
        NtClose(oldThread);
    }

    LokiNotifyScanStateChanged();

    if (!NT_SUCCESS(PhCreateThreadEx(&LokiScanThreadHandle, LokipScanThreadStart, NULL)))
    {
        PhAcquireQueuedLockExclusive(&LokiLock);
        LokiScanRunning = FALSE;
        PhMoveReference(&LokiStatusText, PhCreateString(L"Failed to create Loki scanner thread."));
        PhReleaseQueuedLockExclusive(&LokiLock);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"Unable to create the scanner background thread.");

        return FALSE;
    }

    return TRUE;
}

BOOLEAN LokiStartSingleTargetScan(
    _In_opt_ HWND NotifyWindowHandle,
    _In_ PCWSTR TargetPath,
    _Out_opt_ PPH_STRING *ErrorMessage
    )
{
    PPH_STRING lokiPath;
    HANDLE oldThread = NULL;
    PPH_STRING targetCopy;

    if (ErrorMessage)
        *ErrorMessage = NULL;

    if (!TargetPath || !TargetPath[0])
    {
        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"Target path is empty.");
        return FALSE;
    }

    lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
    if (!LokiIsPathValid(lokiPath))
    {
        PhClearReference(&lokiPath);
        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"Loki executable (loki.exe) path is not configured or does not exist. Configure it in Options.");
        return FALSE;
    }
    PhClearReference(&lokiPath);

    PhAcquireQueuedLockExclusive(&LokiLock);
    if (LokiScanRunning)
    {
        PhReleaseQueuedLockExclusive(&LokiLock);
        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"A Loki scan or update is already in progress.");
        return FALSE;
    }

    if (LokiScanThreadHandle)
    {
        oldThread = LokiScanThreadHandle;
        LokiScanThreadHandle = NULL;
    }

    LokiStopRequested = FALSE;
    LokiScanRunning = TRUE;
    if (NotifyWindowHandle)
        LokiNotifyDialogHandle = NotifyWindowHandle;

    PhMoveReference(&LokiStatusText, PhFormatString(L"Scanning target folder: %s...", TargetPath));
    PhReleaseQueuedLockExclusive(&LokiLock);

    if (oldThread)
    {
        NtWaitForSingleObject(oldThread, FALSE, NULL);
        NtClose(oldThread);
    }

    targetCopy = PhCreateString(TargetPath);
    if (!NT_SUCCESS(PhCreateThreadEx(&LokiScanThreadHandle, LokipSingleTargetScanThreadStart, targetCopy)))
    {
        PhDereferenceObject(targetCopy);
        PhAcquireQueuedLockExclusive(&LokiLock);
        LokiScanRunning = FALSE;
        PhMoveReference(&LokiStatusText, PhCreateString(L"Failed to create target scan thread."));
        PhReleaseQueuedLockExclusive(&LokiLock);
        return FALSE;
    }

    return TRUE;
}

BOOLEAN LokiStartSignatureUpdate(
    _In_opt_ HWND NotifyWindowHandle,
    _Out_opt_ PPH_STRING *ErrorMessage
    )
{
    PPH_STRING lokiPath;
    PPH_STRING lokiDir;
    PPH_STRING upgraderPath;
    HANDLE oldThread = NULL;

    if (ErrorMessage)
        *ErrorMessage = NULL;

    lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);

    if (!LokiIsPathValid(lokiPath))
    {
        PhClearReference(&lokiPath);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"Loki executable (loki.exe) path is not configured or does not exist.");

        return FALSE;
    }

    lokiDir = PhGetBaseDirectory(lokiPath);
    PhDereferenceObject(lokiPath);

    if (PhIsNullOrEmptyString(lokiDir))
    {
        PhClearReference(&lokiDir);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"Could not determine Loki directory.");

        return FALSE;
    }

    upgraderPath = PhConcatStringRefZ(&lokiDir->sr, L"\\loki-upgrader.exe");
    PhDereferenceObject(lokiDir);

    if (!LokiIsPathValid(upgraderPath))
    {
        PhDereferenceObject(upgraderPath);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"loki-upgrader.exe was not found in the Loki directory.");

        return FALSE;
    }

    PhAcquireQueuedLockExclusive(&LokiLock);

    if (LokiScanRunning)
    {
        PhReleaseQueuedLockExclusive(&LokiLock);
        PhDereferenceObject(upgraderPath);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"A Loki scan or update is already in progress.");

        return FALSE;
    }

    if (LokiScanThreadHandle)
    {
        oldThread = LokiScanThreadHandle;
        LokiScanThreadHandle = NULL;
    }

    LokiStopRequested = FALSE;
    LokiScanRunning = TRUE;
    if (NotifyWindowHandle)
        LokiNotifyDialogHandle = NotifyWindowHandle;

    PhMoveReference(&LokiStatusText, PhCreateString(L"Updating Loki signatures via loki-upgrader.exe --sigsonly..."));

    PhReleaseQueuedLockExclusive(&LokiLock);

    if (oldThread)
    {
        NtWaitForSingleObject(oldThread, FALSE, NULL);
        NtClose(oldThread);
    }

    if (!NT_SUCCESS(PhCreateThreadEx(&LokiScanThreadHandle, LokipUpdateThreadStart, upgraderPath)))
    {
        PhDereferenceObject(upgraderPath);

        PhAcquireQueuedLockExclusive(&LokiLock);
        LokiScanRunning = FALSE;
        PhMoveReference(&LokiStatusText, PhCreateString(L"Failed to create signature updater thread."));
        PhReleaseQueuedLockExclusive(&LokiLock);

        if (ErrorMessage)
            *ErrorMessage = PhCreateString(L"Unable to create the updater background thread.");

        return FALSE;
    }

    return TRUE;
}

VOID LokiStopScan(
    VOID
    )
{
    HANDLE childProcess = NULL;

    PhAcquireQueuedLockExclusive(&LokiLock);

    if (LokiScanRunning)
    {
        LokiStopRequested = TRUE;
        childProcess = LokiChildProcessHandle;
    }

    PhReleaseQueuedLockExclusive(&LokiLock);

    if (childProcess)
        NtTerminateProcess(childProcess, STATUS_CANCELLED);
}

VOID LokiClearFindings(
    VOID
    )
{
    PhAcquireQueuedLockExclusive(&LokiLock);

    if (LokiFindingsList)
    {
        for (ULONG i = 0; i < LokiFindingsList->Count; i++)
            LokipFreeFinding(LokiFindingsList->Items[i]);
        PhClearList(LokiFindingsList);
    }

    if (LokiProcessSummaryList)
    {
        for (ULONG i = 0; i < LokiProcessSummaryList->Count; i++)
        {
            PLOKI_PID_ENTRY entry = LokiProcessSummaryList->Items[i];
            PhClearReference(&entry->Summary.SummaryText);
            PhFree(entry);
        }
        PhClearList(LokiProcessSummaryList);
    }

    LokiAlertCount = 0;
    LokiWarningCount = 0;
    LokiAdminWarningSeen = FALSE;

    if (!LokiScanRunning)
        PhMoveReference(&LokiStatusText, PhCreateString(L"Results cleared."));

    PhReleaseQueuedLockExclusive(&LokiLock);

    LokiNotifyScanStateChanged();
}

PPH_LIST LokiAcquireFindingsSnapshot(
    VOID
    )
{
    PPH_LIST copy;

    PhAcquireQueuedLockShared(&LokiLock);

    copy = PhCreateList(LokiFindingsList ? LokiFindingsList->Count : 1);

    if (LokiFindingsList)
    {
        for (ULONG i = 0; i < LokiFindingsList->Count; i++)
        {
            PLOKI_FINDING src = LokiFindingsList->Items[i];
            PLOKI_FINDING dst = PhAllocateZero(sizeof(LOKI_FINDING));

            dst->Severity = src->Severity;
            dst->IsShellcodeOnlyWarning = src->IsShellcodeOnlyWarning;
            dst->IsSignedTrusted = src->IsSignedTrusted;
            dst->VerifyResult = src->VerifyResult;
            dst->ProcessId = src->ProcessId;
            dst->ProcessCreateTime = src->ProcessCreateTime;
            dst->Timestamp = src->Timestamp ? PhReferenceObject(src->Timestamp) : NULL;
            dst->ProcessName = src->ProcessName ? PhReferenceObject(src->ProcessName) : NULL;
            dst->SignerText = src->SignerText ? PhReferenceObject(src->SignerText) : NULL;
            dst->RuleSummary = src->RuleSummary ? PhReferenceObject(src->RuleSummary) : NULL;
            dst->TargetPath = src->TargetPath ? PhReferenceObject(src->TargetPath) : NULL;
            dst->Details = src->Details ? PhReferenceObject(src->Details) : NULL;
            dst->RawLine = src->RawLine ? PhReferenceObject(src->RawLine) : NULL;

            PhAddItemList(copy, dst);
        }
    }

    PhReleaseQueuedLockShared(&LokiLock);

    return copy;
}

VOID LokiReleaseFindingsSnapshot(
    _In_ PPH_LIST Findings
    )
{
    if (!Findings)
        return;

    for (ULONG i = 0; i < Findings->Count; i++)
        LokipFreeFinding(Findings->Items[i]);

    PhDereferenceObject(Findings);
}

VOID LokiGetScanSummary(
    _Out_ PULONG AlertCount,
    _Out_ PULONG WarningCount,
    _Out_ PBOOLEAN AdminWarningSeen,
    _Out_opt_ PPH_STRING *StatusText
    )
{
    PhAcquireQueuedLockShared(&LokiLock);

    *AlertCount = LokiAlertCount;
    *WarningCount = LokiWarningCount;
    *AdminWarningSeen = LokiAdminWarningSeen;

    if (StatusText)
        *StatusText = LokiStatusText ? PhReferenceObject(LokiStatusText) : PhCreateString(L"");

    PhReleaseQueuedLockShared(&LokiLock);
}

_Success_(return)
BOOLEAN LokiQueryProcessSummary(
    _In_ PPH_PROCESS_ITEM ProcessItem,
    _Out_ PLOKI_SEVERITY MaxSeverity,
    _Out_opt_ PPH_STRING *SummaryText
    )
{
    BOOLEAN found = FALSE;
    LOKI_SEVERITY lokiSeverity = LokiSeverityNone;
    PPH_STRING lokiSummary = NULL;
    LOKI_SEVERITY anomSeverity = LokiSeverityNone;
    PPH_STRING anomSummary = NULL;

    *MaxSeverity = LokiSeverityNone;
    if (SummaryText)
        *SummaryText = NULL;

    PhAcquireQueuedLockShared(&LokiLock);

    if (LokiProcessSummaryList)
    {
        for (ULONG i = 0; i < LokiProcessSummaryList->Count; i++)
        {
            PLOKI_PID_ENTRY entry = LokiProcessSummaryList->Items[i];

            if (entry->ProcessId == ProcessItem->ProcessId)
            {
                if (entry->Summary.ProcessCreateTime.QuadPart != 0 &&
                    ProcessItem->CreateTime.QuadPart != 0 &&
                    entry->Summary.ProcessCreateTime.QuadPart != ProcessItem->CreateTime.QuadPart)
                {
                    continue;
                }

                lokiSeverity = entry->Summary.MaxSeverity;
                if (SummaryText && entry->Summary.SummaryText)
                    lokiSummary = PhReferenceObject(entry->Summary.SummaryText);

                found = TRUE;
                break;
            }
        }
    }

    PhReleaseQueuedLockShared(&LokiLock);

    if (LokiAnomalyQueryProcessSummary(ProcessItem, &anomSeverity, SummaryText ? &anomSummary : NULL))
        found = TRUE;

    if (!found)
        return FALSE;

    *MaxSeverity = (anomSeverity > lokiSeverity) ? anomSeverity : lokiSeverity;

    if (SummaryText)
    {
        if (lokiSummary && anomSummary)
        {
            *SummaryText = PhFormatString(L"%s | %s", lokiSummary->Buffer, anomSummary->Buffer);
            PhDereferenceObject(lokiSummary);
            PhDereferenceObject(anomSummary);
        }
        else if (lokiSummary)
        {
            *SummaryText = lokiSummary;
        }
        else if (anomSummary)
        {
            *SummaryText = anomSummary;
        }
    }
    else
    {
        PhClearReference(&lokiSummary);
        PhClearReference(&anomSummary);
    }

    return TRUE;
}

PCWSTR LokiVerifyResultToLabel(
    _In_ VERIFY_RESULT Result
    )
{
    switch (Result)
    {
    case VrTrusted:
        return L"Trusted";
    case VrNoSignature:
        return L"Unsigned";
    case VrExpired:
        return L"Expired";
    case VrRevoked:
        return L"Revoked";
    case VrDistrust:
        return L"Distrusted";
    case VrSecuritySettings:
        return L"SecuritySettings";
    case VrBadSignature:
        return L"BadSignature";
    default:
        return L"Unknown";
    }
}

PPH_STRING LokiNtPathToWin32Path(
    _In_opt_ PPH_STRING Path
    )
{
    PPH_STRING converted;

    if (PhIsNullOrEmptyString(Path))
        return NULL;

    converted = PhGetFileName(Path);
    if (converted == Path)
        return PhReferenceObject(Path);

    return converted;
}

VOID LokiResolvePathSignature(
    _In_ PCWSTR FilePath,
    _Out_ VERIFY_RESULT *VerifyResult,
    _Out_ PBOOLEAN IsSignedTrusted,
    _Out_ PPH_STRING *SignerText
    )
{
    PPH_STRING signerName = NULL;

    *VerifyResult = VrUnknown;
    *IsSignedTrusted = FALSE;
    *SignerText = NULL;

    if (!FilePath || !FilePath[0])
    {
        *SignerText = PhCreateString(L"Unknown");
        return;
    }

    *VerifyResult = PhVerifyFile(FilePath, &signerName);
    *IsSignedTrusted = (*VerifyResult == VrTrusted);
    *SignerText = LokipFormatSignerText(*VerifyResult, signerName);
    PhClearReference(&signerName);
}

_Success_(NT_SUCCESS(return))
NTSTATUS LokiComputeFileSha256(
    _In_ PCWSTR FilePath,
    _Out_ PPH_STRING *Sha256Hex
    )
{
    NTSTATUS status;
    HANDLE fileHandle = NULL;
    PH_HASH_CONTEXT hashContext;
    IO_STATUS_BLOCK isb;
    BYTE buffer[65536];
    UCHAR digest[PH_HASH_SHA256_LENGTH];

    *Sha256Hex = NULL;

    status = PhCreateFileWin32(
        &fileHandle,
        FilePath,
        FILE_READ_DATA | SYNCHRONIZE,
        FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        );

    if (!NT_SUCCESS(status))
        return status;

    status = PhInitializeHash(&hashContext, Sha256HashAlgorithm);

    if (!NT_SUCCESS(status))
    {
        NtClose(fileHandle);
        return status;
    }

    while (NT_SUCCESS(status = NtReadFile(
        fileHandle,
        NULL,
        NULL,
        NULL,
        &isb,
        buffer,
        sizeof(buffer),
        NULL,
        NULL
        )) && isb.Information > 0)
    {
        status = PhUpdateHash(&hashContext, buffer, (ULONG)isb.Information);
        if (!NT_SUCCESS(status))
            break;
    }

    NtClose(fileHandle);

    if (status == STATUS_END_OF_FILE)
        status = STATUS_SUCCESS;

    if (!NT_SUCCESS(status))
        return status;

    status = PhFinalHash(&hashContext, digest, sizeof(digest), NULL);

    if (!NT_SUCCESS(status))
        return status;

    *Sha256Hex = PhBufferToHexString(digest, sizeof(digest));
    return STATUS_SUCCESS;
}

typedef struct _LOKI_LIVE_ALERT_SEEN
{
    HANDLE ProcessId;
    LARGE_INTEGER CreateTime;
} LOKI_LIVE_ALERT_SEEN, *PLOKI_LIVE_ALERT_SEEN;

static PH_QUEUED_LOCK LokiSchedulerLock = PH_QUEUED_LOCK_INIT;
static ULONG64 LokiLastScheduledScanTick = 0;
static PPH_LIST LokiLiveAlertSeenList = NULL;

static BOOLEAN LokipIsCriticalServerProcessName(
    _In_opt_ PPH_STRING ProcName
    )
{
    static CONST PCWSTR protectedNames[] =
    {
        L"System", L"Registry", L"smss.exe", L"csrss.exe", L"wininit.exe",
        L"services.exe", L"lsass.exe", L"winlogon.exe", L"svchost.exe",
        L"explorer.exe", L"SystemInformer.exe", L"dwm.exe", L"MsMpEng.exe"
    };

    if (PhIsNullOrEmptyString(ProcName))
        return FALSE;

    for (ULONG i = 0; i < RTL_NUMBER_OF(protectedNames); i++)
    {
        if (PhEqualString2(ProcName, protectedNames[i], TRUE))
            return TRUE;
    }

    return FALSE;
}

VOID LokiScannerTickScheduler(
    VOID
    )
{
    ULONG hours = PhGetIntegerSetting(SETTING_NAME_SCHEDULE_HOURS);
    ULONG64 nowTick = NtGetTickCount64();
    ULONG64 intervalMs;

    if (hours == 0)
    {
        LokiLastScheduledScanTick = 0;
        return;
    }

    if (hours > 168)
        hours = 168;

    intervalMs = (ULONG64)hours * 3600000ULL;

    if (LokiLastScheduledScanTick == 0)
    {
        LokiLastScheduledScanTick = nowTick;
        return;
    }

    if ((nowTick - LokiLastScheduledScanTick) >= intervalMs && !LokiIsScanRunning())
    {
        LokiLastScheduledScanTick = nowTick;
        LokiStartScan(NULL, NULL);
    }
}

VOID LokiNotifyLiveAlert(
    _In_ LOKI_SEVERITY Severity,
    _In_ PCWSTR SourceTag,
    _In_opt_ HANDLE ProcessId,
    _In_opt_ LARGE_INTEGER ProcessCreateTime,
    _In_opt_ PCWSTR ProcessName,
    _In_opt_ PCWSTR TargetPath,
    _In_opt_ PCWSTR RuleSummary,
    _In_opt_ PCWSTR Details
    )
{
    BOOLEAN alreadySeen = FALSE;
    LARGE_INTEGER createTime = ProcessCreateTime;

    if (Severity < LokiSeverityAlert)
        return;

    if (ProcessId && createTime.QuadPart == 0)
    {
        PPH_PROCESS_ITEM p = PhReferenceProcessItem(ProcessId);
        if (p)
        {
            createTime = p->CreateTime;
            PhDereferenceObject(p);
        }
    }

    if (ProcessId)
    {
        PhAcquireQueuedLockExclusive(&LokiSchedulerLock);
        if (!LokiLiveAlertSeenList)
            LokiLiveAlertSeenList = PhCreateList(32);

        for (ULONG i = 0; i < LokiLiveAlertSeenList->Count; i++)
        {
            PLOKI_LIVE_ALERT_SEEN s = LokiLiveAlertSeenList->Items[i];
            if (s->ProcessId == ProcessId && s->CreateTime.QuadPart == createTime.QuadPart)
            {
                alreadySeen = TRUE;
                break;
            }
        }

        if (!alreadySeen)
        {
            PLOKI_LIVE_ALERT_SEEN s = PhAllocateZero(sizeof(LOKI_LIVE_ALERT_SEEN));
            s->ProcessId = ProcessId;
            s->CreateTime = createTime;
            if (LokiLiveAlertSeenList->Count >= 256)
            {
                PhFree(LokiLiveAlertSeenList->Items[0]);
                PhRemoveItemList(LokiLiveAlertSeenList, 0);
            }
            PhAddItemList(LokiLiveAlertSeenList, s);
        }
        PhReleaseQueuedLockExclusive(&LokiSchedulerLock);

        if (alreadySeen)
            return;
    }

    LokiSendExternalAlert(Severity, SourceTag, ProcessId, ProcessName, RuleSummary, Details);

    if (ProcessId &&
        HandleToUlong(ProcessId) > 4 &&
        HandleToUlong(ProcessId) != GetCurrentProcessId() &&
        PhGetIntegerSetting(SETTING_NAME_AUTO_SUSPEND_ON_ALERT))
    {
        PPH_PROCESS_ITEM proc = PhReferenceProcessItem(ProcessId);
        if (proc)
        {
            if (!proc->IsProtectedProcess &&
                !(proc->VerifyResult == VrTrusted && LokipIsCriticalServerProcessName(proc->ProcessName)))
            {
                HANDLE hProc = NULL;
                if (NT_SUCCESS(PhOpenProcess(&hProc, PROCESS_SUSPEND_RESUME, ProcessId)))
                {
                    NtSuspendProcess(hProc);
                    NtClose(hProc);
                }
            }
            PhDereferenceObject(proc);
        }
    }

    if (PhGetIntegerSetting(SETTING_NAME_AUTO_SCAN_ON_ALERT) && !LokiIsScanRunning())
    {
        if (TargetPath && TargetPath[0])
        {
            PPH_STRING pathStr = PhCreateString(TargetPath);
            PPH_STRING dirStr = PhGetBaseDirectory(pathStr);
            PhDereferenceObject(pathStr);
            if (!PhIsNullOrEmptyString(dirStr))
            {
                LokiStartSingleTargetScan(NULL, dirStr->Buffer, NULL);
                PhDereferenceObject(dirStr);
                return;
            }
            PhClearReference(&dirStr);
        }
        LokiStartScan(NULL, NULL);
    }
}
