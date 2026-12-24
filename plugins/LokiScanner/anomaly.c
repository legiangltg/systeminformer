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
#include <tlhelp32.h>

typedef struct _LOKI_ANOMALY_ENTRY
{
    HANDLE ProcessId;
    LARGE_INTEGER CreateTime;
    LOKI_SEVERITY Severity;
    PPH_STRING ProcessName;
    PPH_STRING RuleSummary;
    PPH_STRING TargetPath;
    PPH_STRING Details;
    PPH_STRING SignerText;
    VERIFY_RESULT VerifyResult;
    BOOLEAN IsSignedTrusted;
} LOKI_ANOMALY_ENTRY, *PLOKI_ANOMALY_ENTRY;

static PH_QUEUED_LOCK LokiAnomalyLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiAnomalyList = NULL;
static ULONG64 LokiLastAnomalyTick = 0;
static PH_QUEUED_LOCK LokiDllCacheLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiDllVerifyCache = NULL;

typedef struct _LOKI_DLL_VERIFY_CACHE
{
    PPH_STRING PathLower;
    VERIFY_RESULT VerifyResult;
    PPH_STRING SignerText;
} LOKI_DLL_VERIFY_CACHE, *PLOKI_DLL_VERIFY_CACHE;

static VOID LokipFreeAnomalyEntry(
    _In_ PLOKI_ANOMALY_ENTRY Entry
    )
{
    PhClearReference(&Entry->ProcessName);
    PhClearReference(&Entry->RuleSummary);
    PhClearReference(&Entry->TargetPath);
    PhClearReference(&Entry->Details);
    PhClearReference(&Entry->SignerText);
    PhFree(Entry);
}

VOID LokiAnomalyInitialize(
    VOID
    )
{
    PhAcquireQueuedLockExclusive(&LokiAnomalyLock);
    if (!LokiAnomalyList)
        LokiAnomalyList = PhCreateList(16);
    PhReleaseQueuedLockExclusive(&LokiAnomalyLock);
}

VOID LokiAnomalyUninitialize(
    VOID
    )
{
    PhAcquireQueuedLockExclusive(&LokiAnomalyLock);
    if (LokiAnomalyList)
    {
        for (ULONG i = 0; i < LokiAnomalyList->Count; i++)
            LokipFreeAnomalyEntry(LokiAnomalyList->Items[i]);
        PhDereferenceObject(LokiAnomalyList);
        LokiAnomalyList = NULL;
    }
    PhReleaseQueuedLockExclusive(&LokiAnomalyLock);

    PhAcquireQueuedLockExclusive(&LokiDllCacheLock);
    if (LokiDllVerifyCache)
    {
        for (ULONG i = 0; i < LokiDllVerifyCache->Count; i++)
        {
            PLOKI_DLL_VERIFY_CACHE c = LokiDllVerifyCache->Items[i];
            PhClearReference(&c->PathLower);
            PhClearReference(&c->SignerText);
            PhFree(c);
        }
        PhDereferenceObject(LokiDllVerifyCache);
        LokiDllVerifyCache = NULL;
    }
    PhReleaseQueuedLockExclusive(&LokiDllCacheLock);
}

static BOOLEAN LokipContainsIgnoreCase(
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

static BOOLEAN LokipIsKnownSystemBinary(
    _In_ PCWSTR Name,
    _Out_opt_ PCWSTR *ExpectedParent
    )
{
    if (ExpectedParent)
        *ExpectedParent = NULL;

    if (_wcsicmp(Name, L"svchost.exe") == 0)
    {
        if (ExpectedParent) *ExpectedParent = L"services.exe";
        return TRUE;
    }
    if (_wcsicmp(Name, L"lsass.exe") == 0)
    {
        if (ExpectedParent) *ExpectedParent = L"wininit.exe";
        return TRUE;
    }
    if (_wcsicmp(Name, L"services.exe") == 0)
    {
        if (ExpectedParent) *ExpectedParent = L"wininit.exe";
        return TRUE;
    }
    if (_wcsicmp(Name, L"csrss.exe") == 0 ||
        _wcsicmp(Name, L"wininit.exe") == 0 ||
        _wcsicmp(Name, L"winlogon.exe") == 0 ||
        _wcsicmp(Name, L"smss.exe") == 0 ||
        _wcsicmp(Name, L"lsm.exe") == 0 ||
        _wcsicmp(Name, L"spoolsv.exe") == 0)
    {
        return TRUE;
    }

    return FALSE;
}

static BOOLEAN LokipIsSystem32Path(
    _In_ PPH_STRING Win32Path
    )
{
    return LokipContainsIgnoreCase(Win32Path, L"\\Windows\\System32\\") ||
           LokipContainsIgnoreCase(Win32Path, L"\\Windows\\SysWOW64\\");
}

static BOOLEAN LokipIsSuspiciousDropPath(
    _In_ PPH_STRING Win32Path
    )
{
    static CONST PCWSTR riskDirs[] =
    {
        L"\\Temp\\",
        L"\\AppData\\",
        L"\\Users\\Public\\",
        L"\\ProgramData\\",
        L"\\$Recycle.Bin\\",
        L"\\Windows\\Tasks\\",
        L"\\Windows\\Temp\\",
        L"\\inetpub\\"
    };

    for (ULONG i = 0; i < RTL_NUMBER_OF(riskDirs); i++)
    {
        if (LokipContainsIgnoreCase(Win32Path, riskDirs[i]))
            return TRUE;
    }

    return FALSE;
}

static BOOLEAN LokipIsJitProcessName(
    _In_ PCWSTR Name
    )
{
    static CONST PCWSTR jitNames[] =
    {
        L"chrome.exe", L"msedge.exe", L"firefox.exe", L"brave.exe", L"opera.exe",
        L"code.exe", L"devenv.exe", L"java.exe", L"javaw.exe", L"node.exe",
        L"dotnet.exe", L"powershell.exe", L"pwsh.exe", L"w3wp.exe",
        L"explorer.exe", L"SearchUI.exe", L"ShellExperienceHost.exe"
    };

    for (ULONG i = 0; i < RTL_NUMBER_OF(jitNames); i++)
    {
        if (_wcsicmp(Name, jitNames[i]) == 0)
            return TRUE;
    }

    return FALSE;
}

static ULONG LokipCountPrivateRwxRegions(
    _In_ HANDLE ProcessId,
    _Out_ PSIZE_T TotalBytes
    )
{
    HANDLE processHandle = NULL;
    MEMORY_BASIC_INFORMATION mbi;
    PVOID address = NULL;
    ULONG count = 0;
    ULONG iterations = 0;
    SIZE_T bytes = 0;

    *TotalBytes = 0;

    if (HandleToUlong(ProcessId) <= 4)
        return 0;

    if (!NT_SUCCESS(PhOpenProcess(&processHandle, PROCESS_QUERY_INFORMATION, ProcessId)))
        return 0;

    while (iterations < 4096 && VirtualQueryEx(processHandle, address, &mbi, sizeof(mbi)) == sizeof(mbi))
    {
        if (mbi.State == MEM_COMMIT &&
            mbi.Type == MEM_PRIVATE &&
            mbi.Protect == PAGE_EXECUTE_READWRITE &&
            mbi.RegionSize >= 4096)
        {
            count++;
            bytes += mbi.RegionSize;
        }

        if ((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize <= (ULONG_PTR)address)
            break;

        address = (PVOID)((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize);
        iterations++;
    }

    NtClose(processHandle);
    *TotalBytes = bytes;
    return count;
}

static VERIFY_RESULT LokipVerifyDllCached(
    _In_ PCWSTR DllPath,
    _Out_opt_ PPH_STRING *SignerOut
    )
{
    PPH_STRING lower = PhCreateString(DllPath);
    VERIFY_RESULT res = VrUnknown;
    PPH_STRING signer = NULL;
    BOOLEAN found = FALSE;

    _wcslwr(lower->Buffer);
    PhAcquireQueuedLockShared(&LokiDllCacheLock);
    if (LokiDllVerifyCache)
    {
        for (ULONG i = 0; i < LokiDllVerifyCache->Count; i++)
        {
            PLOKI_DLL_VERIFY_CACHE c = LokiDllVerifyCache->Items[i];
            if (PhEqualString(c->PathLower, lower, FALSE))
            {
                res = c->VerifyResult;
                if (c->SignerText)
                    signer = PhReferenceObject(c->SignerText);
                found = TRUE;
                break;
            }
        }
    }
    PhReleaseQueuedLockShared(&LokiDllCacheLock);

    if (!found)
    {
        PPH_STRING s = NULL;
        res = PhVerifyFile(DllPath, &s);
        signer = s ? s : PhCreateString(LokiVerifyResultToLabel(res));

        PhAcquireQueuedLockExclusive(&LokiDllCacheLock);
        if (!LokiDllVerifyCache)
            LokiDllVerifyCache = PhCreateList(128);
        if (LokiDllVerifyCache->Count < 4096)
        {
            PLOKI_DLL_VERIFY_CACHE entry = PhAllocateZero(sizeof(LOKI_DLL_VERIFY_CACHE));
            entry->PathLower = PhReferenceObject(lower);
            entry->VerifyResult = res;
            entry->SignerText = PhReferenceObject(signer);
            PhAddItemList(LokiDllVerifyCache, entry);
        }
        PhReleaseQueuedLockExclusive(&LokiDllCacheLock);
    }

    PhDereferenceObject(lower);
    if (SignerOut)
        *SignerOut = signer;
    else
        PhClearReference(&signer);
    return res;
}

static VOID LokipAddAnomaly(
    _Inout_ PPH_LIST List,
    _In_ PPH_PROCESS_ITEM Proc,
    _In_opt_ PPH_STRING Win32Path,
    _In_ LOKI_SEVERITY Severity,
    _In_ PCWSTR Rule,
    _In_ PPH_STRING Details
    );

static VOID LokipCheckProcessSuspiciousDlls(
    _Inout_ PPH_LIST NextList,
    _In_ PPH_PROCESS_ITEM Proc,
    _In_opt_ PPH_STRING Win32Path
    )
{
    HANDLE snap;
    MODULEENTRY32W me;
    ULONG hits = 0;

    if (!Proc->ProcessId || HandleToUlong(Proc->ProcessId) <= 4 || Proc->IsProtectedProcess)
        return;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, HandleToUlong(Proc->ProcessId));
    if (snap == INVALID_HANDLE_VALUE)
        return;

    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me))
    {
        while (Module32NextW(snap, &me)) // Skip first entry (main executable)
        {
            PPH_STRING modPath;
            if (!me.szExePath[0])
                continue;

            modPath = PhCreateString(me.szExePath);
            if (LokipIsSuspiciousDropPath(modPath))
            {
                PPH_STRING modSigner = NULL;
                VERIFY_RESULT vr = LokipVerifyDllCached(modPath->Buffer, &modSigner);

                if (vr != VrTrusted && vr != VrUnknown)
                {
                    LokipAddAnomaly(
                        NextList,
                        Proc,
                        Win32Path ? Win32Path : modPath,
                        LokiSeverityAlert,
                        LOKI_STR(L"Unsigned DLL Loaded from High-Risk Folder (Side-Loading)", L"Nạp DLL chưa ký từ thư mục nhạy cảm (Nghi DLL Side-Loading)"),
                        PhFormatString(
                            LOKI_STR(
                                L"Process \"%s\" (PID %lu) loaded unsigned DLL \"%s\" (Status: %s).",
                                L"Tiến trình \"%s\" (PID %lu) đã nạp DLL chưa ký \"%s\" (Trạng thái: %s)."
                                ),
                            Proc->ProcessName ? Proc->ProcessName->Buffer : L"(unknown)",
                            HandleToUlong(Proc->ProcessId),
                            modPath->Buffer,
                            modSigner ? modSigner->Buffer : LokiVerifyResultToLabel(vr)
                            )
                        );
                    hits++;
                }
                PhClearReference(&modSigner);
            }
            PhDereferenceObject(modPath);

            if (hits >= 3)
                break;
        }
    }

    CloseHandle(snap);
}

static VOID LokipAddAnomaly(
    _Inout_ PPH_LIST List,
    _In_ PPH_PROCESS_ITEM Proc,
    _In_opt_ PPH_STRING Win32Path,
    _In_ LOKI_SEVERITY Severity,
    _In_ PCWSTR Rule,
    _In_ PPH_STRING Details
    )
{
    PLOKI_ANOMALY_ENTRY entry = PhAllocateZero(sizeof(LOKI_ANOMALY_ENTRY));

    entry->ProcessId = Proc->ProcessId;
    entry->CreateTime = Proc->CreateTime;
    entry->Severity = Severity;
    entry->ProcessName = Proc->ProcessName ? PhReferenceObject(Proc->ProcessName) : PhCreateString(L"(unknown)");
    entry->RuleSummary = PhFormatString(L"[Anomaly] %s", Rule);
    entry->TargetPath = Win32Path ? PhReferenceObject(Win32Path) : NULL;
    entry->Details = Details;
    entry->VerifyResult = Proc->VerifyResult;
    entry->IsSignedTrusted = (Proc->VerifyResult == VrTrusted);

    if (Proc->VerifyResult == VrTrusted)
        entry->SignerText = Proc->VerifySignerName ? PhReferenceObject(Proc->VerifySignerName) : PhCreateString(L"Trusted");
    else
        entry->SignerText = PhCreateString(LokiVerifyResultToLabel(Proc->VerifyResult));

    PhAddItemList(List, entry);
}

VOID LokiAnomalyRunCheck(
    _In_ BOOLEAN ForceRwxCheck
    )
{
    PPH_PROCESS_ITEM *processItems = NULL;
    ULONG processCount = 0;
    PPH_LIST nextList;
    BOOLEAN doRwx;
    BOOLEAN doDlls;
    ULONG64 nowTick;

    if (!PhGetIntegerSetting(SETTING_NAME_ANOMALY_ENABLED) && !ForceRwxCheck)
        return;

    nowTick = NtGetTickCount64();
    if (!ForceRwxCheck && LokiLastAnomalyTick != 0 && (nowTick - LokiLastAnomalyTick) < 3000)
        return;

    LokiLastAnomalyTick = nowTick;
    doRwx = ForceRwxCheck || !!PhGetIntegerSetting(SETTING_NAME_ANOMALY_RWX);
    doDlls = ForceRwxCheck || !!PhGetIntegerSetting(SETTING_NAME_ANOMALY_DLLS);

    PhEnumProcessItems(&processItems, &processCount);
    if (!processItems)
        return;

    nextList = PhCreateList(16);

    for (ULONG i = 0; i < processCount; i++)
    {
        PPH_PROCESS_ITEM proc = processItems[i];
        PPH_STRING win32Path = NULL;
        PCWSTR expectedParent = NULL;

        if (!proc || !proc->ProcessId || HandleToUlong(proc->ProcessId) <= 4)
            continue;

        if (PhTestEvent(&proc->Stage1Event) && !PhIsNullOrEmptyString(proc->FileName))
            win32Path = LokiNtPathToWin32Path(proc->FileName);

        // 1. Masquerading checks
        if (!PhIsNullOrEmptyString(proc->ProcessName) &&
            LokipIsKnownSystemBinary(proc->ProcessName->Buffer, &expectedParent))
        {
            if (win32Path && !LokipIsSystem32Path(win32Path))
            {
                LokipAddAnomaly(
                    nextList,
                    proc,
                    win32Path,
                    LokiSeverityAlert,
                    LOKI_STR(L"System Process Masquerading (Path)", L"Giả mạo tiến trình hệ thống (Sai đường dẫn)"),
                    PhFormatString(
                        LOKI_STR(
                            L"Process \"%s\" (PID %lu) is running outside Windows\\System32: %s",
                            L"Tiến trình \"%s\" (PID %lu) đang chạy ngoài thư mục Windows\\System32: %s"
                            ),
                        proc->ProcessName->Buffer,
                        HandleToUlong(proc->ProcessId),
                        win32Path->Buffer
                        )
                    );
            }

            if (expectedParent && proc->ParentProcessId)
            {
                PPH_PROCESS_ITEM parent = PhReferenceProcessItem(proc->ParentProcessId);
                if (parent)
                {
                    if (!PhIsNullOrEmptyString(parent->ProcessName) &&
                        _wcsicmp(parent->ProcessName->Buffer, expectedParent) != 0)
                    {
                        LokipAddAnomaly(
                            nextList,
                            proc,
                            win32Path,
                            LokiSeverityAlert,
                            LOKI_STR(L"Suspicious Parent Process", L"Tiến trình cha bất thường"),
                            PhFormatString(
                                LOKI_STR(
                                    L"\"%s\" (PID %lu) expected parent \"%s\", actual parent \"%s\" (PPID %lu).",
                                    L"\"%s\" (PID %lu) phải có cha là \"%s\", nhưng cha thực tế là \"%s\" (PPID %lu)."
                                    ),
                                proc->ProcessName->Buffer,
                                HandleToUlong(proc->ProcessId),
                                expectedParent,
                                parent->ProcessName->Buffer,
                                HandleToUlong(proc->ParentProcessId)
                                )
                            );
                    }
                    PhDereferenceObject(parent);
                }
            }
        }

        // 2. Unsigned executable in high-risk directory
        if (win32Path &&
            proc->VerifyResult != VrUnknown &&
            proc->VerifyResult != VrTrusted &&
            LokipIsSuspiciousDropPath(win32Path))
        {
            LokipAddAnomaly(
                nextList,
                proc,
                win32Path,
                LokiSeverityWarning,
                LOKI_STR(L"Unsigned Process in High-Risk Folder", L"Tiến trình chưa ký chạy từ thư mục nhạy cảm"),
                PhFormatString(
                    LOKI_STR(
                        L"Unsigned/untrusted process (%s) executing from \"%s\" | Cmd: %s",
                        L"Tiến trình chưa ký tin cậy (%s) chạy từ \"%s\" | Lệnh: %s"
                        ),
                    LokiVerifyResultToLabel(proc->VerifyResult),
                    win32Path->Buffer,
                    PhGetStringOrEmpty(proc->CommandLine)
                    )
                );
        }

        // 3. Private RWX unbacked memory check (shellcode/injection indicator)
        if (doRwx &&
            !proc->IsDotNet &&
            !proc->IsProtectedProcess &&
            !PhIsNullOrEmptyString(proc->ProcessName) &&
            !LokipIsJitProcessName(proc->ProcessName->Buffer))
        {
            SIZE_T rwxBytes = 0;
            ULONG rwxRegions = LokipCountPrivateRwxRegions(proc->ProcessId, &rwxBytes);

            if (rwxRegions > 0)
            {
                LokipAddAnomaly(
                    nextList,
                    proc,
                    win32Path,
                    LokiSeverityWarning,
                    LOKI_STR(L"Private RWX Memory (Possible Injection)", L"Vùng nhớ RWX riêng (Nghi tiêm mã/shellcode)"),
                    PhFormatString(
                        LOKI_STR(
                            L"Detected %lu private MEM_COMMIT PAGE_EXECUTE_READWRITE region(s), total %I64u KB in PID %lu (%s).",
                            L"Phát hiện %lu vùng nhớ riêng MEM_COMMIT PAGE_EXECUTE_READWRITE, tổng %I64u KB trong PID %lu (%s)."
                            ),
                        rwxRegions,
                        (ULONG64)(rwxBytes / 1024),
                        HandleToUlong(proc->ProcessId),
                        proc->ProcessName->Buffer
                        )
                    );
            }
        }

        // 4. Unsigned DLL loaded from high-risk folder (DLL side-loading / hijacking)
        if (doDlls && !proc->IsDotNet)
            LokipCheckProcessSuspiciousDlls(nextList, proc, win32Path);

        PhClearReference(&win32Path);
    }

    PhDereferenceObjects(processItems, processCount);
    PhFree(processItems);

    for (ULONG i = 0; i < nextList->Count; i++)
    {
        PLOKI_ANOMALY_ENTRY ae = nextList->Items[i];
        if (ae->Severity == LokiSeverityAlert)
        {
            LokiNotifyLiveAlert(
                ae->Severity,
                L"Anomaly",
                ae->ProcessId,
                ae->CreateTime,
                ae->ProcessName ? ae->ProcessName->Buffer : NULL,
                ae->TargetPath ? ae->TargetPath->Buffer : NULL,
                ae->RuleSummary ? ae->RuleSummary->Buffer : NULL,
                ae->Details ? ae->Details->Buffer : NULL
                );
        }
    }

    {
        ULONG prevCount = 0;
        ULONG nextCount = nextList->Count;

        PhAcquireQueuedLockExclusive(&LokiAnomalyLock);
        if (LokiAnomalyList)
        {
            prevCount = LokiAnomalyList->Count;
            for (ULONG i = 0; i < LokiAnomalyList->Count; i++)
                LokipFreeAnomalyEntry(LokiAnomalyList->Items[i]);
            PhDereferenceObject(LokiAnomalyList);
        }
        LokiAnomalyList = nextList;
        PhReleaseQueuedLockExclusive(&LokiAnomalyLock);

        if (ForceRwxCheck || prevCount != nextCount || nextCount > 0)
            LokiNotifyScanStateChanged();
    }
}

_Success_(return)
BOOLEAN LokiAnomalyQueryProcessSummary(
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

    if (!PhGetIntegerSetting(SETTING_NAME_ANOMALY_ENABLED))
        return FALSE;

    PhAcquireQueuedLockShared(&LokiAnomalyLock);
    if (LokiAnomalyList)
    {
        for (ULONG i = 0; i < LokiAnomalyList->Count; i++)
        {
            PLOKI_ANOMALY_ENTRY e = LokiAnomalyList->Items[i];

            if (e->ProcessId != ProcessItem->ProcessId)
                continue;
            if (e->CreateTime.QuadPart != 0 && ProcessItem->CreateTime.QuadPart != 0 &&
                e->CreateTime.QuadPart != ProcessItem->CreateTime.QuadPart)
                continue;

            count++;
            if (e->Severity > maxSev)
                maxSev = e->Severity;
            if (!firstRule && e->RuleSummary)
                firstRule = PhReferenceObject(e->RuleSummary);
        }
    }
    PhReleaseQueuedLockShared(&LokiAnomalyLock);

    if (count == 0)
        return FALSE;

    *MaxSeverity = maxSev;
    if (SummaryText)
    {
        *SummaryText = PhFormatString(
            L"%s (%lu)%s%s",
            maxSev == LokiSeverityAlert ? L"ANOMALY-ALERT" : L"ANOMALY",
            count,
            firstRule ? L" " : L"",
            firstRule ? firstRule->Buffer : L""
            );
    }

    PhClearReference(&firstRule);
    return TRUE;
}

PPH_LIST LokiAnomalyAcquireFindingsSnapshot(
    VOID
    )
{
    PPH_LIST copy = PhCreateList(16);

    PhAcquireQueuedLockShared(&LokiAnomalyLock);
    if (LokiAnomalyList)
    {
        for (ULONG i = 0; i < LokiAnomalyList->Count; i++)
        {
            PLOKI_ANOMALY_ENTRY e = LokiAnomalyList->Items[i];
            PLOKI_FINDING dst = PhAllocateZero(sizeof(LOKI_FINDING));

            dst->Severity = e->Severity;
            dst->IsAnomalyFinding = TRUE;
            dst->IsSignedTrusted = e->IsSignedTrusted;
            dst->VerifyResult = e->VerifyResult;
            dst->ProcessId = e->ProcessId;
            dst->ProcessCreateTime = e->CreateTime;
            dst->Timestamp = PhCreateString(L"Live");
            dst->ProcessName = e->ProcessName ? PhReferenceObject(e->ProcessName) : PhCreateString(L"(unknown)");
            dst->SignerText = e->SignerText ? PhReferenceObject(e->SignerText) : PhCreateString(L"Unknown");
            dst->RuleSummary = e->RuleSummary ? PhReferenceObject(e->RuleSummary) : PhCreateString(L"[Anomaly]");
            dst->TargetPath = e->TargetPath ? PhReferenceObject(e->TargetPath) : NULL;
            dst->Details = e->Details ? PhReferenceObject(e->Details) : PhCreateString(L"");
            dst->RawLine = e->Details ? PhReferenceObject(e->Details) : PhCreateString(L"");

            PhAddItemList(copy, dst);
        }
    }
    PhReleaseQueuedLockShared(&LokiAnomalyLock);

    return copy;
}
