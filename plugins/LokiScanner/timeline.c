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

#define LOKI_MAX_TIMELINE_EVENTS 8000

#define TL_COL_TIME 0
#define TL_COL_TYPE 1
#define TL_COL_PID 2
#define TL_COL_PPID 3
#define TL_COL_PROCESS 4
#define TL_COL_PARENT 5
#define TL_COL_SIGNER 6
#define TL_COL_DETAILS 7

typedef struct _LOKI_TIMELINE_DLG_CONTEXT
{
    HWND WindowHandle;
    HWND ParentWindowHandle;
    HWND ListViewHandle;
    PH_LAYOUT_MANAGER LayoutManager;
    PPH_LIST VisibleEvents;
    ULONG TypeFilter;
    PPH_STRING FilterText;
    BOOLEAN Paused;
    LONG SortColumn;
    BOOLEAN SortDescending;
} LOKI_TIMELINE_DLG_CONTEXT, *PLOKI_TIMELINE_DLG_CONTEXT;

static PH_QUEUED_LOCK LokiTimelineLock = PH_QUEUED_LOCK_INIT;
static PPH_LIST LokiTimelineList = NULL;
static BOOLEAN LokiTimelinePaused = FALSE;
static HWND LokiTimelineDialogHandle = NULL;
static HANDLE LokiTimelineThreadHandle = NULL;
static PH_EVENT LokiTimelineInitEvent = PH_EVENT_INIT;

static VOID LokipFreeTimelineEvent(
    _In_ PLOKI_TIMELINE_EVENT Event
    )
{
    PhClearReference(&Event->TimeText);
    PhClearReference(&Event->ProcessName);
    PhClearReference(&Event->ParentName);
    PhClearReference(&Event->SignerText);
    PhClearReference(&Event->FileName);
    PhClearReference(&Event->CommandLine);
    PhClearReference(&Event->RemoteAddress);
    PhClearReference(&Event->Details);
    PhFree(Event);
}

static PPH_STRING LokipFormatCurrentLocalTime(
    _Out_ PLARGE_INTEGER SystemTimeOut
    )
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    PhQuerySystemTime(SystemTimeOut);
    return PhFormatString(
        L"%04u-%02u-%02u %02u:%02u:%02u.%03u",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond,
        st.wMilliseconds
        );
}

static VOID LokipTimelineAppendEvent(
    _In_ PLOKI_TIMELINE_EVENT Event
    )
{
    PhAcquireQueuedLockExclusive(&LokiTimelineLock);

    if (!LokiTimelineList)
        LokiTimelineList = PhCreateList(256);

    while (LokiTimelineList->Count >= LOKI_MAX_TIMELINE_EVENTS)
    {
        LokipFreeTimelineEvent(LokiTimelineList->Items[0]);
        PhRemoveItemList(LokiTimelineList, 0);
    }

    PhAddItemList(LokiTimelineList, Event);

    PhReleaseQueuedLockExclusive(&LokiTimelineLock);
}

VOID LokiTimelineInitialize(
    VOID
    )
{
    PhAcquireQueuedLockExclusive(&LokiTimelineLock);
    if (!LokiTimelineList)
        LokiTimelineList = PhCreateList(256);
    PhReleaseQueuedLockExclusive(&LokiTimelineLock);
}

VOID LokiTimelineUninitialize(
    VOID
    )
{
    if (LokiTimelineDialogHandle)
    {
        SendMessageW(LokiTimelineDialogHandle, WM_CLOSE, 0, 0);
    }

    if (LokiTimelineThreadHandle)
    {
        NtWaitForSingleObject(LokiTimelineThreadHandle, FALSE, NULL);
        NtClose(LokiTimelineThreadHandle);
        LokiTimelineThreadHandle = NULL;
    }

    PhAcquireQueuedLockExclusive(&LokiTimelineLock);
    if (LokiTimelineList)
    {
        for (ULONG i = 0; i < LokiTimelineList->Count; i++)
            LokipFreeTimelineEvent(LokiTimelineList->Items[i]);
        PhDereferenceObject(LokiTimelineList);
        LokiTimelineList = NULL;
    }
    PhReleaseQueuedLockExclusive(&LokiTimelineLock);
}

static PPH_STRING LokipFormatProcessSignerQuick(
    _In_ PPH_PROCESS_ITEM ProcessItem
    )
{
    if (ProcessItem->VerifyResult == VrTrusted)
    {
        if (!PhIsNullOrEmptyString(ProcessItem->VerifySignerName))
            return PhReferenceObject(ProcessItem->VerifySignerName);
        return PhCreateString(L"Trusted");
    }

    if (ProcessItem->VerifyResult == VrNoSignature)
        return PhCreateString(L"Unsigned");

    return PhCreateString(LokiVerifyResultToLabel(ProcessItem->VerifyResult));
}

VOID LokiTimelineOnProcessAdded(
    _In_ PPH_PROCESS_ITEM ProcessItem
    )
{
    PLOKI_TIMELINE_EVENT ev;
    PPH_PROCESS_ITEM parentItem = NULL;

    if (LokiTimelinePaused || !PhGetIntegerSetting(SETTING_NAME_TIMELINE_ENABLED))
        return;

    if (!ProcessItem || !ProcessItem->ProcessId)
        return;

    ev = PhAllocateZero(sizeof(LOKI_TIMELINE_EVENT));
    ev->Type = LokiTimelineProcessStart;
    ev->ProcessId = ProcessItem->ProcessId;
    ev->ParentProcessId = ProcessItem->ParentProcessId;
    ev->TimeText = LokipFormatCurrentLocalTime(&ev->Timestamp);
    ev->ProcessName = ProcessItem->ProcessName ? PhReferenceObject(ProcessItem->ProcessName) : PhCreateString(L"(unknown)");

    if (ProcessItem->ParentProcessId && (parentItem = PhReferenceProcessItem(ProcessItem->ParentProcessId)))
    {
        ev->ParentName = parentItem->ProcessName ? PhReferenceObject(parentItem->ProcessName) : NULL;
        PhDereferenceObject(parentItem);
    }

    if (PhTestEvent(&ProcessItem->Stage1Event))
    {
        if (!PhIsNullOrEmptyString(ProcessItem->FileName))
            ev->FileName = LokiNtPathToWin32Path(ProcessItem->FileName);

        if (!PhIsNullOrEmptyString(ProcessItem->CommandLine))
            ev->CommandLine = PhReferenceObject(ProcessItem->CommandLine);

        ev->SignerText = LokipFormatProcessSignerQuick(ProcessItem);
    }
    else
    {
        ev->SignerText = PhCreateString(L"Pending");
    }

    if (!PhIsNullOrEmptyString(ev->CommandLine))
        ev->Details = PhReferenceObject(ev->CommandLine);
    else if (!PhIsNullOrEmptyString(ev->FileName))
        ev->Details = PhReferenceObject(ev->FileName);
    else
        ev->Details = PhCreateString(L"(process started; awaiting stage 1 metadata)");

    LokipTimelineAppendEvent(ev);
}

VOID LokiTimelineOnProcessRemoved(
    _In_ PPH_PROCESS_ITEM ProcessItem
    )
{
    PLOKI_TIMELINE_EVENT ev;

    if (LokiTimelinePaused || !PhGetIntegerSetting(SETTING_NAME_TIMELINE_ENABLED))
        return;

    if (!ProcessItem || !ProcessItem->ProcessId)
        return;

    ev = PhAllocateZero(sizeof(LOKI_TIMELINE_EVENT));
    ev->Type = LokiTimelineProcessExit;
    ev->ProcessId = ProcessItem->ProcessId;
    ev->ParentProcessId = ProcessItem->ParentProcessId;
    ev->TimeText = LokipFormatCurrentLocalTime(&ev->Timestamp);
    ev->ProcessName = ProcessItem->ProcessName ? PhReferenceObject(ProcessItem->ProcessName) : PhCreateString(L"(unknown)");

    if (PhTestEvent(&ProcessItem->Stage1Event))
    {
        if (!PhIsNullOrEmptyString(ProcessItem->FileName))
            ev->FileName = LokiNtPathToWin32Path(ProcessItem->FileName);

        if (!PhIsNullOrEmptyString(ProcessItem->CommandLine))
            ev->CommandLine = PhReferenceObject(ProcessItem->CommandLine);

        ev->SignerText = LokipFormatProcessSignerQuick(ProcessItem);
    }
    else
    {
        ev->SignerText = PhCreateString(L"Pending");
    }
    ev->Details = PhFormatString(
        L"Exited%s%s",
        !PhIsNullOrEmptyString(ev->CommandLine) ? L" | Cmd: " : L"",
        !PhIsNullOrEmptyString(ev->CommandLine) ? ev->CommandLine->Buffer : L""
        );

    LokipTimelineAppendEvent(ev);
}

static PCWSTR LokipNetProtoName(
    _In_ ULONG ProtocolType
    )
{
    switch (ProtocolType)
    {
    case PH_NETWORK_PROTOCOL_TCP4: return L"TCPv4";
    case PH_NETWORK_PROTOCOL_TCP6: return L"TCPv6";
    case PH_NETWORK_PROTOCOL_UDP4: return L"UDPv4";
    case PH_NETWORK_PROTOCOL_UDP6: return L"UDPv6";
    default: return L"NET";
    }
}

static PCWSTR LokipTcpStateName(
    _In_ ULONG ProtocolType,
    _In_ MIB_TCP_STATE State
    )
{
    if (!(ProtocolType & PH_PROTOCOL_TYPE_TCP))
        return L"ACTIVE";

    switch (State)
    {
    case MIB_TCP_STATE_LISTEN: return L"LISTEN";
    case MIB_TCP_STATE_SYN_SENT: return L"SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD: return L"SYN_RCVD";
    case MIB_TCP_STATE_ESTAB: return L"ESTABLISHED";
    case MIB_TCP_STATE_FIN_WAIT1: return L"FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2: return L"FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT: return L"CLOSE_WAIT";
    case MIB_TCP_STATE_TIME_WAIT: return L"TIME_WAIT";
    case MIB_TCP_STATE_CLOSED: return L"CLOSED";
    default: return L"OTHER";
    }
}

VOID LokiTimelineOnNetworkAdded(
    _In_ PPH_NETWORK_ITEM NetworkItem
    )
{
    PLOKI_TIMELINE_EVENT ev;
    PCWSTR localAddr;
    PCWSTR remoteAddr;
    PCWSTR proto;
    PCWSTR state;

    if (LokiTimelinePaused || !PhGetIntegerSetting(SETTING_NAME_TIMELINE_ENABLED))
        return;

    if (!NetworkItem)
        return;

    ev = PhAllocateZero(sizeof(LOKI_TIMELINE_EVENT));
    ev->Type = LokiTimelineNetwork;
    ev->ProcessId = NetworkItem->ProcessId;
    ev->TimeText = LokipFormatCurrentLocalTime(&ev->Timestamp);
    ev->ProcessName = NetworkItem->ProcessName ? PhReferenceObject(NetworkItem->ProcessName) : PhCreateString(L"(unknown)");

    {
        PPH_PROCESS_ITEM proc = NetworkItem->ProcessId ? PhReferenceProcessItem(NetworkItem->ProcessId) : NULL;

        if (proc)
        {
            ev->ParentProcessId = proc->ParentProcessId;
            if (PhTestEvent(&proc->Stage1Event))
            {
                ev->SignerText = LokipFormatProcessSignerQuick(proc);
                if (!PhIsNullOrEmptyString(proc->FileName))
                    ev->FileName = LokiNtPathToWin32Path(proc->FileName);
            }
            else
            {
                ev->SignerText = PhCreateString(L"Pending");
            }
            PhDereferenceObject(proc);
        }
        else
        {
            ev->SignerText = PhCreateString(L"-");
        }
    }

    localAddr = PhGetStringOrEmpty(NetworkItem->LocalAddressString);
    remoteAddr = PhGetStringOrEmpty(NetworkItem->RemoteAddressString);
    proto = LokipNetProtoName(NetworkItem->ProtocolType);
    state = LokipTcpStateName(NetworkItem->ProtocolType, NetworkItem->State);

    if (!PhIsNullOrEmptyString(NetworkItem->RemoteAddressString))
        ev->RemoteAddress = PhReferenceObject(NetworkItem->RemoteAddressString);

    if (remoteAddr[0])
    {
        ev->Details = PhFormatString(
            L"[%s %s] %s:%s -> %s:%s",
            proto,
            state,
            localAddr[0] ? localAddr : L"*",
            NetworkItem->LocalPortString,
            remoteAddr,
            NetworkItem->RemotePortString
            );
    }
    else
    {
        ev->Details = PhFormatString(
            L"[%s %s] %s:%s",
            proto,
            state,
            localAddr[0] ? localAddr : L"*",
            NetworkItem->LocalPortString
            );
    }

    LokipTimelineAppendEvent(ev);
}

VOID LokiTimelineRefreshActiveProcesses(
    VOID
    )
{
    if (LokiTimelinePaused || !PhGetIntegerSetting(SETTING_NAME_TIMELINE_ENABLED))
        return;

    PhAcquireQueuedLockExclusive(&LokiTimelineLock);

    if (LokiTimelineList && LokiTimelineList->Count > 0)
    {
        ULONG start = (LokiTimelineList->Count > 256) ? (LokiTimelineList->Count - 256) : 0;

        for (ULONG i = start; i < LokiTimelineList->Count; i++)
        {
            PLOKI_TIMELINE_EVENT ev = LokiTimelineList->Items[i];
            PPH_PROCESS_ITEM item;

            if (ev->Type != LokiTimelineProcessStart || !ev->ProcessId)
                continue;

            if (!PhIsNullOrEmptyString(ev->CommandLine) && !PhIsNullOrEmptyString(ev->FileName))
                continue;

            if ((item = PhReferenceProcessItem(ev->ProcessId)))
            {
                if (PhTestEvent(&item->Stage1Event))
                {
                    if (PhIsNullOrEmptyString(ev->FileName) && !PhIsNullOrEmptyString(item->FileName))
                        PhMoveReference(&ev->FileName, LokiNtPathToWin32Path(item->FileName));

                    if (PhIsNullOrEmptyString(ev->CommandLine) && !PhIsNullOrEmptyString(item->CommandLine))
                    {
                        PhMoveReference(&ev->CommandLine, PhReferenceObject(item->CommandLine));
                        PhMoveReference(&ev->Details, PhReferenceObject(item->CommandLine));
                    }

                    if (item->VerifyResult != VrUnknown)
                        PhMoveReference(&ev->SignerText, LokipFormatProcessSignerQuick(item));
                }

                PhDereferenceObject(item);
            }
        }
    }

    PhReleaseQueuedLockExclusive(&LokiTimelineLock);
}

static PLOKI_TIMELINE_EVENT LokipCloneTimelineEvent(
    _In_ PLOKI_TIMELINE_EVENT Src
    )
{
    PLOKI_TIMELINE_EVENT dst = PhAllocateZero(sizeof(LOKI_TIMELINE_EVENT));
    dst->Type = Src->Type;
    dst->Timestamp = Src->Timestamp;
    dst->ProcessId = Src->ProcessId;
    dst->ParentProcessId = Src->ParentProcessId;
    dst->TimeText = Src->TimeText ? PhReferenceObject(Src->TimeText) : NULL;
    dst->ProcessName = Src->ProcessName ? PhReferenceObject(Src->ProcessName) : NULL;
    dst->ParentName = Src->ParentName ? PhReferenceObject(Src->ParentName) : NULL;
    dst->SignerText = Src->SignerText ? PhReferenceObject(Src->SignerText) : NULL;
    dst->FileName = Src->FileName ? PhReferenceObject(Src->FileName) : NULL;
    dst->CommandLine = Src->CommandLine ? PhReferenceObject(Src->CommandLine) : NULL;
    dst->RemoteAddress = Src->RemoteAddress ? PhReferenceObject(Src->RemoteAddress) : NULL;
    dst->Details = Src->Details ? PhReferenceObject(Src->Details) : NULL;
    return dst;
}

PPH_LIST LokiTimelineQueryProcessEvents(
    _In_ HANDLE ProcessId,
    _In_ ULONG MaxEvents
    )
{
    PPH_LIST result = PhCreateList(16);

    PhAcquireQueuedLockShared(&LokiTimelineLock);

    if (LokiTimelineList)
    {
        for (ULONG idx = LokiTimelineList->Count; idx > 0; idx--)
        {
            PLOKI_TIMELINE_EVENT ev = LokiTimelineList->Items[idx - 1];

            if (ProcessId && ev->ProcessId != ProcessId)
                continue;

            PhAddItemList(result, LokipCloneTimelineEvent(ev));
            if (MaxEvents > 0 && result->Count >= MaxEvents)
                break;
        }
    }

    PhReleaseQueuedLockShared(&LokiTimelineLock);

    return result;
}

VOID LokiTimelineReleaseEvents(
    _In_ PPH_LIST Events
    )
{
    if (!Events)
        return;

    for (ULONG i = 0; i < Events->Count; i++)
        LokipFreeTimelineEvent(Events->Items[i]);

    PhDereferenceObject(Events);
}

static PCWSTR LokipTimelineTypeLabel(
    _In_ LOKI_TIMELINE_EVENT_TYPE Type
    )
{
    switch (Type)
    {
    case LokiTimelineProcessStart: return L"PROC_START";
    case LokiTimelineProcessExit: return L"PROC_EXIT";
    case LokiTimelineNetwork: return L"NETWORK";
    default: return L"EVENT";
    }
}

static PCWSTR LokipTimelineColText(
    _In_ PLOKI_TIMELINE_EVENT Event,
    _In_ ULONG Column,
    _Out_writes_(BufChars) PWSTR Buf,
    _In_ ULONG BufChars
    )
{
    switch (Column)
    {
    case TL_COL_TIME:
        return PhGetStringOrEmpty(Event->TimeText);
    case TL_COL_TYPE:
        return LokipTimelineTypeLabel(Event->Type);
    case TL_COL_PID:
        swprintf_s(Buf, BufChars, L"%lu", HandleToUlong(Event->ProcessId));
        return Buf;
    case TL_COL_PPID:
        if (Event->ParentProcessId)
            swprintf_s(Buf, BufChars, L"%lu", HandleToUlong(Event->ParentProcessId));
        else
            wcscpy_s(Buf, BufChars, L"-");
        return Buf;
    case TL_COL_PROCESS:
        return PhGetStringOrEmpty(Event->ProcessName);
    case TL_COL_PARENT:
        return Event->ParentName ? Event->ParentName->Buffer : L"-";
    case TL_COL_SIGNER:
        return PhGetStringOrEmpty(Event->SignerText);
    case TL_COL_DETAILS:
        return PhGetStringOrEmpty(Event->Details);
    default:
        return L"";
    }
}

static BOOLEAN LokipTimelineTextContainsI(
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

static BOOLEAN LokipTimelineEventMatchesToken(
    _In_ PLOKI_TIMELINE_EVENT Event,
    _In_ PCPH_STRINGREF Token
    )
{
    WCHAR buf[64];
    PH_STRINGREF prefix;
    PH_STRINGREF value;

    if (!Token || Token->Length == 0)
        return TRUE;

    if (PhSplitStringRefAtChar(Token, L':', &prefix, &value) && value.Length > 0)
    {
        LONG targetCol = -1;
        if (PhEqualStringRef2(&prefix, L"time", TRUE))
            targetCol = TL_COL_TIME;
        else if (PhEqualStringRef2(&prefix, L"event", TRUE) || PhEqualStringRef2(&prefix, L"type", TRUE))
            targetCol = TL_COL_TYPE;
        else if (PhEqualStringRef2(&prefix, L"pid", TRUE))
            targetCol = TL_COL_PID;
        else if (PhEqualStringRef2(&prefix, L"ppid", TRUE))
            targetCol = TL_COL_PPID;
        else if (PhEqualStringRef2(&prefix, L"process", TRUE) || PhEqualStringRef2(&prefix, L"proc", TRUE))
            targetCol = TL_COL_PROCESS;
        else if (PhEqualStringRef2(&prefix, L"parent", TRUE))
            targetCol = TL_COL_PARENT;
        else if (PhEqualStringRef2(&prefix, L"signer", TRUE))
            targetCol = TL_COL_SIGNER;
        else if (PhEqualStringRef2(&prefix, L"details", TRUE) || PhEqualStringRef2(&prefix, L"cmd", TRUE) || PhEqualStringRef2(&prefix, L"ip", TRUE))
            targetCol = TL_COL_DETAILS;

        if (targetCol >= 0)
            return LokipTimelineTextContainsI(LokipTimelineColText(Event, (ULONG)targetCol, buf, RTL_NUMBER_OF(buf)), &value);
    }

    swprintf_s(buf, RTL_NUMBER_OF(buf), L"%lu", HandleToUlong(Event->ProcessId));
    return LokipTimelineTextContainsI(buf, Token) ||
        LokipTimelineTextContainsI(LokipTimelineTypeLabel(Event->Type), Token) ||
        (Event->TimeText && PhFindStringInStringRef(&Event->TimeText->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Event->ProcessName && PhFindStringInStringRef(&Event->ProcessName->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Event->ParentName && PhFindStringInStringRef(&Event->ParentName->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Event->FileName && PhFindStringInStringRef(&Event->FileName->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Event->Details && PhFindStringInStringRef(&Event->Details->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX) ||
        (Event->SignerText && PhFindStringInStringRef(&Event->SignerText->sr, (PPH_STRINGREF)Token, TRUE) != SIZE_MAX);
}

static BOOLEAN LokipTimelineEventMatches(
    _In_ PLOKI_TIMELINE_EVENT Event,
    _In_ ULONG TypeFilter,
    _In_opt_ PPH_STRING FilterText
    )
{
    if (TypeFilter != 0 && (ULONG)Event->Type != TypeFilter)
        return FALSE;

    if (!PhIsNullOrEmptyString(FilterText))
    {
        PH_STRINGREF remaining = FilterText->sr;
        PH_STRINGREF token;

        while (remaining.Length != 0)
        {
            PhSplitStringRefAtChar(&remaining, L' ', &token, &remaining);
            if (token.Length == 0)
                continue;

            if (token.Buffer[0] == L'!' && token.Length > sizeof(WCHAR))
            {
                PH_STRINGREF neg = { token.Length - sizeof(WCHAR), token.Buffer + 1 };
                if (LokipTimelineEventMatchesToken(Event, &neg))
                    return FALSE;
            }
            else
            {
                if (!LokipTimelineEventMatchesToken(Event, &token))
                    return FALSE;
            }
        }
    }

    return TRUE;
}

static int __cdecl LokipTimelineCompareEvents(
    void *ContextPtr,
    const void *Elem1,
    const void *Elem2
    )
{
    PLOKI_TIMELINE_DLG_CONTEXT ctx = ContextPtr;
    PLOKI_TIMELINE_EVENT a = *(PLOKI_TIMELINE_EVENT *)Elem1;
    PLOKI_TIMELINE_EVENT b = *(PLOKI_TIMELINE_EVENT *)Elem2;
    WCHAR bufA[64], bufB[64];
    int cmp = 0;

    switch (ctx->SortColumn)
    {
    case TL_COL_TIME:
        cmp = (a->Timestamp.QuadPart < b->Timestamp.QuadPart) ? -1 : (a->Timestamp.QuadPart > b->Timestamp.QuadPart ? 1 : 0);
        break;
    case TL_COL_PID:
        {
            ULONG va = HandleToUlong(a->ProcessId);
            ULONG vb = HandleToUlong(b->ProcessId);
            cmp = (va < vb) ? -1 : (va > vb ? 1 : 0);
        }
        break;
    case TL_COL_PPID:
        {
            ULONG va = HandleToUlong(a->ParentProcessId);
            ULONG vb = HandleToUlong(b->ParentProcessId);
            cmp = (va < vb) ? -1 : (va > vb ? 1 : 0);
        }
        break;
    default:
        cmp = _wcsicmp(
            LokipTimelineColText(a, (ULONG)ctx->SortColumn, bufA, RTL_NUMBER_OF(bufA)),
            LokipTimelineColText(b, (ULONG)ctx->SortColumn, bufB, RTL_NUMBER_OF(bufB))
            );
        break;
    }

    return ctx->SortDescending ? -cmp : cmp;
}

static VOID LokipTimelinePopulateList(
    _In_ PLOKI_TIMELINE_DLG_CONTEXT Context
    );

static VOID LokipTimelineUpdateSortArrow(
    _In_ PLOKI_TIMELINE_DLG_CONTEXT Context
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

static VOID LokipTimelineShowHeaderFilterMenu(
    _In_ PLOKI_TIMELINE_DLG_CONTEXT Context,
    _In_ LONG Column,
    _In_ POINT ScreenPoint
    )
{
    static CONST PCWSTR colPrefixes[] = { L"time:", L"event:", L"pid:", L"ppid:", L"process:", L"parent:", L"signer:", L"details:" };
    HMENU menu;
    PPH_LIST distinct;
    int cmd;
    WCHAR buf[64];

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
    PhAcquireQueuedLockShared(&LokiTimelineLock);
    if (LokiTimelineList)
    {
        for (ULONG i = LokiTimelineList->Count; i > 0 && distinct->Count < 14; i--)
        {
            PLOKI_TIMELINE_EVENT ev = LokiTimelineList->Items[i - 1];
            PCWSTR val = LokipTimelineColText(ev, (ULONG)Column, buf, RTL_NUMBER_OF(buf));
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
    PhReleaseQueuedLockShared(&LokiTimelineLock);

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
        LokipTimelinePopulateList(Context);
    }
    else if (cmd == 3)
    {
        PhSetDialogItemText(Context->WindowHandle, IDC_TL_FILTER_TEXT, L"");
        PhClearReference(&Context->FilterText);
        LokipTimelinePopulateList(Context);
    }
    else if (cmd >= 100 && (ULONG)(cmd - 100) < distinct->Count)
    {
        PPH_STRING val = distinct->Items[cmd - 100];
        PPH_STRING expr = PhFormatString(L"%s%s", colPrefixes[Column], val->Buffer);
        PhSetDialogItemText(Context->WindowHandle, IDC_TL_FILTER_TEXT, expr->Buffer);
        PhMoveReference(&Context->FilterText, expr);
        LokipTimelinePopulateList(Context);
    }

    for (ULONG i = 0; i < distinct->Count; i++)
        PhDereferenceObject(distinct->Items[i]);
    PhDereferenceObject(distinct);
}

static VOID LokipTimelinePopulateList(
    _In_ PLOKI_TIMELINE_DLG_CONTEXT Context
    )
{
    PPH_LIST allEvents;
    ULONG totalCount = 0;

    if (Context->VisibleEvents)
    {
        LokiTimelineReleaseEvents(Context->VisibleEvents);
        Context->VisibleEvents = NULL;
    }

    Context->VisibleEvents = PhCreateList(128);
    allEvents = PhCreateList(128);

    PhAcquireQueuedLockShared(&LokiTimelineLock);
    if (LokiTimelineList)
    {
        totalCount = LokiTimelineList->Count;
        for (ULONG idx = LokiTimelineList->Count; idx > 0; idx--)
        {
            PLOKI_TIMELINE_EVENT ev = LokiTimelineList->Items[idx - 1];
            if (LokipTimelineEventMatches(ev, Context->TypeFilter, Context->FilterText))
            {
                PhAddItemList(allEvents, LokipCloneTimelineEvent(ev));
                if (allEvents->Count >= 2000)
                    break;
            }
        }
    }
    PhReleaseQueuedLockShared(&LokiTimelineLock);

    if (allEvents->Count > 1)
        qsort_s(allEvents->Items, allEvents->Count, sizeof(PVOID), LokipTimelineCompareEvents, Context);

    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(Context->ListViewHandle);

    for (ULONG i = 0; i < allEvents->Count; i++)
    {
        PLOKI_TIMELINE_EVENT ev = allEvents->Items[i];
        WCHAR pidBuf[32];
        WCHAR ppidBuf[32];
        INT lvIdx;

        swprintf_s(pidBuf, RTL_NUMBER_OF(pidBuf), L"%lu", HandleToUlong(ev->ProcessId));
        if (ev->ParentProcessId)
            swprintf_s(ppidBuf, RTL_NUMBER_OF(ppidBuf), L"%lu", HandleToUlong(ev->ParentProcessId));
        else
            wcscpy_s(ppidBuf, RTL_NUMBER_OF(ppidBuf), L"-");

        lvIdx = PhAddListViewItem(Context->ListViewHandle, MAXINT, PhGetStringOrEmpty(ev->TimeText), ev);
        PhSetListViewSubItem(Context->ListViewHandle, lvIdx, TL_COL_TYPE, LokipTimelineTypeLabel(ev->Type));
        PhSetListViewSubItem(Context->ListViewHandle, lvIdx, TL_COL_PID, pidBuf);
        PhSetListViewSubItem(Context->ListViewHandle, lvIdx, TL_COL_PPID, ppidBuf);
        PhSetListViewSubItem(Context->ListViewHandle, lvIdx, TL_COL_PROCESS, PhGetStringOrEmpty(ev->ProcessName));
        PhSetListViewSubItem(Context->ListViewHandle, lvIdx, TL_COL_PARENT, ev->ParentName ? ev->ParentName->Buffer : L"-");
        PhSetListViewSubItem(Context->ListViewHandle, lvIdx, TL_COL_SIGNER, PhGetStringOrEmpty(ev->SignerText));
        PhSetListViewSubItem(Context->ListViewHandle, lvIdx, TL_COL_DETAILS, PhGetStringOrEmpty(ev->Details));

        PhAddItemList(Context->VisibleEvents, ev);
    }

    PhDereferenceObject(allEvents);
    LokipTimelineUpdateSortArrow(Context);
    SendMessageW(Context->ListViewHandle, WM_SETREDRAW, TRUE, 0);

    {
        PPH_STRING status = PhFormatString(
            LOKI_STR(
                L"Showing %lu matching events (out of %lu recorded). %s",
                L"Đang hiện %lu sự kiện khớp (trong tổng %lu sự kiện đã ghi). %s"
                ),
            Context->VisibleEvents->Count,
            totalCount,
            LokiTimelinePaused ? LOKI_STR(L"[PAUSED]", L"[TẠM DỪNG]") :
                (PhGetIntegerSetting(SETTING_NAME_TIMELINE_ENABLED) ?
                    LOKI_STR(L"[Recording live]", L"[Đang ghi trực tiếp]") :
                    LOKI_STR(L"[Disabled in Options]", L"[Đang tắt trong Tùy chọn]"))
            );
        PhSetDialogItemText(Context->WindowHandle, IDC_TL_STATUS, status->Buffer);
        PhDereferenceObject(status);
    }
}

static PLOKI_TIMELINE_EVENT LokipTimelineGetSelected(
    _In_ PLOKI_TIMELINE_DLG_CONTEXT Context
    )
{
    LONG idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED | LVNI_FOCUSED);
    PVOID param = NULL;

    if (idx == INT_ERROR)
        idx = PhFindListViewItemByFlags(Context->ListViewHandle, INT_ERROR, LVNI_SELECTED);
    if (idx == INT_ERROR)
        return NULL;

    if (PhGetListViewItemParam(Context->ListViewHandle, idx, &param))
        return (PLOKI_TIMELINE_EVENT)param;

    return NULL;
}

static VOID LokipTimelineExportCsv(
    _In_ PLOKI_TIMELINE_DLG_CONTEXT Context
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
    PhSetFileDialogFileName(fileDialog, L"LokiTimeline.csv");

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
        static const PH_STRINGREF header = PH_STRINGREF_INIT(L"Time,Event,PID,PPID,Process,Parent,Signer,FileName,Details\r\n");

        PhWriteFileStream(fileStream, (PVOID)utf8Bom, sizeof(utf8Bom));
        PhWriteStringAsUtf8FileStream(fileStream, (PPH_STRINGREF)&header);

        for (ULONG i = 0; i < Context->VisibleEvents->Count; i++)
        {
            PLOKI_TIMELINE_EVENT ev = Context->VisibleEvents->Items[i];
            PPH_STRING line = PhFormatString(
                L"\"%s\",\"%s\",%lu,%lu,\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"\r\n",
                PhGetStringOrEmpty(ev->TimeText),
                LokipTimelineTypeLabel(ev->Type),
                HandleToUlong(ev->ProcessId),
                HandleToUlong(ev->ParentProcessId),
                PhGetStringOrEmpty(ev->ProcessName),
                PhGetStringOrEmpty(ev->ParentName),
                PhGetStringOrEmpty(ev->SignerText),
                PhGetStringOrEmpty(ev->FileName),
                PhGetStringOrEmpty(ev->Details)
                );
            PhWriteStringAsUtf8FileStream(fileStream, &line->sr);
            PhDereferenceObject(line);
        }

        PhDereferenceObject(fileStream);
    }

    PhDereferenceObject(fileName);
}

static VOID LokipTimelineApplyLanguage(
    _In_ HWND WindowHandle
    )
{
    SetWindowTextW(WindowHandle, LOKI_STR(L"Loki Scanner - Process & Network Activity Timeline", L"Loki Scanner - Lịch sử hoạt động Tiến trình & Mạng"));
    Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_TL_FILTER_TEXT),
        LOKI_STR(L"Filter by PID, process, command line, IP...", L"Lọc theo PID, tiến trình, dòng lệnh, IP..."));
    LokiApplyDialogText(WindowHandle, IDC_TL_PAUSE,
        LokiTimelinePaused ? L"Resume" : L"Pause",
        LokiTimelinePaused ? L"Tiếp tục" : L"Tạm dừng");
    LokiApplyDialogText(WindowHandle, IDC_TL_REFRESH, L"Refresh", L"Làm mới");
    LokiApplyDialogText(WindowHandle, IDC_TL_CLEAR, L"Clear", L"Xóa");
    LokiApplyDialogText(WindowHandle, IDC_TL_GOTO, L"Go to Process", L"Đi tới Tiến trình");
    LokiApplyDialogText(WindowHandle, IDC_TL_OPEN_LOC, L"Open Location", L"Mở thư mục");
    LokiApplyDialogText(WindowHandle, IDC_TL_SCAN_LOKI, L"Scan Target Dir", L"Quét Loki thư mục");
    LokiApplyDialogText(WindowHandle, IDC_TL_EXPORT, L"Export CSV...", L"Xuất CSV...");
    LokiApplyDialogText(WindowHandle, IDOK, L"Close", L"Đóng");
}

static INT_PTR CALLBACK LokipTimelineDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    PLOKI_TIMELINE_DLG_CONTEXT context;

    if (WindowMessage == WM_INITDIALOG)
    {
        context = PhAllocateZero(sizeof(LOKI_TIMELINE_DLG_CONTEXT));
        context->WindowHandle = WindowHandle;
        context->ParentWindowHandle = (HWND)lParam;
        context->SortColumn = TL_COL_TIME;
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
            HWND combo = GetDlgItem(WindowHandle, IDC_TL_TYPE_COMBO);
            context->ListViewHandle = GetDlgItem(WindowHandle, IDC_TL_LIST);

            PhSetApplicationWindowIcon(WindowHandle);
            PhSetListViewStyle(context->ListViewHandle, FALSE, TRUE);
            PhSetControlTheme(context->ListViewHandle, L"explorer");

            PhAddListViewColumn(context->ListViewHandle, TL_COL_TIME, TL_COL_TIME, TL_COL_TIME, LVCFMT_LEFT, 145, L"Time");
            PhAddListViewColumn(context->ListViewHandle, TL_COL_TYPE, TL_COL_TYPE, TL_COL_TYPE, LVCFMT_LEFT, 82, L"Event");
            PhAddListViewColumn(context->ListViewHandle, TL_COL_PID, TL_COL_PID, TL_COL_PID, LVCFMT_RIGHT, 54, L"PID");
            PhAddListViewColumn(context->ListViewHandle, TL_COL_PPID, TL_COL_PPID, TL_COL_PPID, LVCFMT_RIGHT, 54, L"PPID");
            PhAddListViewColumn(context->ListViewHandle, TL_COL_PROCESS, TL_COL_PROCESS, TL_COL_PROCESS, LVCFMT_LEFT, 120, L"Process");
            PhAddListViewColumn(context->ListViewHandle, TL_COL_PARENT, TL_COL_PARENT, TL_COL_PARENT, LVCFMT_LEFT, 110, L"Parent");
            PhAddListViewColumn(context->ListViewHandle, TL_COL_SIGNER, TL_COL_SIGNER, TL_COL_SIGNER, LVCFMT_LEFT, 120, L"Signer");
            PhAddListViewColumn(context->ListViewHandle, TL_COL_DETAILS, TL_COL_DETAILS, TL_COL_DETAILS, LVCFMT_LEFT, 320, L"Details / CmdLine / Endpoint");
            PhSetExtendedListView(context->ListViewHandle);

            ComboBox_AddString(combo, LOKI_STR(L"All Events", L"Tất cả sự kiện"));
            ComboBox_AddString(combo, LOKI_STR(L"Process Start", L"Khởi chạy tiến trình"));
            ComboBox_AddString(combo, LOKI_STR(L"Process Exit", L"Thoát tiến trình"));
            ComboBox_AddString(combo, LOKI_STR(L"Network", L"Kết nối mạng"));
            ComboBox_SetCurSel(combo, 0);

            if (context->FilterText)
                PhSetDialogItemText(WindowHandle, IDC_TL_FILTER_TEXT, context->FilterText->Buffer);

            PhInitializeLayoutManager(&context->LayoutManager, WindowHandle);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_FILTER_TEXT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_PAUSE), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_REFRESH), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_CLEAR), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&context->LayoutManager, context->ListViewHandle, NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_DETAIL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_GOTO), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_OPEN_LOC), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_SCAN_LOKI), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_EXPORT), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDOK), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&context->LayoutManager, GetDlgItem(WindowHandle, IDC_TL_STATUS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);

            PhCenterWindow(WindowHandle, context->ParentWindowHandle);
            LokipTimelineApplyLanguage(WindowHandle);
            LokipTimelinePopulateList(context);
            PhInitializeWindowTheme(WindowHandle, !!PhGetIntegerSetting(SETTING_ENABLE_THEME_SUPPORT));
        }
        break;
    case WM_DESTROY:
        {
            LokiTimelineDialogHandle = NULL;
            PhDeleteLayoutManager(&context->LayoutManager);
            if (context->VisibleEvents)
                LokiTimelineReleaseEvents(context->VisibleEvents);
            PhClearReference(&context->FilterText);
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
            PPH_STRING initFilter = (PPH_STRING)lParam;
            if (initFilter)
            {
                PhMoveReference(&context->FilterText, initFilter);
                PhSetDialogItemText(WindowHandle, IDC_TL_FILTER_TEXT, context->FilterText->Buffer);
            }
            if (IsMinimized(WindowHandle))
                ShowWindow(WindowHandle, SW_RESTORE);
            else
                ShowWindow(WindowHandle, SW_SHOW);
            SetForegroundWindow(WindowHandle);
            LokipTimelineApplyLanguage(WindowHandle);
            LokipTimelinePopulateList(context);
        }
        break;
    case WM_COMMAND:
        switch (GET_WM_COMMAND_ID(wParam, lParam))
        {
        case IDCANCEL:
        case IDOK:
            DestroyWindow(WindowHandle);
            break;
        case IDC_TL_REFRESH:
            LokipTimelinePopulateList(context);
            break;
        case IDC_TL_PAUSE:
            LokiTimelinePaused = !LokiTimelinePaused;
            LokipTimelineApplyLanguage(WindowHandle);
            LokipTimelinePopulateList(context);
            break;
        case IDC_TL_CLEAR:
            PhAcquireQueuedLockExclusive(&LokiTimelineLock);
            if (LokiTimelineList)
            {
                for (ULONG i = 0; i < LokiTimelineList->Count; i++)
                    LokipFreeTimelineEvent(LokiTimelineList->Items[i]);
                PhClearList(LokiTimelineList);
            }
            PhReleaseQueuedLockExclusive(&LokiTimelineLock);
            LokipTimelinePopulateList(context);
            break;
        case IDC_TL_TYPE_COMBO:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == CBN_SELCHANGE)
            {
                context->TypeFilter = (ULONG)ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_TL_TYPE_COMBO));
                LokipTimelinePopulateList(context);
            }
            break;
        case IDC_TL_FILTER_TEXT:
            if (GET_WM_COMMAND_CMD(wParam, lParam) == EN_CHANGE)
            {
                PhMoveReference(&context->FilterText, PhGetWindowText(GetDlgItem(WindowHandle, IDC_TL_FILTER_TEXT)));
                LokipTimelinePopulateList(context);
            }
            break;
        case IDC_TL_GOTO:
            {
                PLOKI_TIMELINE_EVENT ev = LokipTimelineGetSelected(context);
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
        case IDC_TL_OPEN_LOC:
            {
                PLOKI_TIMELINE_EVENT ev = LokipTimelineGetSelected(context);
                if (ev && !PhIsNullOrEmptyString(ev->FileName) && PhDoesFileExistWin32(ev->FileName->Buffer))
                    PhShellExploreFile(WindowHandle, ev->FileName->Buffer);
            }
            break;
        case IDC_TL_SCAN_LOKI:
            {
                PLOKI_TIMELINE_EVENT ev = LokipTimelineGetSelected(context);
                if (ev && !PhIsNullOrEmptyString(ev->FileName))
                {
                    PPH_STRING dir = PhGetBaseDirectory(ev->FileName);
                    if (!PhIsNullOrEmptyString(dir))
                    {
                        LokiAddStringSettingItem(SETTING_NAME_SCAN_FOLDERS, dir->Buffer);
                        PhDereferenceObject(dir);
                        LokiShowScannerDialog(WindowHandle, TRUE, ev->ProcessName ? ev->ProcessName->Buffer : NULL);
                    }
                }
            }
            break;
        case IDC_TL_EXPORT:
            LokipTimelineExportCsv(context);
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
                    LokipTimelineShowHeaderFilterMenu(context, hti.iItem, pt);
                    return TRUE;
                }
            }
        }
        break;
    case WM_NOTIFY:
        {
            LPNMHDR hdr = (LPNMHDR)lParam;
            if (hdr->hwndFrom == context->ListViewHandle && hdr->code == LVN_COLUMNCLICK)
            {
                LPNMLISTVIEW nm = (LPNMLISTVIEW)lParam;
                if (context->SortColumn == nm->iSubItem)
                    context->SortDescending = !context->SortDescending;
                else
                {
                    context->SortColumn = nm->iSubItem;
                    context->SortDescending = (nm->iSubItem == TL_COL_TIME);
                }
                LokipTimelinePopulateList(context);
            }
            else if (hdr->hwndFrom == context->ListViewHandle && hdr->code == LVN_ITEMCHANGED)
            {
                PLOKI_TIMELINE_EVENT ev = LokipTimelineGetSelected(context);
                if (ev)
                {
                    PPH_STRING txt = PhFormatString(
                        L"Time: %s  |  Event: %s\r\n"
                        L"Process: %s (PID %lu)  |  Parent: %s (PPID %lu)  |  Signer: %s\r\n"
                        L"Path: %s\r\n"
                        L"Details: %s",
                        PhGetStringOrEmpty(ev->TimeText),
                        LokipTimelineTypeLabel(ev->Type),
                        PhGetStringOrEmpty(ev->ProcessName),
                        HandleToUlong(ev->ProcessId),
                        ev->ParentName ? ev->ParentName->Buffer : L"-",
                        HandleToUlong(ev->ParentProcessId),
                        PhGetStringOrEmpty(ev->SignerText),
                        ev->FileName ? ev->FileName->Buffer : L"(unknown)",
                        PhGetStringOrEmpty(ev->Details)
                        );
                    PhSetDialogItemText(WindowHandle, IDC_TL_DETAIL, txt->Buffer);
                    PhDereferenceObject(txt);
                }
                else
                {
                    PhSetDialogItemText(WindowHandle, IDC_TL_DETAIL, L"");
                }
            }
        }
        break;
    }

    return FALSE;
}

typedef struct _LOKI_TL_THREAD_START
{
    HWND ParentWindowHandle;
    PPH_STRING InitialFilter;
} LOKI_TL_THREAD_START, *PLOKI_TL_THREAD_START;

static NTSTATUS NTAPI LokipTimelineDialogThread(
    _In_ PVOID Parameter
    )
{
    PLOKI_TL_THREAD_START start = Parameter;
    BOOL result;
    MSG message;
    HWND dlgHandle;
    PH_AUTO_POOL autoPool;

    PhInitializeAutoPool(&autoPool);

    dlgHandle = PhCreateDialog(
        PluginInstance->DllBase,
        MAKEINTRESOURCE(IDD_LOKITIMELINE),
        NULL,
        LokipTimelineDlgProc,
        start->ParentWindowHandle
        );

    LokiTimelineDialogHandle = dlgHandle;
    PhSetEvent(&LokiTimelineInitEvent);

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

VOID LokiTimelineShowDialog(
    _In_opt_ HWND ParentWindowHandle,
    _In_opt_ PCWSTR InitialFilterText
    )
{
    PPH_STRING filterCopy = (InitialFilterText && InitialFilterText[0]) ? PhCreateString(InitialFilterText) : NULL;

    if (!LokiTimelineDialogHandle)
    {
        PLOKI_TL_THREAD_START start;

        if (LokiTimelineThreadHandle)
        {
            NtClose(LokiTimelineThreadHandle);
            LokiTimelineThreadHandle = NULL;
        }

        start = PhAllocateZero(sizeof(LOKI_TL_THREAD_START));
        start->ParentWindowHandle = ParentWindowHandle ? ParentWindowHandle : SystemInformer_GetWindowHandle();
        start->InitialFilter = filterCopy;

        PhResetEvent(&LokiTimelineInitEvent);
        LokiTimelineThreadHandle = PhCreateThread(0, LokipTimelineDialogThread, start);
        PhWaitForEvent(&LokiTimelineInitEvent, NULL);
    }
    else
    {
        PostMessageW(LokiTimelineDialogHandle, WM_PH_SHOW_DIALOG, 0, (LPARAM)filterCopy);
    }
}
