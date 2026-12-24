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

static PH_LAYOUT_MANAGER OptionsLayoutManager;

static PPH_STRING LokipGetListBoxItemText(
    _In_ HWND ListBoxHandle,
    _In_ LONG Index
    )
{
    LONG len = ListBox_GetTextLen(ListBoxHandle, Index);
    PPH_STRING str;

    if (len == LB_ERR || len == 0)
        return NULL;

    str = PhCreateStringEx(NULL, (SIZE_T)len * sizeof(WCHAR));
    ListBox_GetText(ListBoxHandle, Index, str->Buffer);
    return str;
}

static VOID LokipPopulateListBoxFromSetting(
    _In_ HWND ListBoxHandle,
    _In_ PCWSTR SettingName
    )
{
    PPH_STRING value = PhGetStringSetting(SettingName);
    PPH_LIST items = LokiSplitPipeList(value);

    PhClearReference(&value);

    for (ULONG i = 0; i < items->Count; i++)
    {
        PPH_STRING item = items->Items[i];
        ListBox_AddString(ListBoxHandle, item->Buffer);
        PhDereferenceObject(item);
    }

    PhDereferenceObject(items);
}

static VOID LokipSaveListBoxToSetting(
    _In_ HWND ListBoxHandle,
    _In_ PCWSTR SettingName
    )
{
    LONG count = ListBox_GetCount(ListBoxHandle);
    PPH_LIST items = PhCreateList(count > 0 ? count : 1);
    PPH_STRING joined;

    for (LONG i = 0; i < count; i++)
    {
        PPH_STRING entry = LokipGetListBoxItemText(ListBoxHandle, i);

        if (entry)
            PhAddItemList(items, entry);
    }

    joined = LokiJoinPipeList(items);
    PhSetStringSetting2(SettingName, &joined->sr);
    PhDereferenceObject(joined);

    for (ULONG i = 0; i < items->Count; i++)
        PhDereferenceObject(items->Items[i]);

    PhDereferenceObject(items);
}

static VOID LokipAddUniqueListBoxItem(
    _In_ HWND ListBoxHandle,
    _In_ PCWSTR Text
    )
{
    if (!Text || !Text[0])
        return;

    if (ListBox_FindStringExact(ListBoxHandle, -1, Text) == LB_ERR)
        ListBox_AddString(ListBoxHandle, Text);
}

static VOID LokipBrowseFolderIntoListBox(
    _In_ HWND WindowHandle,
    _In_ HWND ListBoxHandle
    )
{
    PVOID fileDialog;

    fileDialog = PhCreateOpenFileDialog();
    PhSetFileDialogOptions(fileDialog, PhGetFileDialogOptions(fileDialog) | PH_FILEDIALOG_PICKFOLDERS);

    if (PhShowFileDialog(WindowHandle, fileDialog))
    {
        PPH_STRING folder = PhGetFileDialogFileName(fileDialog);

        if (!PhIsNullOrEmptyString(folder))
            LokipAddUniqueListBoxItem(ListBoxHandle, folder->Buffer);

        PhClearReference(&folder);
    }

    PhFreeFileDialog(fileDialog);
}

static VOID LokipRemoveSelectedListBoxItem(
    _In_ HWND ListBoxHandle
    )
{
    LONG sel = ListBox_GetCurSel(ListBoxHandle);

    if (sel != LB_ERR)
        ListBox_DeleteString(ListBoxHandle, sel);
}

INT_PTR CALLBACK LokiOptionsDlgProc(
    _In_ HWND WindowHandle,
    _In_ UINT WindowMessage,
    _In_ WPARAM wParam,
    _In_ LPARAM lParam
    )
{
    switch (WindowMessage)
    {
    case WM_INITDIALOG:
        {
            PPH_STRING lokiPath;
            PPH_STRING excludeProcs;
            HWND peSieveCombo = GetDlgItem(WindowHandle, IDC_OPT_PESIEVE_MODE);
            ULONG peSieveMode;

            lokiPath = PhGetStringSetting(SETTING_NAME_LOKI_PATH);
            PhSetDialogItemText(WindowHandle, IDC_OPT_LOKI_PATH, PhGetStringOrEmpty(lokiPath));
            PhClearReference(&lokiPath);

            {
                HWND langCombo = GetDlgItem(WindowHandle, IDC_OPT_LANGUAGE);
                ULONG lang = PhGetIntegerSetting(SETTING_NAME_LANGUAGE);
                ComboBox_AddString(langCombo, L"English");
                ComboBox_AddString(langCombo, L"Tiếng Việt (Vietnamese)");
                ComboBox_SetCurSel(langCombo, (lang == LOKI_LANG_VIETNAMESE) ? 1 : 0);
            }

            ComboBox_AddString(peSieveCombo, LOKI_STR(L"Off (--nopesieve)", L"Tắt (--nopesieve)"));
            ComboBox_AddString(peSieveCombo, LOKI_STR(L"Implanted PE only (less noise)", L"Chỉ PE tiêm mã (ít báo nhầm)"));
            ComboBox_AddString(peSieveCombo, LOKI_STR(L"Deep PE + Shellcode (--pesieveshellc)", L"Quét sâu PE + Shellcode (--pesieveshellc)"));
            peSieveMode = PhGetIntegerSetting(SETTING_NAME_PESIEVE_MODE);
            if (peSieveMode > LOKI_PESIEVE_SHELLCODE)
                peSieveMode = LOKI_PESIEVE_SHELLCODE;
            ComboBox_SetCurSel(peSieveCombo, (int)peSieveMode);

            LokiApplyDialogText(WindowHandle, IDC_OPT_LOKI_GROUP, L"Loki executable", L"Tệp thực thi Loki");
            LokiApplyDialogText(WindowHandle, IDC_OPT_LOKI_PATH_LABEL, L"loki.exe path:", L"Đường dẫn loki.exe:");
            LokiApplyDialogText(WindowHandle, IDC_OPT_LOKI_BROWSE, L"Browse...", L"Chọn file...");
            LokiApplyDialogText(WindowHandle, IDC_OPT_PESIEVE_LABEL, L"PE-Sieve:", L"PE-Sieve:");
            LokiApplyDialogText(WindowHandle, IDC_OPT_INTENSE, L"Intense mode (--intense)", L"Quét sâu (--intense)");
            LokiApplyDialogText(WindowHandle, IDC_OPT_MAX_WS_LABEL, L"Max working set (MB):", L"RAM tối đa (MB):");
            LokiApplyDialogText(WindowHandle, IDC_OPT_HIGHLIGHT_PROCS, L"Highlight flagged processes", L"Tô màu tiến trình bị cảnh báo");
            LokiApplyDialogText(WindowHandle, IDC_OPT_POPUP_ALERTS, L"Show popup alert on warnings/alerts", L"Hiện popup khi có cảnh báo");
            LokiApplyDialogText(WindowHandle, IDC_OPT_SHOW_PARENTS, L"Show parent processes on filter", L"Hiện tiến trình cha khi lọc");
            LokiApplyDialogText(WindowHandle, IDC_OPT_TIMELINE_ENABLED, L"Enable Process & Net Timeline", L"Bật ghi lịch sử Tiến trình & Mạng");
            LokiApplyDialogText(WindowHandle, IDC_OPT_ANOMALY_ENABLED, L"Enable live Anomaly detector", L"Bật phát hiện bất thường trực tiếp");
            LokiApplyDialogText(WindowHandle, IDC_OPT_ANOMALY_RWX, L"Check Private RWX injection", L"Kiểm tra vùng nhớ RWX tiêm mã");
            LokiApplyDialogText(WindowHandle, IDC_OPT_GEOIP_ENABLED, L"Lookup GeoIP in Network tab", L"Tra cứu GeoIP ở tab Network");
            LokiApplyDialogText(WindowHandle, IDC_OPT_SYSMON_WATCH, L"Background Sysmon Alert Watcher", L"Theo dõi cảnh báo Sysmon nền");
            LokiApplyDialogText(WindowHandle, IDC_OPT_ANOMALY_DLLS, L"Check unsigned/hijacked DLLs", L"Kiểm tra DLL chưa ký / side-loading");
            LokiApplyDialogText(WindowHandle, IDC_OPT_LANG_LABEL, L"Language / Ngôn ngữ:", L"Ngôn ngữ / Language:");
            LokiApplyDialogText(WindowHandle, IDC_OPT_IOC_LABEL, L"Custom IOC / Whitelist file:", L"Tệp luật IOC / Whitelist tùy chỉnh:");
            LokiApplyDialogText(WindowHandle, IDC_OPT_IOC_BROWSE, L"Browse...", L"Chọn file...");
            LokiApplyDialogText(WindowHandle, IDC_OPT_AUTO_SCAN_ALERT, L"Auto-scan target on new ALERT", L"Tự quét mục tiêu khi có ALERT");
            LokiApplyDialogText(WindowHandle, IDC_OPT_AUTO_SUSPEND, L"Auto-suspend ALERT processes", L"Tự tạm dừng tiến trình ALERT");
            LokiApplyDialogText(WindowHandle, IDC_OPT_SCHED_LABEL, L"Scheduled full scan (hours, 0=off):", L"Lịch quét định kỳ (giờ, 0=tắt):");
            LokiApplyDialogText(WindowHandle, IDC_OPT_WEBHOOK_LABEL, L"Webhook URL (Slack/TG/Discord):", L"Webhook URL (Slack/TG/Discord):");
            LokiApplyDialogText(WindowHandle, IDC_OPT_SYSLOG_LABEL, L"SIEM Syslog (host:port):", L"SIEM Syslog (host:port):");
            LokiApplyDialogText(WindowHandle, IDC_OPT_ALERT_TEST, L"Test Alert", L"Thử gửi");
            LokiApplyDialogText(WindowHandle, IDC_OPT_VT_KEY_LABEL, L"VirusTotal API Key (optional):", L"Khóa API VirusTotal (tùy chọn):");
            LokiApplyDialogText(WindowHandle, IDC_OPT_ABUSE_KEY_LABEL, L"AbuseIPDB API Key (optional):", L"Khóa API AbuseIPDB (tùy chọn):");
            LokiApplyDialogText(WindowHandle, IDC_OPT_EXCLUDE_PROCS_LABEL, L"Excluded processes (--excludeprocess, separated by |):", L"Loại trừ tiến trình (--excludeprocess, cách nhau bằng |):");
            LokiApplyDialogText(WindowHandle, IDC_OPT_SCAN_GROUP, L"Additional scan folders (optional; empty = process & memory scan only)", L"Thư mục quét thêm (tùy chọn; để trống = chỉ quét tiến trình & RAM)");
            LokiApplyDialogText(WindowHandle, IDC_OPT_SCAN_ADD, L"Add Folder...", L"Thêm thư mục...");
            LokiApplyDialogText(WindowHandle, IDC_OPT_SCAN_REMOVE, L"Remove", L"Xóa");
            LokiApplyDialogText(WindowHandle, IDC_OPT_EXCLUDE_GROUP, L"Excluded folders / regex patterns (synced to Loki config\\excludes.cfg)", L"Thư mục / mẫu loại trừ (đồng bộ vào config\\excludes.cfg)");
            LokiApplyDialogText(WindowHandle, IDC_OPT_EXCLUDE_ADD, L"Add Folder...", L"Thêm thư mục...");
            LokiApplyDialogText(WindowHandle, IDC_OPT_EXCLUDE_REMOVE, L"Remove", L"Xóa");
            LokiApplyDialogText(WindowHandle, IDC_OPT_EXCLUDE_ADDPATTERN, L"Add Pattern", L"Thêm mẫu");

            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_INTENSE),
                PhGetIntegerSetting(SETTING_NAME_INTENSE_SCAN) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_HIGHLIGHT_PROCS),
                PhGetIntegerSetting(SETTING_NAME_HIGHLIGHT_PROCESSES) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_POPUP_ALERTS),
                PhGetIntegerSetting(SETTING_NAME_POPUP_ON_FINDINGS) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_SHOW_PARENTS),
                PhGetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_TIMELINE_ENABLED),
                PhGetIntegerSetting(SETTING_NAME_TIMELINE_ENABLED) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_ANOMALY_ENABLED),
                PhGetIntegerSetting(SETTING_NAME_ANOMALY_ENABLED) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_ANOMALY_RWX),
                PhGetIntegerSetting(SETTING_NAME_ANOMALY_RWX) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_GEOIP_ENABLED),
                PhGetIntegerSetting(SETTING_NAME_NETINTEL_GEOIP) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_SYSMON_WATCH),
                PhGetIntegerSetting(SETTING_NAME_SYSMON_WATCH) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_ANOMALY_DLLS),
                PhGetIntegerSetting(SETTING_NAME_ANOMALY_DLLS) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_AUTO_SCAN_ALERT),
                PhGetIntegerSetting(SETTING_NAME_AUTO_SCAN_ON_ALERT) ? BST_CHECKED : BST_UNCHECKED);
            Button_SetCheck(GetDlgItem(WindowHandle, IDC_OPT_AUTO_SUSPEND),
                PhGetIntegerSetting(SETTING_NAME_AUTO_SUSPEND_ON_ALERT) ? BST_CHECKED : BST_UNCHECKED);
            SetDlgItemInt(WindowHandle, IDC_OPT_SCHED_HOURS,
                PhGetIntegerSetting(SETTING_NAME_SCHEDULE_HOURS), FALSE);

            {
                PPH_STRING iocFile = PhGetStringSetting(SETTING_NAME_CUSTOM_IOC_FILE);
                PPH_STRING vtKey = PhGetStringSetting(SETTING_NAME_VT_API_KEY);
                PPH_STRING abuseKey = PhGetStringSetting(SETTING_NAME_ABUSEIPDB_KEY);
                PPH_STRING webhook = PhGetStringSetting(SETTING_NAME_WEBHOOK_URL);
                PPH_STRING syslog = PhGetStringSetting(SETTING_NAME_SYSLOG_SERVER);
                PhSetDialogItemText(WindowHandle, IDC_OPT_IOC_FILE, PhGetStringOrEmpty(iocFile));
                PhSetDialogItemText(WindowHandle, IDC_OPT_VT_KEY, PhGetStringOrEmpty(vtKey));
                PhSetDialogItemText(WindowHandle, IDC_OPT_ABUSE_KEY, PhGetStringOrEmpty(abuseKey));
                PhSetDialogItemText(WindowHandle, IDC_OPT_WEBHOOK_URL, PhGetStringOrEmpty(webhook));
                PhSetDialogItemText(WindowHandle, IDC_OPT_SYSLOG_SERVER, PhGetStringOrEmpty(syslog));
                PhClearReference(&iocFile);
                PhClearReference(&vtKey);
                PhClearReference(&abuseKey);
                PhClearReference(&webhook);
                PhClearReference(&syslog);
            }
            Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_OPT_IOC_FILE), L"e.g. C:\\Tools\\custom_ioc.txt (lines: +keyword or !whitelist)");
            Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_OPT_WEBHOOK_URL), L"https://hooks.slack.com/... or discord/telegram webhook");
            Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_OPT_SYSLOG_SERVER), L"e.g. 192.168.1.50:514");

            SetDlgItemInt(WindowHandle, IDC_OPT_MAX_WORKINGSET,
                PhGetIntegerSetting(SETTING_NAME_MAX_WORKING_SET), FALSE);

            excludeProcs = PhGetStringSetting(SETTING_NAME_EXCLUDE_PROCESSES);
            PhSetDialogItemText(WindowHandle, IDC_OPT_EXCLUDE_PROCS, PhGetStringOrEmpty(excludeProcs));
            PhClearReference(&excludeProcs);
            Edit_SetCueBannerText(GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_PROCS), L"e.g. ccSvcHst.exe|Malwarebytes.exe");

            LokipPopulateListBoxFromSetting(GetDlgItem(WindowHandle, IDC_OPT_SCAN_FOLDERS), SETTING_NAME_SCAN_FOLDERS);
            LokipPopulateListBoxFromSetting(GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_FOLDERS), SETTING_NAME_EXCLUDE_FOLDERS);

            PhInitializeLayoutManager(&OptionsLayoutManager, WindowHandle);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_LOKI_GROUP), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_LOKI_PATH), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_LOKI_BROWSE), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_IOC_FILE), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_IOC_BROWSE), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_WEBHOOK_URL), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_SYSLOG_SERVER), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_ALERT_TEST), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_VT_KEY), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_ABUSE_KEY), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_PROCS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_SCAN_GROUP), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_SCAN_FOLDERS), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_SCAN_ADD), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_SCAN_REMOVE), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_GROUP), NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_FOLDERS), NULL, PH_ANCHOR_ALL);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_ADD), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_REMOVE), NULL, PH_ANCHOR_TOP | PH_ANCHOR_RIGHT);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_TEXT), NULL, PH_ANCHOR_LEFT | PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
            PhAddLayoutItem(&OptionsLayoutManager, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_ADDPATTERN), NULL, PH_ANCHOR_RIGHT | PH_ANCHOR_BOTTOM);
        }
        break;
    case WM_DESTROY:
        {
            PPH_STRING lokiPath;
            PPH_STRING excludeProcs;
            ULONG maxWs;
            int selMode;
            BOOL translated = FALSE;

            lokiPath = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_LOKI_PATH));
            if (lokiPath)
            {
                PhSetStringSetting2(SETTING_NAME_LOKI_PATH, &lokiPath->sr);
                PhDereferenceObject(lokiPath);
            }

            excludeProcs = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_PROCS));
            if (excludeProcs)
            {
                PhSetStringSetting2(SETTING_NAME_EXCLUDE_PROCESSES, &excludeProcs->sr);
                PhDereferenceObject(excludeProcs);
            }

            {
                int langSel = ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_OPT_LANGUAGE));
                if (langSel == 0 || langSel == 1)
                {
                    PhSetIntegerSetting(SETTING_NAME_LANGUAGE, (ULONG)langSel);
                    LokiRefreshLanguageCache();
                }
            }

            selMode = ComboBox_GetCurSel(GetDlgItem(WindowHandle, IDC_OPT_PESIEVE_MODE));
            if (selMode >= LOKI_PESIEVE_OFF && selMode <= LOKI_PESIEVE_SHELLCODE)
                PhSetIntegerSetting(SETTING_NAME_PESIEVE_MODE, (ULONG)selMode);

            PhSetIntegerSetting(SETTING_NAME_INTENSE_SCAN,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_INTENSE)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_HIGHLIGHT_PROCESSES,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_HIGHLIGHT_PROCS)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_POPUP_ON_FINDINGS,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_POPUP_ALERTS)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_FILTER_SHOW_PARENTS,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_SHOW_PARENTS)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_TIMELINE_ENABLED,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_TIMELINE_ENABLED)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_ANOMALY_ENABLED,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_ANOMALY_ENABLED)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_ANOMALY_RWX,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_ANOMALY_RWX)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_NETINTEL_GEOIP,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_GEOIP_ENABLED)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_SYSMON_WATCH,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_SYSMON_WATCH)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_ANOMALY_DLLS,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_ANOMALY_DLLS)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_AUTO_SCAN_ON_ALERT,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_AUTO_SCAN_ALERT)) == BST_CHECKED);
            PhSetIntegerSetting(SETTING_NAME_AUTO_SUSPEND_ON_ALERT,
                Button_GetCheck(GetDlgItem(WindowHandle, IDC_OPT_AUTO_SUSPEND)) == BST_CHECKED);

            {
                BOOL schedOk = FALSE;
                ULONG schedHours = GetDlgItemInt(WindowHandle, IDC_OPT_SCHED_HOURS, &schedOk, FALSE);
                if (schedOk)
                    PhSetIntegerSetting(SETTING_NAME_SCHEDULE_HOURS, schedHours);
            }

            {
                PPH_STRING iocFile = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_IOC_FILE));
                PPH_STRING vtKey = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_VT_KEY));
                PPH_STRING abuseKey = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_ABUSE_KEY));
                PPH_STRING webhook = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_WEBHOOK_URL));
                PPH_STRING syslog = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_SYSLOG_SERVER));
                if (iocFile)
                {
                    PhSetStringSetting2(SETTING_NAME_CUSTOM_IOC_FILE, &iocFile->sr);
                    PhDereferenceObject(iocFile);
                }
                if (vtKey)
                {
                    PhSetStringSetting2(SETTING_NAME_VT_API_KEY, &vtKey->sr);
                    PhDereferenceObject(vtKey);
                }
                if (abuseKey)
                {
                    PhSetStringSetting2(SETTING_NAME_ABUSEIPDB_KEY, &abuseKey->sr);
                    PhDereferenceObject(abuseKey);
                }
                if (webhook)
                {
                    PhSetStringSetting2(SETTING_NAME_WEBHOOK_URL, &webhook->sr);
                    PhDereferenceObject(webhook);
                }
                if (syslog)
                {
                    PhSetStringSetting2(SETTING_NAME_SYSLOG_SERVER, &syslog->sr);
                    PhDereferenceObject(syslog);
                }
            }

            LokiSysmonReloadIocRules();

            maxWs = GetDlgItemInt(WindowHandle, IDC_OPT_MAX_WORKINGSET, &translated, FALSE);
            if (translated)
                PhSetIntegerSetting(SETTING_NAME_MAX_WORKING_SET, maxWs);

            LokipSaveListBoxToSetting(GetDlgItem(WindowHandle, IDC_OPT_SCAN_FOLDERS), SETTING_NAME_SCAN_FOLDERS);
            LokipSaveListBoxToSetting(GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_FOLDERS), SETTING_NAME_EXCLUDE_FOLDERS);

            PhDeleteLayoutManager(&OptionsLayoutManager);
            LokiNotifyScanStateChanged();
            LokiApplyParentFilterPreference();
        }
        break;
    case WM_SIZE:
        {
            PhLayoutManagerLayout(&OptionsLayoutManager);
        }
        break;
    case WM_COMMAND:
        {
            switch (GET_WM_COMMAND_ID(wParam, lParam))
            {
            case IDC_OPT_LOKI_BROWSE:
                {
                    static PH_FILETYPE_FILTER filters[] =
                    {
                        { L"Loki executable (loki.exe)", L"loki.exe" },
                        { L"Executable files (*.exe)", L"*.exe" },
                        { L"All files (*.*)", L"*.*" }
                    };
                    PVOID fileDialog;
                    PPH_STRING currentPath;

                    fileDialog = PhCreateOpenFileDialog();
                    PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));

                    currentPath = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_LOKI_PATH));
                    if (!PhIsNullOrEmptyString(currentPath))
                        PhSetFileDialogFileName(fileDialog, currentPath->Buffer);
                    PhClearReference(&currentPath);

                    if (PhShowFileDialog(WindowHandle, fileDialog))
                    {
                        PPH_STRING fileName = PhGetFileDialogFileName(fileDialog);

                        if (!PhIsNullOrEmptyString(fileName))
                            PhSetDialogItemText(WindowHandle, IDC_OPT_LOKI_PATH, fileName->Buffer);

                        PhClearReference(&fileName);
                    }

                    PhFreeFileDialog(fileDialog);
                }
                break;
            case IDC_OPT_IOC_BROWSE:
                {
                    static PH_FILETYPE_FILTER filters[] =
                    {
                        { L"IOC / Rule text files (*.txt;*.ioc)", L"*.txt;*.ioc" },
                        { L"All files (*.*)", L"*.*" }
                    };
                    PVOID fileDialog;
                    PPH_STRING currentPath;

                    fileDialog = PhCreateOpenFileDialog();
                    PhSetFileDialogFilter(fileDialog, filters, RTL_NUMBER_OF(filters));

                    currentPath = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_IOC_FILE));
                    if (!PhIsNullOrEmptyString(currentPath))
                        PhSetFileDialogFileName(fileDialog, currentPath->Buffer);
                    PhClearReference(&currentPath);

                    if (PhShowFileDialog(WindowHandle, fileDialog))
                    {
                        PPH_STRING fileName = PhGetFileDialogFileName(fileDialog);
                        if (!PhIsNullOrEmptyString(fileName))
                            PhSetDialogItemText(WindowHandle, IDC_OPT_IOC_FILE, fileName->Buffer);
                        PhClearReference(&fileName);
                    }

                    PhFreeFileDialog(fileDialog);
                }
                break;
            case IDC_OPT_ALERT_TEST:
                {
                    PPH_STRING webhook = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_WEBHOOK_URL));
                    PPH_STRING syslog = PhGetWindowText(GetDlgItem(WindowHandle, IDC_OPT_SYSLOG_SERVER));
                    LokiSendTestExternalAlert(
                        WindowHandle,
                        webhook ? webhook->Buffer : NULL,
                        syslog ? syslog->Buffer : NULL
                        );
                    PhClearReference(&webhook);
                    PhClearReference(&syslog);
                }
                break;
            case IDC_OPT_SCAN_ADD:
                LokipBrowseFolderIntoListBox(WindowHandle, GetDlgItem(WindowHandle, IDC_OPT_SCAN_FOLDERS));
                break;
            case IDC_OPT_SCAN_REMOVE:
                LokipRemoveSelectedListBoxItem(GetDlgItem(WindowHandle, IDC_OPT_SCAN_FOLDERS));
                break;
            case IDC_OPT_EXCLUDE_ADD:
                LokipBrowseFolderIntoListBox(WindowHandle, GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_FOLDERS));
                break;
            case IDC_OPT_EXCLUDE_REMOVE:
                LokipRemoveSelectedListBoxItem(GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_FOLDERS));
                break;
            case IDC_OPT_EXCLUDE_ADDPATTERN:
                {
                    HWND editHandle = GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_TEXT);
                    PPH_STRING pattern = PhGetWindowText(editHandle);

                    if (!PhIsNullOrEmptyString(pattern))
                    {
                        PH_STRINGREF trimRef;
                        PH_STRINGREF trimmed;

                        PhInitializeStringRefLongHint(&trimRef, L" \t\r\n");
                        trimmed = pattern->sr;
                        PhTrimStringRef(&trimmed, &trimRef, 0);

                        if (trimmed.Length != 0)
                        {
                            PPH_STRING clean = PhCreateString2(&trimmed);
                            LokipAddUniqueListBoxItem(GetDlgItem(WindowHandle, IDC_OPT_EXCLUDE_FOLDERS), clean->Buffer);
                            PhDereferenceObject(clean);
                            PhSetWindowText(editHandle, L"");
                        }
                    }

                    PhClearReference(&pattern);
                }
                break;
            }
        }
        break;
    }

    return FALSE;
}
