# Hướng dẫn sử dụng LokiScanner Plugin cho System Informer

`LokiScanner` là plugin tích hợp công cụ săn mối đe dọa (Threat Hunting), giám sát hành vi và ứng cứu sự cố (**DFIR**) trực tiếp vào **System Informer**.

---

## 1. Cài đặt & Khởi chạy

### 1.1. Chọn đúng bản DLL theo phiên bản System Informer
- Nếu đang dùng **System Informer `4.0.26241.138 (99a0d28e) Release`** (bản phát hành chính thức):
  - Copy file `bin\Release64_99a0d28e\LokiScanner.dll` vào thư mục `plugins\` của System Informer (thường là `C:\Program Files\System Informer\plugins\LokiScanner.dll`).
- Nếu tự biên dịch **System Informer** từ mã nguồn `HEAD` của repo:
  - Dùng file `bin\Release64\plugins\LokiScanner.dll`.

### 1.2. Khởi động & Chuyển ngôn ngữ
1. Chạy **System Informer** với quyền **Administrator** để quét được đầy đủ bộ nhớ tiến trình, đọc log `Security`, audit driver kernel, thao tác Windows Firewall và Dump bộ nhớ.
2. Sau khi nạp plugin thành công:
   - Biểu tượng **Loki Scanner** sẽ xuất hiện ngay trên **Toolbar** (có mũi tên thả xuống mở nhanh tất cả công cụ).
   - Menu đầy đủ nằm tại **Tools -> Loki Scanner**.
   - Click chuột phải vào một **tiến trình** bất kỳ hoặc một **kết nối mạng** trong tab Network để mở menu ngữ cảnh **Loki Scanner / Loki Tình báo Mạng**.
3. Để bật/tắt Tiếng Việt: vào **Tools -> Loki Scanner -> Tiếng Việt (Vietnamese)** hoặc chỉnh mục **Ngôn ngữ / Language** trong **Tùy chọn (Options)**.

---

## 2. Cấu hình ban đầu (`Options...` / `Tùy chọn...`)

Mở từ nút **Options...** trong cửa sổ Loki Scanner hoặc **Options -> Plugins -> LokiScanner**:

1. **Đường dẫn `loki.exe`**: Trỏ tới file thực thi `loki.exe` nếu muốn dùng tính năng quét chữ ký YARA/IOC và PE-Sieve của Loki. (Các tính năng Sysmon, Anomaly Detector, Surface Audit, Autoruns, Timeline, Net Intel, Quarantine, Memory Dump, Webhook/Syslog hoạt động **độc lập không cần `loki.exe`**).
2. **PE-Sieve & Chế độ quét**:
   - `PE-Sieve`: chọn **Shellcode** (khuyên dùng để bắt tiêm mã), **PE only**, hoặc **Off**.
   - `Intense mode (--intense)` và `Max working set (MB)` để kiểm soát mức RAM tối đa khi quét.
3. **Giám sát nền (Real-time)**:
   - `Highlight flagged processes`: tô đỏ (`ALERT`) / vàng (`WARNING`) tiến trình nghi vấn ngay trên bảng chính.
   - `Show popup alert on warnings/alerts`: hiện thông báo khi quét Loki xong có cảnh báo.
   - `Enable Process & Net Timeline`: ghi lại lịch sử khởi chạy/thoát tiến trình và kết nối mạng.
   - `Enable live Anomaly detector`: tự động phát hiện bất thường mỗi 3 giây.
   - `Check Private RWX injection`: phát hiện vùng nhớ `MEM_PRIVATE` + `PAGE_EXECUTE_READWRITE` (dấu hiệu shellcode).
   - `Check unsigned/hijacked DLLs`: phát hiện DLL chưa ký nạp từ thư mục nhạy cảm (`\Users\`, `\Temp\`, `\AppData\`, `\ProgramData\`, `\Public\`).
   - `Watch Sysmon ALERTs in background`: theo dõi ngầm `Microsoft-Windows-Sysmon/Operational`, tự động gắn cảnh báo vào tiến trình trên Process Tree.
4. **API Threat Intelligence (tùy chọn)**:
   - `VirusTotal API Key`: dùng cho kiểm tra SHA-256 qua API trên Findings, Persistence, và quét hàng loạt hash trong Sysmon Analyzer.
   - `AbuseIPDB API Key`: dùng tra cứu điểm uy tín IP trong Network Threat Intel.
5. **Tệp luật IOC / Whitelist tùy chỉnh (`Custom IOC / Whitelist file`)**:
   - Trỏ tới tệp `.txt` / `.ioc` (mỗi dòng 1 quy tắc, hỗ trợ chú thích `#` hoặc `;`):
     ```text
     # Bỏ qua (Whitelist) chuỗi khớp an toàn
     ALLOW:C:\Program Files\CongTy\Agent.exe
     ALLOW:10.0.0.5

     # Cảnh báo ALERT khi gặp hash / IP / domain / dòng lệnh độc hại
     HASH:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
     IP:185.220.101.1
     DOMAIN:evil-c2.example.com
     CMD:Invoke-Mimikatz
     CMD:-enc JAB
     ```
6. **Tự động quét & Tự động phản ứng (Automation)**:
   - `Auto-scan target on new ALERT`: khi Anomaly Detector hoặc Sysmon Watcher phát hiện một tiến trình mới mức `ALERT`, plugin tự chạy Loki quét riêng thư mục chứa tiến trình đó (`--noprocscan -p`).
   - `Auto-suspend ALERT processes`: tự động tạm dừng (`Suspend`) tiến trình mới mức `ALERT`. Plugin luôn bỏ qua PID `<= 4`, Protected Process và các tiến trình hệ thống đã ký tin cậy (`lsass.exe`, `csrss.exe`, `services.exe`, `svchost.exe`, `wininit.exe`, `winlogon.exe`, `explorer.exe`, `SystemInformer.exe`, `MsMpEng.exe`).
   - `Scheduled full scan (hours, 0=off)`: nhập số giờ để tự động chạy quét định kỳ (nhập `0` để tắt).
7. **Đẩy cảnh báo ra ngoài (Webhook & SIEM Syslog)**:
   - `Webhook URL`: nhập URL Webhook HTTP/HTTPS. Plugin tự định dạng JSON phù hợp với:
     - **Discord** (`https://discord.com/api/webhooks/...`)
     - **Slack** (`https://hooks.slack.com/services/...`)
     - **Telegram Bot** (`https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>`)
     - **Microsoft Teams / Mattermost / SIEM** (JSON chuẩn kèm trường `text`).
   - `SIEM Syslog (host:port)`: nhập IP/tên miền máy chủ SIEM (mặc định cổng `514`, giao thức UDP chuẩn RFC 3164).
   - Bấm **Thử gửi / Test Alert** để kiểm tra kết nối ngay lập tức.

---

## 3. Lọc & Sắp xếp thông minh trên tất cả bảng dữ liệu

### 3.1. Sắp xếp & Lọc theo tiêu đề cột
Có mặt trên **Scanner**, **Sysmon**, **Timeline**, **Autoruns**, **Network Intel** và **Server Audit**:
- **Click chuột trái vào tiêu đề cột**: sắp xếp tăng/giảm dần (có mũi tên chỉ hướng).
- **Click chuột phải vào tiêu đề cột**: hiện menu ngữ cảnh gồm:
  - Sắp xếp tăng dần (`A -> Z`) / giảm dần (`Z -> A`).
  - Xóa bộ lọc hiện tại.
  - Chọn nhanh giá trị tiêu biểu của chính cột đó để tạo bộ lọc `tên_cột:giá_trị`.

### 3.2. Cú pháp ô lọc văn bản (Filter Box)
Hỗ trợ gõ nhiều điều kiện cách nhau bởi dấu cách, dùng `tên_cột:giá_trị` và dấu `!` để **loại trừ**:
- Ví dụ ở cửa sổ **Loki Scanner**: `level:alert !svchost` hoặc `signer:unsigned path:\Temp\`
- Ví dụ ở **Sysmon**: `event:1 user:SYSTEM !Windows`
- Ví dụ ở **Network Intel**: `port:443 !Microsoft`
- Ví dụ ở **Server Audit**: `risk:UNSIGNED !System32`

### 3.3. Lọc nhanh ngay trên ô Search chính của System Informer
Khi đang ở màn hình tiến trình chính của System Informer (nếu bật plugin `ToolStatus`), bạn có thể gõ các từ khóa đặc biệt vào ô tìm kiếm của System Informer:
- `!signed` hoặc `unsigned`: chỉ hiện các tiến trình **chưa có chữ ký số tin cậy**.
- `signed`: chỉ hiện tiến trình đã ký tin cậy.
- `alert` / `loki` / `anomaly`: chỉ hiện tiến trình đang bị Loki / Anomaly / Sysmon Watcher đánh dấu cảnh báo.
- `net`: tiến trình đang có kết nối mạng.
- `net:estab` (hoặc `net:established`): tiến trình đang có kết nối TCP `ESTABLISHED`.
- `net:listen`: tiến trình đang mở cổng `LISTEN`.
- `elevated` / `packed`: tiến trình đang chạy quyền cao / bị pack.
- `path:<chuỗi>` / `cmd:<chuỗi>`: lọc theo đường dẫn file hoặc dòng lệnh.
- `-<từ_khóa>`: loại trừ kết quả chứa từ khóa đó.

---

## 4. Hướng dẫn từng công cụ chính

### 4.1. Loki Scanner (Quét chính & Xử lý)
- **Quét ngay (`Scan Now`)**: quét toàn bộ tiến trình đang chạy và bộ nhớ + các thư mục đã cấu hình thêm.
- **Bất thường (`Anomalies`)**: chạy tức thì kiểm tra giả mạo tiến trình hệ thống (`svchost`, `lsass`, `services` sai đường dẫn hoặc sai tiến trình cha), file chưa ký chạy từ thư mục nhạy cảm, vùng nhớ Private RWX và DLL chưa ký.
- **Click chuột phải lên 1 dòng kết quả** để thao tác nhanh:
  - **Đi tới Tiến trình / Thuộc tính / Mở thư mục**.
  - **Quét riêng thư mục chứa file (Loki)**: quét nhanh đúng thư mục nghi vấn không phải quét toàn máy.
  - **Kiểm tra SHA-256 qua VirusTotal Web / VirusTotal API**.
  - **Cô lập / Gỡ chặn mạng (Windows Firewall)**: tạo rule Inbound + Outbound chặn hoàn toàn kết nối của file thực thi đó.
  - **Dump bộ nhớ Tiến trình (Full Minidump)** hoặc **Dump vùng nhớ RWX / Shellcode**.
  - **Tạm dừng / Diệt / Diệt cả cây tiến trình**.
  - **Cách ly file (`Quarantine...`)**: chuyển file vào thư mục Cách ly kèm tệp `.meta` lưu đường dẫn gốc, rule, SHA-256 để có thể khôi phục lại khi cần.
  - **Xuất báo cáo sự cố (HTML)** hoặc **Xuất gói chứng cứ DFIR**.

### 4.2. Sysmon & Windows Event Log Analyzer (`Sysmon...`)
1. Chọn kênh log ở góc trái trên cùng:
   - `Sysmon/Operational` (Event ID 1, 2, 3, 5, 6, 7, 8, 10, 11, 12–14, 15, 19–21, 22, 25...)
   - `Security` (đăng nhập 4624/4625/4648, tạo dịch vụ 4697, tạo tác vụ 4698, xóa log 1102...)
   - `PowerShell/Operational` (Script Block 4104, cảnh báo lệnh mã hóa/tải từ xa...)
   - `System` (Service Install 7045, Driver load...)
2. Nguồn log (`Source`): để trống hoặc bấm **Local** để đọc máy hiện tại; nhập `hostname` / IP máy chủ khác trong mạng để đọc **Remote Event Log**; hoặc bấm **`.evtx...`** để mở file log trích xuất sẵn.
3. Chọn khoảng thời gian (`Time Range`: 15m, 1h, 6h, 24h, 7d, All) — plugin tạo truy vấn **XPath phía server** nên tải rất nhanh dù log lớn.
4. Nút tính năng nổi bật:
   - **Proc Tree...**: dựng cây quan hệ cha–con theo `ProcessGuid` / `ParentProcessGuid` và các sự kiện mạng/file/registry của tiến trình đó.
   - **VT API**: kiểm tra hàng loạt mã băm từ các sự kiện Sysmon qua VirusTotal v3 API.
   - **IOC...**: nạp/đổi nhanh tệp luật IOC tùy chỉnh.

### 4.3. Kiểm tra Bề mặt Máy chủ (`Audit...` / `Server Surface & Module Audit`)
Quét sâu 5 lớp hay bị tấn công trên máy chủ Windows:
1. **Kernel Drivers**: liệt kê toàn bộ driver đang nạp trong kernel (`SystemModuleInformation`), cảnh báo driver chưa ký, driver mất file trên đĩa hoặc nạp ngoài `System32\drivers`.
2. **Loaded Unsigned DLLs**: rà soát DLL chưa ký hoặc DLL nạp từ `\Users\`, `\Temp\`, `\AppData\`, `\ProgramData\`, `\Public\` (DLL Side-Loading / Hijacking).
3. **Named Pipes**: rà soát `\\.\pipe\*` khớp dấu hiệu C2 / di chuyển ngang (`msagent_`, `MSSE-`, `postex_`, `psexesvc`, `paexec`, `remcom`, `meterpreter`...).
4. **LSA / AppInit / Print Monitors**: kiểm tra `Security Packages`, `Authentication Packages`, `Notification Packages`, `AppInit_DLLs` (64 & 32-bit) và Spooler `Print\Monitors`.
5. **Hosts / DNS Cache / Proxy / Root CA**: kiểm tra file `hosts`, cấu hình Proxy/PAC, bộ nhớ đệm DNS cục bộ và phát hiện chứng chỉ Root CA không phải nhà phát hành chuẩn trong `LocalMachine\ROOT`.

### 4.4. Tự khởi động (`Autoruns...` / Persistence Inspector)
- Quét: `Registry Run/RunOnce`, `Winlogon / IFEO`, `Startup Folders`, `Auto-Start Services`, `Scheduled Tasks`, `WMI Subscriptions`.
- Tích `Hide Microsoft signed` để ẩn bớt mục chuẩn Microsoft; kiểm tra chữ ký + SHA-256; bấm `VirusTotal` (dùng API nếu có key hoặc mở web); mở nhanh đúng key trong `RegEdit`; hoặc xóa trực tiếp giá trị Registry độc hại (`Delete Entry...`).

### 4.5. Quarantine Manager, DFIR Evidence Bundle & Incident Report
- **Quarantine (`Quarantine...`)**: xem toàn bộ file đang bị cách ly kèm thông tin đường dẫn gốc, ngày cách ly, rule phát hiện, SHA-256; hỗ trợ **Restore...** về vị trí cũ hoặc **Delete Permanently...**.
- **DFIR Bundle (`DFIR Bundle...`)**: chọn 1 thư mục xuất gói chứng cứ `DFIR_Bundle_<HOST>_<TIME>\` gồm:
  - `LokiAndAnomalyFindings.csv`
  - `SysmonWatcherAlerts.csv`
  - `Timeline.csv`
  - `BundleSummary.txt`
- **HTML Report (`Report...`)**: xuất báo cáo HTML tối giản trực quan gồm thông tin tiến trình mục tiêu, bảng phát hiện Loki/Anomaly, cảnh báo Sysmon liên quan, kết nối mạng và cấu hình persistence đáng ngờ.

---

## 5. Lưu ý an toàn khi vận hành trên máy chủ (Production)

1. Không bật **Auto-suspend ALERT processes** ngay lập tức trên máy chủ production khi chưa tinh chỉnh `Custom IOC` và `--excludeprocess` — nên chạy chế độ theo dõi + gửi cảnh báo Webhook/Syslog trước để tránh ảnh hưởng phần mềm nghiệp vụ hợp lệ.
2. Khi dùng **Isolate Network (Windows Firewall)** hoặc **Quarantine**, luôn kiểm tra đường dẫn tiến trình trước (nhất là nếu phần mềm dùng chung `powershell.exe`, `cmd.exe`, `rundll32.exe` hay dịch vụ hệ thống).
3. Trước khi bấm **Delete Entry...** trong Autoruns, nên mở **RegEdit** hoặc **Export CSV** để lưu dự phòng thông tin giá trị cũ.
