# OpenGuard Kids (OGK)

**Đề tài:** Xây dựng ứng dụng hỗ trợ quản lý việc sử dụng máy tính của trẻ em — *"Công cụ đồng hành, không phải phần mềm theo dõi lén"*.\
**Nhóm thực hiện:** Nguyễn Bá Việt Huy (25122050 · `@viethuyadhd-bit`) · Phạm Nguyễn Quốc Vinh (25122057 · `@VinhPhamNgQ`) · Lê Tuấn Anh (25122059 · `@anh542007-svg`) — Khoa Công nghệ Thông tin, Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM.

* **Kho mã nguồn sạch (GitHub):** https://github.com/anh542007-svg/OpenGuard-Kids
* **Video demo thuyết trình (YouTube, có hình sinh viên):** https://youtu.be/f8PfmceSnQg

OpenGuard Kids là hệ thống quản lý thời gian sử dụng, ứng dụng và tên miền trên Windows 10/11 x64 theo kiến trúc client–server gồm Windows Service (`OGKLab3`), giao diện khay minh bạch (Tray UI), DNS proxy cục bộ (`127.0.0.1:53`), Proxy HTTP(S) tùy chọn (`127.0.0.1:18744`), máy chủ FastAPI và Dashboard web hỗ trợ trình duyệt di động. Hệ thống tuân thủ 6 nguyên tắc minh bạch (NT1–NT6), tối thiểu hóa dữ liệu (không chụp màn hình, không ghi phím, không đọc nội dung riêng tư, không giải mã TLS) và chỉ triển khai trên thiết bị có sự đồng ý của chủ sở hữu.

---

## 1. Cấu trúc thư mục

```text
OGK/
├── agent/          # Windows Service, Tray UI, bộ đếm đơn điệu, kiểm soát app & DNS/HTTP(S) proxy
├── server/         # Máy chủ FastAPI, SQLite, migration, xác thực, báo cáo & nhật ký kiểm toán
├── dashboard/      # Giao diện web phụ huynh (hỗ trợ di động) và trang minh bạch cho trẻ
├── lab/            # Kịch bản cài/gỡ Windows Service, bật lọc web (NRPT/tường lửa) và công cụ đo
├── tests/          # 36 tệp kiểm thử tự động (228/228 đạt trên Windows) & tests/test-results.txt
├── evidence/       # Minh chứng thực nghiệm trên Windows (log, ảnh chụp, CSV)
├── docs/           # Báo cáo chính, báo cáo kỹ thuật mạng M1–M6, PRIVACY, THREATMODEL, AI_USAGE, LaTeX & CSV đo M4
├── launcher.py     # Trình khởi chạy đồ họa hợp nhất (Phụ huynh + Con em, tự quét LAN, nạp mẫu, test 70 miền)
└── README.md       # Hướng dẫn cài đặt và vận hành nhanh trong 15 phút
```

---

## 2. Yêu cầu môi trường

* **Hệ điều hành:** Windows 10/11 (64-bit).
* **Python:** Python 3.11+ (x64, khuyến nghị 3.11 hoặc 3.12 kèm Python Launcher `py`).
* **Quyền & mạng:** Kết nối Internet lần đầu để cài thư viện từ `requirements.txt`; PowerShell và quyền Administrator khi cài đặt Windows Service hoặc bật lọc DNS.
* **Tài khoản trẻ:** Tài khoản Windows chuẩn (không thuộc nhóm Administrators) khi triển khai thực tế.

---

## 3. Hướng dẫn cài đặt và chạy thử trên máy sạch (dưới 15 phút)

### Cách nhanh nhất (Khuyên dùng khi chấm thử 1 máy hoặc 2 máy LAN): Trình khởi chạy đồ họa `launcher.py` / `OpenGuardKids.exe`

Nếu giảng viên muốn kiểm thử nhanh toàn bộ tính năng mà không cần gõ từng lệnh CMD/PowerShell:

1. **Khởi tạo môi trường 1 lần** (nếu chạy từ mã nguồn sạch chưa có `.venv`): chạy `1-server.cmd` một lần để tự tạo `.venv` rồi đóng cửa sổ CMD đó lại (hoặc chạy trực tiếp `dist\OpenGuardKids.exe` nếu dùng bản đóng gói sẵn, không cần Python).
2. Mở giao diện đồ họa bằng lệnh:
   ```powershell
   .\.venv\Scripts\python.exe launcher.py
   ```
3. **Vai trò Phụ huynh:** Bấm **Tôi là Phụ huynh** → chọn card mạng IPv4 LAN → **Bắt đầu máy chủ** (lần đầu nhập mật khẩu ≥ 10 ký tự cho tài khoản `phuhuynh`) → bấm **Mở Dashboard** để tạo hồ sơ và mã ghép 8 ký tự. Có sẵn nút **Nạp dữ liệu mẫu (7 ngày)…** để kiểm tra ngay biểu đồ, bản đồ nhiệt và xuất CSV/PDF, cùng nút **Đặt lại mật khẩu PH…**.
4. **Vai trò Con em (ngay trên cùng máy hoặc sang máy thứ 2 cùng mạng LAN):** Bấm **Tôi là Con em** → trình khởi chạy **tự động quét LAN** và điền sẵn IP + cổng `8444` + dấu vân tay SHA-256 của máy chủ phụ huynh → đối chiếu SHA-256, nhập mã ghép 8 ký tự → bấm **Kết nối & Bật bảo vệ**. Trang Con em tích hợp sẵn nút **Bật lọc web (DNS 53)**, **Khôi phục DNS**, **Test 70 tên miền** (`50/50` chặn, `20/20` giáo dục) và hỗ trợ **Bật lại bảo vệ (đã ghép)** ở các lần mở sau.

---

### Quy trình chuẩn bằng kịch bản dòng lệnh & Windows Service

### Bước 1: Khởi động Server và tạo tài khoản phụ huynh (\~3 phút)

1. Mở thư mục gốc dự án và chạy **`1-server.cmd`**.
   * Lần đầu chạy, kịch bản tự tạo môi trường ảo `.venv`, cài thư viện, khởi tạo cơ sở dữ liệu SQLite cùng chứng chỉ TLS tự ký tại `.lab/`.
   * Khi được hỏi, nhập mật khẩu cho tài khoản phụ huynh mặc định **`phuhuynh`** (tối thiểu **10 ký tự**). Gói mã nguồn không lưu sẵn mật khẩu cố định, khóa riêng hay cơ sở dữ liệu vận hành.
2. Mở trình duyệt truy cập **`https://127.0.0.1:8443`** (chấp nhận cảnh báo chứng chỉ tự ký cục bộ trong môi trường lab) và đăng nhập bằng tài khoản **`phuhuynh`**.
3. Trên Dashboard, tạo hồ sơ trẻ (hoặc dùng hồ sơ sẵn có), tích xác nhận đồng ý và bấm **Tạo mã ghép** để nhận mã **8 ký tự** (dùng 1 lần, hiệu lực 10 phút).

*(Mẹo vận hành: Có thể đổi mật khẩu trực tiếp trên web tại mục **Tài khoản → Đổi mật khẩu** (`/tai-khoan`), bật xác thực hai yếu tố TOTP, hoặc dùng `reset-password.cmd` tại thư mục gốc nếu quên mật khẩu.)*

### Bước 2: Chạy Agent — Chọn 1 trong 2 chế độ

#### Cách A — Chạy nhanh trên 1 máy (Chế độ trình diễn, \~2 phút)

Phù hợp để kiểm tra nhanh Dashboard, đếm giờ, cảnh báo 10/5/1 phút, ân hạn 60 giây, chặn ứng dụng và báo cáo mà không cần cài Windows Service:

1. Chạy **`3-agent.cmd`** tại thư mục gốc (chọn Yes nếu được hỏi quyền quản trị để bật lọc web).
2. Nhập **mã ghép 8 ký tự** vừa tạo trên Dashboard và chọn DNS nguồn (hoặc nhấn Enter theo mặc định).
3. Cửa sổ khay OGK hiển thị đồng hồ đếm ngược, trạng thái kết nối và biểu tượng khay hệ thống.

*(Lưu ý: Chế độ trình diễn dùng DNS cổng 1053, không chạy song song với Tray của Windows Service.)*

#### Cách B — Triển khai đầy đủ Windows Service cổng 53 (\~10 phút)

1. Chạy **`build-service.cmd`** để đóng gói `OGKAgent.exe` và `OGKService.exe`.

2. Mở **PowerShell với quyền Administrator** tại thư mục gốc và chạy:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   $env:OGK_DATA = "$PWD\.lab"
   .\install-service.ps1
   ```

   * Nếu cài cho tài khoản Windows thường cụ thể, truyền thêm `-TrayAccount 'TENMAY\TenNguoiDungThuong'`.
   * Nhập **mã ghép 8 ký tự** từ Dashboard khi được yêu cầu.

3. Mở giao diện khay trong phiên người dùng tương tác (PowerShell thường):

   ```powershell
   & "$env:ProgramFiles\OGK-Lab3\OGKAgent.exe" tray
   ```

4. Khi khay báo đã kết nối, chạy **`13-loc-web.cmd`** bằng quyền Administrator để bật lọc DNS (`127.0.0.1:53` qua NRPT + tường lửa chặn DNS ngoài cổng 53/853). Ở chế độ Windows Service, nút *Dừng buổi thử* được ẩn trên giao diện trẻ để bảo đảm tính nhất quán kiểm soát.

5. Trước khi dừng Service, luôn khôi phục DNS bằng phím `Q` trong cửa sổ lọc hoặc chạy **`14-khoi-phuc-dns.cmd`** (Administrator).

---

## 4. Triển khai 2 máy qua mạng LAN

1. **Trên máy phụ huynh (Server):** Tắt `1-server.cmd`, chạy **`2-server-lan.cmd`** và chọn địa chỉ IPv4 mạng LAN/Host-Only. Server lắng nghe HTTPS tại `https://<IP-LAN>:8444` (hỗ trợ mở Dashboard trên trình duyệt điện thoại cùng mạng) và xuất chứng chỉ công khai vào `export\ket-noi-lab\`.
2. **Đóng gói cho máy trẻ:** Chạy **`dong-goi-may-tre.cmd`** (hoặc `dong-goi-may-tre.cmd --skip-build` nếu chỉ đổi IP mạng) để tạo gói độc lập tại `export\OGK-MayTre` (máy trẻ không cần cài Python).
3. **Trên máy trẻ:** Copy riêng thư mục `OGK-MayTre` (không copy `.lab` hay khóa riêng), chạy **`1-CAI-HOAC-CAP-NHAT.cmd`** bằng quyền Administrator để cài dịch vụ & ghép mã, sau đó chạy **`2-MO-KHAY-OGK.cmd`** trong phiên tài khoản trẻ. Khi cần gỡ hợp pháp, chạy `14-khoi-phuc-dns.cmd` rồi **`3-GO-OGK.cmd`** (Administrator, yêu cầu xác thực mật khẩu phụ huynh).

Chi tiết kịch bản bấm tay 1 máy và 2 máy xem tại [`docs/HUONG_DAN_TEST.md`](docs/HUONG_DAN_TEST.md).

---

## 5. Lọc mạng, Báo cáo và Bảo mật nổi bật

* **DNS Proxy cục bộ (`127.0.0.1:53`):** Danh mục 440 tên miền (6 nhóm, chính sách mặc định cho trẻ 6–11 tuổi), cưỡng chế SafeSearch cho **Google, Bing và DuckDuckGo**, chặn **12 điểm cuối DoH** phổ biến kết hợp chính sách trình duyệt (`DnsOverHttpsMode=off`, `BuiltInDnsClientEnabled=false`) và luật tường lửa chặn truy vấn DNS ra ngoài qua UDP/TCP cổng 53 và DoT cổng 853.

* **Proxy HTTP(S) cục bộ tùy chọn (`127.0.0.1:18744`):** Bật tại *Dashboard → Thiết lập quy tắc → Website* để lọc đường dẫn HTTP và tên miền HTTPS `CONNECT` mà **không giải mã TLS** và không lưu lịch sử URL. Kiểm tra nhanh với luật `example.org/games`:

  ```powershell
  curl.exe -x http://127.0.0.1:18744 -i http://example.org/games
  curl.exe -x http://127.0.0.1:18744 -I http://example.org/
  curl.exe -x http://127.0.0.1:18744 -I https://example.org/
  ```

  *(Lưu ý: Chỉ ứng dụng cấu hình dùng proxy mới đi qua cổng `18744`; tắt cấu hình proxy trình duyệt trước khi tắt Proxy/Service.)*

* **Báo cáo & Minh bạch:** Biểu đồ ngày/tuần, top 10 ứng dụng và tên miền, xuất báo cáo **CSV chuẩn UTF-8** và nút **In / Lưu PDF** trực tiếp trên trình duyệt; tự động dọn dữ liệu quá 90 ngày và xóa triệt để dữ liệu trên cả Server lẫn bộ đệm Agent (trực tuyến và ngoại tuyến kết nối lại).

* **Bảo mật:** Băm mật khẩu `Passlib scrypt`, khóa tạm 15 phút sau 5 lần sai, giới hạn tần suất theo IP, TOTP 2FA + mã khôi phục, đổi mật khẩu web có kiểm toán, cookie `HttpOnly/Secure/SameSite=Lax`, bảo vệ CSRF, TLS 1.2/1.3 + ghim chứng chỉ SHA-256, chữ ký chính sách Ed25519, mã hóa AES-GCM 4 trường nhạy cảm, Windows DPAPI và ACL chỉ cho `SYSTEM`/`Administrators` ghi.

---

## 6. Chạy bộ kiểm thử tự động

Sau khi khởi tạo `.venv` (qua `1-server.cmd` hoặc cài `server/requirements.txt` và `agent/requirements.txt`), chạy toàn bộ bộ kiểm thử bằng PowerShell tại thư mục gốc:

```powershell
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
.\.venv\Scripts\python.exe -X utf8 -m unittest discover -s tests -v
```

* **Kết quả kiểm thử hợp nhất trên Windows:** **228/228 bài kiểm thử đạt** (`OK`, 0 lỗi, 0 thất bại, 0 bỏ qua trên 36 tệp kiểm thử; gồm đầy đủ unit test và kịch bản tích hợp HTTPS/DNS/Proxy/ACL/Watchdog/Đa phiên/TOTP/Đổi mật khẩu/Launcher & LAN Discovery).
* Nhật ký chạy đầy đủ trên Windows lưu tại [`tests/test-results.txt`](tests/test-results.txt) và [`evidence/merged-windows/Tests-228-Windows-final.txt`](evidence/merged-windows/Tests-228-Windows-final.txt).

---

## 7. Bảo trì và gỡ cài đặt

* **Khôi phục DNS:** Chạy `14-khoi-phuc-dns.cmd` (Administrator) trước khi dừng Service hoặc khi cần trả mạng về mặc định.
* **Cập nhật bản build mới:** Dùng `update-service.ps1` (Administrator), kiểm tra khay kết nối lại rồi mới bật lọc web.
* **Gỡ cài đặt hợp pháp:** Chạy `uninstall-service.ps1` (hoặc `3-GO-OGK.cmd` trong gói máy trẻ) với quyền Administrator — kịch bản bắt buộc xác thực mật khẩu phụ huynh và thu hồi thiết bị trên Server trước khi dừng Service, gỡ luật NRPT/tường lửa và xóa dữ liệu cục bộ.
* **Đặt lại môi trường thử:** Dùng `10-dat-lai-agent.cmd` cho chế độ trình diễn và `reset-password.cmd` khi cần đặt lại mật khẩu tài khoản phụ huynh trên Server.
* **Đóng gói mã nguồn sạch nộp bài / đẩy Git:** Chạy `DONG-GOI-NOP-BAI.cmd` (`lab/export-clean-submission.ps1`) để tự động tạo thư mục sạch `export\OGK-NopBai-Sach\` và tệp nén `export\OGK-NopBai-Sach.zip` đã loại bỏ `.venv/`, `.lab/`, tệp build tạm và kiểm tra không rò rỉ dữ liệu nhạy cảm.
* Các thư mục `.lab/`, `.venv/`, `dist/`, `build/`, `export/` sinh ra lúc chạy không thuộc mã nguồn phân phối; không chia sẻ cơ sở dữ liệu vận hành hoặc khóa riêng.

---

## 8. Hồ sơ và tài liệu kèm theo

| Tài liệu | Nội dung |
| --- | --- |
| [`docs/BaoCao.docx`](docs/BaoCao.docx) · [`docs/BaoCao.pdf`](docs/BaoCao.pdf) | Báo cáo chính đồ án (phân tích, thiết kế, phân công nhóm, kết quả kiểm thử 228/228, **link Video Demo YouTube** & **link GitHub**) |
| [`docs/BaoCaoKyThuatMang.pdf`](docs/BaoCaoKyThuatMang.pdf) | Phụ lục kỹ thuật mạng và hệ thống bắt buộc (M1–M6) |
| [`docs/PRIVACY.md`](docs/PRIVACY.md) | Bảng dữ liệu – mục đích – thời hạn lưu – quyền xem và bản dành cho trẻ đọc |
| [`docs/THREATMODEL.md`](docs/THREATMODEL.md) | Mô hình mối đe dọa STRIDE (17 kịch bản) và đối chiếu chọn lọc OWASP ASVS 5.0.0 |
| [`docs/AI_USAGE.pdf`](docs/AI_USAGE.pdf) · [`docs/AI_USAGE.md`](docs/AI_USAGE.md) | Nhật ký và khai báo sử dụng công cụ AI kèm phương pháp kiểm chứng (bản PDF chuẩn HCMUS và Markdown) |
| [`docs/HUONG_DAN_TEST.md`](docs/HUONG_DAN_TEST.md) | Hướng dẫn chạy thực nghiệm chi tiết theo mô hình 1 máy và 2 máy LAN |
| [`evidence/README.md`](evidence/README.md) | Danh mục minh chứng thực nghiệm chạy trên Windows (log, ảnh, CSV) |
| [`docs/latex/README.md`](docs/latex/README.md) | Mã nguồn LaTeX và tập dữ liệu đo hiệu năng gốc M4 (`docs/latex/data/`) |

---

## 9. Phạm vi sử dụng hợp pháp

OpenGuard Kids được xây dựng cho mục đích học thuật và hỗ trợ gia đình đồng hành minh bạch cùng trẻ trên thiết bị thuộc quyền sở hữu hợp pháp. Không sử dụng phần mềm để theo dõi bí mật người trưởng thành hoặc thử nghiệm trên trẻ em thật và thiết bị của bên thứ ba khi chưa có sự đồng ý.