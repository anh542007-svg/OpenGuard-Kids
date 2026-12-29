# Hướng Dẫn Kiểm Thử Hệ Thống OpenGuard Kids (OGK)

Tài liệu tổng hợp quy trình vận hành và kiểm thử chương trình **OpenGuard Kids (OGK)** theo hai mô hình: **1 máy (Localhost)** và **2 máy (Máy phụ huynh + Máy trẻ qua LAN / VirtualBox Host-Only)**.

---

## 1. Tổng quan nhanh

| Tiêu chí | Chế độ Đồ họa Hợp nhất (`launcher.py` / `OpenGuardKids.exe`) | Mô hình 1 máy CMD (Localhost) | Mô hình 2 máy Windows Service (LAN) |
|---|---|---|---|
| **Mục đích** | **Test nhanh cho giảng viên / Demo trực quan 1 hoặc 2 máy** (tự quét LAN, nạp mẫu 7 ngày, bật DNS 53, test 70 miền) | Kiểm tra nhanh bằng script trên 1 máy dev | Nghiệm thu đầy đủ Windows Service `OGKLab3` (Session 0, ACL, đa phiên) |
| **Yêu cầu trên máy trẻ** | Chỉ cần `OpenGuardKids.exe` (hoặc `.venv` + `launcher.py`) | Cần Python 3.11+ / `.venv` | **Không cần Python** (chỉ copy thư mục `export\OGK-MayTre`) |
| **Địa chỉ Server** | `https://<IP-LAN>:8444` (máy con **tự động quét LAN** nhận diện) | `https://127.0.0.1:8443` | `https://<IP-LAN>:8444` |
| **Khởi chạy Server** | Chọn **Tôi là Phụ huynh → Bắt đầu máy chủ** | `1-server.cmd` | `2-server-lan.cmd` |
| **Khởi chạy phía trẻ** | Chọn **Tôi là Con em → Quét LAN → Kết nối & Bật bảo vệ** | `3-agent.cmd` (chế độ `demo`) | `1-CAI-HOAC-CAP-NHAT.cmd` (Admin) + `2-MO-KHAY-OGK.cmd` (User thường) |

---

## 1B. Chế độ Kiểm Thử Nhanh Bằng Trình Khởi Chạy Đồ Họa (`launcher.py` / `OpenGuardKids.exe`)

Phương thức này được thiết kế để **giảng viên chấm bài trên thư mục mã nguồn sạch** hoặc **trình diễn trực quan trên 1–2 máy qua mạng LAN** chỉ với một giao diện duy nhất, không cần gõ lệnh thủ công.

### Cách mở Trình khởi chạy
- **Từ thư mục mã nguồn sạch:** Chạy `1-server.cmd` lần đầu để hệ thống tự tạo `.venv` và cài đủ thư viện (có thể nhấn `Ctrl + C` hoặc đóng cửa sổ sau khi cài xong), sau đó chạy:
  ```powershell
  .\.venv\Scripts\python.exe launcher.py
  ```
  *(Nếu thử cả vai trò Con em trên cùng máy từ mã nguồn, cài thêm `.\.venv\Scripts\python.exe -m pip install -r agent\requirements.txt` một lần).*
- **Hoặc từ bản đóng gói độc lập (`OpenGuardKids.exe`):** Build bằng `.\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean ogk-launcher.spec` → chỉ cần chép duy nhất tệp `dist\OpenGuardKids.exe` sang máy Phụ huynh và máy Trẻ (không cần cài Python trên cả 2 máy).

### Thao tác 4 bước (áp dụng cho cả 1 máy lẫn 2 máy LAN)
1. **Mở máy chủ Phụ huynh:**
   - Bấm **Tôi là Phụ huynh** → chọn đúng card mạng IPv4 LAN trong danh sách → bấm **Bắt đầu máy chủ** (lần đầu nhập mật khẩu ≥ 10 ký tự cho tài khoản `phuhuynh`).
   - Khi trạng thái báo **Đang chạy**, máy chủ tự động bật phát sóng nhận diện LAN (UDP `18745`). Bấm **Mở Dashboard** → tạo hồ sơ trẻ và bấm **Tạo mã ghép** (8 ký tự).
   - **Tạo dữ liệu mẫu & Mở khóa tài khoản:** Ngay trên trang Phụ huynh có nút **Nạp dữ liệu mẫu (7 ngày)…** (cho phép chọn đúng hồ sơ muốn nạp mẫu để xem biểu đồ, heatmap, xuất CSV/PDF mà không ảnh hưởng hồ sơ test trực tiếp) và nút **Đặt lại mật khẩu PH…** (mở khóa đăng nhập sau khi thử sai mật khẩu 5 lần).
2. **Kết nối thiết bị Con em (trên máy thứ 2 cùng LAN, hoặc bấm `← Quay lại → Tôi là Con em` ngay trên cùng cửa sổ nếu test 1 máy):**
   - Trang Con em **tự động quét mạng LAN** (hoặc bấm **Quét LAN**) và điền sẵn IP, cổng `8444` cùng dấu vân tay `SHA-256` của máy phụ huynh.
   - Đối chiếu `SHA-256` với màn hình Phụ huynh, nhập **mã ghép 8 ký tự** → bấm **Kết nối & Bật bảo vệ**. Biểu tượng khay OGK và đồng hồ đếm ngược sẽ hiện lên.
   - Ở những lần mở sau, thiết bị đã có `identity.bin` nên chỉ cần bấm **Bật lại bảo vệ (đã ghép)** mà không phải ghép lại mã mới; có nút **Dừng bảo vệ** khi muốn thử kịch bản ngoại tuyến/tắt Agent.
3. **Kiểm thử lọc mạng & Bộ 70 tên miền ngay trên giao diện Con em:**
   - Bấm **Bật lọc web (DNS 53)** (chấp nhận UAC Administrator) để kích hoạt NRPT `127.0.0.1:53`, SafeSearch, chính sách tắt DoH Chrome/Edge và tường lửa chặn rò rỉ DNS `53/853`. Khi kết thúc, bấm **Khôi phục DNS** (hoặc nhấn `Q` ở cửa sổ lọc).
   - Bấm **Test 70 tên miền** để chạy tự động bộ 50 miền chặn + 20 miền giáo dục (`agent/data/dns-tests.csv`), xem ngay kết quả `Chặn đúng: 50/50 • Giáo dục cho phép: 20/20 • Dương tính giả: 0` trong Nhật ký và nhận biên bản `dns-70.csv` trong thư mục dữ liệu.
4. **Dọn sạch về trạng thái ban đầu:**
   - Từ Trang chủ bấm **Gỡ cài đặt… → Xác nhận gỡ cài đặt** (nhớ bấm **Khôi phục DNS** trước nếu đang bật lọc DNS 53) để dừng toàn bộ tiến trình và xóa sạch thư mục dữ liệu cục bộ (`%LOCALAPPDATA%\OGK-Step3`), chỉ giữ lại tệp chương trình ban đầu.

*(Lưu ý phạm vi: Chế độ Launcher chạy tiến trình trong phiên người dùng để thuận tiện trình diễn nhanh. Để kiểm chứng đặc quyền Windows Service `OGKLab3` dưới `LocalSystem`, ACL `ProgramData\OGK-Lab3`, chuyển phiên Switch User và quy trình gỡ Service `3-GO-OGK.cmd` xác thực mật khẩu phụ huynh, sử dụng Mục 3 bên dưới.)*

---

## 2. Quy trình Test 1 Máy (Localhost)

Phù hợp để các thành viên test nhanh giao diện, tạo chính sách, kiểm tra chặn ứng dụng/tên miền trên cùng một máy tính.

### Bước 1: Khởi động Server
1. Chạy file `1-server.cmd` tại thư mục gốc dự án.
   - Lần đầu chạy, script sẽ tự tạo `.venv`, cài thư viện từ `server\requirements.txt` và khởi tạo cơ sở dữ liệu `.lab\server.sqlite3`.
2. Mở trình duyệt truy cập **`https://127.0.0.1:8443`** (chấp nhận cảnh báo chứng chỉ tự ký nội bộ).
3. Đăng nhập bằng tài khoản phụ huynh (`phuhuynh`).
   - *Nếu quên mật khẩu hoặc bị khóa đăng nhập:* chạy `reset-password.cmd` tại thư mục gốc để đặt lại mật khẩu mới.

### Bước 2: Tạo mã ghép thiết bị
1. Trên Dashboard → chọn hoặc tạo hồ sơ trẻ → bấm **Ghép thiết bị mới**.
2. Tích xác nhận đồng ý → bấm **Tạo mã ghép** để nhận mã **8 ký tự** (có hiệu lực 10 phút, dùng 1 lần).

### Bước 3: Chạy Agent thử nghiệm
1. Chạy `3-agent.cmd` tại thư mục gốc (chọn **Yes** khi Windows UAC hỏi quyền Administrator để bật lọc web).
2. Nhập **mã ghép 8 ký tự** vừa tạo và chọn DNS mạng đang dùng (hoặc nhấn Enter nếu script tự phát hiện).
3. Cửa sổ khay OGK sẽ mở lên, hiển thị đồng hồ đếm ngược, trạng thái `đã kết nối` và biểu tượng dưới khay hệ thống.

### Bước 4: Dọn dẹp sau khi test 1 máy (khi muốn ghép lại từ đầu)
1. Bấm **Dừng buổi thử** trên cửa sổ khay OGK.
2. Nếu đã bật lọc web, chạy `14-khoi-phuc-dns.cmd` (**Run as administrator**) để trả DNS về trạng thái bình thường.
3. Chạy `10-dat-lai-agent.cmd` để xóa dữ liệu ghép cặp thử nghiệm cục bộ (`%LOCALAPPDATA%\OGK-Step3`).

---

## 3. Quy trình Test 2 Máy (Máy Phụ Huynh + Máy Trẻ)

Đây là quy trình nghiệm thu chuẩn: máy phụ huynh chạy Server, máy trẻ (`OGK-KID`) chạy bằng gói đóng gói độc lập `OGK-MayTre` với tài khoản Windows chuẩn (không có quyền Admin).

### Phần A: Thao tác trên Máy Phụ Huynh (Server)

1. **Khởi tạo dữ liệu (nếu máy chưa có `.lab\server.sqlite3`):**
   - Chạy `1-server.cmd` một lần để tạo `.venv` và `.lab\server.sqlite3`, sau đó có thể tắt cửa sổ này.
2. **Mở Server ở chế độ LAN:**
   - Chạy `2-server-lan.cmd`.
   - Danh sách IPv4 sẽ hiện ra. Nhập đúng IP kết nối tới máy trẻ (ví dụ `192.168.56.1` nếu dùng VirtualBox Host-Only, hoặc IP Wi-Fi/LAN cùng lớp mạng với máy trẻ).
   - Server sẽ lắng nghe tại `https://<IP>:8444` và xuất chứng chỉ + cấu hình kết nối vào thư mục `export\ket-noi-lab\`.
   - **Lưu ý:** Giữ cửa sổ `2-server-lan.cmd` chạy xuyên suốt quá trình test.
3. **Đóng gói bộ cài cho máy trẻ:**
   - Chạy `dong-goi-may-tre.cmd` (hoặc `dong-goi-may-tre.cmd --skip-build` nếu chưa sửa mã nguồn Python).
   - Đảm bảo thấy thông báo:
     - `Da kem chung chi LAN tu export\ket-noi-lab\.`
     - `Dong goi thanh cong: ...\export\OGK-MayTre`
4. **Tạo mã ghép:**
   - Mở trình duyệt tại `https://<IP>:8444`, đăng nhập phụ huynh → tạo mã ghép **8 ký tự**.

### Phần B: Thao tác trên Máy Trẻ (Client)

> **Quan trọng:** Chỉ cần copy **duy nhất thư mục `export\OGK-MayTre`** sang máy trẻ (không cần copy cả `export`, không cần cài Python). Nếu trên máy trẻ đã có thư mục `OGK-MayTre` cũ, **xóa hẳn thư mục cũ trước khi copy bản mới** để tránh Windows tự sinh các tệp trùng tên `*(2)*`.

1. **Cài đặt hoặc cập nhật Service + Ghép cặp:**
   - Chuột phải vào `1-CAI-HOAC-CAP-NHAT.cmd` trong `OGK-MayTre` → chọn **Run as administrator**.
   - Nếu cài mới lần đầu (hoặc thiết bị vừa bị thu hồi/xóa dữ liệu từ Dashboard), nhập **mã ghép 8 ký tự** và chọn DNS mạng khi được yêu cầu.
   - Script sẽ tự cài đặt/cập nhật vào `C:\Program Files\OGK-Lab3`, thiết lập phân quyền tại `C:\ProgramData\OGK-Lab3`, đăng ký tác vụ đa phiên `OGKLab3-Tray` và khởi động Service `OGKLab3`.
2. **Mở khay OGK (bằng tài khoản trẻ thông thường):**
   - Trong vòng **60 giây** sau khi Service `OGKLab3` chạy, nhấp đúp mở `2-MO-KHAY-OGK.cmd`.
   - Quan sát thông báo Windows *"OGK đang hoạt động"*, biểu tượng khay hệ thống và đồng hồ đếm ngược.
3. **Bật lọc web (nếu kiểm tra chặn tên miền):**
   - Bấm nút **Bật lọc web…** trên cửa sổ khay, hoặc chạy `13-loc-web.cmd` (**Run as administrator**).
4. **Gỡ cài đặt hoàn toàn khi kết thúc test (nếu cần):**
   - Chạy `14-khoi-phuc-dns.cmd` (**Run as administrator**) trước nếu đang bật lọc web.
   - Chạy `3-GO-OGK.cmd` (**Run as administrator**) để dừng Service, xóa tác vụ `OGKLab3-Tray` và dọn sạch `Program Files\OGK-Lab3` cùng `ProgramData\OGK-Lab3`.

---

## 4. Danh sách kịch bản kiểm tra chức năng chính

1. **F1 — Lọc web & DNS:**
   - Thêm tên miền vào danh sách chặn trên Dashboard → bật lọc web trên máy trẻ → truy cập tên miền bị chặn phải bị từ chối và ghi nhận nhật ký trên Dashboard.
   - *(Tùy chọn)* **Proxy HTTP(S) cục bộ `127.0.0.1:18744`:** bật tại Dashboard → Thiết lập quy tắc → Website, nhập luật đường dẫn dạng `tên-miền/đường-dẫn` (không kèm `http://`, ví dụ `example.org/games`) → Lưu chính sách và chờ Tray hiện `Proxy 18744 sẵn sàng`.
     - **Demo nhanh bằng `curl.exe`** (không cần chỉnh Proxy Windows, không dính cache trình duyệt):
       - `curl.exe -x http://127.0.0.1:18744 -i http://example.org/games` → trả về `HTTP/1.0 403` (`OGK: Bi chan theo chinh sach gia dinh.`).
       - `curl.exe -x http://127.0.0.1:18744 -I http://example.org/` → cho phép (`200 OK`).
       - `curl.exe -x http://127.0.0.1:18744 -I https://example.org/` → HTTPS CONNECT chỉ lọc tên miền, không giải mã TLS hay lọc đường dẫn HTTPS.
     - **Demo trên trình duyệt:** bật Manual proxy `127.0.0.1:18744` trong Windows Settings, mở **Tab ẩn danh (`Ctrl + Shift + N`)** để tránh cache cũ, truy cập `http://example.org/games` (bị chặn) và `http://example.org/` (vẫn mở được). Nhớ tắt Manual proxy sau khi thử xong.
2. **F2 — Chặn ứng dụng & Phân nhóm:**
   - Chọn tệp `.exe` hoặc chọn từ mục **"Ứng dụng đã thấy trên máy trẻ"** trên Dashboard để lấy đúng SHA-256 → lưu chính sách → mở app bị chặn trên máy trẻ phải bị đóng kèm thông báo lý do.
   - Đặt ngân sách nhóm (Học tập / Trò chơi) → kiểm tra bộ đếm theo nhóm tăng khi dùng và khóa khi hết ngân sách nhóm.
3. **F3 — Hạn mức thời gian & Offline:**
   - Hạ hạn mức ngày trên Dashboard → đồng hồ đếm ngược đến `00:00` → hết 60s ân hạn lưu bài sẽ hiện màn hình khóa; bấm **+15 phút** trên Dashboard để mở khóa lại.
   - Thử tắt mạng tạm thời trên máy trẻ → bộ đếm vẫn chạy đúng và tự đồng bộ lại khi có mạng.
4. **F5.9 / NT1 — Đa phiên Windows (Switch User) & Chống chạy ngầm:**
   - Chuyển sang tài khoản Windows khác (**Switch User**) → tác vụ `OGKLab3-Tray` tự mở khay ở phiên mới, Service tiếp tục chạy bình thường.
   - Đóng khay (Dừng buổi thử) và không mở lại quá 20 giây → Service `OGKLab3` tự dừng kèm thông báo trên màn hình Windows.
5. **F4.4 / NT5 — Bảo mật & Audit:**
   - Kiểm tra trang `/tai-khoan` của phụ huynh xem nhật ký bảo mật (đổi mật khẩu, khóa đăng nhập, thu hồi thiết bị) và trang `/child/report` của trẻ hiển thị đầy đủ nhật ký thay đổi quy tắc thuộc phạm vi hồ sơ trẻ (bao gồm IP theo nguyên tắc minh bạch NT5), tuyệt đối không lộ các sự kiện bảo mật cấp tài khoản phụ huynh (TOTP, đặt lại mật khẩu, khóa đăng nhập).

---

## 5. Lưu ý & Xử lý lỗi thường gặp

- **Luôn bật Server LAN trước khi cài trên máy trẻ:** Nếu chưa bật `2-server-lan.cmd`, bước ghép cặp trên máy trẻ sẽ báo không kết nối được (`WinError 10061`).
- **Đổi mạng / đổi IP máy phụ huynh:** Chạy lại `2-server-lan.cmd` với IP mới, sau đó chạy lại `dong-goi-may-tre.cmd --skip-build` để cập nhật `ket-noi-lab\` trong `OGK-MayTre`.
- **Copy đè gây lỗi file `*(2)*`:** Luôn **xóa thư mục `OGK-MayTre` cũ** trên máy trẻ trước khi copy bản mới.
- **Máy trẻ báo mất mạng sau khi gỡ/tắt Service:** Do cấu hình DNS lọc web chưa được trả về mặc định → chạy `14-khoi-phuc-dns.cmd` (**Run as administrator**).
- **Cảnh báo lệch giờ (`clock_warning`):** Nếu Dashboard báo giờ máy trẻ lệch > 2 phút, đồng bộ lại giờ trên máy trẻ (`w32tm /resync /force` hoặc chỉnh lại giờ hệ thống).
