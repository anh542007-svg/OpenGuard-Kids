# Nhật ký và Khai báo Sử dụng Công cụ Trí tuệ Nhân tạo (AI)

## 1. Công cụ, mục đích và phạm vi sử dụng

Trong quá trình thực hiện đồ án **OpenGuard Kids**, nhóm sử dụng các công cụ AI sau ở vai trò hỗ trợ kỹ thuật và biên tập:

* **ChatGPT (OpenAI):** hỗ trợ phân tích yêu cầu đề bài, rà soát và gỡ lỗi mã nguồn, thiết kế ca kiểm thử, phân tích số liệu thực nghiệm và dựng khung tài liệu LaTeX/Markdown.
* **Gemini (Google):** hỗ trợ rà soát tổng thể hồ sơ bàn giao, đối chiếu chéo minh chứng thực nghiệm (`/evidence`), chuẩn hóa tài liệu kỹ thuật (`THREATMODEL.md`, `HUONG_DAN_TEST.md`, `AI_USAGE.md`, `README.md`) và biên tập hoàn thiện báo cáo.

Nhóm trực tiếp triển khai, chạy thử nghiệm trên môi trường Windows, thu thập toàn bộ log/ảnh chụp thực tế, kiểm chứng lại mọi đoạn mã do AI gợi ý và chịu hoàn toàn trách nhiệm học thuật cũng như kỹ thuật đối với sản phẩm bàn giao.

## 2. Nhật ký sử dụng AI theo hạng mục công việc

> *Lưu ý:* Bảng dưới đây tổng hợp đầy đủ phạm vi sử dụng AI và cách tự kiểm chứng của **cả 3 thành viên** theo từng phân hệ. Khi đóng gói nộp bài (`nhat_ki_ai.zip`), thư mục `phu_luc_log_phien_lam_viec_tieu_bieu/` đính kèm các bản ghi phiên kỹ thuật & sổ tay gỡ lỗi gốc tiêu biểu còn lưu trữ được để minh chứng bổ sung mà không thay thế bản khai báo chung này.

| Giai đoạn / Phạm vi | Nội dung AI hỗ trợ | Cách nhóm tự kiểm chứng |
|---|---|---|
| **F1 – Thời gian sử dụng & Ngân sách nhóm** *(Tuấn Anh)* | Đối chiếu bộ đếm đơn điệu (`time.monotonic()`), nhận diện ứng dụng UWP (`ApplicationFrameHost.exe` → `CoreWindow`), quét tiến trình theo ngân sách nhóm, định dạng `MM:SS` và viết unit test | Chạy bộ kiểm thử tự động trên Windows; thực nghiệm trực tiếp trên Agent DEMO & Windows Service xác nhận hạn mức 3 phút, 60 phút, idle/khóa màn hình, cảnh báo 10/5/1 phút, ân hạn 60 s, lùi đồng hồ 3 giờ và 2 nhóm Học tập/Trò chơi độc lập (`evidence/F1-*`, `evidence/supplementary/f1_*`). |
| **F2 & NT6 – Ứng dụng, DNS Proxy, DoH & Trợ giúp 111** *(Quốc Vinh, Tuấn Anh, Việt Huy)* | Rà soát lọc DNS, danh mục ứng dụng kèm SHA-256, mở rộng SafeSearch (Google, Bing, DuckDuckGo), chặn 12 điểm cuối DoH, quy tắc tường lửa Windows chặn DNS cổng `53/853` (`lab/web-session.ps1`), thiết kế Proxy HTTP(S) cục bộ không giải mã TLS (`127.0.0.1:18744`) và cơ chế trợ giúp 111 ngoại tuyến | Thực nghiệm Windows xác nhận chặn ứng dụng đổi tên theo SHA-256, danh mục 7 ứng dụng, Chrome policy + 3 truy vấn NXDOMAIN, Proxy HTTP(S) 4/4 tình huống `curl.exe`, ảnh Cổng giáo dục `moet.gov.vn` và hướng dẫn 111 ngoại tuyến khi khóa; vượt qua toàn bộ kiểm thử tự động liên quan (`evidence/F2-*`, `evidence/merged-windows/F2-*`, `NT6-*`). |
| **F3 – Lược đồ, Lưu trữ 90 ngày, Xóa dữ liệu & Xuất báo cáo** *(Tuấn Anh)* | Chuẩn hóa lược đồ 7 trường `event_log`, bảng chống trùng `event_receipt`, vòng đời 90 ngày, cơ chế xóa trực tuyến/ngoại tuyến, dọn sao lưu SQLite v7 cũ, đối chiếu xuất CSV UTF-8 và bổ sung nút In/Lưu báo cáo PDF | Thực nghiệm xóa triệt để trên cả Agent DEMO và Windows Service (trực tuyến & ngoại tuyến kết nối lại, biên nhận chờ `0 → 1 → 0`, hồ sơ đối chứng giữ nguyên); đối chiếu tệp `OGK-today.csv` và `OGK-week.csv` (213 giây, 7 lượt chặn); chạy test giao diện nút in PDF. |
| **F4–F5 & NT1 – Bảo mật, Kiểm toán, Đa phiên & Gỡ cài đặt** *(Việt Huy, Quốc Vinh)* | Rà soát phân quyền chống IDOR, nhật ký kiểm toán tách phạm vi hồ sơ trẻ/tài khoản, `Passlib scrypt`, TOTP 2FA, bổ sung đổi mật khẩu trên web (`/tai-khoan/password`), luồng xác thực trước khi gỡ (`uninstall-service.ps1`), đa phiên Windows (Switch User), watchdog và ẩn nút dừng buổi thử ở chế độ Windows Service | Thực nghiệm gỡ cài đặt trên Windows (sai mật khẩu HTTP 401 giữ nguyên Service, đúng mật khẩu thu hồi thiết bị và trả `OGK_NRPT_RULES=0`), chuyển phiên Windows 2 chiều và tự dừng Service sau ~20,5–21 s khi mất khay; kiểm tra ACL và chạy đầy đủ bộ kiểm thử bảo mật HTTPS/CSRF/TLS/AES-GCM trên Windows. |
| **Tích hợp, Trình khởi chạy & Kiểm thử hồi quy** *(Cả nhóm: Việt Huy, Quốc Vinh, Tuấn Anh)* | Giải quyết xung đột khi hợp nhất các nhánh chức năng, nâng cấp trình khởi chạy đồ họa hợp nhất (`launcher.py` / `OpenGuardKids.exe`: tự nhận diện LAN UDP, hộp thoại nạp dữ liệu mẫu 7 ngày, đặt lại mật khẩu PH, bật lọc DNS 53, kiểm thử 70 miền, `tests/test_launcher.py`), rà soát lỗi biên và kiểm tra sạch dữ liệu trước khi đóng gói | Chạy toàn bộ bộ kiểm thử tự động hợp nhất trực tiếp trên Windows đạt **228/228 bài kiểm thử (`OK`, 0 lỗi, 0 thất bại, 0 bỏ qua trên 36 tệp)**; lưu nhật ký gốc tại `../tests/test-results.txt` (đồng bộ bản lưu tại `../evidence/merged-windows/Tests-228-Windows-final.txt`). |
| **Tài liệu, Báo cáo & Đóng gói nộp bài** *(Cả nhóm)* | Hỗ trợ biên tập báo cáo chính (`BaoCao.docx` / `BaoCao.pdf` kèm link Video Demo YouTube & GitHub), báo cáo kỹ thuật mạng (`BaoCaoKyThuatMang.pdf`), nhật ký sử dụng AI (`AI_USAGE.pdf` / `AI_USAGE.md`), bảng STRIDE/OWASP ASVS (`THREATMODEL.md`), chính sách riêng tư (`PRIVACY.md`), hướng dẫn triển khai/kiểm thử (`HUONG_DAN_TEST.md`, `README.md`), rà soát `evidence/README.md` và kịch bản xuất gói nộp sạch (`lab/export-clean-submission.ps1`) | Nhóm tự đối chiếu từng số liệu với đề bài, mã nguồn thực tế, log PowerShell, tệp CSV và ảnh chụp Windows; biên dịch lại cả 3 tệp PDF từ LaTeX để kiểm tra bố cục, giới hạn trang (≤ 30 trang với báo cáo chính), bảng và chú thích hình; đối chiếu các chuẩn RFC, OWASP và văn bản pháp lý chính thức. |

## 3. Phương pháp kiểm chứng và nguyên tắc học thuật

* **Không tạo dữ liệu hoặc minh chứng giả bằng AI:** Toàn bộ ảnh chụp màn hình, tệp bắt gói Wireshark, tệp CSV đo hiệu năng M4 (`docs/latex/data/`), báo cáo CSV và nhật ký thực nghiệm đều do thành viên nhóm chạy trực tiếp trên máy Windows thật. Một số nhật ký văn bản được lược bỏ tên người dùng, đường dẫn cá nhân hoặc mã thiết bị nhằm đảm bảo quyền riêng tư nhưng giữ nguyên toàn bộ kết quả kỹ thuật.
* **Tách bạch rõ mức độ kiểm chứng:** Nhóm phân biệt giữa kết quả kiểm thử tự động (228/228 bài trên 36 tệp tại Windows), thực nghiệm vận hành trực tiếp trên Windows Service/Agent, phép đo hiệu năng 30 mẫu (M4 — chỉ áp dụng cho DNS proxy, không suy rộng sang HTTP(S) proxy) và các giới hạn kỹ thuật chưa thể ngăn triệt để (như Opera VPN, tài khoản Administrator, Safe Mode hay boot USB). Chi tiết đối chiếu xem tại `../evidence/README.md`, `BaoCao.pdf` và `BaoCaoKyThuatMang.pdf`.
* **Bảo mật và tuân thủ pháp lý:** Không đưa khóa bí mật, mật khẩu thật, mã khôi phục TOTP, cơ sở dữ liệu vận hành (`.lab/`) hay dữ liệu trẻ em thật vào hồ sơ nộp. Các nội dung tham chiếu Luật Trẻ em, Luật Bảo vệ dữ liệu cá nhân và Nghị định hướng dẫn do AI hỗ trợ tra cứu chỉ mang tính tham khảo học thuật, không thay thế thẩm định pháp lý chính thức.

## 4. Xác nhận của nhóm thực hiện

Các thành viên xác nhận nội dung khai báo trên phản ánh trung thực phạm vi sử dụng AI và tự chịu trách nhiệm đối với toàn bộ mã nguồn, kết quả kiểm thử và báo cáo bàn giao:

* **Nguyễn Bá Việt Huy** — MSSV: `25122050` · GitHub: `viethuyadhd-bit`
* **Phạm Nguyễn Quốc Vinh** — MSSV: `25122057` · GitHub: `VinhPhamNgQ`
* **Lê Tuấn Anh** — MSSV: `25122059` · GitHub: `anh542007-svg`