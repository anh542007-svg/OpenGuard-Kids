# Minh chứng thực nghiệm OpenGuard Kids

Các tệp dưới đây ghi nhận kết quả thử nghiệm theo phiên bản tương ứng. Log tổng hợp từ đầu ra Windows được phân biệt với log chạy kiểm thử trực tiếp; dữ liệu lịch sử không được diễn giải thành phép đo mới. Ảnh đã lược bỏ thông tin nhận dạng không cần thiết ở những vị trí được xử lý trước khi bàn giao.

| Nhóm yêu cầu | Minh chứng tiêu biểu |
|---|---|
| F1 – Quản lý thời gian | `F1-3Min-Fresh-Windows.*`, `F1-Group-Budget-Windows.txt`, ảnh ngân sách nhóm và `supplementary/` |
| F2 – Ứng dụng, DNS và SafeSearch | `F2-Notepad-SHA256-Windows.txt`, `merged-windows/F2-Catalog-Windows.txt`, `merged-windows/F2-catalog-redacted.png` và các ảnh báo cáo tại `../docs/latex/assets/` (`f2_catalog_merged.png`, `f2_sha256_reason.png`, `f2_safesearch.png`) |
| F2 – DoH và Proxy | `merged-windows/F2-DoH-Chrome-Windows.txt`, hai ảnh Chrome policy, `F2-Proxy-Windows.txt`, `F2-Proxy-Policy.png` trong cùng thư mục; `Proxy-HTTP-Tests.txt` |
| F3 – Báo cáo, lưu trữ và xóa | `F3-Erasure-Windows.txt`, `F3-Offline-Windows.txt`, `F3-Backup-Offline-Tests.txt`, `F3-Backup-Cleanup-Windows.txt`, `merged-windows/F3-Service-Erasure-Windows.txt` và ảnh F3; `OGK-today.csv`, `OGK-week.csv` trong thư mục `merged-windows/` |
| F4 – Điều khiển và kiểm toán | `F44-Audit-Windows.txt`, `merged-windows/F4-Uninstall-Windows-summary.txt`, `F4-Uninstall-Audit.png` trong cùng thư mục |
| F5 – Bảo mật và TOTP | `F51-Passlib-Windows.txt`, `merged-windows/TOTP-Windows-summary.txt` |
| NT1–NT6 – Minh bạch | `NT1-Session-Windows.txt`, `NT1-Restart-Windows.png`, `NT6-111-Windows.png`, `NT6-Education-Windows.png`, `NT6-OS-Windows-Observation.txt`; các tệp NT1/NT6 trong `merged-windows/` và ảnh giải thích tại `../docs/latex/assets/` (`nt4_web_reason.png`, `nt6_111_offline.png`) |
| Dashboard điện thoại và nghỉ mắt | `merged-windows/LAN-Mobile-Eye-Rest-summary.txt`, `LAN-Server-Windows.png`, `LAN-Mobile-Dashboard.png`, `F3-Eye-Rest-Windows.png` trong cùng thư mục |
| M1–M6 – Kỹ thuật mạng | Ảnh Wireshark và biểu đồ thực nghiệm tại `../docs/latex/assets/` (`m1_wireshark_nxdomain.png`, `m3_opera_vpn_settings.png`, `m3_opera_vpn_chess.png`, `m4_dns_samples.png`, `m4_policy_samples.png`); dữ liệu CSV gốc tại `../docs/latex/data/` |
| Kiểm thử tự động | `../tests/test-results.txt` và `merged-windows/Tests-228-Windows-final.txt` (228/228 đạt trên Windows, 36 tệp); các log cột mốc lịch sử gồm `Tests-Final-Windows.txt`, `Tests-Final-Windows.png`, `merged-windows/Tests-Merged-Windows-final.txt`, `Tests-Build-Patches-summary.txt`, `NT6-Help-Recovery-Tests.txt` và `Proxy-HTTP-Tests.txt` |

## Phạm vi kiểm chứng

Các cột mốc kiểm thử tự động được lưu giữ trung thực theo từng đợt bàn giao: lượt Windows đầu ghi nhận **119/119** kiểm thử đạt (`Tests-Final-Windows.txt`); lượt hợp nhất trước đó ghi nhận **192/193** trường hợp đạt và 1 trường hợp Node bỏ qua (`merged-windows/Tests-Merged-Windows-final.txt`), kèm các lượt bổ sung về cấu trúc script (4), trợ giúp (7) và Proxy đóng gói (12).

Trên phiên bản bàn giao cuối cùng, toàn bộ bộ kiểm thử hợp nhất gồm **36 tệp (`228/228` bài kiểm thử, bao gồm kiểm thử trình khởi chạy `test_launcher.py`)** đã được chạy trực tiếp trên Windows và đạt tuyệt đối (`OK`, 0 lỗi, 0 thất bại, 0 bỏ qua); nhật ký đầy đủ được đồng bộ tại `../tests/test-results.txt` và `merged-windows/Tests-228-Windows-final.txt`.

Dữ liệu định lượng, tiêu chí và giới hạn thực nghiệm được trình bày trong `../docs/BaoCao.pdf` và `../docs/BaoCaoKyThuatMang.pdf`; nhật ký sử dụng AI lưu tại `../docs/AI_USAGE.pdf` (và `../docs/AI_USAGE.md`). Minh chứng không chứa khóa TOTP hay mã khôi phục. Việc xử lý dữ liệu thực nghiệm phải tuân thủ `../docs/PRIVACY.md`.
