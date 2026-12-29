# Mã nguồn LaTeX — Báo cáo OpenGuard Kids

Bộ mã nguồn này biên dịch hai tài liệu tiếng Việt theo phong cách báo cáo HCMUS tham khảo. Hai tài liệu có cùng bìa, tóm tắt, mục lục, đầu trang/chân trang; khác nội dung chính: báo cáo đồ án F1–F5 và báo cáo kỹ thuật M1–M6.

## Biên dịch

Sử dụng TeX Live có hỗ trợ `pdflatex`, tiếng Việt (T5/Babel) và các gói trong `hcmus-report-template.sty`.

- Windows PowerShell: `./build.ps1`
- Linux: `./build.sh`

Mỗi báo cáo được biên dịch hai lượt để cập nhật mục lục và tham chiếu. Kết quả đặt tại `../BaoCao.pdf`, `../BaoCaoKyThuatMang.pdf` và `../AI_USAGE.pdf` (các tệp trung gian `.aux`, `.log`, `.toc`… được dọn tự động sau khi xuất).

## Nội dung

- `main.tex`, `technical.tex`, `ai_usage.tex`: ba tập tin chính (báo cáo đồ án, báo cáo kỹ thuật mạng M1–M6, nhật ký sử dụng AI).
- `preamble.tex`, `hcmus-report-template.sty`: định dạng chung.
- `chapters/`: nội dung có thể sửa riêng từng chương.
- `assets/`: logo, ảnh kiểm thử và biểu đồ.
- `data/`: dữ liệu hiệu năng gốc dùng trong biểu đồ, không tạo số liệu mới.
- `scripts/tao_bieu_do.py`: dựng lại các đồ thị M4 từ CSV (cần matplotlib).

Hai báo cáo PDF được biên dịch trực tiếp từ mã nguồn LaTeX trong thư mục này. Mục 1 của báo cáo chính trình bày phân công và tỷ lệ phân bổ nhiệm vụ; tỷ lệ tự đánh giá đóng góp thực tế cần được nhóm xác nhận.

## Quy tắc dàn trang hình và bảng

Các hình và bảng minh chứng phải nằm trong đúng tiểu mục mà chúng diễn giải.
Sử dụng `[H]` cho hình cần giữ vị trí và `\FloatBarrier` trước khi chuyển tiểu mục.
Khi thay đổi nội dung, biên dịch lại báo cáo chính bằng `build.sh` hoặc
`build.ps1`, kiểm tra trực tiếp các trang chứa hình/bảng và bảo đảm chú thích
không bị đặt sau tiêu đề của tiểu mục kế tiếp.
