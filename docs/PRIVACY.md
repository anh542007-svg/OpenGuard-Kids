# OpenGuard Kids — Chính sách quyền riêng tư và xử lý dữ liệu

## 1. Phạm vi và nguyên tắc

OpenGuard Kids (OGK) hỗ trợ gia đình quản lý việc sử dụng máy tính của trẻ. Việc cài đặt và ghép thiết bị phải được thông báo, có sự đồng ý của người có thẩm quyền và thực hiện minh bạch. Phạm vi thực nghiệm sử dụng hồ sơ mô phỏng và thiết bị được phép, không thu dữ liệu của trẻ thật.

OGK sử dụng tên tệp thực thi và tên miền để áp dụng quy tắc và tổng hợp thời lượng. Không lưu lịch sử URL đầy đủ, nội dung trang web/tài liệu, nội dung gõ phím, tin nhắn, ảnh màn hình, âm thanh hay vị trí. Truy vấn DNS được xử lý để phân giải hoặc lọc miền; tên miền được lưu trong sự kiện hoạt động là miền đăng ký (eTLD+1). Lượt hỏi DNS không đồng nghĩa với lượt truy cập trang web. Không gửi báo cáo hoạt động cho dịch vụ phân tích bên thứ ba. DNS chuyển tiếp có thể nhận truy vấn cần phân giải theo chức năng DNS thông thường.

Khung pháp lý tham chiếu: [Luật Trẻ em (108/VBHN-VPQH)](https://vanban.chinhphu.vn/?docid=215227&pageid=27160), [Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15](https://vanban.chinhphu.vn/?docid=214590&pageid=27160), [Nghị định 356/2025/NĐ-CP](https://vanban.chinhphu.vn/?docid=216387&pageid=27160). Mã ghép thể hiện cấp quyền kỹ thuật, không thay thế đầy đủ việc xác lập căn cứ xử lý và sự đồng ý theo quy định hiện hành. Đồ án không tuyên bố chứng nhận tuân thủ pháp luật.

## 2. Dữ liệu sự kiện hoạt động (F3)

| Trường | Mục đích | Thời hạn lưu | Ai được xem |
|---|---|---|---|
| `ts` | Xác định thời điểm, kỳ báo cáo và hạn lưu sự kiện | 90 ngày | Phụ huynh sở hữu hồ sơ; trẻ xem báo cáo của mình; Server và Agent xử lý theo chức năng |
| `device_id` | Gắn sự kiện với thiết bị đã ghép | 90 ngày trong sự kiện | Phụ huynh quản lý thiết bị; Server và Agent; không cần hiển thị ID kỹ thuật trong báo cáo trẻ |
| `child_id` | Gắn sự kiện với đúng hồ sơ | 90 ngày trong sự kiện | Server, phụ huynh sở hữu hồ sơ; trẻ chỉ xem hồ sơ được cấp quyền |
| `type` | Phân biệt sử dụng, chặn, cảnh báo, khóa và yêu cầu | 90 ngày | Phụ huynh và trẻ xem thông tin phù hợp; Server và Agent |
| `subject` | Tên ứng dụng `.exe` hoặc miền đăng ký; để trống đối với sự kiện trạng thái không cần đối tượng | 90 ngày | Phụ huynh và trẻ xem báo cáo; Server và Agent |
| `duration_sec` | Thời lượng ứng dụng tính bằng giây; các sự kiện không phải `app_stop` có giá trị 0 | 90 ngày | Phụ huynh và trẻ xem báo cáo; Server và Agent |
| `policy_id` | Đối chiếu phiên bản chính sách tại thời điểm xảy ra sự kiện | 90 ngày | Server và Agent; phụ huynh xem phiên bản chính sách |

Các loại sự kiện theo F3: `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`. Bảng `event_log` chỉ chứa bảy trường trên; ràng buộc CHECK giới hạn chín loại sự kiện. Khóa giao thức và cảnh báo vận hành được lưu riêng:

| Bảng / trường | Mục đích | Thời hạn lưu | Ai được xem |
|---|---|---|---|
| `event_receipt.device_id`, `batch_key`, `ts` | Chống ghi trùng khi gửi lại; khóa chính `(device_id,batch_key)` | 90 ngày | Server xử lý đồng bộ; không hiển thị trong báo cáo sử dụng |
| `clock_warning.device_id`, `ts`, `policy_id` | Ghi nhận cảnh báo sai lệch đồng hồ phục vụ F1/M6 | 90 ngày | Server xử lý; phụ huynh sở hữu thiết bị xem cảnh báo phù hợp |

Server xác thực thiết bị để gán `device_id` và `child_id`, kiểm tra trường bắt buộc, kiểu sự kiện, tên ứng dụng, miền đăng ký và giới hạn thời lượng; không chấp nhận URL đầy đủ trong sự kiện. Khóa truyền `key` được lưu trong `event_receipt`, còn `clock_drift` được phân luồng vào `clock_warning` và không nằm trong bảng hoạt động. Sự kiện quá 90 ngày không được nhập lại. Agent lưu hàng đợi khi ngoại tuyến, gửi theo lô và xóa bản ghi đã được Server xác nhận.

## 3. Dữ liệu tài khoản, chính sách và quản trị

Các trường được nhóm theo mục đích và cùng vòng đời. "Server" là tiến trình ứng dụng được cấp quyền, không đồng nghĩa mọi tài khoản quản trị đều có quyền xem nội dung. Quản trị viên bảo trì chỉ có giao diện trạng thái/tổng số; quyền truy cập trực tiếp hệ điều hành hoặc database phụ thuộc ACL và vai trò vận hành. Không cung cấp báo cáo của hồ sơ khác cho phụ huynh hoặc trẻ.

| Bảng / trường | Mục đích | Thời hạn lưu | Ai được xem |
|---|---|---|---|
| `parent.id`, `login`, `role` | Định danh tài khoản và phân quyền | Vòng đời tài khoản | Server; chủ tài khoản xem thông tin phù hợp; nhật ký có tên người thao tác |
| `parent.salt`, `verifier` | Xác minh mật khẩu bằng Passlib scrypt, tương thích verifier cũ, không lưu mật khẩu rõ | Vòng đời tài khoản hoặc đến khi thay mật khẩu | Server xác thực; không công khai |
| `parent.failures`, `locked_until` | Đếm lần đăng nhập sai, thực thi khóa tạm thời | Trạng thái xác thực của tài khoản | Server; giao diện chỉ báo trạng thái cần thiết |
| `session.id_hash`, `parent_id`, `csrf`, `expires` | Xác thực phiên web và chống CSRF | Hiệu lực 12 giờ; thu hồi khi đăng xuất và dọn bản ghi hết hạn | Server; trình duyệt sở hữu cookie và mã biểu mẫu tương ứng |
| `throttle.bucket`, `started`, `n` | Băm định danh IP theo thao tác và giới hạn tần suất | Cửa sổ 60 giây; bản ghi cũ được dọn khi xử lý giới hạn tần suất | Server |
| `child.id`, `parent_id`, `alias` | Liên kết hồ sơ với phụ huynh; tên hiển thị được mã hóa AES-GCM | Đến khi xóa hồ sơ | Phụ huynh sở hữu hồ sơ, trẻ thuộc hồ sơ, Server |
| `child.policy`, `version` | Quy tắc hạn mức, lịch, ứng dụng, DNS và phiên bản | Vòng đời hồ sơ; bản cũ trong audit có hạn 90 ngày | Phụ huynh sửa; trẻ xem luật và nhật ký; Agent nhận chính sách đã ký |
| `pairing.code_hash`, `child_id`, `expires` | Ghép thiết bị sau khi được đồng ý | Mã một lần, hiệu lực 10 phút; dọn khi hết hạn | Server; phụ huynh thấy mã được cấp, không thấy dữ liệu băm |
| `device.id`, `child_id`, `fingerprint_hash` | Liên kết và phân biệt thiết bị được cấp quyền; không dùng vị trí | Vòng đời bản ghi thiết bị; xóa cùng hồ sơ | Server; phụ huynh thấy thiết bị; Agent thấy định danh của mình |
| `device.access_hash`, `access_until`, `refresh_hash`, `refresh_until` | Xác thực và xoay vòng token | Access 15 phút, refresh 30 ngày; hash hiện tại được thay khi xoay vòng, vô hiệu hóa khi thu hồi | Server; Agent giữ token tương ứng, không hiển thị trong báo cáo |
| `device.last_seen`, `reported_version`, `used_sec` | Heartbeat, trạng thái chính sách và quota gần nhất | Cập nhật trong vòng đời bản ghi thiết bị, xóa cùng hồ sơ | Server, phụ huynh sở hữu hồ sơ; Agent gửi trạng thái của mình |
| `device_app.device_id`, `exe_name`, `sha256`, `original_name`, `renamed`, `first_seen`, `last_seen` | Gợi ý quy tắc ứng dụng; tên và mã băm, không chứa đường dẫn, tiêu đề cửa sổ hoặc nội dung; tên gốc PE không phải bằng chứng xác thực | 90 ngày kể từ lần thấy cuối; xóa khi thu hồi thiết bị hoặc xóa hồ sơ | Server, phụ huynh sở hữu hồ sơ |
| `device_stop.device_id`, `at` | Ghi nhận Agent đã dừng và cập nhật trạng thái kết nối | Đến heartbeat tiếp theo hoặc xóa thiết bị | Server, phụ huynh xem trạng thái |
| `pending.id`, `device_id`, `action`, `stamp` | Xếp hàng lệnh điều khiển và nhận xác nhận thực thi | Đến khi xác nhận hoặc xóa/thu hồi thiết bị | Server, Agent đúng thiết bị; phụ huynh xem trạng thái lệnh |
| `audit.id`, `at`, `parent_id`, `child_id`, `action`, `old_value`, `new_value` | Trách nhiệm giải trình: ai thay đổi, khi nào, hành động, giá trị trước/sau | 90 ngày; xóa cùng hồ sơ đối với audit có child_id. Bản ghi quản trị tài khoản không chứa định danh trẻ. | Phụ huynh và trẻ thuộc hồ sơ; audit tài khoản chỉ chủ tài khoản; Server |
| `audit.ip` | Kiểm toán địa chỉ nguồn; mã hóa AES-GCM | 90 ngày; xóa cùng hồ sơ đối với audit có child_id | Server, phụ huynh và trẻ xem audit của đúng hồ sơ; audit tài khoản chỉ chủ tài khoản |
| `audit.command_ref` | Liên kết xác nhận lệnh với bản ghi audit | 90 ngày | Server; trạng thái thực thi được trình bày trong audit |
| `child_view.sid`, `device_id`, `csrf`, `expires`, `ticket` | Cấp phiên xem báo cáo giới hạn cho đúng thiết bị | Ticket một lần 60 giây, phiên trẻ 1 giờ; dọn khi hết hạn hoặc xóa/thu hồi thiết bị | Server; trình duyệt trẻ sở hữu cookie/mã biểu mẫu tương ứng |
| `child_request.id`, `device_id`, `kind`, `subject`, `created`, `result`, `answered`, `note` | Yêu cầu thêm giờ hoặc báo chặn nhầm; miền nhập có kiểm tra cú pháp, phản hồi là thông báo của hệ thống | 90 ngày theo thời điểm tạo; xóa cùng thiết bị/hồ sơ | Phụ huynh và trẻ thuộc hồ sơ, Server |
| `family_task.id`, `child_id`, `title`, `created`, `state`, `device_id`, `updated` | Nhiệm vụ gia đình và trạng thái thưởng; tiêu đề mã hóa AES-GCM | 90 ngày kể từ cập nhật; xóa cùng hồ sơ | Phụ huynh và trẻ thuộc hồ sơ, Server |
| `two_factor.parent_id`, `secret`, `enabled`, `setup_session`, `expires`, `last_step`, `recovery` | TOTP tùy chọn, chống dùng lại mã, mã khôi phục dùng một lần; secret mã hóa, mã khôi phục lưu băm | Thiết lập chưa xác nhận: 10 phút; đã bật: đến khi tắt hoặc xóa tài khoản | Server xác thực; chủ tài khoản thấy thông tin thiết lập/mã khôi phục tại thời điểm cấp |
| `wipe_receipt.secret_hash`, `owner`, `created` | Biên nhận xóa cache của thiết bị chưa xác nhận; không chứa nội dung hoạt động của trẻ | Đến khi thiết bị xác nhận xóa; hiện không có TTL riêng | Server; phụ huynh sở hữu yêu cầu xem số biên nhận còn chờ |
| `server_clock.id`, `boot`, `epoch`, `mono` | Mốc giờ tin cậy cho Server để duy trì báo cáo và xác thực khi đồng hồ thay đổi | Bản ghi kỹ thuật được thay khi khởi động | Server |

## 4. Dữ liệu lưu trên Agent

| Trường / tệp | Mục đích | Thời hạn lưu | Ai được xem |
|---|---|---|---|
| `cache.db / kv`: `k`, `v`; khóa `policy` | Chính sách có chữ ký áp dụng khi mất mạng | Đến khi có chính sách mới hoặc xóa cache | Agent Service; giao diện trẻ chỉ xem luật tương ứng |
| `cache.db / kv`: `state` (`day`, `used`, `bonus`, `warned`, `grace`, `group_used`, `manual`, `stamp`, `mono`, `boot`) | Duy trì quota, cảnh báo, ân hạn, nhóm ứng dụng, khóa thủ công và tính liên tục thời gian | Trạng thái hiện hành; các bộ đếm ngày được đặt lại theo ngày chính sách; xóa cùng cache | Agent Service; Tray hiển thị số liệu cần thiết |
| `cache.db / kv`: `last_sync`, `last_clock_warning`, `clock_offset_sec` | Giờ tin cậy, tuổi chính sách và cảnh báo lệch giờ | Giá trị kỹ thuật cập nhật, xóa cùng cache | Agent Service; Tray và cảnh báo phù hợp cho phụ huynh |
| `cache.db / kv`: `seen_apps` (name, sha256, original_name, seen_at, dirty) | Danh sách gợi ý ứng dụng để gửi Server; giới hạn 100 mục | 90 ngày, xóa cùng cache | Agent Service |
| `cache.db / queue`: `k`, `v` | Khóa và payload của sự kiện chưa đồng bộ | Đến khi xác nhận gửi thành công; dọn sự kiện quá 90 ngày hoặc khi xóa cache | Agent Service và Server tiếp nhận |
| `cache.db / applied`: `id`; `receipt`: `id`, `before`, `after` | Chống thực thi lệnh lặp lại và lưu hiệu lực lệnh chờ xác nhận | `receipt` xóa sau xác nhận; `applied` giữ cùng cache | Agent Service, Server nhận xác nhận |
| `identity.bin`, `new.bin`, `wipe.bin` | Định danh thiết bị, token, khóa công khai và thông số kết nối; bản chuyển tiếp hoặc biên nhận xóa; bảo vệ DPAPI trên Windows | Vòng đời ghép thiết bị; bản chuyển tiếp được thay thế, dữ liệu định danh được xóa khi thực hiện wipe | Agent Service và chủ thể được hệ điều hành cấp quyền |
| `tray.token` | Xác thực IPC cục bộ giữa Tray và Service | Vòng đời ghép thiết bị; xóa khi wipe | Service và Tray được cấp quyền theo ACL |
| `tls.pem` | Chứng chỉ công khai để xác minh Server | Cùng cấu hình tin cậy; không phải dữ liệu hoạt động của trẻ | Agent Service; chứng chỉ không phải khóa bí mật |
| `probe.id` (khi dùng công cụ thử probe) | Định danh cài đặt thử để tạo fingerprint | Vòng đời thư mục thử | Công cụ probe và người vận hành lab |

Khóa ký chính sách và khóa riêng TLS của Server, cùng khóa bảo vệ dữ liệu AES-GCM/DPAPI, là vật liệu bảo mật của hệ thống, không phải dữ liệu giám sát. Chúng được lưu trong thư mục dữ liệu Server hoặc cấu hình được cấp quyền, chỉ dùng bởi tiến trình được ủy quyền; bảo trì/xoay khóa theo vòng đời cấu hình. Khóa riêng, token, cơ sở dữ liệu và cache vận hành không được phân phối kèm mã nguồn.

## 5. Lưu giữ, xóa dữ liệu và kiểm soát truy cập

- Server dọn `event_log`, `event_receipt`, `clock_warning`, `audit`, `child_request`, `family_task` quá 90 ngày khi khởi động và định kỳ mỗi 3.600 giây. Agent cũng dọn sự kiện chờ đã quá hạn. Thời hạn 90 ngày áp dụng cho dữ liệu hoạt động và lịch sử nêu trên; thông tin tài khoản, cấu hình đang sử dụng và biên nhận kỹ thuật phục vụ xóa dữ liệu tuân theo vòng đời tương ứng.
- Phụ huynh có thể yêu cầu xóa toàn bộ hồ sơ bằng thao tác xác nhận. Server xóa dữ liệu liên quan và tạo biên nhận cho thiết bị cần xóa cache. Nếu thiết bị đang offline, cache chỉ được xóa khi thiết bị nhận được yêu cầu; hệ thống hiển thị trạng thái chờ cho đến khi nhận xác nhận. Kiểm thử tích hợp và nghiệm thu Windows Agent DEMO xác nhận xóa dữ liệu Server không rỗng, giữ nguyên hồ sơ đối chứng, xóa cache/định danh khi trực tuyến hoặc kết nối lại và biên nhận của thiết bị thử giảm từ 1 xuống 0. Thiết bị chưa kết nối lại vẫn có biên nhận chờ. Thực nghiệm đã xác nhận xóa trực tuyến và ngoại tuyến trên Windows Service, kể cả danh mục ứng dụng, cache/định danh/token và biên nhận sau kết nối lại.
- Phiên phụ huynh và trẻ được kiểm tra quyền sở hữu/liên kết thiết bị. Trẻ xem báo cáo, phản hồi và nhật ký (kể cả IP) của đúng hồ sơ mình; không được sửa chính sách hay xem audit quản trị tài khoản phụ huynh. Server sử dụng TLS, token, CSRF, mật khẩu scrypt và mã hóa các trường nhạy cảm đã nêu. ACL và bảo vệ ở cấp hệ điều hành được đánh giá riêng trong F5.
- Bản sao SQLite migration v7 đã lỗi thời được dọn khi Server thực hiện bảo trì hoặc trước khi xóa hồ sơ; chỉ các tệp SQLite của bản sao cũ bị loại bỏ. Reset demo qua module maintenance thu hồi và xóa cache thay vì tạo bản sao chứa dữ liệu. Các bản sao thủ công nằm ngoài thư mục dữ liệu đang hoạt động phải do người quản trị kiểm tra và loại bỏ.
- Báo cáo CSV do phụ huynh chủ động tải xuống thuộc quyền quản lý của người tải; bản sao ngoài hệ thống không tự bị xóa bởi thao tác xóa hồ sơ.

Nhật ký quản trị tài khoản dùng `child_id=NULL`, chỉ chủ tài khoản được xem. Khi xóa hồ sơ, bản ghi này không lưu tên, mã hồ sơ, mã máy hay dữ liệu hoạt động của trẻ; nhật ký gắn với hồ sơ vẫn bị xóa. Mã ghép, token, mật khẩu, bí mật TOTP và mã khôi phục không ghi vào audit.

## 6. Phiên bản dành cho trẻ em — Ứng dụng biết gì về em?

OGK giúp em và gia đình thống nhất thời gian dùng máy. Ứng dụng ghi nhớ tên chương trình, tên trang web mà máy hỏi địa chỉ, thời gian em dùng chương trình và những lần một quy tắc chặn ứng dụng hoặc trang web. OGK không đọc bài tập, tin nhắn, mật khẩu em gõ và không bí mật chụp màn hình của em.

Em có thể mở phần “Hôm nay em đã dùng gì?” để xem báo cáo của mình, xem các quy tắc và lịch sử thay đổi. Nếu cần thêm giờ hoặc nghĩ một trang bị chặn nhầm, em có thể gửi yêu cầu cho phụ huynh và xem câu trả lời.

Phụ huynh của em có thể xem báo cáo và đổi quy tắc. Dữ liệu hoạt động cũ hơn 90 ngày được dọn tự động. Khi phụ huynh yêu cầu xóa hồ sơ, máy có thể cần kết nối lại để xóa nốt bản lưu trên máy. Em có thể hỏi phụ huynh về dữ liệu và các quy tắc đang áp dụng.

Ứng dụng có thể nhớ tên chương trình và mã nhận dạng tệp chương trình để bố mẹ chọn quy tắc dễ hơn. OGK không đọc nội dung em viết hoặc chụp màn hình. Khi chuyển sang tài khoản Windows khác, OGK chỉ được tiếp tục nếu có biểu tượng thông báo rõ ràng trong phiên đang dùng.

## 7. Xử lý HTTP(S) proxy

Proxy HTTP(S) tùy chọn xử lý yêu cầu và đường dẫn HTTP tạm thời trong RAM để khớp luật do phụ huynh đặt, rồi chuyển tiếp yêu cầu được phép. Không lưu URL truy cập, query, nội dung, header hoặc body vào cache, nhật ký hoặc Server; dữ liệu cần thiết được chuyển tiếp tới máy chủ đích do client yêu cầu. TLS qua CONNECT không được giải mã. `proxy_enabled` và `proxy_http_paths` là trường cấu hình trong `child.policy`, cùng quyền truy cập và vòng đời chính sách/audit ở bảng trên. Sự kiện proxy chỉ dùng loại sự kiện miền và eTLD+1 hiện có. Đếm lượt miền có thể bao gồm cả proxy và DNS, không phải số lượt truy cập duy nhất.


| Dữ liệu xử lý bổ sung | Mục đích | Thời hạn lưu | Ai được xem/xử lý |
|---|---|---|---|
| `child.policy.proxy_enabled`, `proxy_http_paths` | Bật proxy và quy định đường dẫn HTTP do phụ huynh nhập | Vòng đời chính sách; audit 90 ngày | Phụ huynh, trẻ xem quy tắc, Server, Agent |
| Host, path, query, HTTP header/body, byte TLS | Định tuyến, đối chiếu chính sách, chuyển tiếp | Tạm thời trong RAM trong khi xử lý; không ghi lịch sử URL hoặc nội dung | Proxy và máy chủ đích theo yêu cầu client; TLS không giải mã tại OGK |
| Tên miền chuẩn hóa trong `domain_query` / `blocked_domain` | Thống kê siêu dữ liệu và quyết định chặn | 90 ngày | Phụ huynh, trẻ thuộc hồ sơ; Agent và Server |

Kết quả kiểm thử Windows xác nhận HTTP 403/200 theo đường dẫn và HTTPS CONNECT 403/200 theo miền. Chỉ ứng dụng cấu hình sử dụng proxy chịu lớp kiểm soát này. Không thể suy ra từ số lượt DNS/proxy số trang trẻ đã đọc. Dữ liệu thực nghiệm được tối thiểu hóa trước khi phân phối; bí mật xác thực không được công khai; các bản CSV xuất ra thuộc trách nhiệm lưu giữ và xóa của người xuất.
