# Vệ tinh — luồng Kiện Tướng TCP 439

## Bổ sung phân loại TCP 439 / mã 141

- Theo yêu cầu người dùng sau lượt test online 5 tài khoản: khi TCP login
  thành công, `auth_flow=tcp439`, chưa nhận OAuth code và
  `tcp_oauth_rejection_result=141`, checker chốt ngay **Lỗi CTNV**.
- Row gửi master có `status=OK`, `result_type=player_status=Lỗi CTNV`,
  `level` rỗng; giữ mã 141 trong diagnostics. `OK` ở đây là kết quả đã chốt,
  không có nghĩa đã đọc được nhân vật hoặc xác nhận chưa tạo nhân vật.
- Không retry trong checker; master dùng bucket `GRANT_ERROR` hiện có nên
  không phân lại tài khoản này sang vệ tinh khác.
- Không áp dụng quy tắc mới cho login thất bại, mã khác, rate limit,
  timeout hoặc web SSO; dữ liệu nhân vật đủ level vẫn được ưu tiên.
- Thay đổi ở checker dùng chung mà `satellite_worker.py` import, không cần
  sửa giao thức report hay master. Đồng bộ source và push checkpass1–6;
  push có thể kích hoạt auto-deploy, không chủ động restart dịch vụ.

## Trạng thái

Đã sửa source **local D:\checkpass**. Bản vá được chuẩn bị để đồng bộ/push
checkpass1–6; trạng thái thực tế từng repo/commit được ghi riêng trong
`backups/tcp439_fleet_push_20261202.json` ở checkout điều phối. Không chủ động
deploy/restart; push có thể kích hoạt auto-deploy nếu hosting đã cấu hình.
Chưa test online nhánh mới. Kết quả online
thành công trước đó trong cuộc hội thoại thuộc luồng web SSO cũ, không chứng
minh TCP 439 được server chấp nhận.

## Luồng

```text
TCP LOGIN_PREPARE → LOGIN → UID + session_key
  → một command 439 / 0x1B7 cho App ID 100054, callback HTTPS Kiện Tướng
  → kiểm tra authorization code + redirect trong response (nếu có)
  → đóng TCP
  → CookieJar mới cho tài khoản → callback Kiện Tướng
  → /api/player/get → parser player hiện có
```

- Payload theo biến thể đầu tiên trong source EXE: field 1=100054,
  field 2=callback Kiện Tướng, field 3=1, field 6=17 (Android).
- Không yêu cầu open_id như API OAuth game; chỉ nhận field 1 là một code ASCII
  dài 32–2048 với alphabet giới hạn. JSON token bundle/URL/code lỗi bị từ chối.
  Đây là validation bảo thủ, chưa phải schema chính thức từ Garena.
- Không gọi SSO_KEY_GET, Account Center, auth.garena.com prelogin/login hoặc
  HTTP grant trong nhánh TCP 439. Hồ sơ/email/login history từ Account Center
  do đó không được bổ sung trong nhánh mới.
- Không sửa `garena_tcp.py` hoặc hash loader. Phương thức web-targeted đặt trên
  adapter `ResilientGarenaTcpClient` của checker, không đổi OAuth game/up-level.
- Một request 439 cho mỗi phiên kể cả timeout/từ chối; không thử biến thể
  platform/redirect, không xin MSDK grant để kích hoạt, không fallback web sau
  từ chối. Cơ chế direct/proxy ở bước TCP login giữ nguyên.
- Sau callback lỗi, challenge, 401/403/429 hoặc hết giới hạn đọc player:
  dừng attempt và không tạo session/grant mới trong checker/batch này.
  Cơ chế tổng bộ phân lại kết quả pending ở job khác không thay đổi.
- Player chưa đầy đủ được đọc tối đa `KIENTUONG_MAX_ATTEMPTS` hiện có (7),
  giãn 0,75 giây; không coi HTTP 422 hoặc body rỗng là CTNV.
- Chặn redirect rời origin Kiện Tướng ở cả các bước trung gian, không chỉ URL
  callback đầu tiên. Không lưu/log TCP session key hoặc code.

## Chọn luồng

`run_api_tests` mặc định dùng `tcp439`; vệ tinh import cùng checker nên dùng
nhánh này khi nạp source mới. Nếu môi trường đã đặt biến, phải kiểm tra giá trị:

```text
GARENA_KIENTUONG_AUTH_FLOW=tcp439
```

Có thể chọn lại luồng cũ một cách tường minh:

```text
GARENA_KIENTUONG_AUTH_FLOW=web_sso
```

Không tự fallback giữa hai luồng khi có lỗi. Giá trị khác bị báo lỗi cấu hình
trước khi có request.

## Diagnostics và file thay đổi

- `garena_api_test_chrome1.py`: adapter 439, orchestration mới, selector,
  stage `TCP_OAUTH` và các trường public `auth_flow`, `tcp_oauth_ok`,
  `tcp_oauth_rejection_result`. Mã từ chối TCP không giả thành HTTP status.
- `kientuong_auth.py`: giữ redirect cùng origin trên toàn service Kiện Tướng.
- `satellite_worker.py`, `satellite_log_view.py`: cho phép ba trường số/nhãn
  nói trên trong log có allowlist; không log payload/code/credential.
- `test_tcp_kientuong_oauth.py`: test giả lập protocol và luồng end-to-end mock.
- `test_kientuong_grant.py`: chọn `web_sso` rõ ràng cho test luồng cũ.

Backup nguyên trạng hai file auth/checker trước sửa:
`backups/before_tcp439_20261202_141407/`, kèm manifest SHA-256. Các thay đổi có
sẵn của người dùng trong những file này được giữ lại.

## Kiểm chứng offline

```powershell
python -X utf8 -m pytest -q test_tcp_kientuong_oauth.py test_kientuong_grant.py test_ctnv_regression.py test_login_classification.py test_garena_http_gate.py test_oauth_web_rejection.py test_satellite_diagnostics.py test_satellite_log_view.py test_player_data_dates.py test_ban_info.py test_export_dates.py test_ctnv_fleet_logs.py test_satellite_account_pool.py -k "not test_master_export_writes_real_dates and not test_master_xlsx_adds_ban_columns_only_to_locked_sheet"
```

Hai test master export bị loại là lỗi baseline đã ghi trong
`AOV_PLAYER_DATA_AUDIT_20261202.md`: mock store không đáp ứng interface export
và XLSX rỗng (`BadZipFile`). Không sửa ngoài phạm vi; không tuyên bố toàn suite
pass. Cần xác minh TCP 439 online trên một tài khoản được ủy quyền trước khi
triển khai diện rộng. Không sao chép hành vi thử biến thể sau từ chối từ EXE.

Lượt cuối: **94 passed, 2 deselected, 100 subtests passed** (14,35 giây).
`git diff --check` trên các file tracked liên quan không có lỗi whitespace.
Đối chiếu AST với backup không có hàm/class bị xóa; chỉ thêm
`run_tcp_kientuong_tests` và thay đổi adapter, selector, diagnostics, batch cùng
redirect guard như phạm vi kể trên.
