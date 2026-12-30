# Check ban + vật phẩm

- Master tạo job với `check_mode`: `ban` (mặc định) hoặc `ban_inventory`.
- Chế độ lưu trên job, mọi chunk và vòng phân lại cùng job giữ nguyên chế độ.
- Vệ tinh gửi `check_modes` khi claim. Bản cũ/thiếu runtime chỉ nhận job `ban`.
- Không thay chế độ bằng biến môi trường; các chunk chạy song song độc lập.
- Kết quả bổ sung `gts`, `gs`, `gold`, `ruby`, `inventory_status`.
- `ok`: đủ bốn số; `partial`: chỉ đọc được một phần; `unavailable`: chưa đọc được;
  `skipped`: không đăng nhập lobby do ban/CTNV/lỗi; `stopped`: đã dừng.
- Giá trị chưa xác nhận để trống, không thay bằng 0. Chỉ gán GTS/GS khi giải mã
  được đồng bộ túi đầy đủ (1109), không dùng gói thêm vật phẩm (1102) làm tổng.
- Lỗi đọc vật phẩm không đổi kết luận check ban. Không tự retry cả luồng ban chỉ
  vì thiếu vật phẩm. Đọc vật phẩm hiện mở một phiên xác thực riêng sau check ban,
  không chạy hai phiên cùng lúc trên cùng tác vụ; có thể tăng thời gian kiểm tra.
- Lớp gửi chỉ cho phép bootstrap/keepalive 1002, 1041, 1261, 5307 và truy vấn
  túi đồ 1108 với body cố định `00` theo mã tham chiếu trong bộ bàn giao.
  Không gọi runner UpLv, nhận thưởng, mua, mở rương, dùng vật phẩm hoặc tạo nhân vật.

## Triển khai

Backend xác thực từ `base_unlimited` trong bộ bàn giao dùng bytecode có kiểm hash,
yêu cầu CPython 3.14. Có mã nguồn lobby/decoder và ba module xác thực vendor; không
cần EXE Windows. Runtime được đặt trong namespace riêng `inventory_runtime`.

- **Render Python: chỉ cần push đủ source và dependencies để Render rebuild/deploy.**
  Không cần vào từng vệ tinh đổi `PYTHON_VERSION`, ENV hay Start Command. Build
  Command hiện tại cần cài `requirements.txt` của repo như trước. Auto-deploy phải
  đang bật; push không tự bật auto-deploy cho dịch vụ đã tắt tính năng này.
- **Không bắt buộc Docker.** Vệ tinh Python giữ nguyên Start Command:
  - Thường: `python service-litesel.py`.
  - VVIP: `python service-liteselVVIP.py`.
  - Chạy trực tiếp `python satellite_worker.py` cũng dùng chung bộ xử lý chunk;
    giữ `SATELLITE_SERVICE_TYPE` hiện có để không đổi pool thường/VVIP.
- Khi runtime hiện tại đã kiểm tra được backend vật phẩm (CPython 3.14 + đủ
  dependencies), vệ tinh chạy ngay. Nếu đang dùng Python 3.13 hoặc runtime chưa
  dùng được, `satellite_runtime_bootstrap.py` dùng `uv==0.14.0` để chuẩn bị riêng
  CPython 3.14.3 và môi trường dependencies, kiểm tra hash/import offline rồi
  chạy lại đúng lệnh start. Không thay giá trị `PYTHON_VERSION`, token hay pool;
  chỉ đặt PATH/VIRTUAL_ENV cho tiến trình con và bỏ PYTHONHOME của runtime cũ.
- Bắt đầu `/healthz` trước khi chuẩn bị; chưa claim chunk trong giai đoạn này.
  Tổng thời gian subprocess chuẩn bị giới hạn 240 giây, không có vòng tải lại
  vô hạn trong cùng lần khởi động. Nếu lỗi tải/cài/kiểm tra: tiếp tục check ban,
  không quảng bá và không nhận job vật phẩm; không in lỗi chứa URL/token.
- Cache nằm tại `~/.cache/checkpass-inventory/<mã thư mục repo>/`. Chỉ dùng lại
  khi có marker hoàn tất và runtime kiểm tra lại thành công; thay requirements,
  reader hoặc backend làm đổi mã cache. Khóa hệ điều hành ngăn cài đồng thời.
  Cache không được bảo đảm tồn tại qua Render redeploy/free restart, nên có thể
  phải tải lại. Cần mạng ra PyPI và nguồn Python standalone của Astral/GitHub,
  quyền ghi và dung lượng; nếu bị chặn thì vẫn chỉ check ban.
- Với máy Windows dùng Python launcher: cài CPython 3.14, chạy
  `py -3.14 -m pip install -r requirements.txt`, sau đó
  `py -3.14 service-litesel.py` (hoặc `service-liteselVVIP.py`).
- Không nạp bytecode 3.14 bằng Python 3.13 và không tự chuyển sang Docker. Hai
  blueprint đặt Python 3.14.3 cho dịch vụ mới; bootstrap xử lý dịch vụ cũ vẫn có
  ENV Python 3.13. Thêm `.python-version` đơn thuần không ghi đè ENV của Render.
- Sau deploy, xem `/healthz`: `check_modes` phải có `ban_inventory` mới nhận được
  chunk vật phẩm. Có thể kiểm tra runtime mà không đăng nhập tài khoản bằng:
  `python -c "import inventory_reader; print(inventory_reader.runtime_available())"`.
- Docker vệ tinh thường: dùng `docker build -f Dockerfile.inventory -t checkpass-inventory .`.
  Chạy bằng các biến `MASTER_URL`, `MASTER_TOKEN`, `SATELLITE_ID` như vệ tinh thường.
  Docker đang chọn file khác cần cập nhật đúng file build đó khi phát hành;
  chỉ thêm `Dockerfile.inventory` không tự đổi Dockerfile mà dịch vụ đang dùng.
  Không thay nguyên file `Dockerfile.uplv` đang có công việc riêng chưa commit.
- Triển khai master trước, sau đó rebuild vệ tinh. Khi chưa có vệ tinh hỗ trợ,
  job vật phẩm chờ trong hàng đợi, không bị giao nhầm cho bản cũ.

Chưa xác minh bằng tài khoản thật hoặc Docker daemon. Bộ test offline không dùng
thông tin đăng nhập của người dùng và không chứng minh máy chủ game hiện tại trả
đúng gói đã biết. Runtime mới cần kiểm thử được cho phép trước khi dùng production.

## Kiểm tra tại máy phát triển

- `python -X utf8 -B -m pytest -q test_satellite_runtime_bootstrap.py test_inventory_mode.py`:
  42 passed, 13 subtests passed (offline).
- Bootstrap đã thử tải CPython 3.14.3 riêng, cài dependencies bằng uv 0.14.0,
  xác minh backend và dùng lại cache trên Windows. Đã chạy từ CPython 3.13.5 thật,
  tự chuyển sang 3.14.3, giữ `PYTHON_VERSION=3.13.5` và pool VVIP; không có tài
  khoản/game session. Chưa xác minh bước bootstrap thực tế trên Render/Linux.
- Bộ hồi quy bootstrap/inventory/satellite/claim/login/export chọn lọc đạt
  130 passed, 59 subtests passed trước khi bổ sung một test quoting Windows.
  Một lần chạy gặp WinError 10053 ở test HTTP admin; chạy riêng và chạy lại toàn
  bộ bộ chọn lọc đều qua. Không sửa test/admin API ngoài phạm vi.
- Bộ hồi quy chọn lọc: 156 passed, 121 subtests passed, bỏ qua một test mock export
  cũ đã được chạy lại trên bản sao trước sửa và vẫn lỗi tương tự.
- Test `test_master_job_creation.py` có sẵn 4 failures/6 errors (auth và retention);
  bản trước và sau sửa cho cùng danh sách lỗi. Không sửa ngoài phạm vi tính năng.
- Kiểm tra cú pháp JavaScript của master và compile mã Python đều qua.
- Kiểm thử import trong thư mục tách biệt với đúng bộ file `COPY` của Docker qua;
  đây không phải kiểm thử Linux hoặc build image Docker.
- Chưa commit/push/deploy tính năng; mới thay đổi checkout `D:\checkpass`.
