# Phiên bản đăng nhập bộ đọc vật phẩm — 31/12/2026

- Tài nguyên: **1.64.1.16**, word `03000090`. Thiết bị ADB xác nhận qua
  `Resources/1.64.1/version.txt` (`1.64.1.16|1838511`) và `filelist.json`.
- APK thiết bị là `1.64.1.14`; phiên bản APK và tài nguyên hot-update khác nhau.
- Chỉ thay resource word trong bộ nhớ tại offset 4 của login_body và offset 8
  của reconnect_body. Không thay app word `03000087`, protocol, offset tài khoản,
  hay byte/hash của vendor. Chỉ chấp nhận template `.14`, `.15`, `.16` đã biết;
  không đoán phiên bản hoặc lần lượt thử các phiên bản để vượt từ chối.
- Đối chứng cùng tài khoản được người dùng cho phép: profile `.15` bị lobby
  từ chối `91121`; profile `.16` đọc đủ ngay lần đầu, khoảng 2,86 giây.
  Không lưu danh tính, mật khẩu hoặc token trong tài liệu này.
- Giữ retry 25 lần tổng cộng, không deadline tổng, timeout mỗi phiên 30 giây,
  cancellation, snapshot và các lệnh read-only đã cho phép. Không check ban lại.
- Không thay Start Commands, ENV, Docker, pool, chunk 5/15, billing hay job cũ.
- Đây là bản sửa bước lobby/đọc vật phẩm; chưa chứng minh sửa lỗi riêng
  `LOGIN_PREPARE / 3` của check ban hoặc mọi nguyên nhân từ chối `91121`.
