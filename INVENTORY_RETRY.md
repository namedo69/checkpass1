# Đọc lại vật phẩm khi lỗi tạm thời

- Check ban vẫn chạy như trước. Chỉ sau OK / Bình thường và mode ban_inventory
  mới chạy bộ đọc; retry vật phẩm không gọi lại check ban hay tạo job/thanh toán.
- Tối đa 3 lần tổng cộng (lần đầu + 2 lần thử lại), nghỉ 2 rồi 4 giây.
- Một budget chung tối đa 100 giây; watchdog mỗi phiên 30 giây. Dừng job thì
  ngừng cả phiên hiện tại lẫn thời gian nghỉ, không mở thêm phiên.
- Timeout, mất kết nối hoặc lỗi xác thực chưa phân loại/không có mã từ chối:
  được thử lại. Từ chối có mã, TLS, sai schema/template và lỗi giải mã: không
  tự lặp, không đoán phiên bản hay đổi đường mạng để vượt từ chối.
- Mỗi lần dùng phiên đọc mới, đóng và bỏ token/cipher phiên trước. Chỉ dùng các
  lệnh read-only đã cho phép; không nhận thưởng, mua, dùng vật phẩm/tạo nhân vật.
- Giữ snapshot có nhiều giá trị hợp lệ nhất (hòa thì lấy lần sau). Không cộng
  số lượng giữa các lần; không ghép hai snapshot rời thành trạng thái đọc đủ.
  Giữ số 0 đã xác minh, ô chưa biết vẫn trống.
- Log: inventory_failure (bước/loại lỗi/mã số/phân loại cố định),
  inventory_retry (lần sắp thử/thời gian nghỉ), inventory_attempt_result (lần/
  trạng thái). Không ghi thông tin đăng nhập, token hoặc nội dung lỗi thô.
- Không tự sửa hoặc chạy lại dòng đã báo lỗi của job cũ. Không thay giới hạn
  chunk 5 của job vật phẩm hoặc 15 của ban-only.
