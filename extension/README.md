# Tiện ích Trình duyệt Lá Chắn Số (Chrome / Edge / Cốc Cốc — Manifest V3 · Cấp 8)

## Tính năng cốt lõi
1. **Bảo vệ Thời gian thực (Real-time Interstitial Shield)**: Tự động quét mọi trang web vừa truy cập qua `/api/v1/quick-check` (`< 25 ms`, có bộ nhớ đệm cục bộ 5 phút), gắn điểm rủi ro ngay trên biểu tượng tiện ích và tự động chặn trang có điểm `≥ 72` bằng màn hình `blocked.html` kèm nút *"Kích hoạt AI Trinh sát Xem trước An toàn"*.
2. **Menu chuột phải thông minh**: Bấm chuột phải vào bất kỳ đường link nào trên Zalo Web, Facebook, Gmail → chọn **"Kiểm tra nhanh bằng Lá Chắn Số AI"**.
3. **Cấu hình linh hoạt**: Hỗ trợ đổi giữa máy chủ cục bộ `http://127.0.0.1:8000` (lúc phát triển/demo) và tên miền production `https://api.lachanso.vn` ngay trong Popup.

## Cách cài đặt thử nghiệm trong 30 giây (Chrome / Microsoft Edge / Cốc Cốc)
1. Mở trình duyệt và gõ thanh địa chỉ: `chrome://extensions` (hoặc `edge://extensions`).
2. Bật công tắc **Developer mode (Chế độ dành cho nhà phát triển)** ở góc trên bên phải.
3. Bấm nút **Load unpacked (Tải tiện ích đã giải nén)** và chọn thư mục `c:\Users\KHOA\Documents\stem 27\extension`.
4. Đảm bảo máy chủ Lá Chắn Số đang chạy ở `http://127.0.0.1:8000` và bấm vào biểu tượng chiếc khiên trên thanh công cụ để trải nghiệm!
