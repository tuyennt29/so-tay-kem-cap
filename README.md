# Sổ tay kèm cặp 90 ngày

Web app một trang (HTML/CSS/JS thuần, không cần build), chạy trên **Cloudflare Pages + Pages Functions + D1** (gói miễn phí).

- **Luyện tư duy**: Tư duy (thẻ ý) → Quy hoạch (kéo thả vào nhóm) → Kế hoạch (bảng, xuất Excel)
- Tổng quan 90 ngày, Giao việc theo brief, 1:1 hằng tuần, Rút kinh nghiệm, Năng lực & ủy quyền, Lộ trình, Bộ công cụ
- Đăng nhập 2 tài khoản: **TT** (quản lý) và **TD** (nhân viên); dữ liệu đồng bộ chung (tự làm mới mỗi 5 giây)

## Cấu hình Cloudflare Pages
1. Tạo D1 database (ví dụ `so-tay-kem-cap-db`). Bảng tự tạo ở lần gọi API đầu tiên.
2. Tạo Pages project nối repo này: Framework preset **None**, build command để trống, output directory `/`.
3. Settings → Bindings: thêm **D1 database**, tên biến **`DB`**, chọn database ở bước 1.
4. Settings → Variables and Secrets: thêm secret **`TEAM_PASSWORD`** = mật khẩu chung cho lần đăng nhập đầu.
5. Deploy lại.

## Đăng nhập
- Lần đầu: chọn TT hoặc TD, nhập `TEAM_PASSWORD`, rồi đặt mật khẩu riêng (≥ 8 ký tự). Sau đó mật khẩu chung không còn dùng được cho tài khoản đó.
- Sai mật khẩu 5 lần liên tiếp: khoá đăng nhập 5 phút.
- Quên mật khẩu riêng: xoá dòng của tài khoản đó trong bảng `users` (D1 Console: `DELETE FROM users WHERE id='TD';`) để quay lại dùng mật khẩu chung.

## Cấu trúc
- `index.html` — giao diện
- `functions/api/[[path]].js` — API: `login`, `me`, `password`, `docs`, `doc`
