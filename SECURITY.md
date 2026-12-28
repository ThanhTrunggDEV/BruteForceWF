# Bảo vệ dữ liệu và báo cáo sự cố

Chỉ làm việc trên mạng bạn sở hữu hoặc được phép kiểm tra. Nếu phát hiện dữ liệu thật trong kho mã, hãy báo riêng cho người bảo trì. Tránh đăng thông tin nhạy cảm vào issue, pull request hay ảnh chụp màn hình.

## Dữ liệu cục bộ

- Phần kết quả chỉ hiện số lượng, kể cả với `--show-only`. Chương trình không chuyển tiếp đầu ra và lỗi của tiến trình dò mật khẩu ra terminal. Vì vậy bạn có thể chỉ thấy mã thoát khi có lỗi.
- `cracked.potfile` vẫn có thể chứa mật khẩu rõ. Bảng chọn mạng, đối số dòng lệnh, tên tệp và nhật ký riêng của công cụ ngoài vẫn có thể chứa thông tin nhận diện. Tránh chia sẻ chúng.
- Trên Linux, thư mục `captures/` phải thuộc người dùng hiệu lực và có quyền `700`. Tệp kết quả có sẵn phải là tệp thường, có một liên kết, cùng chủ sở hữu và quyền `600`. Chương trình dừng nếu kiểm tra thất bại. Tệp do root tạo vẫn thuộc root. Trên Windows, đặt dữ liệu trong thư mục có ACL giới hạn cho tài khoản của bạn.
- Chương trình từ chối ghi đè danh sách cá nhân, tệp chuyển đổi và tệp kết quả đã lọc. Các kiểm tra này không thay thế quyền truy cập của thư mục cha. Chỉ chạy mã có quyền cao từ thư mục đáng tin cậy mà người khác không thể sửa.

## Thiết bị mạng

Script không tự dừng dịch vụ mạng toàn máy, bỏ chặn Wi-Fi hoặc xóa giao diện phụ. Khi dọn dẹp, script chỉ xét tên giao diện ban đầu. Nếu trình điều khiển đổi tên hoặc tạo giao diện khác, tác vụ có thể dừng và giao diện phụ có thể còn tồn tại. Hãy kiểm tra trạng thái mạng sau khi kết thúc.

## Git và bản phát hành

`.gitignore` tránh thêm nhầm tệp mới. Quy tắc `export-ignore` loại `wordlists/` và các mẫu tệp nhạy cảm khỏi `git archive`. Bản clone và lịch sử Git vẫn có thể chứa dữ liệu đã theo dõi. Trước khi chia sẻ, kiểm tra nội dung gói, quyền phân phối và mọi tệp có tên tùy chỉnh. Không chia sẻ bản sao toàn bộ thư mục làm việc.

Nếu mật khẩu bị công khai, thay mật khẩu bị lộ, thu hồi bản chia sẻ và báo cho chủ sở hữu. Khi báo cáo, chỉ gửi phiên bản, hệ điều hành, mô tả tác động và ví dụ dùng dữ liệu giả.

## Kiểm thử

Chạy `python -B -m unittest discover -s tests -v` từ thư mục dự án. Các bài kiểm thử dùng dữ liệu giả, tệp tạm và lời gọi hệ thống mô phỏng. Không yêu cầu quyền root, thiết bị Wi-Fi hoặc GPU. Nếu thiếu Git hoặc Rich, bộ kiểm thử sẽ bỏ qua những bài cần thành phần tương ứng.
