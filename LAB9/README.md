# Lab 9 - Remote DNS Cache Poisoning trong mạng pfSense cô lập

- Họ và tên: Bùi Thị Mỹ Linh
- MSSV: 1150080145
- Lớp: CNPM2
- Video thực hành: https://youtu.be/ObRPFBMQRHQ

## Nội dung đã làm
- Chuyển máy Kali sang mạng riêng ATTACKNET (`10.10.0.0/24`) không nghe lén trực tiếp được nhánh DNSLAB.
- Chạy kịch bản gửi gói phản hồi giả mạo kiểu Kaminsky kết hợp bản ghi NS ủy quyền khi BIND9 đang để cố định source port.
- Khôi phục cấu hình an toàn cho BIND9 (tắt port cố định, giới hạn recursion, bật DNSSEC) và kiểm tra lại từ máy Victim.
