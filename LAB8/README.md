# Lab 8 - Local DNS Attack (DNS Spoofing & Cache Poisoning)

- Họ và tên: Bùi Thị Mỹ Linh
- MSSV: 1150080145
- Lớp: CNPM2
- Video thực hành: https://youtu.be/iRExt-I9g80

## Nội dung đã làm
- Cấu hình nhánh mạng cô lập DNSLAB trên pfSense, dựng máy DNS-SERVER chạy BIND9, máy Victim và máy Kali.
- Thực hiện giả mạo `/etc/hosts` cục bộ, bắt và trả gói DNS giả cho Victim và đầu độc cache của BIND9 trong mạng nội bộ.
- Đưa card mạng về lại Promiscuous Mode = Deny sau khi làm xong và tổng hợp vào `lab8_cnpm2_1150080145_BuiThiMyLinh.docx`.
