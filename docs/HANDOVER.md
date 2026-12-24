# Source handover · Bàn giao mã nguồn

## English

[Tiếng Việt](#tiếng-việt)

Use a fresh clone or the release source archive for public distribution. The local exporter is for an authorized transfer between known operators.

1. Review [every selected file](../config/handover-allowlist.json) and keep `room_logs` empty unless an operator requests a specific local scan. Keep project data, accounts and machine-specific configuration outside the package.
2. Run `python scripts/export_handover.py --output-dir /path/to/private-output` from a configured room. The scanner needs the local provider key file to check for accidental matches. It refuses to export if a required source, dependency or scan is missing. Never add a credential to a clean clone to run a demo.
3. Compare the archive SHA-256 to the supplied checksum. Verify paths, file sizes, modes and digests against `HANDOVER_INVENTORY.json` before use. Extract into an empty directory. Restore executable bits on launchers if necessary.
4. Follow the [setup guide](QUICKSTART.md). Check the CLI and Scheduler status before provisioning any external service.

## Tiếng Việt

[English](#english)

Để chia sẻ công khai, dùng bản tải mới từ GitHub hoặc mã nguồn đính kèm Release. Trình đóng gói nội bộ dành cho việc chuyển giao đã được phép giữa người vận hành.

1. Duyệt [từng tệp](../config/handover-allowlist.json). Để trống `room_logs` trừ khi được yêu cầu quét cục bộ tệp cụ thể. Giữ dữ liệu dự án, tài khoản và cấu hình riêng của máy ngoài gói.
2. Tại phòng đã cấu hình, chạy `python scripts/export_handover.py --output-dir /đường/dẫn/riêng`. Trình quét cần tệp khóa nhà cung cấp trên máy để phát hiện nội dung trùng. Nếu thiếu nguồn bắt buộc, phụ thuộc hoặc kết quả quét, trình xuất sẽ dừng. Không thêm khóa vào bản tải mới để chạy thử.
3. Đối chiếu SHA-256 của ZIP với tổng kiểm đi kèm. Kiểm tra đường dẫn, dung lượng, quyền và mã băm từng tệp theo `HANDOVER_INVENTORY.json`. Giải nén vào thư mục trống và khôi phục quyền thực thi của trình mở nếu cần.
4. Làm theo [hướng dẫn thiết lập](QUICKSTART.md#tiếng-việt). Thử CLI và kiểm tra Scheduler trước khi cấu hình dịch vụ bên ngoài.
