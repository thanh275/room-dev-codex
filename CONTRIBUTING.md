# Contributing · Đóng góp

## English

[Tiếng Việt](#tiếng-việt)

Start with the [setup guide](docs/QUICKSTART.md) in a fresh clone. Use a branch for one behavior change. Describe the expected result, add a focused regression and keep a short record of what ran.

```sh
python -m pip check
python -m unittest discover -s tests -p 'test_room_v4.py'
python -m unittest discover -s tests -v
git diff --check
```

Use temporary directories and synthetic accounts. Live integrations need separate authorization. If a check is unavailable, list the missing prerequisite in your pull request. Review new source dependencies in [the handover list](config/handover-allowlist.json). Keep both documentation languages in sync. Follow the [code of conduct](CODE_OF_CONDUCT.md) and use [private reporting](SECURITY.md) for sensitive concerns.

## Tiếng Việt

[English](#english)

Bắt đầu bằng [hướng dẫn thiết lập](docs/QUICKSTART.md#tiếng-việt) trong bản tải mới. Mỗi nhánh tập trung vào một thay đổi hành vi. Mô tả kết quả mong đợi, bổ sung ca kiểm thử và ghi ngắn gọn những gì đã chạy.

```sh
python -m pip check
python -m unittest discover -s tests -p 'test_room_v4.py'
python -m unittest discover -s tests -v
git diff --check
```

Dùng thư mục tạm và tài khoản giả lập. Tích hợp thật cần được cấp phép riêng. Nếu không thể chạy một phép thử, ghi rõ điều kiện còn thiếu trong đề nghị hợp nhất. Rà soát phụ thuộc mới trong [danh sách bàn giao](config/handover-allowlist.json). Đồng bộ hai ngôn ngữ tài liệu. Tuân thủ [quy tắc ứng xử](CODE_OF_CONDUCT.md#tiếng-việt) và [báo riêng](SECURITY.md#tiếng-việt) vấn đề nhạy cảm.
