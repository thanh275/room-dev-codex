# Room Dev Codex · V4

## English

[Tiếng Việt](#tiếng-việt)

Room Dev Codex coordinates visible Codex workers on a Mac. A controller called **BOSS** assigns work, reserves resources and reviews the result. Each worker gets a task, a working directory and a place to write evidence.

[Quick start](docs/QUICKSTART.md) · [Architecture](docs/ARCHITECTURE.md) · [Changelog](CHANGELOG.md) · [Apache 2.0](LICENSE)

![The controller lists its commands in a local terminal](docs/images/cli-help.png)

### Try the controller

Use macOS, Git and Python 3.11 or newer. These commands inspect an empty room. They do not start the Scheduler, contact a model provider or require Xcode.

```sh
git clone https://github.com/thanh27592/room-dev-codex.git
cd room-dev-codex
python3 -m venv runtime/tools/bootstrap-venv
source runtime/tools/bootstrap-venv/bin/activate
python -m pip install -r requirements-devroom.txt
python scripts/devroom.py --help
python scripts/devroom.py policy
python scripts/devroom.py scheduler status
```

The example below shows `MULTI_BOSS` mode with no active workloads. To check whether the background process itself is running, use `python scripts/devroom_scheduler.py status`.

![Admission policy and Scheduler status in an empty room](docs/images/cli-status.png)

### Run a project

1. Read the [setup guide](docs/QUICKSTART.md) and check local tools with `python scripts/devroom.py doctor`. Interactive work needs a separate Codex sign-in and an authorized provider. A live run can incur charges.
2. Open the controller with `launchers/OPEN_BOSS_CLI.command` or `launchers/OPEN_BOSS_VSCODE.command`. Bind a single project, define the allowed paths and review the [task template](templates/task.json).
3. Use the queue to see dependencies and reservations. Use `status TASK_ID` to inspect a task, then check its outputs and test evidence before acceptance.

The Scheduler shares capacity between projects. SOLO mode targets one active BOSS. Its menu verifies the returned project, BOSS, generation and revision before confirming a change.

**Any Xcode version** can be selected for a new native job. The selected tools, simulator runtime, target and test inputs must support that job. A change in the toolchain invalidates the prior grant. See [Xcode selection](docs/QUICKSTART.md#xcode-selection).

### What the source distribution includes

The repository includes the controller, launchers, scheduler, worker protocol, test fixtures and optional adapters. It uses example device identities. Personal projects, provider sessions, private lab provisioning, application binaries, logs and credentials stay outside the repository. The optional guest and account routes require local setup. Do not reuse your live room as a test directory.

### Tests and troubleshooting

```sh
python -m unittest discover -s tests -v
```

Run the suite in a fresh checkout. Hardware and optional integrations have separate requirements. If a worker cannot start, check `doctor`, `queue --json` and the project binding first. See [troubleshooting](docs/QUICKSTART.md#troubleshooting) and [handover](docs/HANDOVER.md).

[Contribute](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Report a security concern](SECURITY.md) · [Notices](NOTICE)

### Support the project

[Ko-fi](https://ko-fi.com/thanh2705) · [Donate.io.vn](https://donate.io.vn/nguyen-phuoc-thanh)

## Tiếng Việt

[English](#english)

Room Dev Codex điều phối các Worker Codex có cửa sổ riêng trên máy Mac. Bộ điều khiển **BOSS** giao việc, giữ tài nguyên và nghiệm thu kết quả. Mỗi Worker nhận một tác vụ, thư mục làm việc và nơi ghi bằng chứng.

[Bắt đầu](docs/QUICKSTART.md#tiếng-việt) · [Kiến trúc](docs/ARCHITECTURE.md#tiếng-việt) · [Thay đổi](CHANGELOG.md#tiếng-việt) · [Giấy phép Apache 2.0](LICENSE)

![Danh sách lệnh trên Terminal](docs/images/cli-help.png)

### Thử bộ điều khiển

Cần macOS, Git và Python từ 3.11. Các lệnh sau xem trạng thái phòng trống. Bạn chưa cần Xcode hay tài khoản AI. Các lệnh này không mở Scheduler hoặc gọi nhà cung cấp mô hình.

```sh
git clone https://github.com/thanh27592/room-dev-codex.git
cd room-dev-codex
python3 -m venv runtime/tools/bootstrap-venv
source runtime/tools/bootstrap-venv/bin/activate
python -m pip install -r requirements-devroom.txt
python scripts/devroom.py --help
python scripts/devroom.py policy
python scripts/devroom.py scheduler status
```

Ví dụ dưới đây cho thấy chế độ `MULTI_BOSS` khi phòng chưa có việc. Để kiểm tra riêng tiến trình nền, dùng `python scripts/devroom_scheduler.py status`.

![Chính sách nhận việc và trạng thái phòng trống](docs/images/cli-status.png)

### Làm việc với một dự án

1. Đọc [hướng dẫn thiết lập](docs/QUICKSTART.md#tiếng-việt) và kiểm tra công cụ bằng `python scripts/devroom.py doctor`. Khi làm việc thật, bạn cần đăng nhập Codex riêng và được phép dùng nhà cung cấp đã chọn. Việc chạy mô hình có thể phát sinh phí.
2. Mở `launchers/OPEN_BOSS_CLI.command` hoặc `launchers/OPEN_BOSS_VSCODE.command`. Gắn phiên BOSS với một dự án, giới hạn đường dẫn được phép và xem [mẫu tác vụ](templates/task.json).
3. Xem hàng đợi để kiểm tra phụ thuộc và tài nguyên. Dùng `status TASK_ID` để xem tác vụ, sau đó đối chiếu đầu ra và bằng chứng kiểm thử trước khi nghiệm thu.

Scheduler chia tài nguyên giữa các dự án. Chế độ SOLO chỉ chọn một BOSS đang hoạt động. Trước khi xác nhận, menu đọc lại dự án, BOSS, thế hệ liên kết và lần cập nhật.

Bạn có thể chọn **bất kỳ phiên bản Xcode nào** cho tác vụ native mới. Bộ công cụ, runtime Simulator, thiết bị và dữ liệu thử cần tương thích với tác vụ. Khi đổi bộ công cụ, giấy phép thực thi đã cấp hết hiệu lực. Xem [cách chọn Xcode](docs/QUICKSTART.md#chọn-xcode).

### Thành phần bản mã nguồn

Kho gồm bộ điều khiển, trình mở, Scheduler, giao thức Worker, dữ liệu thử và các tích hợp tùy chọn. Mã thiết bị trong kho chỉ là mẫu. Dự án cá nhân, phiên đăng nhập, quy trình thiết lập phòng lab riêng, ứng dụng đã biên dịch, nhật ký và khóa truy cập được lưu ngoài kho. Cần thiết lập cục bộ trước khi dùng Guest hoặc Worker đăng nhập bằng tài khoản. Dùng thư mục riêng để thử nghiệm.

### Kiểm thử và xử lý lỗi

```sh
python -m unittest discover -s tests -v
```

Chạy bộ thử trong bản tải mới. Phần cứng và tích hợp tùy chọn có yêu cầu riêng. Nếu Worker không khởi động, hãy kiểm tra `doctor`, `queue --json` và liên kết dự án. Xem [xử lý lỗi](docs/QUICKSTART.md#xử-lý-lỗi) và [bàn giao](docs/HANDOVER.md#tiếng-việt).

[Đóng góp](CONTRIBUTING.md#tiếng-việt) · [Quy tắc ứng xử](CODE_OF_CONDUCT.md#tiếng-việt) · [Báo sự cố bảo mật](SECURITY.md#tiếng-việt) · [Ghi nhận](NOTICE)

### Ủng hộ dự án

[Ko-fi](https://ko-fi.com/thanh2705) · [Donate.io.vn](https://donate.io.vn/nguyen-phuoc-thanh)
