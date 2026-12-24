# Operator guide · Hướng dẫn vận hành

## English

[Tiếng Việt](#tiếng-việt)

### First run

Follow the [installation steps](../README.md#try-the-controller) in a clean directory. Activate the same environment in each new shell.

```sh
source runtime/tools/bootstrap-venv/bin/activate
python -m pip check
python scripts/launch_boss.py check
python scripts/devroom.py doctor
python scripts/devroom.py policy --json
python scripts/devroom.py scheduler status
python scripts/devroom_scheduler.py status
```

![Command reference from the test terminal](images/cli-help.png)

The launcher check shows local paths. The doctor lists installed tools and dependencies. Keep both outputs private. An empty room normally reports `running: 0` and `active_workloads: []`. This describes workers. The last command checks the Scheduler process separately.

![Example of the policy and workload view](images/cli-status.png)

### Configure only what you need

| Local choice | Where to start |
| --- | --- |
| Controller | [BOSS template](../config/templates/boss.toml). Check the launch plan with `python scripts/launch_boss.py cli --dry-run`. A real launch uses a dedicated Codex home. |
| Provider | [Room settings](../config/room.json) and [worker template](../config/templates/worker.toml). Confirm the endpoint, supported models and cost before running a worker. The catalog is a sample. Supply credentials locally through the reviewed helper. |
| Skills | [Example registry](../config/tools.example.json). For an approved skill, set `invocation` in your local `config/tools.json` to the absolute path of its reviewed `SKILL.md`. Empty entries load nothing. |
| Project | Start an authorized BOSS session and check `python scripts/devroom.py boss identity`. Review `python scripts/devroom.py boss claim --help` before binding a project. |
| Task | Start from [task.json](../templates/task.json), select the working tree, input paths, allowed writes, output paths, resource claims and acceptance commands. Replace every placeholder and review the file before dispatch. |

To inspect a task after registration, run `python scripts/devroom.py status TASK_ID`. Inspect `queue --json` for blocked dependencies. Review the result against the [result template](../templates/result.json). Never redispatch an attempt with uncertain delivery until its receipt is reconciled.

### Xcode selection

The room has no global version requirement. Use the active selection or point `DEVELOPER_DIR` to the installation for this controller session. The shell below only checks the selection.

```sh
xcode-select -p
xcodebuild -version
xcrun --find simctl
xcrun --sdk iphonesimulator --show-sdk-path
```

The controller records Xcode's build and developer directory plus the paths and hashes of the tools needed by each native recipe. Keep the same selection for the duration of an attempt. After a switch, finish or reconcile the old attempt before requesting a fresh grant. XCUITest still needs matching products, a compatible simulator runtime and the exclusive device reservation. Example manifests do not include built apps.

### Troubleshooting

- **No eligible worker.** Inspect the queue reason, available capacity, active project and provider configuration.
- **SOLO unconfirmed.** Read `scheduler status`. Compare the active BOSS, generation and revision. Use the signed-in owner's local Terminal to change mode.
- **Guest route disabled.** Supply a reviewed local lab inventory and operator policies first. Machine-specific account provisioning and one-time provider trials are excluded.
- **Missing tool or incompatible SDK.** Check the installation in the same environment as the controller. Other tasks can use their own compatible tools.

[Architecture](ARCHITECTURE.md) · [Source handover](HANDOVER.md)

## Tiếng Việt

[English](#english)

### Chạy lần đầu

Làm theo [các bước cài đặt](../README.md#thử-bộ-điều-khiển) trong thư mục mới. Khi mở Terminal mới, kích hoạt lại cùng môi trường.

```sh
source runtime/tools/bootstrap-venv/bin/activate
python -m pip check
python scripts/launch_boss.py check
python scripts/devroom.py doctor
python scripts/devroom.py policy --json
python scripts/devroom.py scheduler status
python scripts/devroom_scheduler.py status
```

![Danh sách lệnh từ phiên thử](images/cli-help.png)

Lệnh kiểm tra trình mở hiển thị đường dẫn trên máy. Lệnh `doctor` liệt kê công cụ và thư viện. Hãy giữ riêng hai kết quả này. Phòng trống thường hiển thị `running: 0` và `active_workloads: []` cho Worker. Lệnh cuối kiểm tra riêng tiến trình Scheduler.

![Màn hình chính sách và tác vụ của phòng trống](images/cli-status.png)

### Cấu hình theo nhu cầu

| Thành phần | Cách bắt đầu |
| --- | --- |
| Điều khiển | Xem [mẫu BOSS](../config/templates/boss.toml). Dùng `python scripts/launch_boss.py cli --dry-run` để xem lệnh. Khi chạy thật, BOSS sử dụng thư mục Codex riêng. |
| Nhà cung cấp | Kiểm tra [cấu hình phòng](../config/room.json), [mẫu Worker](../config/templates/worker.toml), địa chỉ dịch vụ, mô hình và chi phí. Danh mục mô hình chỉ là mẫu. Dùng trình đọc khóa cục bộ đã kiểm tra. |
| Skill | Xem [danh mục mẫu](../config/tools.example.json). Trong `config/tools.json` trên máy, điền đường dẫn tuyệt đối tới `SKILL.md` đã duyệt vào `invocation`. Trường trống sẽ không nạp skill. |
| Dự án | Trong phiên BOSS được cấp quyền, chạy `python scripts/devroom.py boss identity`. Xem `python scripts/devroom.py boss claim --help` trước khi gắn dự án. |
| Tác vụ | Từ [task.json](../templates/task.json), chọn thư mục làm việc, đầu vào, nơi được phép ghi, đầu ra, tài nguyên và lệnh nghiệm thu. Thay mọi biến mẫu và duyệt trước khi giao việc. |

Sau khi đăng ký, dùng `python scripts/devroom.py status TASK_ID` để xem tác vụ và `queue --json` để kiểm tra phụ thuộc. Đối chiếu với [mẫu kết quả](../templates/result.json). Nếu chưa rõ lệnh đã được gửi hay chưa, hãy đối chiếu biên nhận trước khi gửi lại.

### Chọn Xcode

Phòng không yêu cầu phiên bản cụ thể. Dùng bản đang chọn trên máy hoặc đặt `DEVELOPER_DIR` trỏ tới bản cần dùng cho phiên điều khiển hiện tại. Các lệnh sau chỉ kiểm tra bản đang chọn.

```sh
xcode-select -p
xcodebuild -version
xcrun --find simctl
xcrun --sdk iphonesimulator --show-sdk-path
```

Bộ điều khiển ghi nhận bản dựng, thư mục Developer, đường dẫn và mã băm công cụ cần cho từng tác vụ native. Giữ nguyên lựa chọn trong một lượt. Nếu đổi Xcode, xử lý xong trạng thái lượt cũ rồi xin cấp lượt mới. XCUITest vẫn cần ứng dụng phù hợp, runtime Simulator tương thích và quyền sử dụng riêng thiết bị. Gói mẫu không chứa ứng dụng đã biên dịch.

### Xử lý lỗi

- **Chưa có Worker phù hợp.** Kiểm tra lý do trong hàng đợi, tài nguyên, dự án và cấu hình nhà cung cấp.
- **Chưa xác nhận SOLO.** Xem `scheduler status`. Đối chiếu BOSS, thế hệ liên kết và lần cập nhật. Đổi chế độ trong Terminal của chủ máy đã đăng nhập.
- **Guest bị tắt.** Cần cấu hình kho thiết bị và quyền cục bộ đã duyệt. Gói công khai loại trừ việc cấp tài khoản riêng cho từng máy và phiên thử nhà cung cấp một lần.
- **Thiếu công cụ hoặc SDK không tương thích.** Kiểm tra trong chính môi trường của bộ điều khiển. Những tác vụ khác vẫn dùng được bộ công cụ phù hợp.

[Kiến trúc](ARCHITECTURE.md#tiếng-việt) · [Bàn giao mã nguồn](HANDOVER.md#tiếng-việt)
