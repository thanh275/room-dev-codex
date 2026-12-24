# Architecture · Kiến trúc

## English

[Tiếng Việt](#tiếng-việt)

```mermaid
flowchart LR
    A[Owner] --> B[BOSS]
    B --> C[Task packet]
    C --> D{Admission}
    D -->|Waiting| Q[Queue]
    Q --> S[Scheduler]
    S --> D
    D -->|Reserved| W[Worker]
    W --> R[Evidence and result]
    R --> B
```

| Responsibility | Implementation |
| --- | --- |
| BOSS owns the project binding. The registry and admission code share a lock implementation. | [Binding](../scripts/devroom_binding.py) · [BOSS](../scripts/devroom_boss.py) |
| Admission checks dependencies, capacity and exclusive resources. The Scheduler reconsiders queued work. | [Admission](../scripts/devroom_admission.py) · [Scheduler](../scripts/devroom_scheduler.py) |
| The Owner menu verifies the saved revision and current target. The workload count comes from runtime state. | [Control](../scripts/devroom_scheduler_control.py) · [Menu](../scripts/devroom_scheduler_menu.py) |
| A native grant describes one attempt. A worker requests the granted operation. The controller verifies tool and fixture identities again. | [Native execution](../scripts/devroom_native_execution.py) · [Fixtures](../scripts/devroom_mobile_fixture.py) |

Local state belongs to one installation. Project checkpoints live in `PROJECTS/`. The admission queue, attempts and receipts live in `tasks/`. The controller uses `runtime/` for local services and `config/codex/` for isolated sign-ins. None belongs in a source release.

A reservation can exist before a worker starts. Review `active_workloads` alongside `running`. When SOLO is selected, `solo_target_current` must be true and the BOSS binding must still match. Confirm results and cleanup separately before reusing an exclusive device.

## Tiếng Việt

[English](#english)

```mermaid
flowchart LR
    A[Chủ dự án] --> B[BOSS]
    B --> C[Gói tác vụ]
    C --> D{Xét cấp quyền}
    D -->|Chờ| Q[Hàng đợi]
    Q --> S[Scheduler]
    S --> D
    D -->|Đã cấp| W[Worker]
    W --> R[Bằng chứng và kết quả]
    R --> B
```

| Trách nhiệm | Mã thực hiện |
| --- | --- |
| BOSS quản lý liên kết dự án. Sổ đăng ký và bộ xét cấp tài nguyên dùng chung cơ chế khóa. | [Liên kết](../scripts/devroom_binding.py) · [BOSS](../scripts/devroom_boss.py) |
| Bộ xét cấp kiểm tra phụ thuộc, tài nguyên và quyền dùng riêng. Scheduler xét lại tác vụ đang chờ. | [Xét cấp](../scripts/devroom_admission.py) · [Scheduler](../scripts/devroom_scheduler.py) |
| Menu chủ máy đối chiếu lần cập nhật vừa ghi và BOSS hiện tại. Số việc đang chạy lấy từ trạng thái thực thi. | [Điều khiển](../scripts/devroom_scheduler_control.py) · [Menu](../scripts/devroom_scheduler_menu.py) |
| Mỗi quyền thực thi native gắn với một lượt. Worker yêu cầu thao tác đã cấp. Bộ điều khiển xác minh lại công cụ và dữ liệu thử. | [Thực thi native](../scripts/devroom_native_execution.py) · [Dữ liệu thử](../scripts/devroom_mobile_fixture.py) |

Trạng thái cục bộ thuộc về từng máy. `PROJECTS/` giữ mốc dự án. `tasks/` giữ hàng đợi, lượt chạy và biên nhận. `runtime/` phục vụ tiến trình cục bộ. `config/codex/` dành cho các phiên đăng nhập tách biệt. Bản mã nguồn không chứa các thư mục này.

Tài nguyên có thể đã được giữ khi Worker còn chưa khởi động. Xem đồng thời `active_workloads` và `running`. Khi chọn SOLO, `solo_target_current` phải đúng và liên kết BOSS phải còn khớp. Kiểm tra riêng kết quả và việc dọn tài nguyên trước khi dùng lại thiết bị.
