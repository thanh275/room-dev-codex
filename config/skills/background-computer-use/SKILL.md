---
name: background-computer-use
description: Kiểm thử GUI nền trên một cửa sổ LAB đã cấp cho QA Worker DeepSeek.
---

Dùng CLI, API hoặc Playwright khi kiểm chứng được hành vi cần kiểm thử. Dùng MCP `cua-driver` khi test yêu cầu GUI thật và packet có `cua`. Khi cửa sổ LAB không hỗ trợ thao tác nền, ghi blocker và trả cho BOSS chọn CLI, Playwright hoặc VM cách ly đã được cấp quyền.

1. Dùng `observe` để đọc cây Accessibility của đúng cửa sổ. Chọn token từ lần đọc gần nhất. Đọc lại sau mỗi click, nhập hoặc cuộn.
2. Nếu MCP chỉ expose công cụ quan sát, cửa sổ chưa đủ điều kiện input trên host. Ghi blocker và dùng route đã cấp trong packet. Dùng `capture` để lưu PNG cửa sổ vào output task. `preview` chỉ có ở packet LAB được phép gửi ảnh đến model đã xác minh. Với chế độ text-only, giữ PNG trên đĩa và dùng AX. Không đọc PNG qua tool khác để chuyển ảnh vào context.
3. Không dùng CLI thô của vendor, desktop-wide input, foreground, move cursor, mở app, đổi Space, clipboard hay cửa sổ Owner. Nếu có lỗi quyền, sai scope, mất focus, hoặc tác vụ đòi foreground, dừng.
4. Xác minh mỗi hiệu ứng bằng trạng thái thuộc ứng dụng hoặc oracle LAB độc lập. Một phản hồi đã gửi input chưa đủ để PASS.
5. Lưu case, kết quả, bước tái hiện và đường dẫn evidence trong output. Ghi result nguyên tử theo packet. Chat chỉ ghi kết quả ngắn và đường dẫn. Không dán screenshot, nội dung AX hay raw log.
