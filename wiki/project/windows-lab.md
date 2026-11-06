---
title: Windows VM lab
type: project
status: in-progress
updated: 2026-11-06
tags: [windows-11, qemu, kvm, sysmon, lab]
sources: ["[[wiki/sources/windows-11-lab-platform]]", "[[wiki/project/safety]]"]
---

# Windows VM lab

## Trạng thái quan sát được

- Hypervisor/UI: Virtual Machine Manager trên QEMU/KVM.
- VM name nhìn thấy trong chat: `Win11-Malware`.
- Firmware: UEFI boot menu xuất hiện.
- Menu có QEMU DVD-ROM, QEMU HARDDISK và network boot options.
- Hướng dẫn đã đưa: chọn `UEFI QEMU DVD-ROM` để boot ISO; sau khi cài xong để boot từ hard disk hoặc tháo ISO.

Ảnh chat chưa có trong `raw/`, nên các dòng trên là ghi nhận hội thoại, chưa phải bằng chứng tái lập trong vault.

## Bằng chứng Windows đã khởi động

Ảnh PowerShell do người dùng cung cấp ngày 06/11/2026 xác nhận Windows 10 Enterprise Evaluation, version 2009, display version 26H2, kiến trúc 64-bit. Kết quả PowerShell mới nhất xác nhận OS build `26300`, VM chạy trên QEMU với model Q35 + ICH9, khoảng 5.0 GiB RAM và 4 logical processors. Ảnh trước đó hiển thị build lab `26100.1.amd64fre.ge_release.240331-1435`; đây là sai khác chưa giải quyết, nên cần ưu tiên ghi nhận lại bằng `winver` hoặc `Get-ComputerInfo` trong cùng một phiên.

## Cần ghi ngay sau cài đặt

| Field | Giá trị |
|---|---|
| Windows edition | Windows 10 Enterprise Evaluation |
| Version | 2009 / display version 26H2 |
| OS build | 26300 theo kết quả PowerShell mới nhất; ảnh trước hiển thị 26100.1, cần đối soát |
| Architecture | 64-bit |
| VM CPU/RAM/disk | QEMU Q35 + ICH9; 4 logical processors; 5373345792 bytes RAM; volume C: 73996955648 bytes, còn trống 44953755648 bytes |
| Network mode | libvirt `default`, bridge `virbr0`, NAT subnet `192.168.122.0/24` |
| TPM/Secure Boot | VM XML xác nhận TPM 2.0 emulator và UEFI Secure Boot với enrolled keys |
| Snapshot clean | `01-clean-windows` đã tạo; VM Shutoff; timestamp 2026-11-06 09:13:27 theo ảnh |
| Sysmon service | `Sysmon64` và `SysmonDrv` đã cài; `Sysmon64` đang Running theo PowerShell ngày 06/11/2026 |
| Sysmon Event ID 1 | Đã xác minh bằng `Get-WinEvent`; có `Notepad.exe`, parent `explorer.exe`; telemetry thật |
| Sysmon Event ID 3 | Đã xác minh; có DNS nội bộ và HTTPS Edge, gồm ProcessGuid, IP nguồn/đích và Initiated |
| QEMU Guest Agent | Kênh `org.qemu.guest_agent.0` đã thêm; `guest-ping` thành công; dùng để tự động hóa run và truyền file |

## Snapshot plan

1. `01-clean-windows`: Windows cài xong, trước Sysmon.
2. `02-sysmon-installed`: Sysmon config đã xác minh EID 1/3.
3. `03-scenario-ready`: benign và marker assets vô hại đã chuẩn bị.

Đã tạo và xác minh cả ba snapshot. `03-scenario-ready` được tạo lúc 10:19:52 ngày 06/11/2026 sau khi QEMU Guest Agent, Sysmon EID 1/3 và các scenario vô hại chạy thành công; VM đã được bật lại.

Luôn xuất log trước rollback. Xem [[wiki/project/safety|an toàn lab]], [[wiki/telemetry/sysmon|telemetry]] và [[wiki/index|Wiki Home]].

