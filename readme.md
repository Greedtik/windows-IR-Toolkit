# 🛡️ Windows Server Incident Response Toolkit (`Win-IR-Toolkit.ps1`)

![Version](https://img.shields.io/badge/Version-1.3.3-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202012R2--2025-0078D6)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE)
![Mode](https://img.shields.io/badge/Mode-Online--Safe%20%7C%20Zero--Footprint-brightgreen)

สคริปต์ All-in-One แบบ Interactive CLI สำหรับ **Senior System Engineer / SOC / Incident Responder** ใช้ตรวจสอบ วิเคราะห์ กวาดล้างมัลแวร์ และสร้างรายงานสรุปผล Incident Response / RCA บน Windows Server โดยออกแบบมาให้ทำงานแบบ **Online-Safe** (ไม่ต้องตัดสายแลน `net0` เพื่อให้ทีมงานและลูกค้าเปิด RDP ทำงานร่วมกันได้ต่อเนื่อง) พร้อมบันทึก **Action Log** อัตโนมัติและรองรับ **Zero-Footprint Cleanup** เมื่อจบงาน

---

## 📑 สารบัญ
- [จุดเด่นหลักใน v1.3.3](#-จุดเด่นหลักใน-v133)
- [ความต้องการของระบบ (Prerequisites)](#-ความต้องการของระบบ-prerequisites)
- [วิธีใช้งานแบบ One-Liner](#-วิธีใช้งานแบบ-one-liner)
- [สรุปเมนูหลัก ([0–5])](#-สรุปเมนูหลัก-05)
- [เจาะลึกทั้ง 5 โหมดการทำงาน](#-เจาะลึกทั้ง-5-โหมดการทำงาน)
- [ลำดับขั้นตอนการทำงานมาตรฐาน (Standard IR Workflow)](#-ลำดับขั้นตอนการทำงานมาตรฐาน-standard-ir-workflow)
- [แนวทาง Soft Isolation เมื่อต้องเปิด RDP ค้างไว้](#-แนวทาง-soft-isolation-เมื่อต้องเปิด-rdp-ค้างไว้)
- [ตัวอย่างไฟล์ผลลัพธ์และโครงสร้างรายงาน](#-ตัวอย่างไฟล์ผลลัพธ์และโครงสร้างรายงาน)
- [การทำ Post-Incident Hardening](#-การทำ-post-incident-hardening)
- [Changelog & FAQ](#-changelog--faq)

---

## ✨ จุดเด่นหลักใน `v1.3.3`

- **Online-Safe Remediation:** ตัดเงื่อนไขและข้อความบังคับปิดเน็ต (`Disconnect net0`) ออกทั้งหมด รองรับการทำงานผ่าน RDP ร่วมกับลูกค้าแบบต่อเนื่อง
- **Zero False-Positive (Proxmox / VirtIO Aware):**
  - Whitelist ในตัวสำหรับ `qemu-ga.exe`, `blnsvr.exe` และ `vioser.exe` เฉพาะใน Path มาตรฐาน (`\Program Files\Qemu-ga\` และ `\Program Files\Virtio-Win\`) — *หากมัลแวร์ปลอมชื่อไปวางใน `Temp` จะยังคงถูกตรวจจับ*
  - รองรับ Windows Security Catalog Signature (`IsOSBinary`) และ Authenticode Digital Signature
  - กรองไฟล์ชั่วคราวของระบบ (`cleanmgr.exe` และสคริปต์ชั่วคราว PowerShell `*.ps1` ความยาว 8–16 ตัวอักษรใน `C:\Windows\Temp`)
- **Multi-Service Inbound Log Hunter:** ไล่ล่า IP ผู้โจมตีจากหลายบริการในเครื่องเดียว ทั้ง RDP/SMB (Event `4625`/`4624`), IIS Web/FTP, Apache/Nginx/Tomcat, MS SQL `ERRORLOG`, FileZilla Server และ OpenSSH
- **Anti-Timestomping Web Shell Detection:** ตรวจจับ Web Shell ด้วยทั้ง Timestamp และ **Content Signature** (`Process.Start`, `WScript.Shell`, `FromBase64String`, `eval(`, `Request.Files.*SaveAs`) แม้ผู้โจมตีจะปลอมวันที่สร้างไฟล์
- **Clean UTF-8 (No BOM) Output:** เขียนไฟล์รายงานและ Blocklist ผ่าน `System.Text.StringBuilder` ครั้งเดียว แก้ปัญหา `UTF-16LE` ผสม `UTF-8` ที่ทำให้ตัวอักษรห่างหรือแสดงผลเพี้ยนใน Notepad และรองรับการ Import เข้า **OPNsense vFW** โดยตรง
- **Auto Action Log & Customer RCA Summary:** บันทึกทุกการกระทำพร้อม Timestamp และแนบ **Executive Summary for Customer Incident Report (RCA)** ท้ายไฟล์โดยอัตโนมัติ

---

## 💻 ความต้องการของระบบ (Prerequisites)

- ระบบปฏิบัติการ: **Windows Server 2012 R2 / 2016 / 2019 / 2022 / 2025**
- PowerShell: **5.1 ขึ้นไป** (ทำงานบน Windows PowerShell มาตรฐานโดยไม่ต้องติดตั้ง Module เสริม)
- สิทธิ์การใช้งาน: **Administrator** (`Run as Administrator`) — สคริปต์จะตรวจสอบสิทธิ์และหยุดทำงานทันทีหากไม่ได้รันด้วยสิทธิ์ Admin
- การเชื่อมต่อ: TLS 1.2 สำหรับดึงสคริปต์จาก GitHub (สคริปต์ตั้งค่าให้อัตโนมัติในคำสั่ง One-Liner)

---

## 🚀 วิธีใช้งานแบบ One-Liner

เปิด **PowerShell (Run as Administrator)** บนเครื่องเป้าหมายแล้วรันคำสั่ง:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm "[https://raw.githubusercontent.com/Greedtik/windows-IR-Toolkit/main/Win-IR-Toolkit.ps1](https://raw.githubusercontent.com/Greedtik/windows-IR-Toolkit/main/Win-IR-Toolkit.ps1)" | iex
```

*(กรณีทำงานในเครือข่ายปิด หรือต้องใช้ไฟล์ Offline สามารถดาวน์โหลด `Win-IR-Toolkit.ps1` ไปวางไว้ชั่วคราวแล้วรันด้วย `powershell -ExecutionPolicy Bypass -File .\Win-IR-Toolkit.ps1`)*

---

## 📋 สรุปเมนูหลัก (`[0–5]`)

| ตัวเลือก | ชื่อเมนู | ประเภท | หน้าที่หลัก |
| :---: | :--- | :---: | :--- |
| **`[1]`** | Universal Forensics Scan | Read-Only | สแกนหลักฐานเชิงลึก 9 ขั้นตอน บันทึกเป็น Clean UTF-8 Report |
| **`[2]`** | Multi-Service Inbound Audit | Read-Only | วิเคราะห์การโจมตีขาเข้า 7 วันย้อนหลัง และ Export `vFW_Blocklist_*.txt` |
| **`[3]`** | Surgical Malware Clean | Active Fix | กวาดล้างมัลแวร์ กักกัน Web Shell และคืนค่า Defender (Online-Safe) |
| **`[4]`** | Post-Remediation Audit | Read-Only | ตรวจความสะอาดซ้ำ 10 จุด พร้อมสร้าง Customer RCA Summary |
| **`[5]`** | Purge Local Report Folder | Cleanup | ลบโฟลเดอร์ `C:\Incident_Reports` (Zero-Footprint Cleanup) |
| **`[0]`** | Exit | System | ออกจากสคริปต์ |

---

## 🧰 เจาะลึกทั้ง 5 โหมดการทำงาน

### `[1]` Universal Forensics Scan *(Read-Only)*
สแกนเก็บหลักฐานเชิงลึก **9 ขั้นตอน** โดยไม่แก้ไขไฟล์หรือหยุด Process ใดๆ:
1. **Running Processes:** ตรวจหา Unsigned/Untrusted Binary, Path ต้องสงสัย (`ProgramData`, `Temp`, `Users\Public`, `Windows\Debug`, `Windows\inf`, `Windows\Fonts`) และคำสั่งเข้ารหัส (`-enc`, `FromBase64String`, `DownloadString`, `IEX`)
2. **RCE Parent-Child Chains:** ตรวจจับการ Spawn Process ผิดปกติจาก Web/DB Engine (`w3wp`, `sqlservr`, `mysqld`, `php-cgi`, `httpd`, `nginx`, `tomcat`, `java`) ไปยัง Shell/LOLBins (`cmd`, `powershell`, `rundll32`, `regsvr32`, `mshta`, `certutil`, `bitsadmin`, `whoami`, `net`, `curl`, `wget`)
3. **Outbound Network Connections:** แสดงรายการ TCP Connection ขาออกไปยัง External IP พร้อมระบุชื่อ Process และ Path
4. **Windows Services:** ตรวจหา Service ที่มี Path อยู่นอก `\Windows\` และ `\Program Files` หรือเรียกใช้ Script Interpreter
5. **Kernel Drivers:** ตรวจสอบ Driver ที่กำลังทำงานอยู่ซึ่งไม่ได้เซ็นรับรองโดย Microsoft, Red Hat, QEMU หรือ VMware
6. **Scheduled Tasks:** สแกน Task ทั้งใน Root (`\`) และ Subfolders ที่เรียกใช้ Script, IP ภายนอก หรือ Path ต้องสงสัย
7. **Registry Run Keys & WMI Persistence:** ตรวจ `HKLM/HKCU Run & RunOnce` และ `__EventFilter` / `__EventConsumer`
8. **Windows Defender & Local Admins:** ตรวจสอบสถานะ Service (`WinDefend`, `WdNisSvc`, `SecurityHealthService`), รายการ Exclusions ที่อาจถูกมัลแวร์แอบเพิ่ม และสมาชิกกลุ่ม `Administrators`
9. **Staging Folders & Dynamic IIS Web Roots:** ค้นหาไฟล์ต้องสงสัยย้อนหลัง 14 วัน และดึง Physical Path ของเว็บไซต์ทั้งหมดจาก IIS มาสแกนหา Web Shell

### `[2]` Multi-Service Inbound Audit *(Read-Only)*
วิเคราะห์การเชื่อมต่อและประวัติการโจมตีขาเข้าย้อนหลัง **7 วัน** เพื่อหาต้นตอและสกัด **IP ผู้โจมตี**:
- **Active Inbound Connections:** ตรวจ External IP ที่เชื่อมต่อเข้ามาทางพอร์ตบริการ (`< 49152`)
- **Windows Security Logs (`4625` / `4624`):** สรุป Top 15 Attacker IP ที่ Brute-Force ไม่ผ่าน พร้อมตรวจสอบการล็อกอินสำเร็จจากภายนอก (Logon Type `3` Network และ `10` RDP)
- **IIS Web & IIS FTP Logs:** จับ `POST` ผิดปกติ, การเข้าถึงไฟล์ Web Shell และการสุ่มรหัส FTP (`530`)
- **Apache / Nginx / Tomcat Logs:** ตรวจหาการส่ง `POST`/`PUT` และสคริปต์ `.php`, `.jsp`, `.war`, `.cgi`, `.sh`
- **MS SQL Server `ERRORLOG`:** ตรวจจับ `Login failed for user` พร้อมดึง IP ต้นทาง
- **FileZilla Server & OpenSSH:** ตรวจจับ `530 Login or password incorrect` และ `SSH Failed password`
- **Output พิเศษ:** Export รายชื่อ IP ผู้โจมตีแบบไม่ซ้ำกันลงไฟล์ `vFW_Blocklist_<timestamp>.txt` (UTF-8 No BOM, บรรทัดละ 1 IP)

### `[3]` Surgical Malware Clean *(Online-Safe Active Remediation)*
กวาดล้างมัลแวร์แบบเจาะจง **7 ขั้นตอน** พร้อมระบบกักกัน (Quarantine) เพื่อไม่ให้กระทบข้อมูลธุรกิจ:
1. **2-Pass Process Tree Kill:** สั่ง `taskkill /F /T` ตัดวงจรมัลแวร์และ Child Process ซ้ำ 2 รอบ
2. **Remove Rogue Scheduled Tasks:** ลบ Task มัลแวร์ทั้งชื่อเฉพาะและ Task ที่เรียก Payload ต้องสงสัย
3. **Delete Malicious Services:** สั่ง Stop และ `sc.exe delete` Service แปลกปลอม
4. **Quarantine IIS Web Shells:** ย้ายไฟล์ Web Shell จากทุก Web Root ไปเก็บที่ `C:\Quarantine_IR_<timestamp>\` พร้อมเปลี่ยนนามสกุลเป็น `.quarantine`
5. **Wipe Staging Dirs & Decoy Lock:** ลบโฟลเดอร์พักไฟล์มัลแวร์และวางไฟล์หลอกแบบ `Read-Only + System + Hidden` (`Temp\svchost.exe`, `Temp\wmia.bat`, `ProgramData\MyDaemon`) เพื่อบล็อกไม่ให้มัลแวร์เขียนไฟล์ซ้ำได้ (หากไฟล์ถูกล็อกใช้งานอยู่ จะเปลี่ยนชื่อเป็น `.dead` และตั้ง `PendingFileRenameOperations` เพื่อลบอัตโนมัติตอน Reboot)
6. **Restore Windows Defender:** ลบ Exclusion แปลกปลอมทั้งหมดและเปิด StartType ของ `WinDefend`, `WdNisSvc`, `SecurityHealthService` กลับเป็น Automatic
7. **Interactive Unknown Process Prompt:** หากพบ Process อื่นที่ไม่มี Signature เหลืออยู่ สคริปต์จะแสดง Path และถาม **`Kill process & quarantine binary? (Y/N)`** ก่อนดำเนินการทุกครั้ง

### `[4]` Post-Remediation Audit *(10-Point Verification & RCA Summary)*
ตรวจสอบซ้ำ **10 จุด** แสดงผล `[PASS]` สีเขียว / `[WARN]` สีแดง:
1. Running Processes (Whitelists Proxmox/VirtIO Guest Agent)
2. Network Connections (C2 & Mining Pool Ports)
3. Scheduled Tasks
4. Windows Services
5. Kernel Drivers
6. Registry Run Keys
7. Windows Defender (Running, Valid Signature, Clean Exclusions)
8. All IIS Web Roots (No recent or signature-matched web shells)
9. System / Temp Folders (No active payloads or `.dead` DLLs)
10. CPU Utilization (`< 85%`)

เมื่อจบการตรวจจะสร้างบล็อก **`EXECUTIVE SUMMARY FOR CUSTOMER INCIDENT REPORT (RCA)`** ต่อท้ายไฟล์ `Incident_Action_Log_<HOSTNAME>_<timestamp>.txt` ให้ทันที

### `[5]` Purge Local Report Folder *(Zero-Footprint Cleanup)*
ลบโฟลเดอร์ `C:\Incident_Reports` และไฟล์รายงานชั่วคราวทั้งหมดออกจากเครื่องลูกค้าเมื่อทีมงานคัดลอกหลักฐานออกเรียบร้อยแล้ว

---

## 🔄 ลำดับขั้นตอนการทำงานมาตรฐาน (Standard IR Workflow)

```text
[1] Forensics Scan       ──▶ เก็บหลักฐานสภาพแวดล้อมก่อนแก้ไข (Forensics_Report_*.txt)
         │
         ▼
[2] Inbound IP Audit     ──▶ สกัด IP ผู้โจมตี (vFW_Blocklist_*.txt) นำไปบล็อกบน OPNsense vFW
         │
         ▼
[3] Surgical Clean       ──▶ กวาดล้างมัลแวร์ กักกัน Web Shell และคืนค่า Defender
         │                    (หากแจ้ง Reboot Required ให้ Reboot แล้วมารันข้อ [4] ต่อ)
         ▼
[4] Post-Remediation     ──▶ ตรวจสอบให้ได้ [SUMMARY: CLEAN (10/10 PASS)] + รับสรุป RCA
         │
         ▼
[5] Purge Local Reports  ──▶ คัดลอกรายงานออก แล้วลบ C:\Incident_Reports + C:\Quarantine_IR_*
```

---

## 🌐 แนวทาง Soft Isolation เมื่อต้องเปิด RDP ค้างไว้

กรณีจำเป็นต้องเปิด `net0` เพื่อให้ลูกค้าและทีมงาน RDP ทำงานร่วมกัน:

1. **จำกัด IP ที่ OPNsense vFW:** อนุญาตขาเข้าพอร์ต `3389` เฉพาะจาก IP ของลูกค้า/ทีมงาน และบล็อก IP จากไฟล์ `vFW_Blocklist_*.txt` ทันที
2. **ตรวจและตัด Session แปลกปลอมในเครื่อง:**
   ```powershell
   qwinsta
   # หากพบ Session ที่ไม่ใช่ทีมงานหรือลูกค้า ให้สั่งเตะออกด้วย ID:
   logoff <Session_ID>
   ```
3. **ใช้ Windows Firewall ชั่วคราว (หากยังไม่ต้องการแก้กฎฝั่ง vFW):**
   ```powershell
   # อนุญาตเฉพาะ IP ลูกค้าเข้า RDP (แทนที่ X.X.X.X)
   New-NetFirewallRule -DisplayName "IR-Temp-Allow-Customer-RDP" -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress "X.X.X.X" -Action Allow
   # บล็อก IP ผู้โจมตีทั้งหมดจาก Blocklist
   $ips = Get-Content "C:\Incident_Reports\vFW_Blocklist_*.txt" | Where-Object { $_ -match "\d+\.\d+\.\d+\.\d+" }
   if ($ips) { New-NetFirewallRule -DisplayName "IR-Temp-Block-Attackers" -Direction Inbound -RemoteAddress $ips -Action Block }
   ```
   *(เมื่อจบงานลบทิ้งด้วย `Remove-NetFirewallRule -DisplayName "IR-Temp-*"`)*

---

## 📂 ตัวอย่างไฟล์ผลลัพธ์และโครงสร้างรายงาน

ไฟล์ทั้งหมดถูกบันทึกไว้ที่ **`C:\Incident_Reports\`** ในรูปแบบ **UTF-8 (No BOM)**:

| ชื่อไฟล์ | แหล่งที่มา | การนำไปใช้งาน |
| :--- | :---: | :--- |
| `Forensics_Report_<timestamp>.txt` | โหมด `[1]` | หลักฐานเชิงลึกสำหรับวิเคราะห์ Root Cause และเก็บเป็น Audit Trail |
| `Inbound_IP_Audit_<timestamp>.txt` | โหมด `[2]` | สรุป Top Attacker IPs และ Timeline การบุกรุกย้อนหลัง 7 วัน |
| `vFW_Blocklist_<timestamp>.txt` | โหมด `[2]` | รายชื่อ External IP บรรทัดละ 1 IP พร้อม Import เข้า OPNsense Alias |
| `Incident_Action_Log_<HOST>_<timestamp>.txt` | ทุกโหมด + `[4]` | บันทึก Timestamp การทำงานทั้งหมดพร้อม **Executive Summary (RCA)** สำหรับส่งลูกค้า |

ตัวอย่างผลลัพธ์เมื่อผ่านการตรวจสอบครบทุกข้อในโหมด `[4]`:

```text
=== [MODE 4] POST-REMEDIATION SECURITY AUDIT (2026-12-15 10:15:18) ===

[PASS] 1. Running Processes (No malware, fake svchost, or untrusted binaries)
[PASS] 2. Network Connections (No C2 or mining pool traffic)
[PASS] 3. Scheduled Tasks (No rogue root or UPnP tasks)
[PASS] 4. Windows Services (No suspicious service binaries)
[PASS] 5. Kernel Drivers (All running drivers validly signed)
[PASS] 6. Registry Run Keys (No suspicious autoruns)
[PASS] 7. Windows Defender (Running, Valid Signature, Clean Exclusions)
[PASS] 8. All IIS Web Roots (No recent or signature-matched web shells)
[PASS] 9. System/Temp Folders (No active malware payloads or .dead DLLs)
[PASS] 10. CPU Utilization (Current load: 7%)

============================================================
[SUMMARY: CLEAN (10/10 PASS)] System verified clean.
[PASS] Clean Client Incident Report & Action Log saved to: C:\Incident_Reports\Incident_Action_Log_SERVER01_20261215_100330.txt
============================================================
```

---

## 🔒 การทำ Post-Incident Hardening

หลังกวาดล้างมัลแวร์เสร็จสิ้น แนะนำให้ดำเนินการเพิ่มเติมดังนี้:
1. **ปิดสิทธิ์รันสคริปต์ในโฟลเดอร์อัปโหลดของเว็บไซต์ (Web Upload Hardening):**
   วางไฟล์ `web.config` ต่อไปนี้ในโฟลเดอร์รับไฟล์อัปโหลด (เช่น `uploads`, `files`, `images`, `temp`):
   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <configuration>
     <system.webServer>
       <handlers accessPolicy="Read" />
     </system.webServer>
   </configuration>
   ```
2. **เปลี่ยนรหัสผ่าน (Credential Rotation):** เปลี่ยนรหัสผ่านบัญชี Local `Administrator`, Service Account ของ IIS Application Pool และรหัสผ่านฐานข้อมูลใน Connection String ทั้งหมด
3. **อัปเดต Windows Defender Signature:**
   ```powershell
   Update-MpSignature
   Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
   ```
4. **ถ่าย Clean Snapshot บน Proxmox VE:** เก็บ Snapshot หลังยืนยันผล `10/10 PASS` เพื่อเป็นจุดกู้คืนที่สะอาด
5. **ลบโฟลเดอร์กักกัน:** ย้ายหลักฐานที่จำเป็นออกจาก `C:\Quarantine_IR_*` แล้วลบโฟลเดอร์ออกจากเครื่องลูกค้า

---

## 📝 Changelog & FAQ

### Changelog
- **`v1.3.3`** — ปรับเป็น Online-Safe เต็มรูปแบบ (นำเงื่อนไข/ข้อความบังคับปิดเน็ต `net0` ออกทั้งหมด)
- **`v1.3.2`** — เพิ่ม Whitelist สำหรับ Proxmox/VirtIO Guest Agent (`qemu-ga.exe`, `blnsvr.exe`, `vioser.exe`) และกรองไฟล์ชั่วคราวใน `C:\Windows\Temp` (`cleanmgr.exe` และ `*.ps1` ของระบบ)
- **`v1.3.1`** — แก้ปัญหา Encoding รายงานให้เป็น Clean UTF-8 (No BOM) ผ่าน `StringBuilder` และเพิ่มระบบบันทึก `Incident_Action_Log` พร้อมสรุป RCA อัตโนมัติ

### คำถามที่พบบ่อย (FAQ)
- **Q: ทำไมโหมด `[1]` และ `[4]` ไม่แจ้งเตือน `qemu-ga.exe` และ `blnsvr.exe`?**  
  **A:** เพราะทั้งสองไฟล์เป็น Open-Source Agent มาตรฐานของ Proxmox VE / VirtIO ซึ่งอาจไม่มี Authenticode Signature ของ Microsoft สคริปต์จึงทำ Whitelist เฉพาะใน Path `\Program Files\Qemu-ga\` และ `\Program Files\Virtio-Win\` เท่านั้น
- **Q: หลังรันโหมด `[3]` แล้วมีไฟล์ `.dead` ตกค้างอยู่ใน `Temp` ต้องทำอย่างไร?**  
  **A:** หมายความว่าไฟล์นั้นถูก Process ของระบบล็อกไว้อยู่ สคริปต์ได้ลงทะเบียน `PendingFileRenameOperations` ไว้แล้ว เพียง **Reboot เครื่อง 1 ครั้ง** Windows จะลบไฟล์ดังกล่าวออกอัตโนมัติก่อนโหลด OS จากนั้นให้รันโหมด `[4]` เพื่อยืนยันผลซ้ำ
- **Q: สคริปต์นี้ส่งข้อมูลออกไปยังเซิร์ฟเวอร์ภายนอกหรือไม่?**  
  **A:** **ไม่ส่งครับ** ทุกการสแกน วิเคราะห์ และเขียนรายงานเกิดขึ้นแบบ Local ภายในเครื่องเป้าหมายเท่านั้น (`C:\Incident_Reports\`) และสามารถลบทิ้งทั้งหมดได้ทันทีด้วยเมนู `[5]`
