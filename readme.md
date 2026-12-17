# 🛡️ Windows Server Incident Response Toolkit (`Win-IR-Toolkit.ps1`)

![Version](https://img.shields.io/badge/Version-1.3.3-blue)
![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202012R2--2025-0078D6)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE)
![Mode](https://img.shields.io/badge/Mode-Online--Safe%20%7C%20Zero--Footprint-brightgreen)

สคริปต์ All-in-One แบบ Interactive CLI สำหรับ **Senior System Engineer / SOC / Incident Responder** ใช้ตรวจสอบ วิเคราะห์ กวาดล้างมัลแวร์ และสร้างรายงานสรุปผล Incident Response / RCA บน Windows Server โดยออกแบบมาให้ทำงานแบบ **Online-Safe** (ไม่ต้องตัดสายแลน `net0` เพื่อให้ทีมงานและลูกค้าเปิด RDP ทำงานร่วมกันได้ต่อเนื่อง) พร้อมบันทึก **Action Log** อัตโนมัติและรองรับ **Zero-Footprint Cleanup** เมื่อจบงาน

---

## 📑 สารบัญ
- [จุดเด่นหลักใน v1.3.3](#-จุดเด่นหลักใน-v133)
- [ความต้องการของระบบ](#-ความต้องการของระบบ-prerequisites)
- [วิธีใช้งานแบบ One-Liner (ไม่ต้องดาวน์โหลดลงเครื่อง)](#-วิธีใช้งานแบบ-one-liner)
- [เจาะลึกทั้ง 5 โหมดการทำงาน](#-เจาะลึกทั้ง-5-โหมดการทำงาน)
- [ลำดับขั้นตอนการทำงานมาตรฐาน (Standard IR Workflow)](#-ลำดับขั้นตอนการทำงานมาตรฐาน-standard-ir-workflow)
- [แนวทาง Soft Isolation เมื่อต้องเปิด RDP ค้างไว้](#-แนวทาง-soft-isolation-เมื่อต้องเปิด-rdp-ค้างไว้)
- [ตัวอย่างไฟล์ผลลัพธ์และโครงสร้างรายงาน](#-ตัวอย่างไฟล์ผลลัพธ์และโครงสร้างรายงาน)
- [การทำ Post-Incident Hardening (ป้องกันการเจาะซ้ำ)](#-การทำ-post-incident-hardening)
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
- สิทธิ์การใช้งาน: **Administrator** (`Run as Administrator`)
- การเชื่อมต่อ: TLS 1.2 สำหรับดึงสคริปต์จาก GitHub (สคริปต์ตั้งค่าให้อัตโนมัติในคำสั่ง One-Liner)

---

## 🚀 วิธีใช้งานแบบ One-Liner

เปิด **PowerShell (Run as Administrator)** บนเครื่องเป้าหมายแล้วรันคำสั่ง:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; irm "[https://raw.githubusercontent.com/Greedtik/windows-IR-Toolkit/main/Win-IR-Toolkit.ps1](https://raw.githubusercontent.com/Greedtik/windows-IR-Toolkit/main/Win-IR-Toolkit.ps1)" | iex
