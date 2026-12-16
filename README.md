# LÁ CHẮN SỐ v2.0 (Digital Shield) — Dự án STEM / KHKT THPT (Thi Tháng 12/2027)

> *"Soi thấu mọi đường link — An toàn trước khi chạm"* · **Trực tuyến 24/7 (0đ)**: https://la-chan-so.onrender.com/

**Lá Chắn Số v2.0** là nền tảng phòng vệ an ninh mạng 5 tầng AI (100/100 Cấp độ · 10 Giai đoạn) bảo vệ học sinh, phụ huynh và người cao tuổi Việt Nam trước đường link giả mạo, mã QR dán đè, tệp `.apk`/`.pdf`/`.eml` độc hại, cuộc gọi & 25 kịch bản thao túng tâm lý VN, hướng tới giải cao nhất tại **Cuộc thi Khoa học Kỹ thuật (ViSEF) / STEM cấp THPT 2027**.

- **Tài liệu kiến trúc tổng thể**: [PROJECT_CONTEXT.md](./PROJECT_CONTEXT.md)
- **Lộ trình chi tiết 100 Cấp độ (100/100 ✓)**: [ROADMAP_100_LEVELS.md](./ROADMAP_100_LEVELS.md)
- **Báo cáo Khoa học chuẩn ViSEF (Việt & Anh — Cấp 98)**: [docs/VISEF_SCIENTIFIC_REPORT.md](./docs/VISEF_SCIENTIFIC_REPORT.md) · [docs/VISEF_SCIENTIFIC_REPORT_EN.md](./docs/VISEF_SCIENTIFIC_REPORT_EN.md)
- **Bảng Tổng hợp Số liệu Khoa học Tái lập 100% (Cấp 70)**: [docs/SCIENTIFIC_METRICS_MASTER.md](./docs/SCIENTIFIC_METRICS_MASTER.md)
- **Bộ 50 Câu Hỏi & Trả lời Phỏng vấn BGK (Cấp 97)**: [docs/VISEF_JUDGE_QA_50.md](./docs/VISEF_JUDGE_QA_50.md)
- **Nhật ký Nghiên cứu & Khai báo AI Minh bạch (Cấp 1–100)**: [docs/RESEARCH_LOG.md](./docs/RESEARCH_LOG.md)
- **Kế hoạch Duy trì Cộng đồng 0đ Sau Thi (Cấp 100)**: [docs/POST_COMPETITION_MAINTENANCE_PLAN.md](./docs/POST_COMPETITION_MAINTENANCE_PLAN.md)
- **Trung tâm Minh bạch & Quyền riêng tư (Cấp 94)**: https://la-chan-so.onrender.com/privacy

---

## Trạng thái hiện tại: `100 / 100 Cấp đã hoàn thành ✓` — 🎉 PHÁT HÀNH LÁ CHẮN SỐ v2.0!

### Giai đoạn I — 10 Cấp Lõi Thi đấu ViSEF 2027 (Hoàn thành 10/10 ✓)
- [x] **Cấp 1**: Monorepo chuẩn, Backend `FastAPI`, chống SSRF, giải nén Redirect 10 hops, DNS/SSL/RDAP, đồng bộ **`151.232` mục sống** (OpenPhish + Phishing Army) vào SQLite có Expression Index (`< 3,5 ms`).
- [x] **Cấp 2**: Từ điển **`105` thương hiệu VN (`162` tên miền chính chủ)**, **`37` đặc trưng chuẩn ML**, 6 kỹ thuật chống giả mạo, Visual URL Anatomy — benchmark `1.032` URL Zero-day đạt **`Recall 100%`, `FPR 0,00%`, `17,57 ms/URL`** (`docs/LEVEL2_BENCHMARK.md`).
- [x] **Cấp 3**: Hộp cát Playwright Chromium cô lập, chống SSRF từng sub-request, chụp ảnh **Desktop (`1280×720`) & Mobile (`390×844`)** WebP kèm Blur Protection, SSE streaming, **Nhận diện Minh bạch CAPTCHA/WAF hợp pháp**.
- [x] **Cấp 4**: AI Trinh sát vượt JS Cloaking, giải mã Base64 `eval(atob)`, bắt Telegram/Discord/Google Forms, Clickjacking, Keylogger, Clipboard, **Fake CAPTCHA ClickFix**, chống **Prompt Injection 100%**, SDK `google-genai 3.9` với công tắc 1 dòng **`AI_TIER=free ↔ paid`**, Phòng Lab **6 kịch bản**.
- [x] **Cấp 5**: **Thị giác Máy tính Vision AI & Kho 57 Thương hiệu Chính chủ (`pHash + dHash + HSV + Palette + Gemini Vision`)** + **Lab 6 giả mạo Canvas** — benchmark **`30/30` (100%) Recall**, **`0/57` (0,00%) FPR**, **`113,11 ms`** (`docs/LEVEL5_BENCHMARK.md`).
- [x] **Cấp 6**: Bộ dữ liệu **`VN-SafeURL-10K` (`10.599` URL, 0% rò rỉ domain)**, so sánh 4 mô hình ML (`XGBoost` ★ `F1 = 0,9889`, `ROC-AUC = 0,9995`, `9,95 ms`; `LightGBM` `F1 = 0,9928`), giải thích **SHAP TreeExplainer**, 3 biểu đồ 300 DPI & **Động cơ Hợp nhất 5 Tầng (`risk_fusion.py`)** (`docs/LEVEL6_ML_BENCHMARK.md`).
- [x] **Cấp 7**: **Tầng 5 Explainable AI hai chế độ**, **Chế độ Người cao tuổi WCAG AAA** + **Đọc giọng nói tiếng Việt (TTS)** + nút *"Gửi hỏi Con/Cháu"* (Defanged), **PWA (`manifest.json`, `sw.js`)**, **Quét mã QR / VietQR (OpenCV)** và **Phân tích 12 kịch bản Tin nhắn & Ảnh lừa đảo VN**.
- [x] **Cấp 8**: **Chrome / Edge Extension (Manifest V3)** hoàn chỉnh trong `extension/`, **Cộng đồng "Hiệp sĩ Lá Chắn Số"** có AI kiểm duyệt chống báo cáo oan + **Live Scam Radar**, và **Phòng tập Phản xạ An toàn số 18 tình huống** kèm bảng xếp hạng.
- [x] **Cấp 9**: Production Hardening (Rate Limiter, `/api/metrics`, `infra/docker-compose.prod.yml`, `infra/Caddyfile`, `infra/load_test.py`), **Thí nghiệm Đối chứng Ablation Study `M1 → M5`** (**`M5: Accuracy 99,71%, Recall 99,44%, F1 0,9972, FPR 0,00%`** — `docs/ABLATION_STUDY_REPORT.md` + biểu đồ 300 DPI `docs/charts/ablation_m1_m5.png`) & Nền tảng Khảo sát Xã hội Pre/Post-test + SUS (`Paired t-test / Wilcoxon`).
- [x] **Cấp 10**: **Open API v1** (cấp khóa SHA-256 + `/api/v1/quick-check`), **Widget 1 dòng Shadow DOM** (`shield-widget.js` + `/widget-demo`), **Chế độ Demo Dự phòng Ngoại tuyến (`/api/demo/pack`)** và trọn bộ Hồ sơ ViSEF v1.0.

### Giai đoạn II — Nền móng Tin cậy & Dữ liệu Bền (Hoàn thành 10/10 ✓)
- [x] **Cấp 11**: **Giám sát Certificate Transparency Logs (CT Logs) Thời gian thực** (`ct_monitor.py`) — **Recall `50/50 (100%)`**, **FPR `0,00%`**, `< 60 giây` (`docs/LEVEL11_CT_BENCHMARK.md`).
- [x] **Cấp 12**: **CSDL Bền vững Miễn phí (`Turso libSQL HTTP Sync`)** — đồng bộ 2 chiều 6 bảng dữ liệu lên Turso Cloud Singapore (`0%` mất dữ liệu sau 3 lần xóa sạch ổ đĩa cục bộ).
- [x] **Cấp 13**: **Giữ ấm Server & Màn hình Chờ Thân thiện** — `/api/ping` miễn rate-limit, lịch giữ ấm `07:00–23:00` VN & thanh thông báo tự thử lại 3 lần.
- [x] **Cấp 14**: **Nhật ký Nghiên cứu & Khai báo AI Minh bạch** — `docs/RESEARCH_LOG.md` + `api/scripts/append_research_log.py`.
- [x] **Cấp 15**: **Bộ Dữ liệu Kiểm chuẩn Sống Việt Nam** (`ml/build_live_benchmark.py`) — **`2.200` mẫu cân bằng**, **`0,00%` trùng lặp**, ghi mốc `first_seen_at` UTC (`docs/LEVEL15_LIVE_BENCHMARK.md`).
- [x] **Cấp 16**: **Kiểm toán Báo nhầm Trên 1.000 Website Việt Phổ biến** (`audit_vn_fpr_level16.py`) — **`1.100` URL sạch VN**, sau hiệu chuẩn đạt **`0 / 1.100` báo nhầm Đỏ (`FPR = 0,000%`)** (`docs/LEVEL16_VN_FPR_AUDIT.md`).
- [x] **Cấp 17**: **Chặn Lừa đảo Ký sinh Hosting Miễn phí** (`free_hosting_detector.py`, **`77` nền tảng**) — **Recall `40/40 (100%)`, FPR `0/25 (0,00%)`** (`docs/LEVEL17_FREE_HOSTING_BENCHMARK.md`).
- [x] **Cấp 18**: **Hồ sơ Hạ tầng: Quốc gia Máy chủ, Nhà mạng (`ASN`) & NameServer (`NS`)** (`infra_security_auditor.py`).
- [x] **Cấp 19**: **Điểm Bảo mật Website `A+→F` (6 HTTP Headers), `SPF/DMARC` & Chứng chỉ SSL `EV/OV/DV`** (`infra_security_auditor.py`, `domain_inspector.py`).
- [x] **Cấp 20**: **Lịch sử Tồn tại (`Wayback Machine`), Giải nén `meta-refresh`/JS Redirect & Nút "🧹 Sao chép Link Sạch"** (`url_unshortener.py`, `app.js`).

### Giai đoạn III — Soi Mã nguồn Sâu & Kiểm toán Tệp Tải về (Hoàn thành 10/10 ✓)
- [x] **Cấp 21–22**: **Giải mã JavaScript Làm rối 5 Tầng (0 `eval()`) & Phân tích Cú pháp Nhẹ** (`js_deobfuscator.py`) — giải `10/10 (100%)` mẫu đa tầng, giảm `100%` FP từ comment, bắt `100%` né bộ lọc `window['fe'+'tch']`.
- [x] **Cấp 23**: **Dấu vân tay Phishing Kit 64-bit DOM SimHash** (`phishing_kit_simhash.py`) — khớp `10/10 (100%)` biến thể với Hamming `≤ 8`, `0%` FP trang sạch.
- [x] **Cấp 24–26**: **Chống BitB (Cửa sổ Đăng nhập Giả), Web3 Drainer / Đòi Seed Phrase, Dark Patterns & Đòi quyền Trình duyệt** (`code_auditor.py`, `risk_fusion.py`) — `100%` Recall, `0%` FP.
- [x] **Cấp 27 ⭐**: **Kiểm toán Biểu mẫu Nhạy cảm & Nơi nhận Dữ liệu** — giải thích 1 câu tiếng Việt dễ hiểu ngay dưới kết luận (`#formAuditBanner`), bắt `100%` rò rỉ ra miền ngoài/Telegram/Discord/Google Forms.
- [x] **Cấp 28–29 ⭐**: **Kiểm tra Tĩnh Tệp `.apk` (đọc nhị phân Android AXML không cài đặt), `.pdf`, `.docx`, `.xlsx`, `.zip` (0% thực thi)** (`file_auditor.py`, `POST /api/file/audit`, Tab 2 Web UI) — `100%` phát hiện quyền gián điệp VNeID/Thuế/EVN, PDF JS, Macro VBA, đuôi giả `.pdf.exe`, ZIP Bomb & `0%` FP tệp sạch.
- [x] **Cấp 30**: **Phân loại Tên miền DGA (`F1 = 1,0000`, `0%` FP viết tắt VN) & Bản đồ Script Bên thứ 3** (`dga_detector.py`, `docs/LEVEL21_30_PHASE3_BENCHMARK.md`).

### Giai đoạn IV — Thương hiệu, Ảnh, QR & Khảo sát Vòng 1 (Hoàn thành 10/10 ✓)
- [x] **Cấp 31–35**: Kho **244 Thương hiệu Chính chủ VN** (`0,000%` FPR trên `1.476` web Việt), Khoanh đỏ giải thích ảnh, Đối chiếu Chính chủ, OCR tách link/SĐT & **VietQR EMVCo CRC-16 + QR dán đè** (`docs/LEVEL31_35_BENCHMARK.md`).
- [x] **Cấp 36–40**: Soi dấu hiệu ảnh chỉnh sửa (chỉ tham khảo), Phản hồi 👍/👎 (H1), Khảo sát Đợt 1 có đồng thuận & CSV 0 PII, **Thí nghiệm đối chứng A/B (H2)** Welch t-test/Cohen's d & **Bản tin Cảnh báo Chính thống** (`docs/LEVEL36_40_BENCHMARK.md`).

### Giai đoạn V — Tin nhắn, Email, Cuộc gọi & Đời sống Số (Hoàn thành 10/10 ✓)
- [x] **Cấp 41–50**: Bắt 100% link ngụy trang & lột link bọc FB/YouTube/Google/Outlook, Soi Email `.eml` (`< 2s`), Cuộc gọi lừa đảo (8 kịch bản VN), **Kho 25 Kịch bản Lừa đảo VN 2.0** (`25/25`, `0` FP), Việc nhẹ lương cao, Thẻ Độ tin cậy Shop Online, Hotline thật cho 244 thương hiệu, Trợ lý Q&A 100% có nguồn `.gov.vn`, Song ngữ `VI/EN` & **Live Ablation M1→M5 v1.5 trên 2.200 URL sống (`M5 F1 = 0,9243`, giảm FPR 22×)** (`docs/LEVEL50_LIVE_ABLATION_REPORT.md`).

### Giai đoạn VI — Ứng cứu Khẩn cấp & Bảo vệ Gia đình (Hoàn thành 10/10 ✓)
- [x] **Cấp 51–60**: Nút đỏ **🚨 Khẩn cấp 30 giây**, **42 Tổng đài Khóa thẻ** có nguồn, Hướng dẫn 6 bước gỡ Spyware Android (Accessibility), Bộ **Mật khẩu Gia đình** in 1 trang A4, Ghép cặp Telegram có đồng ý (`< 5s`), Ảnh PNG Thẻ cảnh báo gửi Zalo (`< 1s`), Người cao tuổi 2.0 (`1 chạm`), Giọng nói, **PWA Share Target** & **Chế độ Ngoại tuyến** (Chế độ Máy bay).

### Giai đoạn VII — Kênh Bảo vệ 0đ & Chốt Số liệu Khoa học (Hoàn thành 10/10 ✓)
- [x] **Cấp 61–70**: Bot Telegram Webhook 0đ (`< 5s`), **Extension v2.0.0** 4 trình duyệt (chấm màu rê chuột + chặn gõ OTP + cảnh báo tải `.apk/.exe/.scr` + tải `.zip` 0đ + Bookmarklet máy trường), Quét hàng loạt **200 URL** xuất Excel (`< 30s`), Watchlist CT Logs trường/shop, **Lead-time vs GSB (`+16,28%` lợi thế T+0h, bắt `54,91%` Zero-day chưa niêm yết)** & Bảng tổng hợp tái lập `9/9` báo cáo (`docs/SCIENTIFIC_METRICS_MASTER.md`).

### Giai đoạn VIII — Pháp y Số, Cộng đồng & Hồ sơ Nộp (Hoàn thành 10/10 ✓)
- [x] **Cấp 71–80**: Biên bản Bằng chứng **SHA-256 nhất quán** (`< 2s`), Đơn gỡ trang song ngữ Việt–Anh (`< 10s`), Radar Sóng 24h Z-score, Điểm uy tín cộng đồng chống đầu độc, **Cổng Khiếu nại Báo nhầm** (`< 24h`), So sánh thay đổi theo thời gian, Link báo cáo cố định (`/?report=...`), Bảng Minh bạch Tác động, Cẩm nang 3 đối tượng & Hồ sơ nộp Cấp 80.

### Giai đoạn IX — Quyền riêng tư, Chống Sập & Hiệu chuẩn (Hoàn thành 10/10 ✓)
- [x] **Cấp 81–90**: **Tự che PII/OTP/Token/JWT** trước DB & AI (`0 PII`), Cache phân tầng (`< 80 ms`), **Gemini Circuit Breaker** (`0%` HTTP 500), 3 nguồn ảnh + Thẻ tóm tắt WebP, **Hiệu chuẩn Ca khó Hard-Negative (`13,0% → 0,0%` FPR)**, **Chống né tránh đối kháng (`60/60 = 100%`, `0,0%` evasion)**, Độ chắc chắn, Giải thích phản thực, Gzip & **AST Security CI Gate (`0` lỗ hổng/77 tệp)**.

### Giai đoạn X — Thi đấu ViSEF 2027 & Phát hành v2.0 (Hoàn thành 10/10 ✓)
- [x] **Cấp 91–100**: **Phòng Lab 20 Kịch bản cô lập (`20/20` chính xác, `0/4` FP)**, Kiểm thử tải 20 người đồng thời (**`P95 = 1,23s < 5s`, `0%` 5xx**), Tự tấn công Red-Team 7 bề mặt (`0` lỗ hổng), **Trung tâm Minh bạch `/privacy`**, Tối ưu 4G, Bộ trình diễn & **QR Poster**, **50 Câu Hỏi BGK**, **Báo cáo Tiếng Anh**, **Sao lưu/Khôi phục 11 bảng SHA-256 (`46 ms < 5 phút`)** & Phát hành **Lá Chắn Số v2.0**!

---

## Chạy nhanh trên Windows (PowerShell)

```powershell
# 1. Khởi chạy máy chủ Lá Chắn Số v1.0 (Full 5 Tầng AI)
& ".\api\.venv\Scripts\uvicorn.exe" app.main:app --app-dir api --host 127.0.0.1 --port 8000 --reload
```

Truy cập trên trình duyệt:
- **Giao diện Web 6 Phân hệ Lá Chắn Số (PWA)**: http://127.0.0.1:8000
- **Demo Nhúng Widget 1 Dòng trên Cổng Trường THPT**: http://127.0.0.1:8000/widget-demo
- **Tài liệu OpenAPI tương tác (Swagger UI)**: http://127.0.0.1:8000/docs

### Chạy Kiểm thử Tự động, Huấn luyện ML & Kiểm chuẩn Khoa học

```powershell
# Chạy toàn bộ bộ kiểm thử tự động Cấp 1 → Cấp 35 (139 tests + Playwright thật)
& ".\api\.venv\Scripts\pytest.exe" ".\api\tests" -v

# Tái lập kiểm chuẩn từng tầng, Giai đoạn III, Cấp 31–35 & Ablation Study M1 → M5
& ".\api\.venv\Scripts\python.exe" ".\api\scripts\evaluate_phase3_levels21_30.py"
& ".\api\.venv\Scripts\python.exe" ".\api\scripts\evaluate_phase4a_levels31_35.py"
& ".\api\.venv\Scripts\python.exe" ".\api\scripts\evaluate_level2.py"
& ".\api\.venv\Scripts\python.exe" ".\api\scripts\evaluate_level3_4.py"
& ".\api\.venv\Scripts\python.exe" ".\api\scripts\evaluate_level5.py"
& ".\api\.venv\Scripts\python.exe" ".\ml\train_models.py"
& ".\api\.venv\Scripts\python.exe" ".\ml\run_ablation_study.py"

# Kiểm thử chịu tải đồng thời 40 người dùng (khi server đang chạy)
& ".\api\.venv\Scripts\python.exe" ".\infra\load_test.py" --concurrency 40 --total 120
```

---

## Cấu trúc Thư mục Monorepo

```text
stem 27/
├── PROJECT_CONTEXT.md          # Tài liệu ngữ cảnh & kiến trúc tổng thể
├── ROADMAP_100_LEVELS.md       # Bảng lộ trình chi tiết 100 cấp độ (10/100 đã hoàn thành ✓)
├── README.md                   # Hướng dẫn chạy nhanh
├── api/                        # Backend FastAPI 5 Tầng + Brand Vault + XGBoost ML + Web PWA 6 Tab
├── extension/                  # Chrome / Edge Browser Extension (Manifest V3 — sẵn sàng Load Unpacked)
├── ml/                         # Dataset VN-SafeURL-10K, Train 4 mô hình + SHAP, Ablation M1–M5 & User Study
├── sandbox/                    # Dockerized AI Trinh sát (Playwright Non-Root Hardened)
├── testbed/                    # Phòng Lab 6 kịch bản mô phỏng an toàn cho demo ViSEF (gồm Lab 6 Canvas)
├── infra/                      # Docker Compose Production, Caddy HTTPS, Firewall Anti-SSRF & Load Test
└── docs/                       # Báo cáo ViSEF, Poster/Video Script, 25 Q&A, Biểu đồ 300 DPI & File Word
```
