# MalGuard

**Prototype phân tích tĩnh file Windows PE bằng YARA và Machine Learning.**

MalGuard kết hợp đặc trưng PE, chỉ báo YARA và mô hình LightGBM trên đặc trưng EMBER để hỗ trợ sàng lọc file EXE/DLL. Dự án cung cấp CLI, giao diện web, lịch sử phân tích và giải thích đầu ra ML bằng SHAP.

Dự án được phát triển theo hướng học tập và nghiên cứu về malware analysis, detection engineering và triển khai mô hình ML. Phiên bản ứng dụng hiện tại: **2.1**.

> MalGuard chỉ phân tích tĩnh và không thực thi file đầu vào. Kết quả là thông tin hỗ trợ điều tra; `Low Risk` không xác nhận file an toàn. Dự án đang ở giai đoạn prototype, chưa được xác nhận để sử dụng như một sản phẩm bảo vệ máy tính.

## Chức năng

| Thành phần | Khả năng hiện có |
|---|---|
| Kiểm tra đầu vào | Xác thực cấu trúc PE, kiểm tra file rỗng và giới hạn 20 MiB |
| Metadata | Tính MD5/SHA-256, nhận diện EXE/DLL, đọc PE headers, sections, imports/exports và entropy |
| YARA | Quét các chỉ báo persistence, injection, credential access, ransomware, anti-analysis, network, packing và PE anomalies |
| Bằng chứng | Ghi rule khớp, mức severity/confidence, chuỗi khớp và offset khi có |
| Machine Learning | Phân loại bằng LightGBM với vector EMBER v2 gồm 2.381 đặc trưng |
| Giải thích | Hiển thị các đóng góp SHAP nổi bật cho đầu ra ML |
| CLI / Web | Phân tích file, xem lịch sử SQLite, tải báo cáo JSON và in trang kết quả |
| Xử lý lỗi | Giới hạn thời gian, báo lỗi truy cập file và ghi nhận phân tích chưa hoàn tất |

Các rule là **chỉ báo tĩnh**. Ví dụ, chuỗi liên quan đến registry hoặc API mã hóa có thể xuất hiện trong cả phần mềm lành; một rule khớp không chứng minh hành vi đã được thực thi.

## Kiến trúc

```mermaid
flowchart TD
    A["CLI / Flask Web"] --> B["Bản sao đầu vào + supervisor"]
    B --> C["Analysis worker · Python 3.11"]
    C --> D["PE metadata / đặc trưng dễ đọc"]
    C --> E["YARA + bằng chứng khớp"]
    C --> F["EMBER worker · Python 3.7"]
    F --> G["Vector 2.381 chiều"]
    G --> H["LightGBM native · Python 3.11"]
    H --> I["Chính sách kết hợp / phân loại"]
    E --> I
    D --> J["Báo cáo JSON / SQLite / Web"]
    I --> J
    H --> K["SHAP · tùy chọn"]
    K --> J
```

Các parser chạy trong tiến trình phân tích riêng. Supervisor giới hạn thời gian toàn tác vụ và dừng cây tiến trình khi quá hạn. Cơ chế này chưa phải sandbox hệ điều hành và chưa đặt giới hạn RAM/CPU cứng.

### Hai môi trường Python

| Môi trường | Python đã kiểm tra | Nhiệm vụ |
|---|---|---|
| `.venv` | 3.11.9 x64 | CLI, Flask, pefile, YARA, LightGBM native, SHAP và kiểm thử |
| `.venv-ember` | 3.7.9 x64 | Trích xuất tương thích EMBER v2, huấn luyện EMBER và chuyển model cũ |

Môi trường phụ giữ LIEF 0.10.1, NumPy 1.21.6 và scikit-learn 0.24.2 để tương thích với pipeline đặc trưng hiện tại. Ứng dụng chính không import LIEF/EMBER và dùng model LightGBM native thay cho việc nạp pickle khác phiên bản.

Worker trả metadata phiên bản và checksum bộ trích xuất để đối chiếu với manifest của model. Python 3.7 đã hết hỗ trợ; môi trường này được giữ riêng cho pipeline legacy. Khả năng tương thích LIEF/EMBER được mô tả tại [nguồn EMBER](https://github.com/elastic/ember#features).

## Cài đặt và chạy

### Yêu cầu

- Windows x64; các bộ dependency hiện được khóa cho môi trường Windows.
- Python **3.11 x64** và **3.7.9 x64** đã cài đặt.
- PowerShell và quyền ghi vào thư mục dự án, database, thư mục báo cáo và thư mục tạm.
- Kết nối mạng cho lần cài dependency bằng script setup thông thường.

Clone repository và mở PowerShell tại thư mục dự án:

```powershell
.\scripts\setup.ps1
.\scripts\run.ps1 web
```

Mở **[http://127.0.0.1:5000](http://127.0.0.1:5000)** trên máy đang chạy ứng dụng.

Script tự chọn Python qua launcher `py`, tạo hai môi trường và cài bộ dependency tương ứng. Nếu cần chỉ rõ interpreter:

```powershell
.\scripts\setup.ps1 -MainPython 'C:\Python311\python.exe' -EmberPython 'C:\Python37\python.exe'
```

Thay các đường dẫn ví dụ bằng vị trí Python thực tế. Script setup không tự tải/cài Python hệ thống. Không cần activate môi trường khi dùng `scripts/run.ps1`.

Đối với môi trường đã cài đủ dependency:

```powershell
.\scripts\setup.ps1 -SkipInstall
.\scripts\run.ps1 doctor
```

Không copy `.venv` từ máy khác. Hãy tạo lại môi trường tại vị trí triển khai mới.

### Artifact model

Ứng dụng cần đủ hai file:

```text
models/ember_model.txt
models/ember_model.meta.json
```

Manifest chứa threshold, schema, checksum model và metadata bộ trích xuất. `.gitattributes` giữ nguyên byte của model và extractor để tránh thay đổi CRLF/LF làm sai checksum.

Nếu thiếu native model nhưng có `models/ember_model.joblib` **do nguồn tin cậy cung cấp**, có thể chuyển định dạng:

```powershell
.\scripts\run.ps1 export
```

Việc chuyển đổi nạp joblib trong môi trường phụ; ứng dụng quét file dùng native model. Nếu chưa có model, cần chuẩn bị dataset và chạy pipeline huấn luyện bên dưới. Setup sẽ báo lỗi khi không tìm thấy artifact cần thiết.

### Sử dụng CLI

```powershell
# Kiểm tra luồng xử lý bằng một file PE có sẵn
.\scripts\run.ps1 doctor -File 'C:\Windows\System32\notepad.exe'

# Phân tích file và lưu báo cáo JSON trong reports/
.\scripts\run.ps1 scan -File 'C:\Lab\samples\sample.exe'

# Gọi CLI trực tiếp; bỏ qua SHAP và in JSON ra stdout
& '.\.venv\Scripts\python.exe' -B main.py 'C:\Lab\samples\sample.dll' --no-explain --json
```

Exit code CLI: `0` khi phân tích hoàn tất, `2` khi có kết quả incomplete, `1` khi không hoàn thành được lượt phân tích. CLI không dùng exit code để phân biệt file lành với mã độc.

## Đọc kết quả

YARA score lấy bằng chứng có điểm `severity × confidence` cao nhất, bỏ qua rule `test_only`. Điểm kết hợp được tính theo:

```text
risk_score = 100 × [1 − (1 − yara_score) × (1 − ml_score)]
```

Đây là **điểm ưu tiên xem xét**, không phải xác suất đã được hiệu chỉnh. YARA và ML có thể sử dụng các bằng chứng tương quan.

Chính sách hiện tại: `hybrid-review-v1`.

| Kết luận | Điều kiện |
|---|---|
| `High Risk` | ML score đạt threshold đã chọn trên validation, hoặc YARA score ≥ 0.8 |
| `Needs Review` | Chưa High Risk, nhưng risk score ≥ 40 hoặc YARA score ≥ 0.2 |
| `Low Risk` | Chưa đạt các ngưỡng trên khi phân tích hoàn tất |
| `Analysis Incomplete` | Một hoặc nhiều thành phần chính lỗi; không có điểm rủi ro cuối cùng |

Báo cáo ghi metadata, bằng chứng YARA, điểm và threshold ML, lý do kết luận, thời gian xử lý, checksum model/ruleset và lỗi từng thành phần. SHAP giải thích **raw margin/log-odds của ML**, không giải thích trực tiếp điểm Hybrid. Hash bucket có thể đại diện cho nhiều thuộc tính khác nhau.

Nếu SHAP lỗi, kết quả phân tích chính vẫn được giữ và lỗi giải thích được hiển thị riêng.

## Huấn luyện và đánh giá

### Huấn luyện LightGBM trên EMBER

Tải đặc trưng EMBER 2018 từ [nguồn chính thức](https://github.com/elastic/ember#download), đối chiếu checksum gói tải và đặt dữ liệu đã giải nén vào:

```text
datasets/ember2018/
├── train_features_0.jsonl
├── ...
├── train_features_5.jsonl
└── test_features.jsonl
```

```powershell
.\scripts\run.ps1 train
```

Pipeline hiện tại bỏ mẫu chưa có nhãn, loại trùng SHA-256, reservoir sampling tối đa 100.000 mẫu train và chia train/validation 80/20 có stratify. LightGBM dùng 400 cây; threshold được chọn trên validation theo mục tiêu FPR 1%. Đánh giá cuối dùng tối đa 30.000 mẫu official test, loại hash đã xuất hiện trong official train.

Thông số nằm trong [config.py](config.py) và [training/train_ember.py](training/train_ember.py). Bộ đọc hiện giữ các bản ghi JSON được chọn trong RAM, nên tăng số mẫu sẽ tăng yêu cầu bộ nhớ. Pipeline chưa có tìm kiếm tham số tự động hoặc early stopping.

**Lệnh train ghi đè artifact model và báo cáo đánh giá hiện tại.** Cần giữ bản sao nếu muốn so sánh các lần huấn luyện.

### Kết quả ML đang được lưu

Nguồn: [models/ember_evaluation.json](models/ember_evaluation.json). Đây là kết quả đã lưu của mô hình trên phân tập EMBER 2018, không phải benchmark của toàn bộ Hybrid hoặc bảo đảm hiệu quả trên file mới.

| Chỉ số | Validation | Test |
|---|---:|---:|
| Accuracy | 96.22% | 95.17% |
| Precision | 98.94% | 97.42% |
| Recall | 93.42% | 92.80% |
| F1 | 96.10% | 95.05% |
| False Positive Rate | 1.00% | 2.45% |

Test có 30.000 mẫu; confusion matrix là `[[14639, 368], [1080, 13913]]`, theo thứ tự `[[TN, FP], [FN, TP]]`. **FPR trên test chưa đạt mục tiêu validation 1%.** Đã ghi nhận các trường hợp bỏ sót khi thử mẫu ngoài dataset; khả năng tổng quát hóa cần được đánh giá thêm.

### Đánh giá YARA / ML / Hybrid

Công cụ [training/evaluate_hybrid.py](training/evaluate_hybrid.py) nhận corpus PE có nhãn qua CSV:

```csv
path,label
benign/application.exe,0
malware/sample.dll,1
```

`0` là benign, `1` là malware. Đường dẫn tương đối được tính từ vị trí CSV; corpus phải được người đánh giá chuẩn bị riêng.

```powershell
.\scripts\run.ps1 evaluate -Manifest 'C:\Lab\corpus\manifest.csv'
```

Công cụ giữ nguyên ngưỡng, từ chối corpus trùng SHA-256 và báo cáo metrics từng phương pháp, số lượt Needs Review, tỷ lệ lỗi/incomplete và độ trễ. Metrics chỉ tính trên mẫu hoàn tất, vì vậy phải trình bày kèm tỷ lệ phân tích thất bại. YARA-positive dùng ngưỡng 0.8; Needs Review được thống kê riêng.

JSON đặc trưng EMBER không chứa file PE gốc, nên không đủ để benchmark YARA trực tiếp. Dự án chưa có benchmark Hybrid trên corpus PE độc lập đủ đại diện.

## Kiểm thử phần mềm

```powershell
.\scripts\run.ps1 test
```

Các integration test có worker thật được bật riêng:

```powershell
$env:MALGUARD_RUN_INTEGRATION = '1'
$env:MALGUARD_TEST_PE = 'C:\Windows\System32\notepad.exe'
.\scripts\run.ps1 test
Remove-Item Env:MALGUARD_RUN_INTEGRATION
Remove-Item Env:MALGUARD_TEST_PE
```

Phạm vi kiểm thử gồm schema, tương thích worker, checksum model, PE lỗi/Unicode, rule YARA trên fixture vô hại, chính sách phân loại, timeout, SHAP, upload, CSRF, lịch sử và lỗi truy cập file. Test phụ thuộc artifact có thể được bỏ qua khi thiếu artifact tương ứng.

Fixture trong test không được thực thi. Kiểm thử phần mềm không thay thế đánh giá khả năng phát hiện malware.

## Cấu hình và vận hành

| Biến môi trường | Mục đích / mặc định |
|---|---|
| `MALGUARD_EMBER_PYTHON` | Python của `.venv-ember` trong dự án |
| `MALGUARD_EMBER_TIMEOUT` | Timeout worker EMBER: 120 giây |
| `MALGUARD_ANALYSIS_TIMEOUT` | Timeout toàn tác vụ: 180 giây |
| `MALGUARD_REPORTS_DIR` | Thư mục báo cáo CLI: `reports/` |
| `MALGUARD_DATABASE` | Database web: `malguard.db` |
| `MALGUARD_EMBER_DATASET` | Dataset: `datasets/ember2018/` |
| `MALGUARD_ACCESS_TOKEN` | Mã truy cập chung cho giao diện; mặc định không bật |
| `MALGUARD_SECRET_KEY` | Khóa phiên; mặc định sinh mới mỗi lần khởi động |

Ứng dụng đọc biến môi trường của tiến trình, không tự nạp `.env`. Đặt secret key ổn định nếu cần duy trì phiên đăng nhập qua các lần khởi động.

Web mặc định bind `127.0.0.1:5000`, dùng chung lịch sử cho một người dùng/nhóm tin cậy. Mỗi tiến trình phục vụ nhận một lượt phân tích tại một thời điểm. Có CSRF, Jinja escaping và security headers; chưa có tài khoản, quyền sở hữu từng báo cáo hoặc hàng đợi phân tán. Flask development server chưa phải cấu hình triển khai Internet.

File upload được lưu tạm và dọn sau lượt phân tích. Kết quả web lưu trong SQLite; báo cáo CLI lưu riêng trong `reports/`. Chưa có chính sách tự xóa lịch sử theo thời gian.

### Lỗi thường gặp

| Triệu chứng | Cách kiểm tra |
|---|---|
| Thiếu hoặc hỏng môi trường Python | Kiểm tra interpreter gốc, tạo lại venv bằng setup |
| Model/worker mismatch | Chạy `scripts/run.ps1 doctor`; đối chiếu đúng cặp model/manifest và dependency |
| Trang chủ mở được nhưng không quét được | Trang chủ không nạp model; dùng doctor để kiểm tra readiness |
| HTTP 413 | File/request vượt giới hạn kích thước |
| HTTP 422 | Không truy cập được file: có thể bị antivirus chặn, bị xóa hoặc thiếu quyền |
| HTTP 429 / 504 | Đang có tác vụ khác / phân tích quá thời gian |
| HTTP 507 | Không đủ dung lượng cho file tạm |
| Không có SHAP | Xem `explanation_error` trong kết quả |

Khi antivirus hoặc hệ điều hành chặn quyền đọc mẫu, MalGuard không thể hoàn tất phân tích. Một lỗi như `errno 22` tự nó chưa chứng minh nguyên nhân antivirus; cần đối chiếu log hệ thống. Trạng thái chặn từ công cụ bảo vệ bên ngoài không được tính là kết quả phát hiện của MalGuard.

## Cấu trúc repository

```text
MalGuard/
├── core/                 # PE, YARA, EMBER worker, ML, SHAP, supervisor, báo cáo
├── web/                  # Flask, SQLite, templates và static assets
├── training/             # Chuẩn bị dữ liệu, huấn luyện và đánh giá Hybrid
├── rules/                # Các rule YARA theo nhóm chỉ báo
├── vendor/               # Bộ trích xuất EMBER đã version hóa và giấy phép gốc
├── scripts/              # Setup, run, doctor và export model
├── tests/                # Unit, regression và integration tests
├── models/               # Native model, manifest và báo cáo đánh giá
├── config.py
├── main.py
├── requirements*.txt     # Dependency riêng cho hai môi trường
└── README.md
```

Dataset, mẫu nhị phân, môi trường ảo, database và báo cáo sinh ra được loại khỏi Git qua [.gitignore](.gitignore). Hai native model artifact cần được cung cấp cùng nhau để chạy inference. Pipeline CSV tổng hợp và DT/RF/XGBoost trong `training/generate_dataset.py` và `training/train.py` là demo riêng, không thay thế model EMBER của ứng dụng.

## Giới hạn và hướng phát triển

- Chỉ hỗ trợ phân tích tĩnh Windows PE; chưa phân tích script, tài liệu Office/PDF, APK hoặc archive.
- Chưa giải nén packer, thực thi sandbox hoặc xác nhận hành vi runtime/họ malware.
- Có certificate table không đồng nghĩa chữ ký Authenticode hợp lệ; chưa triển khai xác minh chữ ký.
- Điểm ML/Hybrid có thể bỏ sót malware hoặc báo nhầm file lành; dữ liệu EMBER 2018 chưa đại diện đầy đủ cho mẫu hiện tại.

Các hướng phát triển dự kiến:

- [ ] Đánh giá trên corpus PE độc lập, báo cáo riêng EXE/DLL và các nhóm mẫu.
- [ ] Bổ sung dữ liệu đại diện, phân tích false positive / false negative.
- [ ] Thêm early stopping, tìm tham số và lưu phiên bản từng lần huấn luyện.
- [ ] Giảm RAM khi xử lý dataset bằng cache vector hoặc memory mapping.
- [ ] Kiểm chứng khả năng thay thế môi trường trích xuất legacy.
- [ ] Tự động hóa kiểm thử trên Windows qua CI.

## Nguồn tham khảo và giấy phép

- [EMBER](https://github.com/elastic/ember) và [bài báo EMBER](https://arxiv.org/abs/1804.04637).
- [LightGBM](https://github.com/microsoft/LightGBM), [YARA](https://github.com/VirusTotal/yara), [SHAP](https://github.com/shap/shap) và [pefile](https://github.com/erocarrera/pefile).
- Bộ trích xuất trong `vendor/` có nguồn gốc từ EMBER; mã nguồn được công bố theo **AGPL-v3**, còn dataset tải riêng theo **MIT**, theo [thông báo gốc](vendor/LICENSE.txt). Toàn văn AGPL-v3 được giữ tại [vendor/AGPL-3.0.txt](vendor/AGPL-3.0.txt); thông tin tương thích ở [vendor/README.md](vendor/README.md).
- Repository hiện chưa khai báo giấy phép cấp dự án cho phần mã riêng của MalGuard. Giấy phép của các dependency và mã bên thứ ba được giữ theo nguồn tương ứng.