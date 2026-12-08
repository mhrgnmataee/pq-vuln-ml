# مرحله ۴: اسکریپت کشف (راهنمای نصب و اجرا)

## ۱. نصب در ریپو
فایل ZIP را در **ریشه‌ی ریپو** باز کنید (مسیرها نسبی‌اند). این کار `src/discovery/extract_crypto.py` (اسکلت قبلی) را جایگزین می‌کند و فایل‌های جدید را اضافه می‌کند. قبل از آن `git status` را بزنید تا تغییرات از قبل کامیت‌شده باشند.

```bash
git status
# بعد از باز کردن ZIP
python -m pytest -q          # باید همه‌ی آزمون‌ها پاس شوند
```

وابستگی جدیدی لازم نیست؛ فقط `pandas` و `scikit-learn` (برای `agreement.py`) و `pytest` که در `requirements.txt` هستند. اگر `pytest` نبود: `pip install pytest`.

## ۲. اجرا (Git Bash یا PowerShell، هر دستور در یک خط)

```bash
# ۱) کشف (مخازن کلون‌شده در data/raw/<نام مخزن>)
python -m src.discovery.extract_crypto --repos-root data/raw --repos-csv data/splits/repos.csv

# ۲) نمونه‌ی آزمایش مقدماتی (۱۰۰ رکورد، دو فایل مستقل برای دو برچسب‌زن)
python -m src.discovery.make_pilot_sample --candidates data/interim/candidates.jsonl --n 100 --seed 42 --out-dir data/labeled

# ۳) بعد از برچسب‌گذاری توسط دو نفر: توافق برچسب‌زن
python -m src.eval.agreement --a data/labeled/pilot_annotator_A.csv --b data/labeled/pilot_annotator_B.csv --out-dir results/tables --min-kappa 0.7
```

اگر هنوز مخزنی ندارید، می‌توانید با چند مخزن کوچک شروع کنید:

```bash
cd data/raw
git clone --depth 1 https://github.com/jpadilla/pyjwt.git
git clone --depth 1 https://github.com/paramiko/paramiko.git
git clone --depth 1 https://github.com/auth0/java-jwt.git
```

## ۳. نکات مهم
- **تقسیم داده:** `make_pilot_sample` هرگز رکوردهای `split=test` را نمونه نمی‌گیرد؛ پس `repos.csv` را (با ستون `repo` و `split`) قبل از نمونه‌گیری بسازید.
- **راهنمایی‌های قاعده‌محور از برچسب‌زن‌ها پنهان‌اند** (جلوگیری از anchoring). برای نسخه‌ی با راهنمایی از `--show-hints` استفاده کنید.
- فایل‌های CSV با `utf-8-sig` ذخیره می‌شوند تا در Excel ویندوز درست باز شوند. هنگام ذخیره در Excel حتماً **CSV UTF-8** انتخاب کنید.
- نمونه‌ی آزمایشی عمداً QV_SHOR و UNRESOLVED را **بیش‌نمونه‌گیری** می‌کند: برای آزمودن rubric است، نه برآورد بدون اریب توزیع واقعی.
- در نمونه‌ی آزمایشی، کد تست هم وارد می‌شود. اگر نمی‌خواهید، `--exclude-tests` را اضافه کنید.

## ۴. چیزی که باید در `research-log.md` ثبت شود
- نسخه‌ی baseline (کامیت) و ۵ مخزن یا مخازن مورد استفاده
- مقدار seed و سهمیه‌ی نمونه‌گیری آزمایشی
- آستانه‌ی κ کاری (۰٫۷ یک فرضیه است) پیش از شروع برچسب‌گذاری کامل
- محدودیت‌های `docs/discovery-rules.md` که به Threats to Validity می‌روند

## ۵. کامیت پیشنهادی
```bash
git add src tests docs
git commit -m "feat(discovery): rule-based baseline extractor, pilot sampler, agreement script"
git push
```
