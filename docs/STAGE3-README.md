# مرحله ۳: جمع‌آوری مخازن (راهنمای اجرا)

## نصب
ZIP کامل را در ریشه‌ی ریپو باز کنید. **پیش از آن** پوشه‌ی قدیمی `tests/fixtures/repo_java/src/main/java/demo` را حذف کنید (در این نسخه به `shop` تغییر نام یافت). سپس:

```bash
python -m pytest -q          # انتظار: 48 passed
```

## توکن GitHub
بدون توکن، Search API فقط حدود ۱۰ درخواست در دقیقه می‌دهد. یک **Personal Access Token** (فقط دسترسی عمومی خواندنی) بسازید و در `.env` بگذارید (فایل در `.gitignore` هست):

```
GITHUB_TOKEN=ghp_xxxxxxxx
```
توکن را هرگز کامیت نکنید.

## اجرا (هر دستور در یک خط)
```bash
python -m src.discovery.collect_repos search            # حدود ۲۰۰ پرس‌وجو؛ قابل ادامه (Ctrl+C و اجرای دوباره)
python -m src.discovery.collect_repos verify --target 600
python -m src.discovery.collect_repos select --n 400 --prune
python -m src.discovery.collect_repos licenses          # گزارش لایسنس‌ها
python -m src.discovery.collect_repos split             # تقسیم + قفل
python -m src.discovery.collect_repos check-lock        # هر زمان: آیا repos.csv دست‌نخورده است؟
```
برای آزمایش اولیه: `search --max-queries 5` و `verify --target 20`.

## چه چیزهایی می‌سازد
| فایل | محتوا |
|---|---|
| `data/interim/repo_candidates.jsonl` | نامزدها از جست‌وجو (پس از فیلتر fork، آرشیو، لایسنس، اندازه، نام) |
| `data/interim/repo_verified.jsonl` | نتیجه‌ی clone سطحی و بررسی ارتباط با رمزنگاری، همراه با **commit hash** |
| `data/interim/repo_selected.jsonl` | انتخاب نهایی با سهمیه‌ی زبان × دامنه |
| `data/splits/repos.csv` | فهرست نهایی با ستون `split` (train/val/test)، `commit`، `license` |
| `data/splits/split.lock.json` | قفل: هش SHA-256 فایل `repos.csv` |

## تصمیم‌هایی که باید در research-log ثبت شوند
1. **چارچوب نمونه‌گیری:** جست‌وجوی مبتنی بر topic در GitHub، نه نمونه‌ی تصادفی. این در Threats to Validity بیاید.
2. مقدار `seed`، نوارهای ستاره، سهمیه‌های دامنه و زبان، سقف مخازن «کتابخانه» (۱۵٪).
3. معیار ارتباط: حداقل ۵ مورد رمزنگاری در کد غیرتست و غیر vendored (با لایه‌ی کشف مرحله ۴).
4. **لایسنس‌های مجاز** و تأثیرشان بر انتشار دیتاست.
5. تاریخ جمع‌آوری (مخازن تغییر می‌کنند؛ commit hash بازتولید را ممکن می‌کند).

## نکات مهم
- **قفل تقسیم:** پس از `split`، فایل `repos.csv` را دست نزنید. `split` بدون `--force` دوباره اجرا نمی‌شود. اگر `--force` بزنید، همه‌ی نتایج قبلی بی‌اعتبار می‌شوند و باید در لاگ ثبت شود.
- **تقسیم در سطح مخزن و طبقه‌ای** (زبان × دامنه) است؛ هر طبقه با ≥۳ مخزن در هر سه بخش سهم دارد.
- **لایسنس:** فقط لایسنس‌های اجازه‌دهنده‌ی فهرست `allowed_licenses` وارد می‌شوند. برای انتشار دیتاست، متن لایسنس و منبع (repo + commit) را همراه قطعه‌کدها نگه دارید؛ مشورت حقوقی را فراموش نکنید (من وکیل نیستم).
- **امنیت:** کد مخازن فقط **تجزیه** می‌شود (`ast.parse` و regex)، هرگز اجرا نمی‌شود. با این حال، مخازن را خارج از پوشه‌های همگام‌سازی‌شده (OneDrive و مانند آن) نگه دارید.
- **ویندوز:** اگر clone با خطای «مسیر طولانی» شکست خورد، یک‌بار `git config --global core.longpaths true` را بزنید (اسکریپت هم این گزینه را خودش می‌دهد).
- **فضای دیسک:** برای ۴۰۰ مخزن clone سطحی معمولاً چند گیگابایت.
- **ادعای محدودیت:** `max_size_mb` (پیش‌فرض ۱۵۰) مخازن بسیار بزرگ را حذف می‌کند.

## کامیت پیشنهادی
```bash
git add src tests configs docs data/splits/repos.csv data/splits/split.lock.json
git commit -m "feat(collect): GitHub repo collection, verification and locked repo-level split"
git push
```
