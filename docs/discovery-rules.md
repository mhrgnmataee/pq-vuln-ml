# قواعد کشف (لایه‌ی قاعده‌محور / baseline)

نسخه: 0.1 | مرحله ۴ پژوهش | وضعیت: پیاده‌سازی اولیه، آزمایش‌شده روی نمونه‌ی آزمایشی و ۵ مخزن واقعی

> این لایه **baseline** است و حقیقت زمین نیست. هر مقدار `l3_hint` و `function_hint` و `classic_hints` فقط **پیشنهاد قاعده‌محور** است؛ برچسب واقعی را برچسب‌زن‌های انسانی طبق `labeling-guide.md` می‌دهند. recall این لایه باید با **ممیزی دستی مستقل** سنجیده شود (بخش ۴.۵ `risk-scoring.md`)، نه با خروجی خودش یا ابزار دیگر.

## خروجی‌ها

| فایل | محتوا |
|---|---|
| `data/interim/candidates.jsonl` | یک رکورد برای هر نقطه‌ی استفاده‌ی رمزنگاری |
| `data/interim/dependencies.jsonl` | وابستگی‌های مرتبط با رمزنگاری از فایل‌های manifest |
| `data/interim/discovery_stats.json` | آمار هر مخزن (تعداد فایل، مورد، خطای تجزیه) |
| `data/interim/parse_errors.jsonl` | فایل‌هایی که تجزیه نشدند (مثل Python 2) |

## ساختار رکورد (`candidates.jsonl`)

| فیلد | توضیح |
|---|---|
| `id` | شناسه‌ی پایدار (هش مخزن، فایل، خط، ستون، قاعده، الگوریتم) |
| `repo`، `file`، `line`، `col`، `end_line` | محل (مسیر با `/`) |
| `split`، `commit` | از `repos.csv` اگر موجود باشد (تقسیم در سطح مخزن) |
| `language`، `library`، `api`، `rule_id` | زبان، کتابخانه، API فراخوانی‌شده، قاعده‌ی تطبیق‌یافته |
| `operation` | `KEY_GEN`، `KEY_EXCHANGE`، `CIPHER`، `SIGN_VERIFY`، `HASH`، `MAC`، `KDF`، `TLS_CONFIG`، `JWT`، `KEY_LOAD`، `PADDING`، `PQ_API` |
| `algorithm`، `algorithm_raw` | خانواده‌ی نرمال‌شده و نام خام |
| `params` | پارامترهای استخراج‌شده (`key_size`، `curve`، `mode`، `padding`، `digest`، `version` …) |
| `resolution` | `status` (`resolved` یا `unresolved`)، `reason`، `via_constant` |
| `l3_hint`، `function_hint`، `classic_hints` | **پیشنهاد** قاعده‌محور |
| `flags` | `is_test`، `is_example`، `is_vendored`، `is_generated` (حدس از مسیر/سرفایل) |
| `snippet`، `context` | خط نامزد و ±N خط (پیش‌فرض ۱۰) |

## کدهای دلیل `UNRESOLVED`

| کد | معنی |
|---|---|
| `dynamic_param` | الگوریتم/پارامتر از متغیر یا عبارت پویا می‌آید و ثابت نیست |
| `external_config` | الگوریتم از پیکربندی/محیط/property می‌آید |
| `protocol_config` | تنظیم پروتکل (TLS)؛ باید به الگوریتم‌های زیرین نگاشت شود |
| `pre_standard_pq_name` | نام پیش‌استاندارد PQC (Kyber، Dilithium، SPHINCS+) |
| `other_pq` | الگوریتم PQC غیر از موارد استاندارد/در حال تدوین |
| `unknown_algorithm` | نامی که جدول نمی‌شناسد |

## پوشش

**Python** (با AST؛ فقط وقتی ریشه‌ی نام از import قابل حل باشد): `cryptography`، `pycryptodome/pycryptodomex`، `hashlib`، `hmac`، `ssl`، `pyOpenSSL`، `paramiko`، `PyNaCl`، `python-rsa`، `ecdsa`، `PyJWT`، `liboqs-python`.

**Java** (واژگانی): JCA (`Cipher`، `Signature`، `KeyPairGenerator`، `KeyAgreement`، `KeyFactory`، `MessageDigest`، `Mac`، `KeyGenerator`، `SecretKeyFactory`، `SSLContext`)، `setEnabledProtocols`، کلاس‌های متداول BouncyCastle و PQ، الگوریتم‌های JWT در jjwt و nimbus-jose-jwt و java-jwt.

**وابستگی‌ها:** `requirements*.txt`، `pyproject.toml`، `pom.xml`، `build.gradle(.kts)`.

## یافته‌های قاعده‌محور که «ضعف کلاسیک» ثبت می‌شوند (لایه‌ی D، نه کوانتومی)
`ECB_MODE`، `ECB_DEFAULT_MODE` (جاوا: `Cipher.getInstance("AES")`)، `weak_hash:MD5/SHA1`، `weak_cipher:*`، `small_key:N` (RSA/DSA/DH زیر ۲۰۴۸)، `weak_protocol:*`، `jwt_alg_none`.
`RSA/ECB/...` در JCA عمداً **ECB_MODE** حساب نمی‌شود (نام قراردادی است).

## محدودیت‌های شناخته‌شده (باید در بخش Threats to Validity بیایند)

1. **واژگانی بودن جاوا:** تحلیل جریان داده ندارد. الگوریتمی که از متد دیگر یا فیلد کلاس دیگر می‌آید `UNRESOLVED` می‌شود. فقط ثابت‌های `String` هم‌فایل حل می‌شوند.
2. **Wrapperها:** رمزنگاری پشت تابع کمکی (مثل `CryptoHelper.sign(alg, …)`) فقط در نقطه‌ی `getInstance(algorithm)` دیده می‌شود و `dynamic_param` است.
3. **Python:** `import *`، `importlib`، `getattr`، و ثابت‌های سطح کلاس حل نمی‌شوند؛ فراخوانی روی شیء بدون import قابل حل (مثل `obj.sign()`) عمداً نادیده گرفته می‌شود (precision بر recall مقدم است).
4. **Python 2** و فایل‌های با خطای نحوی تجزیه نمی‌شوند (در `parse_errors.jsonl` ثبت می‌شوند).
5. **زبان‌های دیگر** (Kotlin، Scala، Go، JS، C/C++) و **فایل‌های پیکربندی** (مثل `ssl.conf`، `application.properties`) هنوز پوشش داده نمی‌شوند.
6. **هش‌های غیرامنیتی** (مثل checksum) هم نامزد می‌شوند؛ برچسب A (`NOT_CRYPTO`) توسط انسان تعیین می‌شود.
7. پرچم‌های `is_test`/`is_example`/`is_vendored`/`is_generated` از **مسیر و سرفایل** حدس زده می‌شوند و برچسب‌زن باید تصحیح کند.
8. کد تکراری بین مخازن (fork، کپی vendored) حذف نمی‌شود؛ برای جلوگیری از نشت داده، تقسیم در سطح مخزن است و حذف تکرار در مرحله‌ی ویژگی‌ها پیشنهاد می‌شود.

## نکات اجرایی
- گسترش قواعد: جدول `RULES` در `extract_python.py` و الگوهای `extract_java.py` را تغییر دهید و **آزمون** بیفزایید.
- هر تغییر قاعده، نسخه‌ی baseline را عوض می‌کند: در `research-log.md` ثبت کنید و نتایج قبلی را دوباره تولید کنید.
