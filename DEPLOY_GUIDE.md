# دليل النشر والتشغيل — TRACEON Full-Stack (Vercel + Python Backend)

هذا الأرشيف يحتوي على **المستودع الكامل** جاهزاً للرفع مباشرة إلى `Traceon-team/traceon---app` (بما في ذلك `index.html` المعدَّل + الباك إند الكامل بلغة Python).

## ما الذي تم إصلاحه وبناؤه؟
1. **إصلاح `index.html`:**
   - إزالة الفحص الوهمي `{ ok: true, reason: "served" }` واستبداله بفحص حقيقي لـ `GET /api/health` على الويب وعلى الجهاز المحلي.
   - إصلاح رابط `GROQ_CHAT_ENDPOINT` المكرر إلى `https://api.groq.com/openai/v1/chat/completions`.
   - ربط محرك البحث الأكاديمي (`fetchWithTimeout`) تلقائياً ببروكسي الخادم الآمن `/api/scholar` عند العمل على Vercel مع احتفاظه بالعمل المباشر في الوضع المحمول (`file://`).
2. **باك إند Python أصلي على Vercel (صفر تبعيات خارجية):**
   - `api/health.py` (`GET /api/health`): يتحقق فعلياً من جاهزية الخادم ووجود `GROQ_API_KEY` والمفاتيح الاختيارية دون كشف أي مفتاح.
   - `api/groq.py` (`POST /api/groq`): بروكسي آمن لـ Groq يدعم جميع النماذج الأربعة في الواجهة (`openai/gpt-oss-120b`، `llama-3.3-70b-versatile`، `qwen/qwen3-32b`، `allam-2-7b`) مع التحقق من المدخلات وتحديد المعدل.
   - `api/scholar.py` (`GET /api/scholar`): بروكسي آمن محمي ضد SSRF لقواعد البيانات السبع (Europe PMC، PubMed/NCBI، PLOS، Semantic Scholar، DOAJ، OpenAlex، Crossref) يحقن مفاتيح الخادم الاختيارية تلقائياً ويحل مشاكل CORS.
   - `vercel.json`: إعداد مهلة 60 ثانية لدوال Python + ترويسات أمان (`HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`).

## خطوات النشر على Vercel (دقيقتان)
1. استبدل ملفات مستودع `Traceon-team/traceon---app` بملفات هذا الأرشيف ثم اعمل `git push` إلى `main`.
2. في لوحة تحكم **Vercel** للمشروع، افتح **Settings → Environment Variables** وأضف:
   - **`GROQ_API_KEY`** *(مطلوب)*: مفتاح Groq (يبدأ بـ `gsk_...`).
   - **`ALLOWED_ORIGINS`** *(موصى به)*: `https://traceon-app.vercel.app` (وأضف أي دومين مخصص آخر مفصولاً بفاصلة).
   - *(اختياري لتحسين سرعة وحدود البحث)*: `NCBI_API_KEY`، `SEMANTIC_SCHOLAR_API_KEY`، `OPENALEX_API_KEY`، `CONTACT_EMAIL`.
3. اضغط **Redeploy** من تبويب Deployments.
4. اختبر النشر بفتح `https://traceon-app.vercel.app/api/health` — يجب أن يعيد:
   ```json
   {"ok": true, "service": "traceon-backend", "groq_configured": true, "scholar_proxy": true}
   ```

## التشغيل والاختبار محلياً (اختياري)
```bash
cp .env.example .env
# ضع مفتاح GROQ_API_KEY داخل .env
python3 local_server.py
# افتح http://127.0.0.1:8000
```
ولتشغيل الاختبارات:
```bash
python3 -m unittest discover -s tests -v
```
