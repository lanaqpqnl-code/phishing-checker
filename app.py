import re
from urllib.parse import urlparse
import streamlit as st

st.set_page_config(page_title="فاحص الروابط المشبوهة", page_icon="🛡️", layout="centered")

st.title("🛡️ فاحص الروابط المشبوهة")
st.write("الصق أي رابط بالأسفل لفحص مؤشرات التصيد الاحتيالي (Phishing) قبل الضغط عليه.")

url = st.text_input("أدخل الرابط هنا:", placeholder="مثال: https://example.com")

def check_url(raw_url):
    clean_url = raw_url.strip()
    url_lower = clean_url.lower()
    score = 0
    warnings = []
    notes = []

    if not url_lower.startswith(("http://", "https://")):
        parse_target = "http://" + clean_url
        notes.append("تم فحص الرابط بدون بداية http:// أو https://؛ يُفضّل لصق الرابط كاملاً لفحص دقة الاتصال.")
    else:
        parse_target = clean_url

    try:
        parsed = urlparse(parse_target)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return None, ["صيغة الرابط غير صحيحة، تأكد من نسخه بشكل سليم."], []

    if not host or ("." not in host and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host)):
        notes.append("المدخل لا يبدو كعنوان موقع مكتمل، تأكد من كتابة الرابط بشكل صحيح.")

    if url_lower.startswith("http://"):
        score += 2
        warnings.append("الاتصال غير مشفّر: الرابط يستخدم http:// بدلاً من https://.")

    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
        score += 3
        warnings.append("الرابط يستخدم عنوان أرقام (IP) بدلاً من اسم موقع معروف.")

    if "@" in clean_url:
        score += 2
        warnings.append("يحتوي الرابط على الرمز (@) الذي قد يُستخدم لإخفاء الوجهة الحقيقية.")

    shorteners = ("bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at")
    if host in shorteners or any(host.endswith("." + s) for s in shorteners):
        score += 1
        warnings.append("رابط مختصر: يخفي اسم الموقع الأصلي الذي سينقلك إليه.")

    if len(clean_url) > 75:
        score += 1
        warnings.append("الرابط طويل جداً (أكثر من 75 حرفاً).")

    if host.count(".") >= 3:
        score += 1
        warnings.append("كثرة النقاط في اسم النطاق (نطاقات فرعية متعددة).")

    if host.count("-") >= 2:
        score += 1
        warnings.append("وجود شرطات متعددة (-) داخل اسم النطاق، وهو شائع في الروابط المزيفة.")

    suspicious_words = [
        "urgent", "verify", "password", "suspended", "login",
        "signin", "update", "account", "confirm", "bank",
        "gift", "bonus", "wallet", "secure", "click", "support"
    ]
    found_words = [word for word in suspicious_words if word in url_lower]
    if found_words:
        score += min(len(found_words), 4)
        warnings.append("كلمات شائعة في التصيد داخل الرابط: " + "، ".join(found_words))

    return score, warnings, notes

if st.button("افحص الرابط", type="primary"):
    if not url.strip():
        st.warning("الرجاء لصق رابط أولاً.")
    else:
        score, warnings, notes = check_url(url)

        if score is None:
            st.error(warnings[0])
        else:
            st.markdown(f"**درجة الخطورة:** `{score}`")

            if score >= 4:
                st.error("🚨 خطورة عالية: يُنصح بعدم فتح هذا الرابط أو إدخال أي بيانات فيه.")
            elif score >= 1:
                st.warning("⚠️ رابط مشبوه: توجد مؤشرات تستدعي الحذر والتأكد من الجهة المرسلة.")
            else:
                st.success("✅ لم تُرصد مؤشرات خطورة واضحة في شكل هذا الرابط.")

            if warnings:
                st.subheader("المؤشرات التي تم رصدها:")
                for item in warnings:
                    st.write(f"- {item}")

            for note in notes:
                st.caption(note)

            st.info("تنبيه: الفحص يعتمد على تحليل بنية الرابط وكلماته فقط، ولا يضمن الأمان بنسبة 100%. تأكد دائماً من اسم الموقع الرسمي ولا تشارك كلمات المرور أو رموز التحقق.")