# HeaderHunter 🔍

**Advanced HTTP Security Headers Scanner | ماسح رؤوس الأمان HTTP المتقدم**

[![Python](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![GitHub stars](https://img.shields.io/github/stars/abdoropri/HeaderHunter?style=social)](https://github.com/abdoropri/HeaderHunter/stargazers)
[![GitHub issues](https://img.shields.io/github/issues/abdoropri/HeaderHunter)](https://github.com/abdoropri/HeaderHunter/issues)

---

## 🌟 Overview | نظرة عامة

**English:**  
HeaderHunter is a powerful, lightning-fast tool for scanning and analyzing HTTP security headers. It helps developers, pentesters, and security enthusiasts identify missing or misconfigured headers that could expose websites to attacks like Clickjacking, XSS, and MIME sniffing.

**العربية:**  
HeaderHunter هي أداة قوية وسريعة لفحص وتحليل رؤوس الأمان HTTP. تساعد المطورين ومختبر الاختراق والمهتمين بالأمن السيبراني في اكتشاف الرؤوس المفقودة أو المضبوطة بشكل خاطئ والتي قد تعرض المواقع لهجمات مثل Clickjacking و XSS و MIME sniffing.

---

## ✨ Features | المميزات

- **🚀 Multi-threaded scanning** – فحص متعدد الخيوط لسرعة عالية (حتى 10+ مواقع في نفس الوقت)
- **📊 Detailed reports** – تقارير مفصلة مع تحليل المخاطر (عالي، متوسط، منخفض)
- **⚙️ Customizable** – تحكم كامل بعدد الخيوط، المهلة، User-Agent، ومتابعة إعادة التوجيه
- **📁 Batch scanning** – فحص قائمة كاملة من المواقع من ملف نصي
- **🌐 Bilingual output** – نتائج باللغة العربية مع إمكانية التصدير إلى JSON
- **🔧 Extensible** – قاعدة بيانات رؤوس قابلة للتوسيع بسهولة

---

## 🛠️ Installation | التثبيت

```bash
# Clone the repository
git clone https://github.com/abdoropri/HeaderHunter.git
cd HeaderHunter

# Install dependencies
pip install -r requirements.txt
