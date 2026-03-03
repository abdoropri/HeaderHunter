#!/usr/bin/env python3
"""
Web Header Security Scanner
Author: @abdoropri
Description: Lightning-fast HTTP header auditor for bug hunters & devs.
"""

import requests
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

# قائمة الرؤوس المهمة مع وصفها
IMPORTANT_HEADERS = {
    'X-Frame-Options': 'مفقود → عرضة لهجمات Clickjacking',
    'Content-Security-Policy': 'مفقود → قد يسمح بتنفيذ نصوص ضارة (XSS)',
    'X-Content-Type-Options': 'مفقود → قد يسمح بتنفيذ MIME sniffing',
    'Referrer-Policy': 'مفقود → قد يسرب معلومات الإحالة',
    'Permissions-Policy': 'مفقود → قد يسمح باستخدام غير مرخص للميزات',
    'Strict-Transport-Security': 'مفقود → اتصالك ليس HTTPS إلزاميًا',
}

def scan_headers(url):
    """فحص رؤوس الأمان لموقع واحد"""
    try:
        # تأكد من وجود بروتوكول
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        response = requests.get(url, timeout=5, allow_redirects=True)
        headers = response.headers
        
        print(f"\n[🔍] فحص: {url}")
        print(f"[📡] الحالة: {response.status_code}")
        
        missing = []
        for header, warning in IMPORTANT_HEADERS.items():
            if header not in headers:
                print(f"  ⚠️ {header}: {warning}")
                missing.append(header)
        
        if not missing:
            print("  ✅ جميع الرؤوس الأساسية موجودة!")
        
        return url, missing
    except Exception as e:
        print(f"\n[❌] خطأ في فحص {url}: {e}")
        return url, []

def scan_multiple(file_path):
    """فحص عدة مواقع من ملف نصي"""
    try:
        with open(file_path, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
        
        print(f"[*] جاري فحص {len(urls)} موقع...")
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(scan_headers, url) for url in urls]
            for future in as_completed(futures):
                future.result()
    except Exception as e:
        print(f"[❌] خطأ في قراءة الملف: {e}")

def main():
    if len(sys.argv) == 2:
        target = sys.argv[1]
        if target.endswith('.txt'):
            scan_multiple(target)
        else:
            scan_headers(target)
    else:
        print("الاستخدام:")
        print("  python scanner.py <url>               # فحص موقع واحد")
        print("  python scanner.py <file.txt>          # فحص عدة مواقع")
        print("\nمثال:")
        print("  python scanner.py example.com")
        print("  python scanner.py urls.txt")

if __name__ == "__main__":
    main()
