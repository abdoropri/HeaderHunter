#!/usr/bin/env python3
"""
HeaderHunter - Advanced HTTP Security Headers Scanner
Author: @abdoropri
Version: 2.0.0
Description: Comprehensive security headers scanner for web applications.
"""

import requests
import sys
import json
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
import time

# قائمة موسعة للرؤوس مع وصفها ودرجة الخطورة
HEADERS_DB = {
    # الحماية من الهجمات الشائعة
    'X-Frame-Options': {
        'description': 'يمنع عرض الصفحة داخل iframe (حماية من Clickjacking)',
        'risk': 'عالي',
        'expected': ['DENY', 'SAMEORIGIN']
    },
    'Content-Security-Policy': {
        'description': 'سياسة أمان المحتوى (CSP) تمنع XSS وتحميل الموارد غير المصرح بها',
        'risk': 'عالي',
        'expected': None
    },
    'X-Content-Type-Options': {
        'description': 'يمنع المتصفح من تخمين نوع الملف (MIME sniffing)',
        'risk': 'متوسط',
        'expected': ['nosniff']
    },
    'Referrer-Policy': {
        'description': 'يتحكم في كمية معلومات الإحالة المرسلة',
        'risk': 'منخفض',
        'expected': ['strict-origin-when-cross-origin', 'no-referrer', 'same-origin']
    },
    'Permissions-Policy': {
        'description': 'يتحكم في الميزات المتاحة للصفحة (كاميرا، ميكروفون، إلخ)',
        'risk': 'متوسط',
        'expected': None
    },
    'Strict-Transport-Security': {
        'description': 'يفرض الاتصال عبر HTTPS فقط (HSTS)',
        'risk': 'عالي',
        'expected': ['max-age=', 'includeSubDomains']
    },
    'X-XSS-Protection': {
        'description': 'خاصية قديمة للحماية من XSS (غير موصى بها حالياً)',
        'risk': 'منخفض',
        'expected': ['1; mode=block']
    },
    'Cross-Origin-Embedder-Policy': {
        'description': 'يتحكم في تحميل الموارد من أصول مختلفة',
        'risk': 'متوسط',
        'expected': ['require-corp', 'credentialless']
    },
    'Cross-Origin-Opener-Policy': {
        'description': 'يعزل الصفحة عن النوافذ الأخرى',
        'risk': 'متوسط',
        'expected': ['same-origin', 'same-origin-allow-popups']
    },
    'Cross-Origin-Resource-Policy': {
        'description': 'يمنع المواقع الأخرى من تحميل موارد معينة',
        'risk': 'متوسط',
        'expected': ['same-origin', 'same-site']
    }
}

class HeaderHunter:
    def __init__(self, timeout=10, threads=10, user_agent=None, follow_redirects=True):
        self.timeout = timeout
        self.threads = threads
        self.follow_redirects = follow_redirects
        self.session = requests.Session()
        if user_agent:
            self.session.headers.update({'User-Agent': user_agent})
        else:
            self.session.headers.update({'User-Agent': 'HeaderHunter/2.0 (Security Scanner)'})
    
    def scan_url(self, url):
        """فحص موقع واحد وإرجاع تقرير كامل"""
        result = {
            'url': url,
            'status': None,
            'headers': {},
            'missing': [],
            'present': [],
            'warnings': [],
            'error': None,
            'response_time': None
        }
        
        try:
            if not url.startswith(('http://', 'https://')):
                url = 'https://' + url
            
            start_time = time.time()
            response = self.session.get(url, timeout=self.timeout, allow_redirects=self.follow_redirects)
            result['response_time'] = round((time.time() - start_time) * 1000, 2)  # ms
            result['status'] = response.status_code
            result['headers'] = dict(response.headers)
            
            # تحليل الرؤوس
            for header, info in HEADERS_DB.items():
                if header in response.headers:
                    value = response.headers[header]
                    result['present'].append({
                        'header': header,
                        'value': value,
                        'description': info['description'],
                        'risk': info['risk']
                    })
                    
                    # تحقق من القيم المتوقعة
                    if info['expected'] and not any(exp in value.lower() for exp in info['expected']):
                        result['warnings'].append({
                            'header': header,
                            'message': f'القيمة "{value}" غير موصى بها. القيم الموصى بها: {", ".join(info["expected"])}'
                        })
                else:
                    result['missing'].append({
                        'header': header,
                        'description': info['description'],
                        'risk': info['risk']
                    })
            
        except requests.exceptions.Timeout:
            result['error'] = 'انتهت المهلة الزمنية'
        except requests.exceptions.ConnectionError:
            result['error'] = 'فشل الاتصال'
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def scan_multiple(self, urls):
        """فحص عدة مواقع باستخدام خيوط متعددة"""
        results = []
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_url, url): url for url in urls}
            for future in as_completed(futures):
                results.append(future.result())
        return results
    
    def generate_report(self, results, format='text'):
        """توليد تقرير بالتنسيق المطلوب"""
        if format == 'json':
            return json.dumps(results, indent=2, ensure_ascii=False)
        elif format == 'text':
            output = []
            for res in results:
                output.append(f"\n{'='*60}")
                output.append(f"🔍 URL: {res['url']}")
                output.append(f"📡 الحالة: {res['status'] if res['status'] else 'خطأ'}")
                if res['response_time']:
                    output.append(f"⏱️ زمن الاستجابة: {res['response_time']} ms")
                
                if res['error']:
                    output.append(f"❌ خطأ: {res['error']}")
                    continue
                
                if res['missing']:
                    output.append(f"\n⚠️ الرؤوس المفقودة ({len(res['missing'])}):")
                    for h in res['missing']:
                        output.append(f"  - {h['header']} (خطورة {h['risk']}): {h['description']}")
                
                if res['warnings']:
                    output.append(f"\n⚠️ تحذيرات:")
                    for w in res['warnings']:
                        output.append(f"  - {w['header']}: {w['message']}")
                
                if res['present'] and not res['missing'] and not res['warnings']:
                    output.append(f"\n✅ جميع الرؤوس الأساسية موجودة وبالقيم الصحيحة!")
            return '\n'.join(output)

def main():
    parser = argparse.ArgumentParser(
        description='HeaderHunter - أداة متقدمة لفحص رؤوس الأمان في المواقع',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
أمثلة:
  python scanner.py example.com
  python scanner.py -t 20 urls.txt
  python scanner.py -f json -o report.json targets.txt
  python scanner.py --user-agent "CustomBot/1.0" example.com
        '''
    )
    parser.add_argument('target', help='رابط موقع أو ملف نصي يحتوي على روابط')
    parser.add_argument('-t', '--threads', type=int, default=10, help='عدد الخيوط المتزامنة (افتراضي: 10)')
    parser.add_argument('-to', '--timeout', type=int, default=10, help='مهلة الاتصال بالثواني (افتراضي: 10)')
    parser.add_argument('-ua', '--user-agent', help='تخصيص User-Agent')
    parser.add_argument('-nr', '--no-redirect', action='store_true', help='عدم متابعة إعادة التوجيه')
    parser.add_argument('-f', '--format', choices=['text', 'json'], default='text', help='تنسيق الإخراج')
    parser.add_argument('-o', '--output', help='حفظ النتائج في ملف')
    
    args = parser.parse_args()
    
    hunter = HeaderHunter(
        timeout=args.timeout,
        threads=args.threads,
        user_agent=args.user_agent,
        follow_redirects=not args.no_redirect
    )
    
    # تحديد ما إذا كان الهدف ملفًا أم رابطًا واحدًا
    if args.target.endswith('.txt'):
        try:
            with open(args.target, 'r') as f:
                urls = [line.strip() for line in f if line.strip()]
        except Exception as e:
            print(f"خطأ في قراءة الملف: {e}")
            sys.exit(1)
        results = hunter.scan_multiple(urls)
    else:
        results = [hunter.scan_url(args.target)]
    
    # توليد التقرير
    report = hunter.generate_report(results, args.format)
    
    # عرض أو حفظ النتائج
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"تم حفظ التقرير في: {args.output}")
    else:
        print(report)

if __name__ == '__main__':
    main()
