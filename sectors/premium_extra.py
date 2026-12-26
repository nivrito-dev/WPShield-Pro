import re, json, urllib.request
from utils.http import fetch
def txt_records(domain, name):
    url = f'https://cloudflare-dns.com/dns-query?name={name}&type=TXT'
    req = urllib.request.Request(url, headers={'accept':'application/dns-json'})
    try:
        data = json.loads(urllib.request.urlopen(req, timeout=10).read())
        return [a['data'] for a in data.get('Answer', [])]
    except Exception:
        return []
def run(base, domain):
    findings = []
    s, _, headers, html = fetch(base)
    lower = {k.lower(): v for k, v in headers.items()}
    if 'x-powered-by' in lower:
        findings.append({'title_en':'PHP version disclosed','severity':'Low',
            'evidence':'X-Powered-By: ' + lower['x-powered-by'],
            'solution_en':'Hide the X-Powered-By header.',
            'solution_bn':'X-Powered-By header লুকাও।',
            'learning_bn':'PHP version জানলে ওই version-এর দুর্বলতা খোঁজা যায়।'})
    m = re.search(r'jquery(?:\.min)?\.js\?ver=([0-9.]+)', html, re.I)
    if m and m.group(1) < '3.5':
        findings.append({'title_en':f'Outdated jQuery {m.group(1)}','severity':'Medium',
            'evidence':'Old jQuery version in homepage source',
            'solution_en':'Update WordPress and themes to load a current jQuery.',
            'solution_bn':'WordPress ও theme update করে নতুন jQuery আনো।',
            'learning_bn':'পুরনো JS library-তে জানা XSS দুর্বলতা থাকে।'})
    spf = [r for r in txt_records(domain, domain) if 'v=spf1' in r]
    if not spf:
        findings.append({'title_en':'No SPF record found','severity':'Low',
            'evidence':'No v=spf1 TXT record for ' + domain,
            'solution_en':'Add an SPF record to reduce email spoofing.',
            'solution_bn':'Email spoofing কমাতে SPF record যোগ করো।',
            'learning_bn':'SPF না থাকলে অন্য কেউ তোমার domain থেকে email পাঠানোর ভান করতে পারে।'})
    dmarc = txt_records(domain, '_dmarc.' + domain)
    if not dmarc:
        findings.append({'title_en':'No DMARC record found','severity':'Low',
            'evidence':'No TXT record at _dmarc.' + domain,
            'solution_en':'Add a DMARC record.',
            'solution_bn':'DMARC record যোগ করো।',
            'learning_bn':'DMARC email জালিয়াতি ধরতে সাহায্য করে।'})
    if not findings:
        findings.append({'title_en':'Premium extra checks passed','severity':'Info',
            'evidence':'PHP header, jQuery, SPF, DMARC checked',
            'solution_en':'Keep monitoring.',
            'solution_bn':'নজর রাখো।',
            'learning_bn':'Premium-এ site-এর বাইরের DNS পর্যন্ত দেখা হয়।'})
    return findings
