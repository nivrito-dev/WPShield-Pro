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
            'solution_bn':'X-Powered-By header lukao.',
            'learning_bn':'PHP version janle oi version-er durbolota khonja jay.'})
    m = re.search(r'jquery(?:\.min)?\.js\?ver=([0-9.]+)', html, re.I)
    if m and tuple(int(p) for p in m.group(1).split('.')) < (3, 5):
        findings.append({'title_en':f'Outdated jQuery {m.group(1)}','severity':'Medium',
            'evidence':'Old jQuery version in homepage source',
            'solution_en':'Update WordPress and themes to load a current jQuery.',
            'solution_bn':'WordPress o theme update kore notun jQuery ano.',
            'learning_bn':'purono JS library-te jana XSS durbolota thake.'})
    spf = [r for r in txt_records(domain, domain) if 'v=spf1' in r]
    if not spf:
        findings.append({'title_en':'No SPF record found','severity':'Low',
            'evidence':'No v=spf1 TXT record for ' + domain,
            'solution_en':'Add an SPF record to reduce email spoofing.',
            'solution_bn':'Email spoofing komate SPF record jog koro.',
            'learning_bn':'SPF na thakole onj keu tomar domain theke email pathanor bhan korte pare.'})
    dmarc = txt_records(domain, '_dmarc.' + domain)
    if not dmarc:
        findings.append({'title_en':'No DMARC record found','severity':'Low',
            'evidence':'No TXT record at _dmarc.' + domain,
            'solution_en':'Add a DMARC record.',
            'solution_bn':'DMARC record jog koro.',
            'learning_bn':'DMARC email jaliyati dhorote sahajj kore.'})
    if not findings:
        findings.append({'title_en':'Premium extra checks passed','severity':'Info',
            'evidence':'PHP header, jQuery, SPF, DMARC checked',
            'solution_en':'Keep monitoring.',
            'solution_bn':'nojor rakho.',
            'learning_bn':'Premium-e site-er bairer DNS porjont dekha hoy.'})
    return findings
