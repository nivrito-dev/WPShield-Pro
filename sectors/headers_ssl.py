from utils.http import fetch
HEADERS = {
    'Strict-Transport-Security': 'Forces HTTPS',
    'X-Content-Type-Options': 'Stops MIME sniffing',
    'X-Frame-Options': 'Stops clickjacking',
    'Content-Security-Policy': 'Controls allowed content sources',
    'Referrer-Policy': 'Controls referrer leakage',
    'Permissions-Policy': 'Controls browser features like camera and location',
}
def run(base):
    base = base.rstrip('/'); findings = []
    s, final, headers, body = fetch(base)
    lower = {k.lower(): v for k, v in headers.items()}
    if final.startswith('http://'):
        findings.append({'title_en':'Site served over HTTP','severity':'High',
            'evidence':final,
            'solution_en':'Install an SSL certificate and force HTTPS.',
            'solution_bn':'SSL bosiye HTTPS badhjotamulok koro.',
            'learning_bn':'HTTPS chhada sob tottho khola obosthay jay.'})
    for h, why in HEADERS.items():
        if h == 'Content-Security-Policy' and h.lower() not in lower and 'content-security-policy-report-only' in lower:
            findings.append({'title_en':'CSP in Report-Only mode','severity':'Info',
                'evidence':'Content-Security-Policy-Report-Only present',
                'solution_en':'After a week without breakage, switch to enforcing CSP.',
                'solution_bn':'1 soptaho somossa na hole enforcing CSP chalu koro.',
                'learning_bn':'Report-Only kichu bondho kore na, shudhu report dey. Pore enforcing korte hoy.'})
        elif h.lower() not in lower:
            findings.append({'title_en':f'Missing security header: {h}','severity':'Low',
                'evidence':why,
                'solution_en':f'Add the {h} header via server config or a security plugin.',
                'solution_bn':f'Server config ba security plugin diye {h} header jog koro.',
                'learning_bn':f'{h} browser-ke bole dey kibhabe surokshit thakte hobe.'})
    hsts = lower.get('strict-transport-security', '')
    if hsts:
        import re as _r2
        mm = _r2.search(r'max-age=(\d+)', hsts)
        if not mm or int(mm.group(1)) < 31536000:
            findings.append({'title_en':'Weak HSTS policy','severity':'Low',
                'evidence':'Strict-Transport-Security: ' + hsts,
                'solution_en':'Set HSTS max-age to at least 31536000 with includeSubDomains.',
                'solution_bn':'HSTS max-age kompokkhe 31536000 ar includeSubDomains dao.',
                'learning_bn':'Chhoto max-age hole browser taratari HTTPS badhjota bhule jay.'})
    import re
    if 'server' in lower and re.search(r'[0-9]+\.[0-9]+', lower['server']):
        findings.append({'title_en':'Server version disclosed','severity':'Low',
            'evidence':'Server: ' + lower['server'],
            'solution_en':'Hide server version details.',
            'solution_bn':'Server version lukao.',
            'learning_bn':'Version janle oi version-er durbolota khonja sohoj hoy.'})
    if final.startswith('https://'):
        try:
            import ssl, socket
            from urllib.parse import urlparse
            from datetime import datetime, timezone
            host = urlparse(final).hostname
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
            expiry = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            sev = 'High' if days < 7 else 'Medium' if days < 30 else 'Info'
            findings.append({'title_en':f'SSL certificate expires in {days} days','severity':sev,
                'evidence':'Certificate expiry: ' + cert['notAfter'],
                'solution_en':'Enable auto-renewal for the SSL certificate.' if days < 30 else 'No action needed. Keep auto-renewal on.',
                'solution_bn':'SSL auto-renew chalu rakho.',
                'learning_bn':'Meyad sesh hole browser visitor-ke sotorko kore, biswas nosto hoy.'})
        except Exception:
            pass
    if final.startswith('https://'):
        import re as _re
        mixed = _re.findall(r'(?:src|href)=["\']http://[^"\']+', body)
        if mixed:
            findings.append({'title_en':'Mixed content found','severity':'Medium',
                'evidence':f'{len(mixed)} HTTP asset(s) on HTTPS page, first: ' + mixed[0][:80],
                'solution_en':'Load every asset over HTTPS.',
                'solution_bn':'Sob asset HTTPS diye load koro.',
                'learning_bn':'Ekta HTTP asset thaklei puro page-er surokkha durbol hoy.'})
    cookie = lower.get('set-cookie','')
    if cookie and any(f not in cookie.lower() for f in ('secure', 'httponly', 'samesite')):
        findings.append({'title_en':'Cookie missing Secure, HttpOnly or SameSite flag','severity':'Low',
            'evidence':'Set-Cookie header lacks: ' + ', '.join(f for f in ('Secure','HttpOnly','SameSite') if f.lower() not in cookie.lower()),
            'solution_en':'Set Secure and HttpOnly on all cookies.',
            'solution_bn':'Sob cookie-te Secure ar HttpOnly flag bosao.',
            'learning_bn':'Flag na thakle cookie churi kora sohoj hoy.'})
    if not findings:
        findings.append({'title_en':'Headers and SSL look good','severity':'Info',
            'evidence':'HTTPS active, all checked headers present',
            'solution_en':'Keep monitoring after changes.',
            'solution_bn':'poribortoner por abar dekho.',
            'learning_bn':'Header gulo chhot holeo browser-er surokkhay bod bhumika rakhe.'})
    return findings
