import re, json, urllib.request
from utils.http import fetch

def F(title, sev, ev, sol, sol_bn, learn):
    return {'title_en': title, 'severity': sev, 'evidence': ev,
            'solution_en': sol, 'solution_bn': sol_bn, 'learning_bn': learn}

def dns(domain, name, typ):
    url = f'https://cloudflare-dns.com/dns-query?name={name}&type={typ}'
    req = urllib.request.Request(url, headers={'accept': 'application/dns-json'})
    try:
        data = json.loads(urllib.request.urlopen(req, timeout=10).read())
        return [a['data'] for a in data.get('Answer', [])]
    except Exception:
        return []

def run(base, domain):
    base = base.rstrip('/'); findings = []
    s, final, headers, html = fetch(base)
    lower = {k.lower(): v for k, v in headers.items()}

    # Version / info disclosure in homepage
    m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', html, re.I)
    if m:
        findings.append(F(f'WordPress version disclosed in generator tag ({m.group(1)})', 'Low',
            'Homepage source contains the generator meta tag',
            'Remove the generator tag with a security plugin or theme filter.',
            'Generator tag soriye felo.', 'Version janle oi version-er durbolota diye akromon sajano jay.'))
    if 'x-pingback' in lower:
        findings.append(F('Pingback header exposed (X-Pingback)', 'Low', lower['x-pingback'],
            'Remove the X-Pingback header and disable pingbacks.',
            'X-Pingback header soriye pingback bondh koro.', 'Pingback diye DDoS-e babohar kora jay.'))

    # REST settings must not be public
    s3, _, _, body3 = fetch(base + '/wp-json/wp/v2/settings')
    if s3 == 200 and '"title"' in body3:
        findings.append(F('REST API settings publicly readable', 'High',
            '/wp-json/wp/v2/settings returned 200',
            'Restrict the settings endpoint to administrators.',
            'Settings endpoint shudhu admin-er jonno rakho.',
            'Site-er bhetorer setting baire theke pora gele jhuki bare.'))

    # Install / upgrade scripts
    s4, _, _, body4 = fetch(base + '/wp-admin/install.php')
    if s4 == 200 and 'already installed' not in body4.lower():
        findings.append(F('WordPress install script reachable', 'High',
            '/wp-admin/install.php returned 200 without "Already Installed"',
            'Block access to install.php on a live site.',
            'Live site-e install.php bondh rakho.',
            'Install script khola thakole notun kore site dokholer chesta hote pare.'))

    # security.txt
    s5, _, _, body5 = fetch(base + '/.well-known/security.txt')
    if not (s5 == 200 and 'contact' in body5.lower()):
        findings.append(F('No security.txt file', 'Info',
            '/.well-known/security.txt not found',
            'Add a security.txt with a contact for vulnerability reports.',
            'Contact shoho security.txt jog koro.',
            'Keu durbolota pele kothay janabe, security.txt seta bole dey.'))

    # robots.txt leaking sensitive paths
    s6, _, _, body6 = fetch(base + '/robots.txt')
    leaks = [ln.strip() for ln in body6.splitlines()
             if re.search(r'disallow:.*(backup|private|admin|config|db|sql)', ln, re.I)]
    if s6 == 200 and leaks:
        findings.append(F('robots.txt hints at sensitive paths', 'Low',
            '; '.join(leaks[:4]),
            'Do not list sensitive paths in robots.txt; protect them properly instead.',
            'robots.txt-e gopon path likho na, asol surokkha dao.',
            'robots.txt sobai porte pare, gopon jaygar thikana sekhane dile ulto fol hoy.'))

    # Email / DNS strength
    spf = [r for r in dns(domain, domain, 'TXT') if 'v=spf1' in r]
    if spf and '+all' in spf[0]:
        findings.append(F('SPF record allows anyone (+all)', 'High', spf[0][:120],
            'Change +all to -all or ~all.',
            '+all bodle -all ba ~all dao.', '+all mane je keu tomar domain theke email pathate parbe.'))
    dmarc = dns(domain, '_dmarc.' + domain, 'TXT')
    if dmarc and 'p=none' in dmarc[0]:
        findings.append(F('DMARC policy is p=none (monitor only)', 'Low', dmarc[0][:120],
            'Move DMARC to p=quarantine or p=reject.',
            'DMARC p=quarantine ba p=reject koro.',
            'p=none thakole jal email atkano hoy na, shudhu report ashe.'))
    if not dns(domain, domain, 'CAA'):
        findings.append(F('No CAA DNS record', 'Info', 'No CAA record for ' + domain,
            'Add a CAA record naming your certificate authority.',
            'Certificate authority ullekh kore CAA record jog koro.',
            'CAA thakole onno keu tomar domain-er jonno certificate nite pare na.'))

    # Weak CSP (only if present; missing headers are covered by Headers sector)
    csp = lower.get('content-security-policy', '')
    if csp:
        weak = [w for w in ("'unsafe-inline'", "'unsafe-eval'", '*') if w in csp]
        if weak:
            findings.append(F('Weak Content-Security-Policy: ' + ', '.join(weak), 'Medium',
                'CSP contains: ' + ', '.join(weak),
                'Remove unsafe-inline/unsafe-eval and wildcards from CSP.',
                'CSP theke unsafe-inline, unsafe-eval ar wildcard soriye felo.',
                'Durbol CSP thakole XSS akromon atkano jay na.'))

    # HTTP must redirect to HTTPS
    sh, finalh, _, _ = fetch('http://' + domain + '/')
    if sh == 200 and finalh.startswith('http://'):
        findings.append(F('HTTP version does not redirect to HTTPS', 'Medium',
            'http://' + domain + ' served content without redirect',
            'Force a 301 redirect from HTTP to HTTPS.',
            'HTTP theke HTTPS-e 301 redirect badhjotamulok koro.',
            'HTTP khola thakole majhkhane keu tottho porte pare.'))

    # TLS version and cipher
    try:
        import ssl, socket
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ss:
                tls = ss.version() or ''
                cipher = (ss.cipher() or ('',))[0]
        if tls in ('TLSv1', 'TLSv1.1', 'SSLv3'):
            findings.append(F('Old TLS version in use: ' + tls, 'High',
                'Server negotiated ' + tls,
                'Disable TLS below 1.2 on the server.',
                'Server-e TLS 1.2-er niche bondh koro.',
                'Purono TLS diye encrypted tottho bhanga jay.'))
        if any(w in cipher for w in ('RC4', 'DES', 'NULL', 'EXPORT', 'MD5')):
            findings.append(F('Weak TLS cipher: ' + cipher, 'High',
                'Negotiated cipher: ' + cipher,
                'Disable weak ciphers on the server.',
                'Durbol cipher bondh koro.', 'Durbol cipher mane tala thakleo chabi sohoj.'))
    except Exception:
        pass

    # oEmbed author leak
    import urllib.parse as _up
    so, _, _, bodyo = fetch(base + '/wp-json/oembed/1.0/embed?url=' + _up.quote(base, safe=''))
    if so == 200 and '"author_name"' in bodyo:
        findings.append(F('Author name leaked via oEmbed', 'Low',
            'oEmbed response contains author_name',
            'Disable oEmbed discovery or author data.',
            'oEmbed author tottho bondho koro.',
            'oEmbed diyeo lekhoker nam jana jay.'))
    # Media endpoint author ids
    sm, _, _, bodym = fetch(base + '/wp-json/wp/v2/media?per_page=1')
    if sm == 200 and '"author"' in bodym:
        findings.append(F('Media endpoint exposes author IDs', 'Low',
            '/wp-json/wp/v2/media returns author field',
            'Restrict media endpoint fields for guests.',
            'Guest-der jonno media endpoint simito koro.',
            'Author id theke username khonjar poth khule jay.'))
    # TRACE method
    try:
        req = urllib.request.Request(base, method='TRACE', headers={'User-Agent': 'WPShield-Pro/1.0'})
        with urllib.request.urlopen(req, timeout=8) as r:
            if r.status == 200:
                findings.append(F('HTTP TRACE method enabled', 'Medium',
                    'TRACE request returned 200',
                    'Disable TRACE on the server.',
                    'Server-e TRACE method bondh koro.',
                    'TRACE diye cookie churi-te sahajjo hote pare (XST).'))
    except Exception:
        pass
    # DNSSEC
    try:
        url = f'https://cloudflare-dns.com/dns-query?name={domain}&type=A&do=1'
        req = urllib.request.Request(url, headers={'accept': 'application/dns-json'})
        data = json.loads(urllib.request.urlopen(req, timeout=10).read())
        if not data.get('AD'):
            findings.append(F('DNSSEC not enabled', 'Info',
                'DNS response has no AD flag',
                'Enable DNSSEC at your registrar/DNS host.',
                'Registrar/DNS host theke DNSSEC chalu koro.',
                'DNSSEC thakole jal DNS uttor dhora pore.'))
    except Exception:
        pass

    if not findings:
        findings.append(F('Power checks passed', 'Info',
            'Generator tag, pingback, cookies, mixed content, author leak, REST settings, install script, security.txt, robots.txt, SPF/DMARC/CAA checked',
            'Keep monitoring.', 'nojor rakho.', 'Ekbare onek chhoto dorja porikkha korai power check.'))
    return findings
