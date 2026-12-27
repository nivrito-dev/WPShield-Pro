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
    srv = lower.get('server', '')
    if re.search(r'(Apache|nginx|LiteSpeed|IIS)/[0-9]', srv):
        findings.append(F('Server version disclosed', 'Low', 'Server: ' + srv,
            'Hide the server version in server config.',
            'Server version lukao.', 'Server version janle purono durbolota khonja sohoj hoy.'))
    cookie = lower.get('set-cookie', '')
    if cookie:
        missing = [f for f in ('httponly', 'secure', 'samesite') if f not in cookie.lower()]
        if missing:
            findings.append(F('Cookie missing security flags: ' + ', '.join(missing), 'Medium',
                'Set-Cookie header lacks: ' + ', '.join(missing),
                'Set HttpOnly, Secure and SameSite on cookies.',
                'Cookie-te HttpOnly, Secure, SameSite bosao.',
                'Flag na thakole cookie churi ba onno site theke babohar hote pare.'))
    if final.startswith('https://'):
        mixed = re.findall(r'(?:src|href)="(http://[^"]+)"', html)
        if mixed:
            findings.append(F(f'Mixed content: {len(mixed)} HTTP resources on HTTPS page', 'Medium',
                'Example: ' + mixed[0],
                'Load every resource over HTTPS.',
                'Sob resource HTTPS diye load koro.',
                'HTTP resource diye page-er nirapotta bhenge jay, browser warning dey.'))

    # Author username leak via ?author=1
    s2, final2, _, _ = fetch(base + '/?author=1')
    m2 = re.search(r'/author/([^/]+)/?', final2)
    if m2:
        findings.append(F(f'Username leaked via author archive: {m2.group(1)}', 'Medium',
            '/?author=1 redirects to ' + final2,
            'Block author enumeration or use a display name different from the username.',
            'Author enumeration bondh koro, username theke alada display name rakho.',
            'Username jana thakle shudhu password bhangai baki thake.'))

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

    if not findings:
        findings.append(F('Power checks passed', 'Info',
            'Generator tag, pingback, cookies, mixed content, author leak, REST settings, install script, security.txt, robots.txt, SPF/DMARC/CAA checked',
            'Keep monitoring.', 'nojor rakho.', 'Ekbare onek chhoto dorja porikkha korai power check.'))
    return findings
