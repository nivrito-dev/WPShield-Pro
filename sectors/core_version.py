import re, json
from utils.http import fetch

def latest_version():
    s, _, _, body = fetch('https://api.wordpress.org/core/version-check/1.7/')
    try:
        return json.loads(body)['offers'][0]['current']
    except Exception:
        return None

def run(base):
    findings = []
    base = base.rstrip('/')
    s, _, _, html = fetch(base)
    version = None
    m = re.search(r'WordPress\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)', html)
    if m: version = m.group(1)
    if not version:
        s2, _, _, feed = fetch(base + '/?feed=rss2')
        m = re.search(r'wordpress\.org/\?v=([0-9.]+)', feed)
        if m: version = m.group(1)
    if not version:
        m = re.search(r'wp-includes/[^"\']*\?ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)', html)
        if m: version = m.group(1)
    latest = latest_version()
    if version:
        vt = lambda x: tuple(int(p) for p in x.split('.'))
        outdated = latest and vt(version) < vt(latest)
        findings.append({
            'title_en': f'WordPress version {version}' + (f' (latest: {latest})' if latest else ''),
            'severity': 'Medium' if outdated else 'Info',
            'evidence': 'Version found in page source' + (', update available' if outdated else ', up to date'),
            'solution_en': 'Update WordPress core to the latest version after taking a full backup.' if outdated else 'Keep automatic updates enabled.',
            'solution_bn': 'age full backup niye WordPress update koro.' if outdated else 'Auto update chalu rakho.',
            'learning_bn': 'purono version manei jana durbolota thakte pare, attacker prothome etai dekhe.'})
    else:
        findings.append({
            'title_en': 'WordPress version hidden',
            'severity': 'Info', 'evidence': 'No version found in generator tag or feed',
            'solution_en': 'Good practice. Keep it hidden.',
            'solution_bn': 'bhalo obhjas, lukanoi rakho.',
            'learning_bn': 'Version lukale attacker-er kaj kothin hoy, tobe update-er bikolp na.'})
    s3, _, _, readme = fetch(base + '/readme.html')
    if s3 == 200 and 'WordPress' in readme:
        findings.append({
            'title_en': 'readme.html publicly accessible', 'severity': 'Low',
            'evidence': base + '/readme.html returned 200',
            'solution_en': 'Delete or block access to readme.html.',
            'solution_bn': 'readme.html muchhe felo ba access bondh koro.',
            'learning_bn': 'ei file version bole dey, tai soriye rakha bhalo.'})
    return findings
