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
    latest = latest_version()
    if version:
        outdated = latest and version != latest
        findings.append({
            'title_en': f'WordPress version {version}' + (f' (latest: {latest})' if latest else ''),
            'severity': 'Medium' if outdated else 'Info',
            'evidence': 'Version found in page source' + (', update available' if outdated else ', up to date'),
            'solution_en': 'Update WordPress core to the latest version after taking a full backup.' if outdated else 'Keep automatic updates enabled.',
            'solution_bn': 'আগে full backup নিয়ে WordPress update করো।' if outdated else 'Auto update চালু রাখো।',
            'learning_bn': 'পুরনো version মানেই জানা দুর্বলতা থাকতে পারে, attacker প্রথমে এটাই দেখে।'})
    else:
        findings.append({
            'title_en': 'WordPress version hidden',
            'severity': 'Info', 'evidence': 'No version found in generator tag or feed',
            'solution_en': 'Good practice. Keep it hidden.',
            'solution_bn': 'ভালো অভ্যাস, লুকানোই রাখো।',
            'learning_bn': 'Version লুকালে attacker-এর কাজ কঠিন হয়, তবে update-এর বিকল্প না।'})
    s3, _, _, readme = fetch(base + '/readme.html')
    if s3 == 200 and 'WordPress' in readme:
        findings.append({
            'title_en': 'readme.html publicly accessible', 'severity': 'Low',
            'evidence': base + '/readme.html returned 200',
            'solution_en': 'Delete or block access to readme.html.',
            'solution_bn': 'readme.html মুছে ফেলো বা access বন্ধ করো।',
            'learning_bn': 'এই file version বলে দেয়, তাই সরিয়ে রাখা ভালো।'})
    return findings
