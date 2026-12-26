import re
from utils.http import fetch
def run(base):
    base = base.rstrip('/')
    s, _, _, html = fetch(base)
    themes = {}
    for slug, ver in re.findall(r'wp-content/themes/([^/]+)/[^"\']*?(?:\?ver=([0-9.]+))?', html):
        themes.setdefault(slug, ver or None)
    findings = []
    for slug, ver in themes.items():
        s2, _, _, css = fetch(f'{base}/wp-content/themes/{slug}/style.css')
        name = re.search(r'Theme Name:\s*(.+)', css)
        version = re.search(r'Version:\s*([0-9.]+)', css)
        v = version.group(1) if version else ver
        findings.append({
            'title_en': f'Theme detected: {name.group(1).strip() if name else slug}' + (f' v{v}' if v else ''),
            'severity': 'Info', 'evidence': f'slug={slug}, style.css status {s2}',
            'solution_en': 'Keep the theme updated and remove unused themes.',
            'solution_bn': 'Theme update রাখো, অব্যবহৃত theme মুছে ফেলো।',
            'learning_bn': 'ব্যবহার না করা theme-ও ঝুঁকি, কারণ file গুলো server-এ থেকেই যায়।'})
    if not findings:
        findings.append({'title_en':'No theme detected','severity':'Info',
            'evidence':'No wp-content/themes path in homepage',
            'solution_en':'Confirm the target is WordPress.','solution_bn':'Target WordPress কিনা নিশ্চিত করো।',
            'learning_bn':'Theme লুকানো থাকলে homepage থেকে ধরা যায় না।'})
    return findings
