import re
from utils.http import fetch
def run(base):
    base = base.rstrip('/')
    s, _, _, html = fetch(base)
    themes = {}
    for slug, ver in re.findall(r'wp-content/themes/([^/]+)/[^"\']*?(?:\?ver=([0-9.]+))?', html):
        themes.setdefault(slug, ver or None)
    findings = []; detected = {}
    for slug, ver in themes.items():
        s2, _, _, css = fetch(f'{base}/wp-content/themes/{slug}/style.css')
        name = re.search(r'Theme Name:\s*(.+)', css)
        version = re.search(r'Version:\s*([0-9.]+)', css)
        v = version.group(1) if version else ver
        if v: detected[slug] = v
        findings.append({
            'title_en': f'Theme detected: {name.group(1).strip() if name else slug}' + (f' v{v}' if v else ''),
            'severity': 'Info', 'evidence': f'slug={slug}, style.css status {s2}',
            'solution_en': 'Keep the theme updated and remove unused themes.',
            'solution_bn': 'Theme update rakho, objobohrit theme muchhe felo.',
            'learning_bn': 'byabohar na kora theme-o jhuki, karon file gulo server-e thekei jay.'})
    import json
    def vt(x): return tuple(int(p) for p in x.split('.') if p.isdigit())
    for slug, v in detected.items():
        s3, _, _, body = fetch(f'https://api.wordpress.org/themes/info/1.1/?action=theme_information&request[slug]={slug}')
        try: latest = json.loads(body).get('version')
        except Exception: latest = None
        if latest and vt(v) < vt(latest):
            findings.append({'title_en':f'Outdated theme: {slug} v{v} (latest v{latest})','severity':'Medium',
                'evidence':'Compared with wordpress.org theme directory',
                'solution_en':'Update the theme after a full backup.',
                'solution_bn':'Full backup niye theme update koro.',
                'learning_bn':'Purono theme mane jana durbolota thakte pare.'})
        elif latest:
            findings.append({'title_en':f'Theme is up to date: {slug} v{v}','severity':'Info',
                'evidence':f'Latest on wordpress.org: v{latest}',
                'solution_en':'Keep automatic updates enabled.',
                'solution_bn':'Auto update chalu rakho.',
                'learning_bn':'Version miliye dekhlei bojha jay update lagbe kina.'})
    if not findings:
        findings.append({'title_en':'No theme detected','severity':'Info',
            'evidence':'No wp-content/themes path in homepage',
            'solution_en':'Confirm the target is WordPress.','solution_bn':'Target WordPress kina nishchit koro.',
            'learning_bn':'Theme lukano thakole homepage theke dhora jay na.'})
    return findings
