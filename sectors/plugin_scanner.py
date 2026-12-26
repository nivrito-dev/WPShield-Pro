import re, json
from datetime import datetime
from utils.http import fetch
def wporg(slug):
    s, _, _, body = fetch(f'https://api.wordpress.org/plugins/info/1.0/{slug}.json')
    try: return json.loads(body)
    except Exception: return {}
def run(base):
    base = base.rstrip('/')
    s, _, _, html = fetch(base)
    plugins = {}
    for slug, ver in re.findall(r'wp-content/plugins/([^/]+)/[^"\']*?(?:\?ver=([0-9.]+))?', html):
        if ver: plugins[slug] = ver
        else: plugins.setdefault(slug, None)
    findings = []
    for slug, ver in sorted(plugins.items()):
        info = wporg(slug)
        latest = info.get('version')
        updated = info.get('last_updated','')[:10]
        abandoned = False
        try:
            abandoned = (datetime.now() - datetime.strptime(updated, '%Y-%m-%d')).days > 730
        except Exception: pass
        outdated = bool(ver and latest and ver != latest)
        sev = 'High' if abandoned else 'Medium' if outdated else 'Info'
        title = f'Plugin: {slug}' + (f' v{ver}' if ver else '')
        if outdated: title += f' (latest: {latest})'
        if abandoned: title += ' - ABANDONED'
        findings.append({
            'title_en': title, 'severity': sev,
            'evidence': f'last updated on WordPress.org: {updated or "unknown"}',
            'solution_en': 'Replace abandoned plugins. Update outdated plugins after backup.',
            'solution_bn': 'Abandoned plugin বদলে ফেলো, পুরনো plugin backup নিয়ে update করো।',
            'learning_bn': 'দুই বছরের বেশি update না হওয়া plugin মানে তার দুর্বলতা আর কেউ ঠিক করবে না।'})
    if not findings:
        findings.append({'title_en':'No plugins detected','severity':'Info',
            'evidence':'No wp-content/plugins path in homepage',
            'solution_en':'Confirm the target is WordPress.','solution_bn':'Target WordPress কিনা নিশ্চিত করো।',
            'learning_bn':'সব plugin homepage-এ দেখা যায় না, Deep scan-এ আরও খোঁজা হবে।'})
    return findings
