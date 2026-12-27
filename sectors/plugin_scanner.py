import re, json
from utils.http import fetch
def vt(x): return tuple(int(p) for p in x.split('.') if p.isdigit())
def run(base):
    base = base.rstrip('/'); findings = []
    s, _, _, html = fetch(base)
    plugins = {}
    for slug in re.findall(r'wp-content/plugins/([a-z0-9\-]+)/[^\s"\'<>]+', html):
        plugins.setdefault(slug, '')
    for slug, ver in re.findall(r'wp-content/plugins/([a-z0-9\-]+)/[^\s"\'<>]*?\?ver=([0-9.]+)', html):
        plugins[slug] = ver
    for slug, ver in sorted(plugins.items()):
        if not ver:
            s2, _, _, readme = fetch(f'{base}/wp-content/plugins/{slug}/readme.txt')
            m = re.search(r'Stable tag:\s*([0-9.]+)', readme)
            if s2 == 200 and m: ver = m.group(1)
        findings.append({'title_en':f'Plugin: {slug}' + (f' v{ver}' if ver else ''),
            'severity':'Info','evidence':'Plugin assets found in homepage source',
            'solution_en':'Keep every plugin updated and remove unused ones.',
            'solution_bn':'Sob plugin update rakho, objobohrit muchhe felo.',
            'learning_bn':'Plugin-er nam ar version jana thakle purono durbol plugin khonja sohoj hoy.'})
        if ver:
            s3, _, _, body = fetch(f'https://api.wordpress.org/plugins/info/1.0/{slug}.json')
            try: latest = json.loads(body).get('version')
            except Exception: latest = None
            if s3 == 404 or (s3 == 200 and not latest):
                findings.append({'title_en':f'Plugin closed or removed from wordpress.org: {slug}','severity':'High',
                    'evidence':'wordpress.org has no listing for this plugin, so it gets no security updates',
                    'solution_en':'Replace it with a maintained alternative.',
                    'solution_bn':'Chalu ache emon bikolp plugin diye bodlao.',
                    'learning_bn':'Bondho plugin-e nirapotta update ashe na, jhuki thekei jay.'})
            elif latest and vt(ver) < vt(latest):
                findings.append({'title_en':f'Outdated plugin: {slug} v{ver} (latest v{latest})','severity':'High',
                    'evidence':'Compared with wordpress.org plugin directory',
                    'solution_en':'Update the plugin after a full backup, or remove it.',
                    'solution_bn':'Full backup niye plugin update koro, na hole muchhe felo.',
                    'learning_bn':'Hack-er sobcheye boro karon purono plugin.'})
    if not findings:
        findings.append({'title_en':'No plugins detected','severity':'Info',
            'evidence':'No plugin assets in homepage source',
            'solution_en':'Plugins may still exist but not load assets here.',
            'solution_bn':'Plugin thakleo homepage-e asset na thakte pare.',
            'learning_bn':'Baire theke shudhu homepage-e load howa plugin-i dekha jay.'})
    return findings
