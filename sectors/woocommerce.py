import re, json
from utils.http import fetch
def run(base):
    base = base.rstrip('/'); findings = []
    s, _, _, html = fetch(base)
    m = re.search(r'wp-content/plugins/woocommerce/[^"\']*?\?ver=([0-9.]+)', html)
    if m or 'woocommerce' in html.lower():
        findings.append({'title_en':'WooCommerce detected' + (f' v{m.group(1)}' if m else ''),
            'severity':'Info','evidence':'WooCommerce assets found in homepage',
            'solution_en':'Keep WooCommerce and payment plugins updated first.',
            'solution_bn':'WooCommerce ar payment plugin sobar age update rakho.',
            'learning_bn':'Shop site-e takar tottho thake, tai jhuki beshi.'})
        if m:
            s3, _, _, body = fetch('https://api.wordpress.org/plugins/info/1.0/woocommerce.json')
            try: latest = json.loads(body).get('version')
            except Exception: latest = None
            vt = lambda x: tuple(int(p) for p in x.split('.') if p.isdigit())
            if latest and vt(m.group(1)) < vt(latest):
                findings.append({'title_en':f'Outdated WooCommerce v{m.group(1)} (latest v{latest})','severity':'High',
                    'evidence':'Compared with wordpress.org plugin directory',
                    'solution_en':'Update WooCommerce first, after a full backup and staging test.',
                    'solution_bn':'Full backup ar staging test-er por WooCommerce update koro.',
                    'learning_bn':'Shop plugin purono mane customer ar payment tottho jhukite.'})
        s2, final, _, _ = fetch(base + '/my-account/')
        if s2 == 200 and final.startswith('http://'):
            findings.append({'title_en':'Customer account page over HTTP','severity':'High',
                'evidence':final,
                'solution_en':'Force HTTPS on account and checkout pages.',
                'solution_bn':'Account ar checkout-e HTTPS badhjotamulok koro.',
                'learning_bn':'Customer-er tottho khola obosthay jawa bipojjonok.'})
    else:
        findings.append({'title_en':'WooCommerce not detected','severity':'Info',
            'evidence':'No WooCommerce assets in homepage',
            'solution_en':'No action needed if this is not a shop.',
            'solution_bn':'Shop na hole kichu korte hobe na.',
            'learning_bn':'Shop kina janle report-er gurutb bojha jay.'})
    return findings
