import re
from utils.http import fetch
def run(base):
    base = base.rstrip('/'); findings = []
    s, _, _, html = fetch(base)
    m = re.search(r'wp-content/plugins/woocommerce/[^"\']*?\?ver=([0-9.]+)', html)
    if m or 'woocommerce' in html.lower():
        findings.append({'title_en':'WooCommerce detected' + (f' v{m.group(1)}' if m else ''),
            'severity':'Info','evidence':'WooCommerce assets found in homepage',
            'solution_en':'Keep WooCommerce and payment plugins updated first.',
            'solution_bn':'WooCommerce আর payment plugin সবার আগে update রাখো।',
            'learning_bn':'Shop site-এ টাকার তথ্য থাকে, তাই ঝুঁকি বেশি।'})
        s2, final, _, _ = fetch(base + '/my-account/')
        if s2 == 200 and final.startswith('http://'):
            findings.append({'title_en':'Customer account page over HTTP','severity':'High',
                'evidence':final,
                'solution_en':'Force HTTPS on account and checkout pages.',
                'solution_bn':'Account আর checkout-এ HTTPS বাধ্যতামূলক করো।',
                'learning_bn':'Customer-এর তথ্য খোলা অবস্থায় যাওয়া বিপজ্জনক।'})
    else:
        findings.append({'title_en':'WooCommerce not detected','severity':'Info',
            'evidence':'No WooCommerce assets in homepage',
            'solution_en':'No action needed if this is not a shop.',
            'solution_bn':'Shop না হলে কিছু করতে হবে না।',
            'learning_bn':'Shop কিনা জানলে report-এর গুরুত্ব বোঝা যায়।'})
    return findings
