from utils.http import fetch
HEADERS = {
    'Strict-Transport-Security': 'Forces HTTPS',
    'X-Content-Type-Options': 'Stops MIME sniffing',
    'X-Frame-Options': 'Stops clickjacking',
    'Content-Security-Policy': 'Controls allowed content sources',
    'Referrer-Policy': 'Controls referrer leakage',
}
def run(base):
    base = base.rstrip('/'); findings = []
    s, final, headers, _ = fetch(base)
    lower = {k.lower(): v for k, v in headers.items()}
    if final.startswith('http://'):
        findings.append({'title_en':'Site served over HTTP','severity':'High',
            'evidence':final,
            'solution_en':'Install an SSL certificate and force HTTPS.',
            'solution_bn':'SSL বসিয়ে HTTPS বাধ্যতামূলক করো।',
            'learning_bn':'HTTPS ছাড়া সব তথ্য খোলা অবস্থায় যায়।'})
    for h, why in HEADERS.items():
        if h.lower() not in lower:
            findings.append({'title_en':f'Missing security header: {h}','severity':'Low',
                'evidence':why,
                'solution_en':f'Add the {h} header via server config or a security plugin.',
                'solution_bn':f'Server config বা security plugin দিয়ে {h} header যোগ করো।',
                'learning_bn':f'{h} browser-কে বলে দেয় কীভাবে সুরক্ষিত থাকতে হবে।'})
    if 'server' in lower:
        findings.append({'title_en':'Server version disclosed','severity':'Low',
            'evidence':'Server: ' + lower['server'],
            'solution_en':'Hide server version details.',
            'solution_bn':'Server version লুকাও।',
            'learning_bn':'Version জানলে ওই version-এর দুর্বলতা খোঁজা সহজ হয়।'})
    if not findings:
        findings.append({'title_en':'Headers and SSL look good','severity':'Info',
            'evidence':'HTTPS active, all checked headers present',
            'solution_en':'Keep monitoring after changes.',
            'solution_bn':'পরিবর্তনের পর আবার দেখো।',
            'learning_bn':'Header গুলো ছোট হলেও browser-এর সুরক্ষায় বড় ভূমিকা রাখে।'})
    return findings
