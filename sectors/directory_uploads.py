from utils.http import fetch
PATHS = ['/wp-content/uploads/', '/wp-content/plugins/', '/wp-content/themes/', '/wp-includes/']
def run(base):
    base = base.rstrip('/'); findings = []
    for path in PATHS:
        s, _, _, body = fetch(base + path)
        if s == 200 and ('index of' in body.lower() or 'parent directory' in body.lower()):
            findings.append({'title_en':f'Directory listing enabled: {path}','severity':'Medium',
                'evidence':base + path + ' shows a file listing',
                'solution_en':'Disable directory listing in server settings.',
                'solution_bn':'Server setting থেকে directory listing বন্ধ করো।',
                'learning_bn':'Listing খোলা থাকলে সব file-এর নাম attacker দেখতে পায়।'})
    if not findings:
        findings.append({'title_en':'Directory listing disabled','severity':'Info',
            'evidence':'Checked uploads, plugins, themes, wp-includes',
            'solution_en':'Good practice. Keep it disabled.',
            'solution_bn':'ভালো, বন্ধই রাখো।',
            'learning_bn':'File-এর তালিকা লুকানো মানেই তথ্য কম ফাঁস।'})
    return findings
