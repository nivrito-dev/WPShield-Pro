from utils.http import fetch
CHECKS = [
    ('/wp-config.php.bak', 'DB_PASSWORD', 'Critical', 'wp-config backup exposed'),
    ('/wp-config.php.old', 'DB_PASSWORD', 'Critical', 'wp-config old copy exposed'),
    ('/.env', '=', 'Critical', '.env file exposed'),
    ('/wp-content/debug.log', 'PHP', 'High', 'debug.log exposed'),
    ('/wp-config-sample.php', 'DB_NAME', 'Low', 'wp-config-sample.php present'),
]
def run(base):
    base = base.rstrip('/'); findings = []
    for path, marker, sev, title in CHECKS:
        s, _, _, body = fetch(base + path)
        if s == 200 and marker in body:
            findings.append({'title_en':title,'severity':sev,
                'evidence':base + path + ' returned 200 with sensitive content',
                'solution_en':'Delete the file or block access immediately, then rotate exposed secrets.',
                'solution_bn':'File মুছে ফেলো বা access বন্ধ করো, ফাঁস হওয়া password বদলাও।',
                'learning_bn':'এই file গুলোতে database password-এর মতো গোপন তথ্য থাকে।'})
    if not findings:
        findings.append({'title_en':'No sensitive files exposed','severity':'Info',
            'evidence':'Checked wp-config backups, .env, debug.log, sample config',
            'solution_en':'Good practice. Keep checking after changes.',
            'solution_bn':'ভালো, পরিবর্তনের পর আবার check করো।',
            'learning_bn':'শুধু status 200 না দেখে ভিতরের লেখা মিলিয়ে দেখলে ভুল report কমে।'})
    return findings
