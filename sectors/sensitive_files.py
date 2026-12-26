from utils.http import fetch
CHECKS = [
    ('/wp-config.php.bak', 'DB_PASSWORD', 'Critical', 'wp-config backup exposed'),
    ('/wp-config.php.old', 'DB_PASSWORD', 'Critical', 'wp-config old copy exposed'),
    ('/.env', '=', 'Critical', '.env file exposed'),
    ('/wp-content/debug.log', 'PHP', 'High', 'debug.log exposed'),
    ('/.git/HEAD', 'ref:', 'High', '.git folder exposed'),
    ('/.git/config', '[core]', 'High', '.git config exposed'),
    ('/phpinfo.php', 'PHP Version', 'Medium', 'phpinfo.php exposed'),
    ('/.svn/entries', 'dir', 'Medium', '.svn folder exposed'),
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
                'solution_bn':'File muchhe felo ba access bondh koro, fans howa password bodolao.',
                'learning_bn':'ei file gulote database password-er moto gopon tottho thake.'})
    if not findings:
        findings.append({'title_en':'No sensitive files exposed','severity':'Info',
            'evidence':'Checked wp-config backups, .env, debug.log, .git, .svn, phpinfo, sample config',
            'solution_en':'Good practice. Keep checking after changes.',
            'solution_bn':'bhalo, poribortoner por abar check koro.',
            'learning_bn':'shudhu status 200 na dekhe bhitorer lekha miliye dekhle bhul report kome.'})
    return findings
