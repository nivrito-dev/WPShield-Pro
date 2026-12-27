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
    ('/wp-config.php.save', 'DB_PASSWORD', 'Critical', 'wp-config save copy exposed'),
    ('/wp-config.bak', 'DB_PASSWORD', 'Critical', 'wp-config.bak exposed'),
    ('/.env.bak', '=', 'Critical', '.env backup exposed'),
    ('/error_log', 'PHP', 'High', 'error_log exposed'),
    ('/wp-content/error_log', 'PHP', 'High', 'wp-content error_log exposed'),
    ('/.htaccess.bak', 'RewriteEngine', 'Medium', '.htaccess backup exposed'),
    ('/composer.json', 'require', 'Low', 'composer.json exposed'),
    ('/.DS_Store', 'Bud1', 'Low', '.DS_Store exposed'),
    ('/wp-config-sample.php', 'DB_NAME', 'Low', 'wp-config-sample.php present'),
]
def run(base):
    base = base.rstrip('/'); findings = []
    for path, marker, sev, title in CHECKS:
        s, _, _, body = fetch(base + path)
        ok = marker in body
        if path.startswith('/.env'):
            ok = bool(__import__('re').search(r'(?m)^[A-Z_]+(KEY|PASSWORD|SECRET|DB_|TOKEN)[A-Z_]*=', body))
        if s == 200 and ok:
            findings.append({'title_en':title,'severity':sev,
                'evidence':base + path + ' returned 200 with sensitive content',
                'solution_en':'Delete the file or block access immediately, then rotate exposed secrets.',
                'solution_bn':'File muchhe felo ba access bondh koro, fans howa password bodolao.',
                'learning_bn':'ei file gulote database password-er moto gopon tottho thake.'})
    if not findings:
        findings.append({'title_en':'No sensitive files exposed','severity':'Info',
            'evidence':'Checked wp-config backups, .env, debug.log, error logs, .git, .svn, phpinfo, composer.json, .DS_Store, sample config',
            'solution_en':'Good practice. Keep checking after changes.',
            'solution_bn':'bhalo, poribortoner por abar check koro.',
            'learning_bn':'shudhu status 200 na dekhe bhitorer lekha miliye dekhle bhul report kome.'})
    return findings
