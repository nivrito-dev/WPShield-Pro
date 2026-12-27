import json, os, re, zipfile
from datetime import datetime

def _findings(domain):
    path = f'sessions/{domain}.json'
    if not os.path.exists(path):
        return None
    data = json.load(open(path, encoding='utf-8'))
    out = []
    for sid, sec in data.get('sectors', {}).items():
        for f in sec.get('findings', []):
            out.append(f)
    return out

def generate(domain):
    findings = _findings(domain)
    if findings is None:
        return None, 'No scan found for ' + domain + '. Run Premium Full Scan (16) first.'
    all_titles = [f['title_en'] for f in findings]
    findings = [f for f in findings if f.get('severity') != 'Info']
    titles = [f['title_en'] for f in findings]
    has = lambda *words: any(any(w.lower() in t.lower() for w in words) for t in titles)

    htaccess, wpconfig, manual, php = [], [], [], []
    applied = []

    # --- mu-plugin fixes (delete file = full undo) ---
    if True:  # baseline: always
        php.append("remove_action('wp_head', 'wp_generator');")
        applied.append(('SAFE', 'WordPress version generator tag sorano'))
    if has('pingback'):
        php.append("add_filter('xmlrpc_methods', function($m){ unset($m['pingback.ping']); return $m; });")
        php.append("add_filter('wp_headers', function($h){ unset($h['X-Pingback']); return $h; });")
        applied.append(('SAFE', 'Pingback bondho'))
    if has('XML-RPC'):
        php.append("// XML-RPC bondho. Jetpack ba mobile app babohar hole ei line-ti muche felo.")
        php.append("add_filter('xmlrpc_enabled', '__return_false');")
        applied.append(('CAREFUL', 'XML-RPC bondho (Jetpack/app thakle age jachai)'))
    if True:  # baseline: always
        php.append("add_filter('rest_endpoints', function($e){ unset($e['/wp/v2/users'], $e['/wp/v2/users/(?P<id>[\\d]+)']); return $e; });")
        php.append("add_action('template_redirect', function(){ if (is_author() && !is_user_logged_in()) { wp_safe_redirect(home_url()); exit; } });")
        applied.append(('CAREFUL', 'Username enumeration bondho (author page bondho hobe)'))
    if True:  # baseline: always
        php.append("add_filter('wp_sitemaps_add_provider', function($p, $name){ return $name === 'users' ? false : $p; }, 10, 2);")
        applied.append(('SAFE', 'Users sitemap bondho'))
    if has('REST API settings'):
        php.append("add_filter('rest_endpoints', function($e){ if (!current_user_can('manage_options')) { unset($e['/wp/v2/settings']); } return $e; });")
        applied.append(('SAFE', 'REST settings shudhu admin-er jonno'))
    if has('registration is open'):
        manual.append(('CAREFUL', 'User registration bondho', 'WP Admin > Settings > General > "Anyone can register" uncheck koro. Member site hole koro na.'))
    if has('No CAPTCHA'):
        manual.append(('SAFE', 'Login-e CAPTCHA', 'Plugin: "reCaptcha" ba security plugin theke login CAPTCHA chalu koro. Age test login kore dekho.'))


    # --- baseline extra: https redirect, security.txt, login captcha ---
    php.append("add_action('template_redirect', function(){ if (!is_ssl() && !is_admin()) { wp_safe_redirect('https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'], 301); exit; } });")
    applied.append(('CAREFUL', 'HTTP theke HTTPS redirect (plugin diye)'))
    php.append("add_action('init', function(){ if (isset($_SERVER['REQUEST_URI']) && strpos($_SERVER['REQUEST_URI'], '/.well-known/security.txt') !== false) { header('Content-Type: text/plain'); echo \"Contact: mailto:admin@\" . parse_url(home_url(), PHP_URL_HOST) . \"\\nExpires: \" . gmdate('Y-m-d', strtotime('+1 year')) . \"T00:00:00.000Z\\n\"; exit; } });")
    applied.append(('SAFE', 'security.txt plugin diye serve'))
    php.append(r"""add_action('login_form', function(){ $a = wp_rand(2,9); $b = wp_rand(2,9); echo '<p><label>Security question: ' . $a . ' + ' . $b . ' = ?<br><input type="number" name="wpshield_captcha" class="input" required></label></p><input type="hidden" name="wpshield_token" value="' . esc_attr(wp_hash($a + $b)) . '">'; });
add_filter('authenticate', function($user, $username, $password){ if (empty($username)) return $user; $ans = isset($_POST['wpshield_captcha']) ? intval($_POST['wpshield_captcha']) : -1; $tok = isset($_POST['wpshield_token']) ? sanitize_text_field(wp_unslash($_POST['wpshield_token'])) : ''; if (!hash_equals(wp_hash($ans), $tok)) return new WP_Error('wpshield_captcha', 'Security question-er uttor bhul.'); return $user; }, 30, 3);""")
    applied.append(('CAREFUL', 'Login-e math CAPTCHA (plugin diye)'))

    # --- .htaccess fixes ---
    header_map = {
        'Strict-Transport-Security': 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
        'X-Content-Type-Options': 'Header always set X-Content-Type-Options "nosniff"',
        'X-Frame-Options': 'Header always set X-Frame-Options "SAMEORIGIN"',
        'Referrer-Policy': 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
        'Content-Security-Policy': 'Header set Content-Security-Policy-Report-Only "default-src \'self\'; img-src \'self\' data: https:; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'"',
        'Permissions-Policy': 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"',
    }
    php_headers = []
    for h, rule in header_map.items():
        if True:  # baseline headers always
            htaccess.append(rule); applied.append(('SAFE', h + ' header jog'))
            val = rule.split('"')[1].replace("'", "\\'")
            hname = 'Content-Security-Policy-Report-Only' if h == 'Content-Security-Policy' else h
            php_headers.append(f"header('{hname}: {val}');")
    if has('Missing security header: Content-Security-Policy', 'Weak Content-Security'):
        htaccess.append('# CSP prothome Report-Only: kichu bhangbe na, shudhu report asbe.')
        htaccess.append('# 1 soptaho dekhe thik thakole "Content-Security-Policy-Report-Only" bodle "Content-Security-Policy" koro.')
        htaccess.append('Header always set Content-Security-Policy-Report-Only "default-src \'self\' https: data: \'unsafe-inline\' \'unsafe-eval\'"')
        applied.append(('CAREFUL', 'CSP Report-Only mode-e (kichu bhangbe na)'))
    if has('Directory listing'):
        htaccess.append('Options -Indexes'); applied.append(('SAFE', 'Directory listing bondho'))
    if has('readme.html', 'install script'):
        htaccess.append('<FilesMatch "^(readme\\.html|license\\.txt)$">\n  Require all denied\n</FilesMatch>')
        applied.append(('SAFE', 'readme.html bondho'))
    if has('Backup file exposed', 'Database dump', 'wp-config', '.env', 'debug.log', 'error_log', '.git', 'phpinfo'):
        htaccess.append('<FilesMatch "\\.(sql|zip|tar|gz|bak|old|save|log|env)$">\n  Require all denied\n</FilesMatch>')
        htaccess.append('RedirectMatch 403 /\\.git(/.*)?$')
        applied.append(('SAFE', 'Backup/config/log file-e access bondho'))
        manual.append(('CAREFUL', 'Fans howa file sorao', 'Report-e bola file-gulo server theke muchhe felo, ar database password bodle felo. Age file-gulo nijer kache download kore rakho.'))
    if has('does not redirect to HTTPS', 'served over HTTP'):
        htaccess.append('# HTTPS redirect. SSL thikmoto kaj korchhe nishchit hoye tobei bosao.')
        htaccess.append('RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]')
        applied.append(('CAREFUL', 'HTTP theke HTTPS redirect (SSL age jachai)'))
    if has('Server version disclosed', 'PHP version disclosed'):
        htaccess.append('ServerTokens Prod\nServerSignature Off')
        htaccess.append('Header unset X-Powered-By')
        applied.append(('SAFE', 'Server/PHP version lukano (kichu hosting-e ServerTokens kaj nao korte pare)'))

    # --- wp-config fixes ---
    if has('Database error', 'debug.log'):
        wpconfig.append("define('WP_DEBUG', false);\ndefine('WP_DEBUG_DISPLAY', false);\ndefine('WP_DEBUG_LOG', false);")
        applied.append(('SAFE', 'Error dekhano bondho'))
    if has('Cookie missing'):
        wpconfig.append("define('COOKIE_DOMAIN', ''); // proyojon hole nijer domain bosao")
        manual.append(('CAREFUL', 'Cookie flag', 'Hosting ba security plugin theke cookie-te Secure, HttpOnly, SameSite bosao. Login test kore dekho.'))
    if has('Mixed content'):
        manual.append(('CAREFUL', 'Mixed content', 'Age full backup. Plugin "Better Search Replace" diye http://' + domain + ' bodle https://' + domain + ' koro, prothome Dry Run diye dekho.'))

    # --- DNS / email manual ---
    if has('SPF'):
        manual.append(('CAREFUL', 'SPF record', 'Age dekho SPF ache kina. Na thakole DNS-e TXT: v=spf1 include:_spf.google.com ~all (provider onujayi bodlao). +all thakole bodle ~all/-all koro. Bhul hole email jabe na, tai provider-er nirdesh dekho.'))
    if has('DMARC'):
        manual.append(('SAFE', 'DMARC record', 'Na thakole _dmarc TXT: v=DMARC1; p=none; rua=mailto:admin@' + domain + ' . p=none thakole 1 mash report dekhe p=quarantine koro.'))
    if any('CAA' in t for t in all_titles):
        manual.append(('SAFE', 'CAA record', 'DNS-e CAA: 0 issue "letsencrypt.org"  (onno CA hole tar nam dao)'))

    # --- Update manual ---
    for t in titles:
        if t.startswith(('Outdated plugin', 'Outdated theme', 'Outdated WooCommerce')) or 'WordPress version' in t and 'latest' in t:
            manual.append(('CAREFUL', 'Update: ' + t, 'Age full backup, sombhob hole staging-e test, tarpor update. Update-er por site-er prodhan page-gulo khule dekho.'))
        if 'closed or removed' in t:
            manual.append(('CAREFUL', 'Bondho plugin bodlao: ' + t.split(': ')[-1], 'Chalu ache emon bikolp khunjo, staging-e test kore bodlao.'))
        if 'spam content' in t or 'Hidden links' in t or 'Unknown iframe' in t:
            manual.append(('CAREFUL', 'Malware jachai: ' + t, 'Nije muchho na. Age backup, tarpor Wordfence/Sucuri scan chalao, hosting-ke janao.'))

    if php_headers:
        php.append("add_action('send_headers', function(){ " + ' '.join(php_headers) + " });")
    folder = f'reports/{domain}_fixpack'
    os.makedirs(folder, exist_ok=True)
    guide = [f'WPShield-Pro Fix Pack: {domain}', f'Toiri: {datetime.now():%Y-%m-%d %H:%M}', '',
             'NIYOM (site jate na bhange):',
             '1. Age FULL BACKUP nao (file + database). Backup chhara kichu bosabe na.',
             '2. Ekbare sob na, ekta file bosao, site khule dekho, tarpor porer-ta.',
             '3. Kichu bhangole: bosano file/line muche fellei ager obostha. mu-plugin file muchlei tar sob fix bondho.',
             '4. SAFE = sadharonoto kichu bhange na. CAREFUL = age pore bujhe, test kore bosao.', '',
             f'Mot somossa: {len(findings)}', '']
    for level, name in applied:
        guide.append(f'[{level}] {name}')
    for level, name, _ in manual:
        guide.append(f'[{level}] (manual) {name}')
    open(f'{folder}/00-START-HERE-BN.txt', 'w', encoding='utf-8').write('\n'.join(guide))

    if php:
        code = "<?php\n/* WPShield-Pro Safe Fixes for " + domain + "\n   Rakho: wp-content/mu-plugins/wpshield-fixes.php\n   Undo: ei file-ti muche fellei sob fix bondho. */\n" + '\n'.join(php) + '\n'
        open(f'{folder}/wpshield-fixes.php', 'w', encoding='utf-8').write(code)
    if htaccess:
        open(f'{folder}/htaccess-additions.txt', 'w', encoding='utf-8').write(
            '# .htaccess file-er SESH-e bosao. Age .htaccess-er copy rekhe dao.\n# Undo: bosano line-gulo muche felo.\n<IfModule mod_headers.c>\n' +
            '\n'.join(x for x in htaccess if x.startswith('Header')) + '\n</IfModule>\n' +
            '\n'.join(x for x in htaccess if not x.startswith('Header')) + '\n')
    if wpconfig:
        open(f'{folder}/wp-config-additions.txt', 'w', encoding='utf-8').write(
            "/* wp-config.php-te 'That's all, stop editing' line-er AGE bosao.\n   Age wp-config.php-r copy rekhe dao. Undo: line-gulo muche felo. */\n" + '\n'.join(wpconfig) + '\n')
    if any('security.txt' in t for t in all_titles):
        open(f'{folder}/security.txt', 'w', encoding='utf-8').write(
            f'Contact: mailto:admin@{domain}\nExpires: {datetime.now().year + 1}-12-31T23:59:59.000Z\nPreferred-Languages: bn, en\n')
        guide.append('[SAFE] security.txt (.well-known/security.txt hisebe rakho)')
        open(f'{folder}/00-START-HERE-BN.txt', 'w', encoding='utf-8').write('\n'.join(guide))
    if manual:
        open(f'{folder}/manual-steps-BN.txt', 'w', encoding='utf-8').write(
            '\n\n'.join(f'[{lv}] {nm}\n{step}' for lv, nm, step in manual))
    lines = [f'Fix Report: {domain}', 'Protita somossar pashe tar somadhan.', '']
    for f in findings:
        lines.append(f"[{f['severity']}] {f['title_en']}")
        lines.append('  Somadhan: ' + f.get('solution_bn', ''))
        lines.append('')
    lines.append('Ready fix file-gulo ei folder-ei ache. Age 00-START-HERE-BN.txt poro.')
    open(f'{folder}/01-FIX-REPORT-BN.txt', 'w', encoding='utf-8').write('\n'.join(lines))
    if php:
        plugin = ("<?php\n/*\nPlugin Name: WPShield Safe Fixes\n"
                  "Description: Security fixes generated by WPShield-Pro. Deactivate to undo.\n"
                  "Version: 1.0\n*/\n" + '\n'.join(php) + '\n')
        with zipfile.ZipFile(f'{folder}/wpshield-safe-fixes.zip', 'w', zipfile.ZIP_DEFLATED) as pz:
            pz.writestr('wpshield-safe-fixes/wpshield-safe-fixes.php', plugin)
    zpath = folder + '.zip'
    with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
        for fn in sorted(os.listdir(folder)):
            z.write(os.path.join(folder, fn), fn)
    return (folder, zpath, applied, manual), None
