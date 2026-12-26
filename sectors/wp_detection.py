import re
from utils.http import fetch

def run(base):
    findings = []
    status, final, headers, html = fetch(base)
    signals = []
    if 'wp-content/' in html: signals.append('wp-content path')
    if 'wp-includes/' in html: signals.append('wp-includes path')
    m = re.search(r'name=["\']generator["\'][^>]*WordPress\s*([0-9.]+)?', html, re.I)
    if m: signals.append('generator tag' + (f' v{m.group(1)}' if m.group(1) else ''))
    if 'wp-json' in str(headers).lower() or '/wp-json/' in html: signals.append('REST API link')
    s2, _, _, _ = fetch(base.rstrip('/') + '/wp-login.php')
    if s2 == 200: signals.append('wp-login.php reachable')
    conf = min(100, len(signals) * 25)
    if signals:
        findings.append({
            'title_en': f'WordPress detected ({conf}% confidence)',
            'severity': 'Info',
            'evidence': ', '.join(signals),
            'solution_en': 'No action needed. This confirms the audit scope.',
            'solution_bn': 'kichu korte hobe na, eta shudhu nishchit kore site-ta WordPress.',
            'learning_bn': 'ekta signal-e bhorosa na kore onek gulo miliye dekhle bhul kom hoy, etai confidence score.'})
    else:
        findings.append({
            'title_en': 'WordPress not detected',
            'severity': 'Info',
            'evidence': f'Homepage status {status}, no WordPress signals found',
            'solution_en': 'Confirm the target URL with the client.',
            'solution_bn': 'Client-er kachhe sothik URL nishchit koro.',
            'learning_bn': 'Signal na pele jor kore WordPress dhore newa jabe na.'})
    return findings
