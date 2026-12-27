from utils.http import fetch
PATHS = ['/backup.zip','/backup.sql','/database.sql','/db.sql','/site.zip',
         '/wp-content/backup.zip','/wp-content/uploads/backup.zip','/dump.sql',
         '/backup.tar.gz','/site.tar.gz','/wp-content/backups/','/wp-content/updraft/',
         '/wp-content/ai1wm-backups/','/wp-content/uploads/wp-clone/','/backup.sql.gz',
         '/wordpress.zip','/wp.zip','/public_html.zip']
def run(base):
    base = base.rstrip('/'); findings = []
    for path in PATHS:
        s, _, headers, body = fetch(base + path)
        ctype = str(headers.get('Content-Type','')).lower()
        if s == 200 and ('text/html' not in ctype or 'index of' in body.lower()):
            findings.append({'title_en':f'Backup file exposed: {path}','severity':'Critical',
                'evidence':f'{base+path} returned 200 ({ctype})',
                'solution_en':'Remove the backup from the web root immediately.',
                'solution_bn':'Backup ekhonoi web root theke sorao.',
                'learning_bn':'Backup hate pele puro site-er tottho attacker-er hate.'})
    if not findings:
        findings.append({'title_en':'No exposed backups found','severity':'Info',
            'evidence':'Checked common backup file names',
            'solution_en':'Store backups outside the web root.',
            'solution_bn':'Backup web root-er baire rakho.',
            'learning_bn':'HTML na hole tobei backup dhori, jate bhul report na hoy.'})
    return findings
