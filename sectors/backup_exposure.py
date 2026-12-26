from utils.http import fetch
PATHS = ['/backup.zip','/backup.sql','/database.sql','/db.sql','/site.zip',
         '/wp-content/backup.zip','/wp-content/uploads/backup.zip','/dump.sql']
def run(base):
    base = base.rstrip('/'); findings = []
    for path in PATHS:
        s, _, headers, body = fetch(base + path)
        ctype = str(headers.get('Content-Type','')).lower()
        if s == 200 and 'text/html' not in ctype:
            findings.append({'title_en':f'Backup file exposed: {path}','severity':'Critical',
                'evidence':f'{base+path} returned 200 ({ctype})',
                'solution_en':'Remove the backup from the web root immediately.',
                'solution_bn':'Backup এখনই web root থেকে সরাও।',
                'learning_bn':'Backup হাতে পেলে পুরো site-এর তথ্য attacker-এর হাতে।'})
    if not findings:
        findings.append({'title_en':'No exposed backups found','severity':'Info',
            'evidence':'Checked common backup file names',
            'solution_en':'Store backups outside the web root.',
            'solution_bn':'Backup web root-এর বাইরে রাখো।',
            'learning_bn':'HTML না হলে তবেই backup ধরি, যাতে ভুল report না হয়।'})
    return findings
