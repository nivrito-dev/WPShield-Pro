from utils.http import fetch
PATHS = ['/wp-content/uploads/dump.sql','/database.sql','/db_backup.sql','/mysql.sql']
def run(base):
    base = base.rstrip('/'); findings = []
    for path in PATHS:
        s, _, headers, body = fetch(base + path)
        if s == 200 and ('insert into' in body.lower() or 'create table' in body.lower()):
            findings.append({'title_en':f'Database dump exposed: {path}','severity':'Critical',
                'evidence':base + path + ' contains SQL content',
                'solution_en':'Remove it immediately and rotate database credentials.',
                'solution_bn':'ekhonoi sorao ar database password bodolao.',
                'learning_bn':'Database dump manei sob user ar password hash fans.'})
    s2, _, _, html = fetch(base + '/?p=999999999')
    if 'error establishing a database connection' in html.lower() or 'wpdb' in html.lower():
        findings.append({'title_en':'Database error messages visible','severity':'Medium',
            'evidence':'Database error text found in page response',
            'solution_en':'Disable error display in production.',
            'solution_bn':'Production-e error dekhano bondh koro.',
            'learning_bn':'Error message theke bhitorer gothon bojha jay.'})
    if not findings:
        findings.append({'title_en':'No database exposure found','severity':'Info',
            'evidence':'Checked common dump paths and error display',
            'solution_en':'Keep backups outside the web root.',
            'solution_bn':'Backup web root-er baire rakho.',
            'learning_bn':'SQL lekha miliye tobei dump dhori, bhul komate.'})
    return findings
