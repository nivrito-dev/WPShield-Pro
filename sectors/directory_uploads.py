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
                'solution_bn':'Server setting theke directory listing bondh koro.',
                'learning_bn':'Listing khola thakole sob file-er nam attacker dekhote pay.'})
    if not findings:
        findings.append({'title_en':'Directory listing disabled','severity':'Info',
            'evidence':'Checked uploads, plugins, themes, wp-includes',
            'solution_en':'Good practice. Keep it disabled.',
            'solution_bn':'bhalo, bondhoi rakho.',
            'learning_bn':'File-er talika lukano manei tottho kom fans.'})
    return findings
