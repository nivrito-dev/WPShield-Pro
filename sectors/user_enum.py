import json, re
from utils.http import fetch
def run(base):
    base = base.rstrip('/'); findings = []
    s, _, _, body = fetch(base + '/wp-json/wp/v2/users')
    users = []
    try:
        users = [u.get('slug') for u in json.loads(body) if isinstance(u, dict)]
    except Exception: pass
    if users:
        findings.append({'title_en':'Usernames exposed via REST API','severity':'Medium',
            'evidence':'/wp-json/wp/v2/users returned: ' + ', '.join(users),
            'solution_en':'Restrict the users REST endpoint to authenticated users.',
            'solution_bn':'Users endpoint শুধু login করা user-এর জন্য সীমিত করো।',
            'learning_bn':'Username জানা থাকলে attacker-কে শুধু password guess করতে হয়।'})
    s2, final, _, _ = fetch(base + '/?author=1')
    m = re.search(r'/author/([^/]+)/?', final)
    if m:
        findings.append({'title_en':'Username exposed via author archive','severity':'Medium',
            'evidence':f'/?author=1 redirected to /author/{m.group(1)}/',
            'solution_en':'Block author enumeration or change the author slug.',
            'solution_bn':'Author enumeration বন্ধ করো বা slug বদলাও।',
            'learning_bn':'Author page-এর link-এই username লুকিয়ে থাকে।'})
    if not findings:
        findings.append({'title_en':'User enumeration blocked','severity':'Info',
            'evidence':'REST users endpoint and author archive exposed no usernames',
            'solution_en':'Good practice. Keep it blocked.',
            'solution_bn':'ভালো, এভাবেই বন্ধ রাখো।',
            'learning_bn':'দুই পথেই username না পাওয়া মানে সুরক্ষা কাজ করছে।'})
    return findings
