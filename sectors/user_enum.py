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
            'solution_bn':'Users endpoint shudhu login kora user-er jonno simit koro.',
            'learning_bn':'Username jana thakle attacker-ke shudhu password guess korte hoy.'})
    s2, final, _, _ = fetch(base + '/?author=1')
    m = re.search(r'/author/([^/]+)/?', final)
    if m:
        findings.append({'title_en':'Username exposed via author archive','severity':'Medium',
            'evidence':f'/?author=1 redirected to /author/{m.group(1)}/',
            'solution_en':'Block author enumeration or change the author slug.',
            'solution_bn':'Author enumeration bondh koro ba slug bodlao.',
            'learning_bn':'Author page-er link-ei username lukiye thake.'})
    s3, _, _, smap = fetch(base + '/wp-sitemap-users-1.xml')
    slugs = sorted(set(re.findall(r'/author/([^/<]+)/', smap))) if s3 == 200 else []
    if slugs:
        findings.append({'title_en':'Usernames exposed via sitemap','severity':'Medium',
            'evidence':'/wp-sitemap-users-1.xml contains: ' + ', '.join(slugs),
            'solution_en':'Remove the users sitemap or change author slugs.',
            'solution_bn':'Users sitemap soriye dao ba author slug bodlao.',
            'learning_bn':'Sitemap holo site-er manchitro, sekhane username thaka uchit na.'})
    if not findings:
        findings.append({'title_en':'User enumeration blocked','severity':'Info',
            'evidence':'REST users endpoint, author archive and sitemap exposed no usernames',
            'solution_en':'Good practice. Keep it blocked.',
            'solution_bn':'bhalo, ebhabei bondh rakho.',
            'learning_bn':'dui pothei username na pawa mane surokkha kaj korchhe.'})
    return findings
