import json, os, re
from datetime import datetime

def clean_domain(url):
    url = url.strip().lower()
    url = re.sub(r'^https?://', '', url)
    url = url.split('/')[0]
    return url.replace('www.', '')

def session_path(domain):
    os.makedirs('sessions', exist_ok=True)
    return os.path.join('sessions', domain + '.json')

def load_session(domain):
    path = session_path(domain)
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    return {'domain': domain, 'created': datetime.now().isoformat(timespec='seconds'), 'sectors': {}}

def save_sector(domain, sector_id, sector_name, findings):
    data = load_session(domain)
    data['sectors'][str(sector_id)] = {
        'name': sector_name,
        'scanned_at': datetime.now().isoformat(timespec='seconds'),
        'findings': findings,
    }
    with open(session_path(domain), 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return data
