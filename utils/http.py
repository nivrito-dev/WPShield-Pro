import urllib.request, urllib.error
UA = {'User-Agent': 'WPShield-Pro/1.0 (authorized security audit)'}
def fetch(url, timeout=10):
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(300000).decode('utf-8', 'ignore')
            return r.status, r.geturl(), dict(r.headers), body
    except urllib.error.HTTPError as e:
        return e.code, url, dict(e.headers or {}), ''
    except Exception:
        return 0, url, {}, ''
