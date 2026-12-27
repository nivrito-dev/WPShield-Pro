import urllib.request, urllib.error, time, zlib
UA = {'User-Agent': 'WPShield-Pro/1.0 (authorized security audit)', 'Accept-Encoding': 'gzip'}
DELAY = 0.5          # sekend, menu theke bodolano jabe
MAX_REQUESTS = 300   # ek scan-e sorbochch request
_count = 0
_cache = {}
_last = 0.0

def set_delay(seconds):
    global DELAY
    DELAY = max(0.0, float(seconds))

def reset_counter():
    global _count
    _count = 0
    _cache.clear()

def request_count():
    return _count

def _decode(raw, headers):
    enc = ''
    try: enc = headers.get('Content-Encoding', '') or ''
    except Exception: pass
    if 'gzip' in enc.lower() or raw[:2] == b'\x1f\x8b':
        try: raw = zlib.decompressobj(31).decompress(raw)
        except Exception: pass
    return raw.decode('utf-8', 'ignore')

def _fetch_raw(url, timeout=10):
    global _count, _last
    if _count >= MAX_REQUESTS:
        return 0, url, {}, ''
    wait = DELAY - (time.time() - _last)
    if _last and wait > 0:
        time.sleep(wait)
    _last = time.time()
    _count += 1
    req = urllib.request.Request(url, headers=UA, method='GET')
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = _decode(r.read(300000), r.headers)
            return r.status, r.geturl(), dict(r.headers), body
    except urllib.error.HTTPError as e:
        try: ebody = _decode(e.read(100000), e.headers or {})
        except Exception: ebody = ''
        return e.code, url, dict(e.headers or {}), ebody
    except Exception:
        return 0, url, {}, ''


def fetch(url, timeout=10):
    if url in _cache:
        return _cache[url]
    result = _fetch_raw(url, timeout)
    if result[0] != 0:
        _cache[url] = result
    return result


def fetch_post(url, data, timeout=10):
    global _count, _last
    if _count >= MAX_REQUESTS:
        return 0, ''
    wait = DELAY - (time.time() - _last)
    if _last and wait > 0:
        time.sleep(wait)
    _last = time.time(); _count += 1
    req = urllib.request.Request(url, data=data.encode(), method='POST',
        headers={**UA, 'Content-Type': 'text/xml'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, _decode(r.read(200000), r.headers)
    except urllib.error.HTTPError as e:
        try: return e.code, _decode(e.read(100000), e.headers or {})
        except Exception: return e.code, ''
    except Exception:
        return 0, ''
