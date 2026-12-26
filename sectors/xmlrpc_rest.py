import json
from utils.http import fetch
def run(base):
    base = base.rstrip('/'); findings = []
    s, _, _, body = fetch(base + '/xmlrpc.php')
    if s == 200 and 'xml-rpc' in body.lower():
        findings.append({'title_en':'XML-RPC is enabled','severity':'Medium',
            'evidence':'/xmlrpc.php responded: XML-RPC server accepts POST requests only',
            'solution_en':'Disable XML-RPC if no app or service needs it.',
            'solution_bn':'দরকার না হলে XML-RPC বন্ধ করো।',
            'learning_bn':'XML-RPC দিয়ে একসাথে অনেক password চেষ্টা করা যায়।'})
    s2, _, _, body2 = fetch(base + '/wp-json/')
    try:
        ns = json.loads(body2).get('namespaces', [])
    except Exception:
        ns = []
    if ns:
        findings.append({'title_en':'REST API is publicly accessible','severity':'Info',
            'evidence':'Namespaces: ' + ', '.join(ns[:8]),
            'solution_en':'Keep only the endpoints the site needs.',
            'solution_bn':'শুধু দরকারি endpoint খোলা রাখো।',
            'learning_bn':'REST API নিজে খারাপ না, অপ্রয়োজনীয় তথ্য ফাঁস হলেই ঝুঁকি।'})
    if not findings:
        findings.append({'title_en':'XML-RPC and REST API not exposed','severity':'Info',
            'evidence':f'xmlrpc status {s}, wp-json status {s2}',
            'solution_en':'Good practice. Keep them restricted.',
            'solution_bn':'ভালো, সীমিতই রাখো।',
            'learning_bn':'দরজা কম মানেই আক্রমণের পথ কম।'})
    return findings
