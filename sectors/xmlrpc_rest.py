import json
from utils.http import fetch, fetch_post
def run(base):
    base = base.rstrip('/'); findings = []
    s, _, _, body = fetch(base + '/xmlrpc.php')
    if s == 200 and 'xml-rpc' in body.lower():
        findings.append({'title_en':'XML-RPC is enabled','severity':'Medium',
            'evidence':'/xmlrpc.php responded: XML-RPC server accepts POST requests only',
            'solution_en':'Disable XML-RPC if no app or service needs it.',
            'solution_bn':'dorkar na hole XML-RPC bondh koro.',
            'learning_bn':'XML-RPC diye ekosathe onek password chesta kora jay.'})
    if s == 200 and 'xml-rpc' in body.lower():
        sp, methods = fetch_post(base + '/xmlrpc.php',
            '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName></methodCall>')
        bad = [x for x in ('pingback.ping', 'system.multicall') if x in methods]
        if bad:
            findings.append({'title_en':'Dangerous XML-RPC methods open: ' + ', '.join(bad),'severity':'High',
                'evidence':'system.listMethods shows: ' + ', '.join(bad),
                'solution_en':'Disable pingback and multicall, or XML-RPC entirely.',
                'solution_bn':'Pingback ar multicall bondh koro, ba puro XML-RPC-i bondh koro.',
                'learning_bn':'Multicall diye ek request-e onek password chesta hoy, pingback diye DDoS.'})
    s2, _, _, body2 = fetch(base + '/wp-json/')
    try:
        ns = json.loads(body2).get('namespaces', [])
    except Exception:
        ns = []
    if ns:
        findings.append({'title_en':'REST API is publicly accessible','severity':'Info',
            'evidence':'Namespaces: ' + ', '.join(ns[:8]),
            'solution_en':'Keep only the endpoints the site needs.',
            'solution_bn':'shudhu dorkari endpoint khola rakho.',
            'learning_bn':'REST API nije kharap na, oproyojonio tottho fans holei jhuki.'})
    extra_ns = [n for n in ns if not n.startswith(('wp/', 'wp-', 'oembed/'))]
    if extra_ns:
        findings.append({'title_en':'Plugin namespaces exposed via REST API','severity':'Low',
            'evidence':'Namespaces reveal installed plugins: ' + ', '.join(extra_ns[:10]),
            'solution_en':'Restrict REST namespaces that are not needed publicly.',
            'solution_bn':'Public-e dorkar nei emon namespace simito koro.',
            'learning_bn':'Namespace-er nam dekhei bojha jay site-e kon plugin ache.'})
    if not findings:
        findings.append({'title_en':'XML-RPC and REST API not exposed','severity':'Info',
            'evidence':f'xmlrpc status {s}, wp-json status {s2}',
            'solution_en':'Good practice. Keep them restricted.',
            'solution_bn':'bhalo, simitoi rakho.',
            'learning_bn':'dorja kom manei akromoner poth kom.'})
    return findings
