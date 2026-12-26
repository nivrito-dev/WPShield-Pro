import json
from utils.http import fetch
def run(base):
    base = base.rstrip('/'); findings = []
    s, _, _, body = fetch(base + '/xmlrpc.php')
    if s == 200 and 'xml-rpc' in body.lower():
        findings.append({'title_en':'XML-RPC is enabled','severity':'Medium',
            'evidence':'/xmlrpc.php responded: XML-RPC server accepts POST requests only',
            'solution_en':'Disable XML-RPC if no app or service needs it.',
            'solution_bn':'dorokar na hole XML-RPC bondh koro.',
            'learning_bn':'XML-RPC diye ekosathe onek password chesta kora jay.'})
    s2, _, _, body2 = fetch(base + '/wp-json/')
    try:
        ns = json.loads(body2).get('namespaces', [])
    except Exception:
        ns = []
    if ns:
        findings.append({'title_en':'REST API is publicly accessible','severity':'Info',
            'evidence':'Namespaces: ' + ', '.join(ns[:8]),
            'solution_en':'Keep only the endpoints the site needs.',
            'solution_bn':'shudhu dorokari endpoint khola rakho.',
            'learning_bn':'REST API nije kharap na, oproyojoniy tottho fans holei jhuki.'})
    if not findings:
        findings.append({'title_en':'XML-RPC and REST API not exposed','severity':'Info',
            'evidence':f'xmlrpc status {s}, wp-json status {s2}',
            'solution_en':'Good practice. Keep them restricted.',
            'solution_bn':'bhalo, simitoi rakho.',
            'learning_bn':'doroja kom manei akromoner poth kom.'})
    return findings
