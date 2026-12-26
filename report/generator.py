import os

def _all_findings(data):
    out = []
    for sid in sorted(data['sectors'], key=int):
        sec = data['sectors'][sid]
        for f in sec['findings']:
            out.append((sid, sec['name'], f))
    return out

def generate_reports(data, include_solution):
    os.makedirs('reports', exist_ok=True)
    domain = data['domain']
    findings = _all_findings(data)

    client = [f"WPShield-Pro Security Report", f"Target: {domain}", ""]
    learning = [f"WPShield-Pro Learning Report", f"Target: {domain}", ""]
    for sid, name, f in findings:
        client.append(f"[{int(sid):02d}] {name} - {f['title_en']} [{f['severity']}]")
        client.append(f"Evidence: {f['evidence']}")
        if include_solution:
            client.append(f"Solution: {f['solution_en']}")
        client.append("")
        learning.append(f"[{int(sid):02d}] {name} - {f['title_en']} [{f['severity']}]")
        learning.append(f"কী পাওয়া গেল: {f['evidence']}")
        learning.append(f"কেন ঝুঁকি: {f['learning_bn']}")
        if include_solution:
            learning.append(f"সমাধান: {f['solution_bn']}")
        learning.append("")

    cpath = os.path.join('reports', domain + '_client_report.txt')
    lpath = os.path.join('reports', domain + '_learning_report.txt')
    with open(cpath, 'w', encoding='utf-8') as fh: fh.write("\n".join(client))
    with open(lpath, 'w', encoding='utf-8') as fh: fh.write("\n".join(learning))
    return cpath, lpath
