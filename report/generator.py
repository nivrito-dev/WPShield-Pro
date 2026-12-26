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

    from collections import Counter
    from datetime import date
    counts = Counter(f['severity'] for _, _, f in findings)
    penalty = counts['Critical']*25 + counts['High']*15 + counts['Medium']*6 + min(counts['Low']*2, 12)
    score = max(0, 100 - penalty)
    grade = 'A' if score>=90 else 'B' if score>=75 else 'C' if score>=60 else 'D' if score>=40 else 'F'
    summary = [f"Date: {date.today()}", f"Security Score: {score}/100 (Grade {grade})",
        f"Critical: {counts['Critical']}  High: {counts['High']}  Medium: {counts['Medium']}  Low: {counts['Low']}  Info: {counts['Info']}",
        "="*60, ""]
    client = ["WPShield-Pro Security Report", f"Target: {domain}"] + summary
    learning = ["WPShield-Pro Learning Report", f"Target: {domain}"] + summary
    for sid, name, f in findings:
        client.append(f"[{int(sid):02d}] {name} - {f['title_en']} [{f['severity']}]")
        client.append(f"Evidence: {f['evidence']}")
        if include_solution:
            client.append(f"Solution: {f['solution_en']}")
        client.append("")
        learning.append(f"[{int(sid):02d}] {name} - {f['title_en']} [{f['severity']}]")
        learning.append(f"ki pawa gelo: {f['evidence']}")
        learning.append(f"ken jhuki: {f['learning_bn']}")
        if include_solution:
            learning.append(f"somadhan: {f['solution_bn']}")
        learning.append("")

    cpath = os.path.join('reports', domain + '_client_report.txt')
    lpath = os.path.join('reports', domain + '_learning_report.txt')
    with open(cpath, 'w', encoding='utf-8') as fh: fh.write("\n".join(client))
    with open(lpath, 'w', encoding='utf-8') as fh: fh.write("\n".join(learning))
    return cpath, lpath
