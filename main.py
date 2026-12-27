import shutil
R="\033[91m"; Y="\033[93m"; G="\033[92m"; C="\033[96m"; M="\033[95m"; W="\033[97m"; X="\033[0m"
import signal
def _bye(sig, frame):
    print()
    print(f"{R}Bye!{X}")
    raise SystemExit(0)
signal.signal(signal.SIGINT, _bye)

VERSION = "1.5.0"
import os, json
def _history_lines():
    lines = []
    try:
        for f in sorted(os.listdir("sessions")):
            if f.endswith("_history.json"):
                h = json.load(open(os.path.join("sessions", f), encoding="utf-8"))
                if h:
                    last = h[-3:]
                    trend = " -> ".join(str(x["score"]) for x in last)
                    arrow = ""
                    if len(h) > 1:
                        d = h[-1]["score"] - h[-2]["score"]
                        arrow = f"  (+{d})" if d > 0 else (f"  ({d})" if d < 0 else "  (=)")
                    lines.append(f"{f[:-13]}: {trend}/100{arrow}")
    except Exception:
        pass
    return lines

SECTORS=[
"WP Detection","Core Version","Theme Scanner","Plugin Scanner",
"User Enumeration","Login Security","XML-RPC & REST API","Sensitive Files",
"Directory & Uploads","Headers & SSL","Backup Exposure","Malware Indicators",
"WooCommerce Check","Database Exposure","Advanced Full Scan","Premium Full Scan","Reports","Fix Pack (Safe)"]
def _sev_color(sev):
    return {"Critical": R, "High": R, "Medium": Y, "Low": C, "Info": G}.get(sev, W)
def _show_result(data, with_solution):
    from report.generator import generate_reports
    paths = generate_reports(data, with_solution)
    try:
        hist = json.load(open(f"sessions/{data['domain']}_history.json", encoding='utf-8'))
        last = hist[-1]
        print(f"\n{C}Security Score: {last['score']}/100 (Grade {last['grade']}){X}")
    except Exception:
        pass
    if isinstance(paths, (tuple, list)):
        for p in paths:
            print(f"{G}Report saved: {p}{X}")
    else:
        print(paths)
    try:
        from sectors.fix_pack import generate as _fixgen
        _result, _err = _fixgen(data['domain'])
        if _result:
            print(f"{G}Fix Pack ready: {_result[1]} (menu 18 thekeo pabe){X}")
    except Exception:
        pass
def cols(): return shutil.get_terminal_size().columns
def center(text,color=W):
    print(" "*max(0,(cols()-len(text))//2)+color+text+X)
def banner():
    rows=[
    (R,"██╗    ██╗██████╗ "),
    (R,"██║    ██║██╔══██╗"),
    (Y,"██║ █╗ ██║██████╔╝"),
    (Y,"██║███╗██║██╔═══╝ "),
    (G,"╚███╔███╔╝██║     "),
    (G," ╚══╝╚══╝ ╚═╝     ")]
    print()
    for color,line in rows:
        center("".join(ch*2 for ch in line),color)
    print()
    center(f"S H I E L D - P R O   v{VERSION}",C)
    center("-"*44,C)
    center("Github: github.com/nivrito-dev",G)
    center("Made For WordPress Security",M)
    center("-"*44,C)
    print()
def menu():
    print(chr(27) + "[2J" + chr(27) + "[H", end="")
    banner()
    box=cols()-2; inner=box-2; col=(inner-2)//2
    print(C+"╔"+"═"*inner+"╗"+X)
    print(C+"║"+G+f"WPShield-Pro v{VERSION} - SELECT SECTOR".center(inner)+C+"║"+X)
    print(C+"╠"+"═"*inner+"╣"+X)
    for i in range(0,len(SECTORS),2):
        l=f"[{i+1:02d}] {SECTORS[i]}"; r=f"[{i+2:02d}] {SECTORS[i+1]}" if i+1 < len(SECTORS) else ""
        lc=G if "Full" in l else W; rc=G if "Full" in r else W
        print(C+"║ "+lc+l.ljust(col)+X+rc+r.ljust(inner-col-2)+X+C+" ║"+X)
        print(C+"║"+" "*inner+"║"+X)
    print(C+"║ "+R+"[00] Exit".ljust(inner-2)+X+C+" ║"+X)
    print(C+"╚"+"═"*inner+"╝"+X)
    hist = _history_lines()
    if hist:
        print()
        center("Score History (last scans)", C)
        for line in hist[:5]:
            center(line, G if "(+" in line else (R if "(-" in line else W))

def ask_delay():
    print(f"\n{C}Request delay (client site safety):{X}")
    print(f"{W}[1] 0.2s  Fast (nijer site){X}")
    print(f"{W}[2] 0.5s  Normal{X}")
    print(f"{G}[3] 1s    Safe (client site, recommended){X}")
    print(f"{G}[4] 2s    Very Safe (durbol hosting){X}")
    print(f"{Y}[5] Custom (nije sekend dao){X}")
    print(f"{R}[0] Back{X}\n")
    ch = input(f"{Y}[~] Choose delay: {X}").strip()
    delays = {"1":0.2, "2":0.5, "3":1.0, "4":2.0, "":1.0}
    if ch == "0": return False
    if ch == "5":
        try: d = float(input(f"{Y}Seconds between requests: {X}").strip())
        except ValueError: print(f"{R}Invalid number{X}"); return False
    elif ch in delays: d = delays[ch]
    else: print(f"{R}Invalid choice{X}"); return False
    from utils.http import set_delay, reset_counter
    set_delay(d); reset_counter()
    print(f"{G}Delay set: {d}s between requests. GET only, no data changed.{X}\n")
    return True

def sector_menu(num,name):
    while True:
        print(f"\n{C}[{num:02d}] {name}{X}\n")
        print(f"{W}[1] Test + Report{X}\n")
        print(f"{G}[2] Test + Report + Solution{X}\n")
        print(f"{R}[0] Back{X}\n")
        ch=input(f"{Y}[~] Choose an option: {X}").strip()
        if ch=="0": return
        elif ch in ("1","2"):
            RUNNERS = {1: "sectors.wp_detection", 2: "sectors.core_version", 3: "sectors.theme_scanner", 4: "sectors.plugin_scanner", 5: "sectors.user_enum", 6: "sectors.login_security", 7: "sectors.xmlrpc_rest", 8: "sectors.sensitive_files", 9: "sectors.directory_uploads", 10: "sectors.headers_ssl", 11: "sectors.backup_exposure", 12: "sectors.malware_indicators", 13: "sectors.woocommerce", 14: "sectors.database_exposure"}
            if num in RUNNERS:
                url = input(f"{Y}Target URL (0 = Back): {X}").strip()
                if url == "0": continue
                if not url.startswith("http"): url = "https://" + url
                if not ask_delay(): continue
                import importlib
                run = importlib.import_module(RUNNERS[num]).run
                from utils.session import clean_domain, save_sector
                from report.generator import generate_reports
                findings = run(url)
                for f in findings:
                    print(f"{_sev_color(f['severity'])}[{f['severity']}] {f['title_en']}{X}")
                    print(f"  {f['evidence']}")
                data = save_sector(clean_domain(url), num, name, findings)
                from utils.http import request_count; print(f"{C}Total requests sent: {request_count()}{X}"); _show_result(data, ch == "2")
            elif num in (15, 16):
                url = input(f"{Y}Target URL (0 = Back): {X}").strip()
                if url == "0": continue
                if not url.startswith("http"): url = "https://" + url
                if not ask_delay(): continue
                import importlib
                from utils.session import clean_domain, save_sector
                from report.generator import generate_reports
                domain = clean_domain(url); data = None
                for sid in range(1, 15):
                    print(f"{C}Scanning [{sid:02d}] {SECTORS[sid-1]}...{X}")
                    run = importlib.import_module(RUNNERS[sid]).run
                    findings = run(url)
                    for f in findings:
                        print(f"{_sev_color(f['severity'])}[{f['severity']}] {f['title_en']}{X}")
                    data = save_sector(domain, sid, SECTORS[sid-1], findings)
                print(f"{C}Scanning Power Checks...{X}")
                from sectors.power_checks import run as power_run
                findings = power_run(url, domain)
                for f in findings:
                    print(f"{_sev_color(f['severity'])}[{f['severity']}] {f['title_en']}{X}")
                data = save_sector(domain, 15, "Power Checks", findings)
                if num == 16:
                    print(f"{C}Scanning Premium Extra...{X}")
                    from sectors.premium_extra import run as prun
                    findings = prun(url, domain)
                    for f in findings:
                        print(f"{_sev_color(f['severity'])}[{f['severity']}] {f['title_en']}{X}")
                    data = save_sector(domain, 16, "Premium Extra Checks", findings)
                from utils.http import request_count; print(f"{C}Total requests sent: {request_count()}{X}"); _show_result(data, ch == "2")
        else: print(f"{R}Invalid choice, try again.{X}")
def reports_menu():
    import os, glob, re
    NL = chr(10)
    while True:
        print()
        print(f"{C}[17] Reports{X}")
        print()
        print(f"{W}[1] Client Report{X}")
        print()
        print(f"{W}[2] Learning Report{X}")
        print()
        print(f"{R}[0] Back{X}")
        print()
        ch = input(f"{Y}[~] Choose an option: {X}").strip()
        if ch == "0": return
        if ch not in ("1", "2"):
            print(f"{R}Invalid choice, try again.{X}"); continue
        kind = "client" if ch == "1" else "learning"
        while True:
            files = sorted(glob.glob(f"reports/*_{kind}_report.*"), key=os.path.getmtime, reverse=True)
            if not files:
                print(f"{R}No {kind} report found. Run a scan first.{X}"); break
            print()
            print(f"{C}{kind.title()} Reports:{X}")
            for i, f in enumerate(files, 1):
                print(f"{W}[{i}] {os.path.basename(f)}{X}")
            print(f"{R}[0] Back{X}")
            print()
            pick = input(f"{Y}[~] Choose report: {X}").strip().lower()
            if pick == "0": break
            delete = pick.startswith("d")
            num = pick[1:] if delete else pick
            if not num.isdigit() or not 1 <= int(num) <= len(files):
                print(f"{R}Invalid choice.{X}"); continue
            path = files[int(num) - 1]
            if delete:
                sure = input(f"{R}Delete {os.path.basename(path)}? (y/n): {X}").strip().lower()
                if sure == "y":
                    os.remove(path); print(f"{G}Report deleted.{X}")
                else:
                    print(f"{Y}Delete cancelled.{X}")
                continue
            while True:
                print()
                print(f"{C}{os.path.basename(path)}{X}")
                print()
                print(f"{G}[1] Download Report{X}")
                print()
                print(f"{W}[2] View Report{X}")
                print()
                print(f"{R}[3] Delete Report{X}")
                print()
                print(f"{C}[4] Open in Browser{X}")
                print()
                print(f"{R}[0] Back{X}")
                print()
                act = input(f"{Y}[~] Choose an option: {X}").strip()
                if act == "0": break
                elif act == "1":
                    dest_dir = os.path.expanduser("~/storage/downloads")
                    if not os.path.isdir(dest_dir): dest_dir = "/sdcard/Download"
                    try:
                        os.makedirs(dest_dir, exist_ok=True)
                        shutil.copy(path, dest_dir)
                        print(f"{G}Downloaded to: {dest_dir}/{os.path.basename(path)}{X}")
                    except Exception as e:
                        print(f"{R}Download failed: {e}{X}")
                        print(f"{Y}Run termux-setup-storage once, then try again.{X}")
                elif act == "2":
                    text = open(path, encoding="utf-8").read()
                    if path.endswith(".html"):
                        text = re.sub("<style.*?</style>", "", text, flags=re.S)
                        text = re.sub("<[^>]+>", NL, text)
                        while NL * 3 in text:
                            text = text.replace(NL * 3, NL * 2)
                    print()
                    print(text)
                    input(f"{Y}Press Enter to continue...{X}")
                elif act == "3":
                    sure = input(f"{R}Delete {os.path.basename(path)}? (y/n): {X}").strip().lower()
                    if sure == "y":
                        os.remove(path); print(f"{G}Report deleted.{X}"); break
                    else:
                        print(f"{Y}Delete cancelled.{X}")
                elif act == "4":
                    import subprocess, threading, urllib.parse
                    from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
                    folder = os.path.dirname(os.path.abspath(path))
                    def handler(*a, **k):
                        return SimpleHTTPRequestHandler(*a, directory=folder, **k)
                    try:
                        srv = ThreadingHTTPServer(("127.0.0.1", 8765), handler)
                        threading.Thread(target=srv.serve_forever, daemon=True).start()
                    except OSError:
                        pass
                    url = "http://127.0.0.1:8765/" + urllib.parse.quote(os.path.basename(path))
                    opened = False
                    for cmd in (["termux-open-url", url], ["xdg-open", url]):
                        try:
                            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                            opened = True; break
                        except Exception:
                            pass
                    print(f"{G}Opening: {url}{X}" if opened else f"{Y}Open this in browser: {url}{X}")
                    print(f"{Y}Keep WPShield running while viewing.{X}")
                else:
                    print(f"{R}Invalid choice, try again.{X}")

def fix_menu():
    import glob
    while True:
        domains = [os.path.basename(f)[:-5] for f in sorted(glob.glob("sessions/*.json"))
                   if not f.endswith("_history.json")]
        print(f"\n{C}[18] Fix Pack (Safe) - somossar somadhan file toiri{X}\n")
        if not domains:
            print(f"{R}Age Premium Full Scan (16) chalao.{X}"); return
        for i, d in enumerate(domains, 1):
            print(f"{W}[{i}] {d}{X}")
        print(f"{R}[0] Back{X}\n")
        ch = input(f"{Y}[~] Kon site-er fix pack? {X}").strip()
        if ch == "0": return
        if not ch.isdigit() or not 1 <= int(ch) <= len(domains):
            print(f"{R}Invalid choice.{X}"); continue
        from sectors.fix_pack import generate
        result, err = generate(domains[int(ch) - 1])
        if err:
            print(f"{R}{err}{X}"); continue
        folder, zpath, applied, manual = result
        print(f"\n{G}Fix Pack toiri: {zpath}{X}")
        for lv, nm in applied:
            print(f"{G if lv == 'SAFE' else Y}[{lv}] {nm}{X}")
        for lv, nm, _ in manual:
            print(f"{G if lv == 'SAFE' else Y}[{lv}] (manual) {nm}{X}")
        print(f"{C}Age 00-START-HERE-BN.txt poro. Backup chhara kichu bosabe na.{X}")
        dl = input(f"{Y}Download folder-e zip pathabe? (y/n): {X}").strip().lower()
        if dl == "y":
            dest = os.path.expanduser("~/storage/downloads")
            if not os.path.isdir(dest): dest = "/sdcard/Download"
            try:
                os.makedirs(dest, exist_ok=True); shutil.copy(zpath, dest)
                print(f"{G}Downloaded: {dest}/{os.path.basename(zpath)}{X}")
            except Exception as e:
                print(f"{R}Download failed: {e}{X}")

while True:
    menu()
    ch=input(f"{Y}[~] Choose an option: {X}").strip()
    if ch in ("0","00"):
        print(f"{R}Bye!{X}"); break
    elif ch.isdigit() and 1<=int(ch)<=len(SECTORS):
        reports_menu() if int(ch) == 17 else fix_menu() if int(ch) == 18 else sector_menu(int(ch),SECTORS[int(ch)-1])
    else:
        print(f"{R}Invalid choice, try again.{X}")
