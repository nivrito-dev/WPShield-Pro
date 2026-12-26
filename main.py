import shutil
R="\033[91m"; Y="\033[93m"; G="\033[92m"; C="\033[96m"; M="\033[95m"; W="\033[97m"; X="\033[0m"
SECTORS=[
"WP Detection","Core Version","Theme Scanner","Plugin Scanner",
"User Enumeration","Login Security","XML-RPC & REST API","Sensitive Files",
"Directory & Uploads","Headers & SSL","Backup Exposure","Malware Indicators",
"WooCommerce Check","Database Exposure","Advanced Full Scan","Premium Full Scan"]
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
    center("S H I E L D - P R O   v1.0.0",C)
    center("-"*44,C)
    center("Github: github.com/nivrito-dev",G)
    center("Made For WordPress Security",M)
    center("-"*44,C)
    print()
def menu():
    banner()
    box=cols()-2; inner=box-2; col=(inner-2)//2
    print(C+"╔"+"═"*inner+"╗"+X)
    print(C+"║"+G+"WPShield-Pro v1.0.0 - SELECT SECTOR".center(inner)+C+"║"+X)
    print(C+"╠"+"═"*inner+"╣"+X)
    for i in range(0,len(SECTORS),2):
        l=f"[{i+1:02d}] {SECTORS[i]}"; r=f"[{i+2:02d}] {SECTORS[i+1]}"
        lc=G if "Full" in l else W; rc=G if "Full" in r else W
        print(C+"║ "+lc+l.ljust(col)+X+rc+r.ljust(inner-col-2)+X+C+" ║"+X)
        print(C+"║"+" "*inner+"║"+X)
    print(C+"║ "+R+"[00] Exit".ljust(inner-2)+X+C+" ║"+X)
    print(C+"╚"+"═"*inner+"╝"+X)
def sector_menu(num,name):
    while True:
        print(f"\n{C}[{num:02d}] {name}{X}\n")
        print(f"{W}[1] Test + Report{X}\n")
        print(f"{G}[2] Test + Report + Solution{X}\n")
        print(f"{R}[0] Back{X}\n")
        ch=input(f"{Y}[~] Choose an option: {X}").strip()
        if ch=="0": return
        elif ch in ("1","2"):
            RUNNERS = {1: "sectors.wp_detection", 2: "sectors.core_version"}
            if num in RUNNERS:
                url = input(f"{Y}Target URL (0 = Back): {X}").strip()
                if url == "0": continue
                if not url.startswith("http"): url = "https://" + url
                import importlib
                run = importlib.import_module(RUNNERS[num]).run
                from utils.session import clean_domain, save_sector
                from report.generator import generate_reports
                findings = run(url)
                for f in findings:
                    print(f"{G}[{f['severity']}] {f['title_en']}{X}")
                    print(f"  {f['evidence']}")
                data = save_sector(clean_domain(url), num, name, findings)
                print(generate_reports(data, ch == "2"))
            else:
                print(f"{Y}Coming soon...{X}")
        else: print(f"{R}Invalid choice, try again.{X}")
while True:
    menu()
    ch=input(f"{Y}[~] Choose an option: {X}").strip()
    if ch in ("0","00"):
        print(f"{R}Bye!{X}"); break
    elif ch.isdigit() and 1<=int(ch)<=len(SECTORS):
        sector_menu(int(ch),SECTORS[int(ch)-1])
    else:
        print(f"{R}Invalid choice, try again.{X}")
