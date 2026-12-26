from utils.http import fetch
def run(base):
    base = base.rstrip('/'); findings = []
    s, final, _, html = fetch(base + '/wp-login.php')
    if s == 200:
        findings.append({'title_en':'Login page publicly reachable','severity':'Info',
            'evidence':final,
            'solution_en':'Protect it with 2FA and login attempt limits.',
            'solution_bn':'2FA আর login attempt limit বসাও।',
            'learning_bn':'Login page খোলা থাকা স্বাভাবিক, সুরক্ষা না থাকাটাই ঝুঁকি।'})
        if final.startswith('http://'):
            findings.append({'title_en':'Login page served over HTTP','severity':'High',
                'evidence':final,
                'solution_en':'Force HTTPS on the whole site.',
                'solution_bn':'পুরো site-এ HTTPS বাধ্যতামূলক করো।',
                'learning_bn':'HTTP-তে password খোলা অবস্থায় যায়।'})
        if 'recaptcha' not in html.lower() and 'captcha' not in html.lower():
            findings.append({'title_en':'No CAPTCHA detected on login page','severity':'Low',
                'evidence':'No captcha markers in login page source',
                'solution_en':'Add CAPTCHA or a login protection plugin.',
                'solution_bn':'CAPTCHA বা login protection plugin যোগ করো।',
                'learning_bn':'CAPTCHA না থাকলে bot বারবার password চেষ্টা করতে পারে।'})
    s2, _, _, reg = fetch(base + '/wp-login.php?action=register')
    if s2 == 200 and 'register' in reg.lower() and 'registration is currently not allowed' not in reg.lower():
        findings.append({'title_en':'User registration is open','severity':'Medium',
            'evidence':'/wp-login.php?action=register shows a registration form',
            'solution_en':'Disable registration if the site does not need members.',
            'solution_bn':'Member দরকার না হলে registration বন্ধ করো।',
            'learning_bn':'খোলা registration দিয়ে spam account তৈরি হয়।'})
    if not findings:
        findings.append({'title_en':'Login page not found','severity':'Info',
            'evidence':f'/wp-login.php returned {s}',
            'solution_en':'Confirm the target is WordPress.',
            'solution_bn':'Target WordPress কিনা নিশ্চিত করো।',
            'learning_bn':'Login page লুকানো থাকতে পারে, সেটা ভালো লক্ষণও হতে পারে।'})
    return findings
