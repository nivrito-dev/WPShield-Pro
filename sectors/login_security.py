from utils.http import fetch
def run(base):
    base = base.rstrip('/'); findings = []
    s, final, _, html = fetch(base + '/wp-login.php')
    if s == 200:
        findings.append({'title_en':'Login page publicly reachable','severity':'Info',
            'evidence':final,
            'solution_en':'Protect it with 2FA and login attempt limits.',
            'solution_bn':'2FA ar login attempt limit bosao.',
            'learning_bn':'Login page khola thaka sbabhabik, surokkha na thakatai jhuki.'})
        if final.startswith('http://'):
            findings.append({'title_en':'Login page served over HTTP','severity':'High',
                'evidence':final,
                'solution_en':'Force HTTPS on the whole site.',
                'solution_bn':'puro site-e HTTPS badhjotamulok koro.',
                'learning_bn':'HTTP-te password khola obosthay jay.'})
        if 'recaptcha' not in html.lower() and 'captcha' not in html.lower():
            findings.append({'title_en':'No CAPTCHA detected on login page','severity':'Low',
                'evidence':'No captcha markers in login page source',
                'solution_en':'Add CAPTCHA or a login protection plugin.',
                'solution_bn':'CAPTCHA ba login protection plugin jog koro.',
                'learning_bn':'CAPTCHA na thakole bot barobar password chesta korte pare.'})
    s2, _, _, reg = fetch(base + '/wp-login.php?action=register')
    if s2 == 200 and 'register' in reg.lower() and 'registration is currently not allowed' not in reg.lower():
        findings.append({'title_en':'User registration is open','severity':'Medium',
            'evidence':'/wp-login.php?action=register shows a registration form',
            'solution_en':'Disable registration if the site does not need members.',
            'solution_bn':'Member dorokar na hole registration bondh koro.',
            'learning_bn':'khola registration diye spam account toiri hoy.'})
    if not findings:
        findings.append({'title_en':'Login page not found','severity':'Info',
            'evidence':f'/wp-login.php returned {s}',
            'solution_en':'Confirm the target is WordPress.',
            'solution_bn':'Target WordPress kina nishchit koro.',
            'learning_bn':'Login page lukano thakte pare, seta bhalo lokshonoo hote pare.'})
    return findings
