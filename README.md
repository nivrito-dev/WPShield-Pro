# WPShield-Pro

![Version](https://img.shields.io/badge/version-1.5.0-green)
![Python](https://img.shields.io/badge/python-3.x-blue)
![Platform](https://img.shields.io/badge/platform-Termux%20%7C%20Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Safety](https://img.shields.io/badge/requests-GET--only-brightgreen)

A safe, GET-only WordPress security scanner that runs on Termux (Android) and any computer with Python 3. It never changes anything on the target site. Every scan produces a client report (English, TXT + HTML) and a learning report (Banglish), with a security score out of 100.

![WPShield-Pro main menu](screenshot.jpg)

## Install on Termux (first time)

Open Termux and run these commands one by one:

    pkg update -y
    pkg install python git -y
    termux-setup-storage
    git clone https://github.com/nivrito-dev/WPShield-Pro.git
    cd WPShield-Pro
    python main.py

That is all. No extra Python packages are needed, the tool uses only the Python standard library.

## Run it again later

    cd ~/WPShield-Pro
    python main.py

## Update to the latest version

    cd ~/WPShield-Pro
    git pull
    python main.py

## Install on Windows / Linux / macOS

Install Python 3 and Git, then:

    git clone https://github.com/nivrito-dev/WPShield-Pro.git
    cd WPShield-Pro
    python main.py

## What it checks

- WordPress detection and core version (compared with wordpress.org)
- Theme and plugins, including outdated versions
- Username exposure via REST API, author archive and sitemap
- Login page and CAPTCHA, XML-RPC and REST API namespaces
- Sensitive files, directory listing, backup and database exposure
- Security headers, HTTPS and SSL certificate expiry
- Malware indicators and WooCommerce
- Advanced and Premium full scans

## Safety

- GET requests only, no login attempts, no data is changed
- Adjustable delay between requests to protect weak hosting
- Only scan websites you own or have permission to test

## Reports

Use menu [17] Reports to view, download, delete or open reports in your browser. Reports are saved in the reports/ folder. The main menu also shows your recent score history per site, so you can see at a glance whether a site improved after fixes.

## What's new in v1.5.0

- Fix Pack sector [18]: turns scan findings into ready-to-apply safe fix files (mu-plugin, .htaccess additions, wp-config additions, security.txt) plus a Bangla fix report and manual steps
- Safety first: nothing is changed on the client site; every fix is labelled SAFE or CAREFUL, with backup-first instructions and undo steps (delete the mu-plugin file to revert)
- Fix Pack is also generated automatically after every scan, next to the problem report

## What's new in v1.4.0

- Stronger sectors after a full audit: closed/removed plugins detected, dangerous XML-RPC methods (pingback/multicall), bigger backup path list (UpdraftPlus, All-in-One WP Migration), stricter .env check
- Fixed version comparisons (core, jQuery), gzip decoding on error pages, duplicate findings removed, cookie SameSite check

## What's new in v1.3.0

- Power Checks in Advanced/Premium scans: author username leak, REST settings exposure, install script, cookie flags, mixed content, generator/pingback/server disclosure, robots.txt leaks, security.txt, weak SPF (+all), DMARC p=none, missing CAA
- Faster scans: duplicate requests are cached and gzip responses are supported

## What's new in v1.2.0

- Score history on the main menu: last scores per site with up/down change
- Open HTML client reports directly in the browser from menu [17]
- Clean Ctrl+C exit and a clear screen on the main menu

## Author

GitHub: https://github.com/nivrito-dev
