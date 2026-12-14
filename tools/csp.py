"""Content security policy for every page (Dec 13, 2026): only this site's own files and the exact inline scripts below may run.
Re-run after ANY edit to a page's inline <script> - a changed script without a new hash is blocked by the browser.
Usage: python3 tools/csp.py [site folder]   (default: current folder). --check exits 1 if any page is out of date."""
import base64, hashlib, pathlib, re, sys
args = [a for a in sys.argv[1:] if not a.startswith('--')]; root = pathlib.Path(args[0] if args else '.'); check = '--check' in sys.argv
TAG = re.compile(r'\n?<meta http-equiv="Content-Security-Policy" content="[^"]*">')
bad = 0
for p in sorted(root.glob('*.html')):
    s = p.read_text(); body = TAG.sub('', s)
    hashes = ["'sha256-" + base64.b64encode(hashlib.sha256(m.encode()).digest()).decode() + "'" for m in re.findall(r'<script>(.*?)</script>', body, re.S)]
    pol = ("default-src 'self'; script-src 'self' " + ' '.join(hashes) + "; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
           "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'; upgrade-insecure-requests")
    new = body.replace('<meta charset="utf-8">', '<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="' + pol + '">', 1)
    if new != s:
        bad += 1
        if not check: p.write_text(new)
    print(('OUT OF DATE ' if check and new != s else '') + f'{p.name}: {len(hashes)} inline scripts')
sys.exit(1 if check and bad else 0)
