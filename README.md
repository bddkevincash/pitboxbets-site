# pitboxbets-site
Security (Dec 13, 2026): every page has a Content-Security-Policy meta tag with hashes of its inline scripts.
After editing any inline `<script>`, run `python3 tools/csp.py .` before publishing (`--check` exits 1 if a page is out of date).
