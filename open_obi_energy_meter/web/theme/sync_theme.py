"""Copy web/theme/theme.css into every page in web/ (between the GD markers).

Each page is served as its own gzipped file, so the theme cannot be a shared stylesheet without one more
HTTP route per request on a device with very little heap. Instead the same CSS is embedded in every page;
this script keeps those copies identical. Run it after editing theme.css:

    python web/theme/sync_theme.py          # rewrite pages
    python web/theme/sync_theme.py --check  # exit 1 if any page is out of date (used by the tests)
"""

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WEB = HERE.parent
START, END = '/*GD:theme*/', '/*GD:end*/'
BLOCK = re.compile(re.escape(START) + r'.*?' + re.escape(END), re.S)


def themed(html: str, css: str) -> str:
    block = START + '\n' + css.strip() + '\n' + END
    if START in html:
        return BLOCK.sub(lambda _: block, html, count=1)
    # first sync: the theme goes last in the page's own <style>, so it wins over the page defaults
    head, sep, tail = html.partition('</style>')
    if not sep:
        raise ValueError('page has no <style> block')
    return head + block + '\n' + sep + tail


def main(check: bool) -> int:
    css = (HERE / 'theme.css').read_text(encoding='utf-8')
    stale = []
    for page in sorted(WEB.glob('*.html')):
        text = page.read_text(encoding='utf-8')
        new = themed(text, css)
        if new != text:
            stale.append(page.name)
            if not check:
                page.write_text(new, encoding='utf-8')
    if check and stale:
        print('theme out of date in: ' + ', '.join(stale) + ' -- run web/theme/sync_theme.py')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main('--check' in sys.argv))
