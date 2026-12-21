"""Every page carries the same copy of web/theme/theme.css (see web/theme/sync_theme.py)."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_theme_in_sync():
    result = subprocess.run([sys.executable, str(ROOT / 'web' / 'theme' / 'sync_theme.py'), '--check'],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stdout


def test_every_page_themed():
    for page in sorted((ROOT / 'web').glob('*.html')):
        assert '/*GD:theme*/' in page.read_text(encoding='utf-8'), page.name
