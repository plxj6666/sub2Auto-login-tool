#!/usr/bin/env bash
# AutoAuth for sub2api — one-shot installer (Debian/Ubuntu)
set -euo pipefail

cd "$(dirname "$0")"

echo "==> Python venv"
python3 -m venv .venv
./.venv/bin/pip install --upgrade pip -q
./.venv/bin/pip install -q -r requirements.txt

echo "==> Playwright Chromium (full build, headless shell will NOT work)"
./.venv/bin/playwright install chromium

# Debian/Ubuntu system libraries for Chromium
if command -v apt-get >/dev/null 2>&1; then
  echo "==> System libraries for Chromium"
  sudo apt-get install -y -qq libnspr4 libnss3 libatk1.0-0t64 libatk-bridge2.0-0t64 \
    libcups2t64 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 \
    libxrandr2 libgbm1 libpango-1.0-0 libcairo2 libasound2t64 2>/dev/null \
  || sudo apt-get install -y -qq libnspr4 libnss3 libatk1.0-0 libatk-bridge2.0-0 \
    libcups2 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 \
    libxrandr2 libgbm1 libpango-1.0-0 libcairo2 libasound2
fi

echo
echo "Done. Start with:"
echo "  ./.venv/bin/python app.py"
echo "Then open http://127.0.0.1:8788 and finish the setup wizard."
