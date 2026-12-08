#!/bin/bash
# Run one suite of the benchmark page in a headless browser and save its results.
#
# usage: scripts/headless.sh <chromium|firefox|webkit> <suite> <threads> <reps> <reports-dir> <label> [timeout-s]
#
# Serves web/ on http://localhost:8015 (a secure context, so the page is cross-origin isolated
# and runs the threaded build), opens the page with ?auto=1&report=1, and waits for the page to
# post its results to serve.py, which writes them to <reports-dir>/browser-*.json.
#
# Browsers: CHROMIUM, FIREFOX and WEBKIT name the executables; by default the ones the official
# Playwright image installs under /ms-playwright (WebKit is its WPE MiniBrowser), else PATH.
set -euo pipefail
browser="$1"; suite="$2"; threads="$3"; reps="$4"; reports="$5"; label="$6"; timeout="${7:-3600}"
here="$(cd "$(dirname "$0")/.." && pwd)"
port=8015
profile="$(mktemp -d)"
mkdir -p "$reports"
before=$(ls "$reports" | wc -l)

python3 -I "$here/web/serve.py" --port "$port" --reports "$reports" > "$profile/serve.log" 2>&1 &
srv=$!
trap 'kill $srv ${bpid:-} 2>/dev/null || true; rm -rf "$profile"' EXIT
for _ in $(seq 50); do
  python3 -I -c "import urllib.request; urllib.request.urlopen('http://localhost:$port/presets.json')" 2>/dev/null && break
  sleep 0.2
done

find_browser() { # <env value> <glob under /ms-playwright> <fallback>
  if [ -n "$1" ]; then echo "$1"; return; fi
  for f in /ms-playwright/$2; do [ -x "$f" ] && { echo "$f"; return; }; done
  echo "$3"
}

q="$(python3 -I -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$label")"
url="http://localhost:$port/?suite=$suite&threads=$threads&reps=$reps&auto=1&report=1&device=$q"
case "$browser" in
  chromium)
    "$(find_browser "${CHROMIUM:-}" 'chromium-*/chrome-linux64/chrome' chromium)" --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run \
      --user-data-dir="$profile/chromium" "$url" > "$profile/browser.log" 2>&1 &
    ;;
  firefox)
    mkdir -p "$profile/firefox"
    HOME="$profile" "$(find_browser "${FIREFOX:-}" 'firefox-*/firefox/firefox' firefox)" --headless --no-remote \
      --profile "$profile/firefox" "$url" > "$profile/browser.log" 2>&1 &
    ;;
  webkit)
    HOME="$profile" "$(find_browser "${WEBKIT:-}" 'webkit-*/pw_run.sh' MiniBrowser)" --headless "$url" > "$profile/browser.log" 2>&1 &
    ;;
  *) echo "browser must be chromium, firefox or webkit" >&2; exit 2 ;;
esac
bpid=$!

start=$(date +%s)
while [ "$(ls "$reports" | wc -l)" -le "$before" ]; do
  if ! kill -0 "$bpid" 2>/dev/null; then
    echo "the browser exited before reporting" >&2
    tail -20 "$profile/browser.log" >&2
    exit 1
  fi
  if [ $(( $(date +%s) - start )) -gt "$timeout" ]; then
    echo "no report after ${timeout}s" >&2
    exit 1
  fi
  sleep 2
done
ls -t "$reports" | head -1
