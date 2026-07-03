#!/bin/bash
# auto_firescan.sh - Extract Firebase projectId + apiKey from a list of URLs, then run FireScan on each
# Usage: ./auto_firescan.sh urls.txt
# urls.txt: one target URL (or JS bundle URL) per line

set -uo pipefail

INPUT="${1:-urls.txt}"
OUTDIR="firescan_results"
TARGETS_CSV="targets.csv"
UA="Mozilla/5.0 (AutoFireScan/1.0)"

mkdir -p "$OUTDIR"
> "$TARGETS_CSV"

if [ ! -f "$INPUT" ]; then
    echo "[!] Input file not found: $INPUT"
    exit 1
fi

echo "[*] Extracting Firebase config from $(wc -l < "$INPUT") URL(s)..."

while IFS= read -r url; do
    [ -z "$url" ] && continue

    body=$(curl -s -L -A "$UA" --max-time 10 "$url")

    apiKey=$(echo "$body" | grep -oE 'AIzaSy[0-9A-Za-z_\-]{33}' | head -n1)
    projectId=$(echo "$body" | grep -oE '"projectId"[[:space:]]*:[[:space:]]*"[a-z0-9\-]+"' \
                | head -n1 | sed -E 's/.*"projectId"[[:space:]]*:[[:space:]]*"([a-z0-9\-]+)".*/\1/')

    # Fallback: derive projectId from a *.firebaseio.com domain if not found in JSON
    if [ -z "$projectId" ]; then
        projectId=$(echo "$body" | grep -oE '[a-z0-9\-]+\.firebaseio\.com' | head -n1 | sed -E 's/\.firebaseio\.com//')
    fi

    if [ -n "$apiKey" ] && [ -n "$projectId" ]; then
        echo "[+] Found: projectId=$projectId apiKey=$apiKey (source: $url)"
        echo "$projectId,$apiKey" >> "$TARGETS_CSV"
    else
        echo "[-] No Firebase config found in: $url"
    fi
done < "$INPUT"

sort -u -o "$TARGETS_CSV" "$TARGETS_CSV"
count=$(wc -l < "$TARGETS_CSV")
echo "[*] Extracted $count unique target(s) -> $TARGETS_CSV"

if [ "$count" -eq 0 ]; then
    echo "[!] Nothing to scan. Exiting."
    exit 0
fi

if ! command -v firescan &> /dev/null; then
    echo "[!] firescan not found in PATH. Install it first (go install github.com/JacobDavidAlcock/firescan/cmd/firescan@latest)"
    exit 1
fi

echo "[*] Starting FireScan against $count target(s)..."

while IFS=',' read -r projectId apiKey; do
    [ -z "$projectId" ] && continue
    echo "-----------------------------------------"
    echo "[*] Scanning project: $projectId"

    OUTFILE="$OUTDIR/${projectId}.json"

    printf "set projectID %s\nset apiKey %s\nauth --create-account\nscan --unauth\nscan --all --json\nexit\n" \
        "$projectId" "$apiKey" | firescan > "$OUTFILE" 2>&1

    if grep -qi "vulnerable\|open\|misconfig" "$OUTFILE"; then
        echo "[!!] Possible findings for $projectId -> $OUTFILE"
    else
        echo "[+] Done: $OUTFILE"
    fi

    sleep 1
done < "$TARGETS_CSV"

echo "-----------------------------------------"
echo "[*] All scans complete. Results in: $OUTDIR/"
