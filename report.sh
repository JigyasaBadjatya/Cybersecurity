#!/bin/bash

LOG="/var/log/apache2/access.log"
REPORT_DIR="$HOME/apache-log-analyzer/reports"
REPORT="$REPORT_DIR/security-report-$(date +%Y%m%d-%H%M%S).txt"

mkdir -p "$REPORT_DIR"

{
echo "=================================================="
echo "           APACHE SECURITY REPORT"
echo "=================================================="
echo
echo "Generated: $(date)"
echo "Log File: $LOG"
echo
echo "--------------------------------------------------"
echo "1. SUMMARY"
echo "--------------------------------------------------"

TOTAL=$(wc -l < "$LOG")
echo "Total Requests: $TOTAL"

echo
echo "--------------------------------------------------"
echo "2. HTTP STATUS CODES"
echo "--------------------------------------------------"

awk '{print $9}' "$LOG" | sort | uniq -c | sort -nr

echo
echo "--------------------------------------------------"
echo "3. TOP REQUESTED URLS"
echo "--------------------------------------------------"

awk '{print $7}' "$LOG" | sort | uniq -c | sort -nr | head -10

echo
echo "--------------------------------------------------"
echo "4. SOURCE IPs"
echo "--------------------------------------------------"

awk '{print $1}' "$LOG" | sort | uniq -c | sort -nr

echo
echo "--------------------------------------------------"
echo "5. HTTP METHODS"
echo "--------------------------------------------------"

awk '{print $6}' "$LOG" | tr -d '"' | sort | uniq -c | sort -nr

echo
echo "--------------------------------------------------"
echo "6. SENSITIVE PATH ACCESS"
echo "--------------------------------------------------"

grep -Ei '/admin|/backup|/private|/config|/phpmyadmin' "$LOG" || echo "None detected"

echo
echo "--------------------------------------------------"
echo "7. ATTACK PATTERN INDICATORS"
echo "--------------------------------------------------"

grep -Ei '\.\./|/etc/passwd|<script|union[[:space:]]+select|cmd=|/bin/sh' "$LOG" || echo "None detected"

echo
echo "--------------------------------------------------"
echo "8. LOGIN POST REQUESTS"
echo "--------------------------------------------------"

grep -E '"POST /login/' "$LOG" || echo "None detected"

echo
echo "=================================================="
echo "                 END OF REPORT"
echo "=================================================="

} | tee "$REPORT"

echo
echo "[+] Report saved to:"
echo "$REPORT"
