#!/bin/bash

LOG="/var/log/apache2/access.log"

echo "========================================"
echo "      APACHE LIVE SECURITY MONITOR"
echo "========================================"
echo
echo "[+] Monitoring: $LOG"
echo "[+] Press Ctrl+C to stop"
echo

tail -Fn0 "$LOG" | while read -r line
do
    if echo "$line" | grep -Eqi '\.\./|/etc/passwd|<script|union[[:space:]]+select|cmd=|/bin/sh'
    then
        echo
        echo "🔴 CRITICAL ALERT"
        echo "Reason: Possible attack pattern detected"
        echo "$line"
        echo

    elif echo "$line" | grep -Eqi '/admin|/backup|/private|/config|/phpmyadmin'
    then
        echo
        echo "🟠 HIGH ALERT"
        echo "Reason: Sensitive path requested"
        echo "$line"
        echo

    elif echo "$line" | grep -Eq '"POST /login/'
    then
        echo
        echo "🟡 MEDIUM ALERT"
        echo "Reason: Login activity detected"
        echo "$line"
        echo

    elif echo "$line" | grep -Eq ' 403 '
    then
        echo
        echo "🟡 MEDIUM ALERT"
        echo "Reason: Forbidden request"
        echo "$line"
        echo

    elif echo "$line" | grep -Eq ' 404 '
    then
        echo
        echo "🟢 LOW ALERT"
        echo "Reason: Resource not found"
        echo "$line"
        echo
    fi
done
