
#!/bin/bash

LOG="/var/log/apache2/access.log"




echo "======================================"
echo "      APACHE WEB LOG ANALYZER"
echo "======================================"


echo
echo "[10] RISK SCORING"
echo "----------------------------------------"

RISK=0

# 403 responses
FORBIDDEN_COUNT=$(awk '$9 == 403' "$LOG" | wc -l)
if [ "$FORBIDDEN_COUNT" -gt 0 ]; then
    RISK=$((RISK + FORBIDDEN_COUNT * 2))
fi

# 404 responses
NOT_FOUND_COUNT=$(awk '$9 == 404' "$LOG" | wc -l)
if [ "$NOT_FOUND_COUNT" -ge 5 ]; then
    RISK=$((RISK + 3))
fi

# Sensitive paths
SENSITIVE_COUNT=$(grep -Ec '/admin|/backup|/private|/config|/phpmyadmin' "$LOG")
if [ "$SENSITIVE_COUNT" -gt 0 ]; then
    RISK=$((RISK + SENSITIVE_COUNT * 3))
fi

echo "Risk Score: $RISK"

if [ "$RISK" -ge 15 ]; then
    echo "Risk Level: HIGH"
elif [ "$RISK" -ge 8 ]; then
    echo "Risk Level: MEDIUM"
else
    echo "Risk Level: LOW"
fi


echo
echo "[+] Total Requests:"
wc -l < "$LOG"

echo
echo "[+] HTTP Status Codes:"
awk '{print $9}' "$LOG" | sort | uniq -c | sort -nr

echo
echo "[+] Top Requested URLs:"
awk '{print $7}' "$LOG" | sort | uniq -c | sort -nr | head -10

echo
echo "[+] Source IPs:"
awk '{print $1}' "$LOG" | sort | uniq -c | sort -nr

echo
echo "[+] HTTP Methods:"
awk '{print $6}' "$LOG" | tr -d '"' | sort | uniq -c | sort -nr

echo
echo "[+] 404 Requests:"
awk '$9 == 404 {print $1, $7}' "$LOG"

echo
echo "[+] 403 Requests:"
awk '$9 == 403 {print $1, $7}' "$LOG"

echo
echo "[9] SECURITY ALERTS"
echo "----------------------------------------"

echo
echo "[+] REPEATED REQUEST ALERTS"
echo "----------------------------------------"

awk '{print $1}' "$LOG" | sort | uniq -c | while read count ip
do
    if [ "$count" -ge 10 ]; then
        echo "[!] ALERT: $ip generated $count requests"
    fi
done

FORBIDDEN_COUNT=$(awk '$9 == 403' "$LOG" | wc -l)

if [ "$FORBIDDEN_COUNT" -ge 3 ]; then
    echo "[!] ALERT: $FORBIDDEN_COUNT forbidden requests detected"
fi

SENSITIVE=$(grep -E '/admin|/backup|/private|/config|/phpmyadmin' "$LOG" | awk '{print $1, $7}')

if [ -n "$SENSITIVE" ]; then
    echo "[!] ALERT: Sensitive path access detected"
    echo "$SENSITIVE"
fi

NOT_FOUND_COUNT=$(awk '$9 == 404' "$LOG" | wc -l)

if [ "$NOT_FOUND_COUNT" -ge 5 ]; then
    echo "[!] ALERT: High number of 404 responses detected ($NOT_FOUND_COUNT)"
fi

echo
echo "[11] ATTACK PATTERN DETECTION"
echo "----------------------------------------"


echo
echo "[12] LOGIN ATTEMPT DETECTION"
echo "----------------------------------------"

awk '$0 ~ /"POST \/login\// {print $1}' "$LOG" |
sort | uniq -c |
while read count ip
do
    if [ "$count" -ge 5 ]; then
        echo "[!] ALERT: $ip made $count login POST requests"
    fi
done



grep -Ei '\.\./|/etc/passwd|<script|union[[:space:]]+select|cmd=|/bin/sh' "$LOG" |
while read -r line
do
    echo "[!] ALERT: Suspicious request detected"
    echo "$line"
done


echo
echo "[13] USER-AGENT DETECTION"
echo "----------------------------------------"

grep -Ei '"(curl|wget|sqlmap|nikto|nmap)' "$LOG" |
while read -r line
do
    echo "[!] ALERT: Tool-like User-Agent detected"
    echo "$line"
done


echo
echo "[14] IP RISK SCORING"
echo "----------------------------------------"

for IP in $(awk '{print $1}' "$LOG" | sort -u)
do
    SCORE=0

    REQUESTS=$(awk -v ip="$IP" '$1 == ip' "$LOG" | wc -l)
    FORBIDDEN=$(awk -v ip="$IP" '$1 == ip && $9 == 403' "$LOG" | wc -l)
    NOT_FOUND=$(awk -v ip="$IP" '$1 == ip && $9 == 404' "$LOG" | wc -l)
    SENSITIVE=$(awk -v ip="$IP" '$1 == ip && $0 ~ /\/admin|\/backup|\/private|\/config/' "$LOG" | wc -l)
    LOGIN=$(awk -v ip="$IP" '$1 == ip && $0 ~ /"POST \/login\//' "$LOG" | wc -l)
    ATTACKS=$(awk -v ip="$IP" '$1 == ip && $0 ~ /\.\.\/|\/etc\/passwd|<script|union[[:space:]]+select|cmd=|\/bin\/sh/' "$LOG" | wc -l)

    SCORE=$((SCORE + REQUESTS / 10))
    SCORE=$((SCORE + FORBIDDEN * 2))
    SCORE=$((SCORE + NOT_FOUND))
    SCORE=$((SCORE + SENSITIVE * 3))
    SCORE=$((SCORE + LOGIN * 2))
    SCORE=$((SCORE + ATTACKS * 5))

    if [ "$SCORE" -ge 15 ]; then
        LEVEL="HIGH"
    elif [ "$SCORE" -ge 8 ]; then
        LEVEL="MEDIUM"
    else
        LEVEL="LOW"
    fi

    echo "IP: $IP | Requests: $REQUESTS | Score: $SCORE | Risk: $LEVEL"
done


echo
echo "======================================"
echo "           ANALYSIS COMPLETE"
echo "======================================"
