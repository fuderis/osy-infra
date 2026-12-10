#!/bin/sh
# Osy Infra: one-shot diagnostics, prints `key=value` lines. POSIX sh, no root required.
os=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")
echo "os=${os:-$(uname -s)}"
echo "kernel=$(uname -r)"
echo "uptime=$(uptime -p 2>/dev/null | sed 's/^up //' || true)"
echo "cpu_cores=$(nproc 2>/dev/null || echo ?)"
echo "cpu_model=$(awk -F: '/model name/ {gsub(/^ +/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null)"
echo "load=$(cut -d' ' -f1-3 /proc/loadavg 2>/dev/null)"
# CPU usage over one second from /proc/stat
if [ -r /proc/stat ]; then
  set -- $(head -n1 /proc/stat); idle1=$5; tot1=$(( $2+$3+$4+$5+$6+$7+$8 ))
  sleep 1
  set -- $(head -n1 /proc/stat); idle2=$5; tot2=$(( $2+$3+$4+$5+$6+$7+$8 ))
  dt=$(( tot2-tot1 )); [ "$dt" -gt 0 ] && echo "cpu_usage=$(( 100*(dt-(idle2-idle1))/dt ))%"
fi
free -h 2>/dev/null | awk '/^Mem:/ {print "ram="$3" / "$2; print "ram_available="$7} /^Swap:/ {print "swap="$3" / "$2}'
df -h / 2>/dev/null | awk 'NR==2 {print "disk="$3" / "$2" ("$5")"}'
failed=$(systemctl --failed --plain --no-legend 2>/dev/null | awk '{print $1}' | paste -sd, -)
echo "failed_services=${failed:-none}"
active=$(systemctl list-units --type=service --state=running --plain --no-legend 2>/dev/null | awk '{print $1}' | grep -vE '^(systemd|dbus|getty|user@|serial-getty|polkit|cron|rsyslog|unattended)' | paste -sd, -)
echo "running_services=${active:-n/a}"
ports=$(ss -Hltn 2>/dev/null | awk '{n=split($4,a,":"); print a[n]}' | sort -nu | paste -sd, -)
echo "listening_tcp=${ports:-n/a}"
echo "xray=$(systemctl is-active xray 2>/dev/null || echo not-installed)"
