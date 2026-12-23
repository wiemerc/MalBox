#!/bin/bash


set -o errexit
set -o pipefail


# Run analysis
printf "Running Falco on the captured system calls...\n"
rm -f logs/falco-alerts.json
falco -o engine.kind=replay \
    -o engine.replay.capture_file=traces/sandbox-all-syscalls.scap \
    -o json_output=true \
    -o file_output.enabled=true \
    -o file_output.filename=logs/falco-alerts.json \
    -o stdout_output.enabled=false \
    -o log_level=warning \
    -o libs_logger.enabled=false

rm -f logs/suricata/*
printf "Running Suricata on the captured network traffic...\n"
# The user that runs this script has to be in the group "suricata" so that it can run suricata without sudo.
suricata \
    --set vars.address-groups.HOME_NET="[10.10.10.6/32]" \
    --set pcap-file.checksum-checks=no \
    -l logs/suricata \
    -r traces/sandbox-complete-traffic.pcap
printf "Running Suricata on the decrypted TLS traffic to forbidden destinations...\n"
suricata \
    --set vars.address-groups.HOME_NET="[10.10.10.6/32]" \
    --set pcap-file.checksum-checks=no \
    -l logs/suricata \
    -r traces/sandbox-decrypted-forbidden-tls-traffic.pcap
printf "Running Suricata on the decrypted TLS traffic to allowed destinations...\n"
suricata \
    --set vars.address-groups.HOME_NET="[10.10.10.6/32]" \
    --set pcap-file.checksum-checks=no \
    -l logs/suricata \
    -r traces/sandbox-decrypted-allowed-tls-traffic.pcap


# Create report
print_banner() {
    printf "\x1b[1m"; figlet -ct "Sandbox activities"; printf "\x1b[0m"
}

print_header() {
    printf "\n\x1b[1m$1\x1b[0m\n"
}

print_banner
# TODO: The current sysdig version (0.41.3) doesn't decode the path argument of statx() calls, so files / folders might be missed.
print_header "List of touched files / folders (except in /{dev,lib,sys,usr}):"
{
    sysdig -r traces/sandbox-all-syscalls.scap 'evt.category=file and fd.name exists' -p '%fd.name'
    sysdig -r traces/sandbox-all-syscalls.scap 'evt.type=newfstatat' -p '%evt.arg.path'
} | sort -u | grep -vP '^/(dev|lib|sys|usr)' | grep -v UNKNOWN || true

print_header "List of DNS queries:"
jq -r 'select(.event_type == "dns" and .dns.type == "query") | "\(.dns.rrtype) \(.dns.rrname)"' < logs/suricata/eve.json | sort -u

print_header "List of TLS SNIs:"
jq -r 'select(.event_type == "tls") | .tls.sni' < logs/suricata/eve.json | sort -u

print_header "List of HTTP(S) requests:"
# TODO: With POST requests it'd be more useful to have the content type of the request, not of the response, but Suricata doesn't
#       provide that. Should we extract the requests from the PCAP files?
jq -r '
    select(.event_type == "http") |
    "\(.http.http_method) \(.http.hostname) \(.http.url) \(.http.status) \(.http.http_content_type)"
' < logs/suricata/eve.json | sort -u

print_header "Falco alerts:"
if [[ -f logs/falco-alerts.json ]]; then
    jq -r '
        (if .priority == "Emergency" or .priority == "Alert" or .priority == "Critical" or .priority == "Error" then "\u001b[1;31m"
        elif .priority == "Warning" or .priority == "Notice" then "\u001b[1;33m"
        else "\u001b[1;36m" end) as $color |
        "\($color)[\(.priority)]\u001b[0m \(.output)"
    ' logs/falco-alerts.json | sort -u
fi

print_header "Suricata alerts:"
jq -r '
    select(.event_type == "alert") |
    (.alert.severity // 3) as $sev |
    (if $sev == 1 then "\u001b[1;31m" elif $sev == 2 then "\u001b[1;33m" else "\u001b[1;36m" end) as $color |
    "\($color)[\(.app_proto)]\u001b[0m \(.alert.signature)"
' logs/suricata/eve.json | sort -u


if [[ -f logs/falco-alerts.json || -s logs/suricata/fast.log ]]; then
    printf "\n\x1b[1;31mAlerts were found - see the report above for details\x1b[0m\n"
    exit 1
fi
exit 0
