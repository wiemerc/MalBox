#!/bin/bash

set -o errexit
set -o pipefail

iptables -P OUTPUT DROP  # default policy: drop all traffic
iptables -A OUTPUT -o lo -j ACCEPT
ip6tables -P OUTPUT DROP
ip6tables -A OUTPUT -o lo -j ACCEPT

# Allow DNS queries to dnsmasq
iptables -A OUTPUT -d 10.10.10.2 -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -d 10.10.10.2 -p tcp --dport 53 -j ACCEPT

# Exempt allowed destinations (resolved on the host by `run-sandbox.sh`) from the redirects to INetSim below, so HTTP traffic
# reaches the real internet directly. HTTPS traffic is redirected to sslsplit-allowed that terminates TLS and forwards it to
# the real destination using the SNI. Note that there is a race condition here: A domain might change its IP address(es) after it
# was resolved by `run-sandbox.sh` but before it's resolved again in the sandbox container, in which case the traffic would be
# redirected to INetSim.
while IFS= read -r ip; do
    [ -z "$ip" ] && continue
    iptables -t nat -A OUTPUT -p tcp -d "$ip" --dport 80  -j RETURN
    iptables -t nat -A OUTPUT -p tcp -d "$ip" --dport 443 -j DNAT --to-destination 10.10.10.5:443
    iptables        -A OUTPUT -p tcp -d "$ip" --dport 80  -j ACCEPT
done < /etc/malbox/allowed-ips-v4.txt
iptables -A OUTPUT -p tcp -d 10.10.10.5 --dport 443 -j ACCEPT
# Note that the rules for IPv6 have no effect unless the host also has an IPv6 address.
while IFS= read -r ip; do
    [ -z "$ip" ] && continue
    ip6tables -t nat -A OUTPUT -p tcp -d "$ip" --dport 80  -j RETURN
    ip6tables -t nat -A OUTPUT -p tcp -d "$ip" --dport 443 -j DNAT --to-destination [fd10:10:10:10::5]:443
    ip6tables        -A OUTPUT -p tcp -d "$ip" --dport 80  -j ACCEPT
done < /etc/malbox/allowed-ips-v6.txt
ip6tables -A OUTPUT -p tcp -d fd10:10:10:10::5 --dport 443 -j ACCEPT

# Redirect all other HTTP traffic directly to INetSim
iptables -t nat -A OUTPUT -p tcp --dport 80  -j DNAT --to-destination 10.10.10.3
iptables        -A OUTPUT -p tcp -d 10.10.10.3 --dport 80  -j ACCEPT

# Redirect all other HTTPS traffic to sslsplit-forbidden that terminates TLS and forwards the traffic to INetSim
iptables -t nat -A OUTPUT -p tcp --dport 443  -j DNAT --to-destination 10.10.10.4
iptables        -A OUTPUT -p tcp -d 10.10.10.4 --dport 443 -j ACCEPT
