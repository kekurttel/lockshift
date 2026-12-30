cd /lab
pr(){ for g in "" "-groups X25519MLKEM768" "-groups X25519"; do echo "  client[$g] $(openssl s_client $2 -connect 127.0.0.1:$1 -CAfile p384-ca.pem $g </dev/null 2>&1 | egrep "Negotiated|Peer Temp|alert|refused" | tr '\n' ' '|cut -c1-200)"; done; }
man postconf 2>/dev/null | head -1; zcat -f /usr/share/man/man5/postconf.5.gz 2>/dev/null | grep -n -A22 "tls_eecdh_auto_curves (default" | head -40
mkdir -p pf; cp /etc/postfix/master.cf pf/ 2>/dev/null || cp /usr/share/postfix/master.cf.dist pf/master.cf; sed -i '/^smtp .*inet/d' pf/master.cf; echo "127.0.0.1:18025 inet n - n - - smtpd" >> pf/master.cf
cat > pf/main.cf <<X
compatibility_level = 3.10
queue_directory = /var/spool/postfix
data_directory = /var/lib/postfix
command_directory = /usr/sbin
daemon_directory = /usr/lib/postfix/sbin
maillog_file = /var/log/pf.log
inet_protocols = ipv4
inet_interfaces = 127.0.0.1
smtpd_tls_security_level = may
smtpd_tls_chain_files = /lab/p384.key, /lab/p384-chain.pem
mydestination = localhost
smtpd_tls_loglevel = 1
X
t(){ echo "## postfix $1"; cp pf/main.cf pf/main.bak; printf "$2\n" >> pf/main.cf; postfix -c /lab/pf start 2>&1 | tail -2; sleep 1; pr 18025 "-starttls smtp"; grep -h "TLS connection" /var/log/pf.log | tail -3; postfix -c /lab/pf stop 2>/dev/null; sleep 1; mv pf/main.bak pf/main.cf; }
chown -R root pf; 
t default ""
t empty "tls_eecdh_auto_curves =\ntls_ffdhe_auto_groups ="
t explicit "tls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1 secp384r1"
