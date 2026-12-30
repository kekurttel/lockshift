cd /lab
pr(){ for g in "" "-groups X25519MLKEM768" "-groups X25519"; do echo "  client[$g] $(openssl s_client $2 -connect localhost:$1 -CAfile p384-ca.pem $g </dev/null 2>&1 | egrep "Negotiated|Peer Temp|alert|refused" | tr '\n' ' '|cut -c1-160)"; done; }
echo "## redis"; redis-server --port 0 --tls-port 18063 --bind 127.0.0.1 --tls-cert-file p384-chain.pem --tls-key-file p384.key --tls-ca-cert-file p384-ca.pem --tls-auth-clients no --save "" --dir /lab >/lab/redis.log 2>&1 & S=$!; sleep .6; pr 18063; redis-cli --tls --cacert p384-ca.pem -h localhost -p 18063 ping; redis-cli --tls --cacert p384-ca.pem -h localhost -p 18063 config get 'tls-*' | paste - - | egrep -i "group|curve|cipher|proto"; kill $S; wait $S 2>/dev/null
mkcnf(){ printf "openssl_conf = o\n[o]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = $1\n" > r.cnf; }
mkcnf X25519; OPENSSL_CONF=/lab/r.cnf redis-server --port 0 --tls-port 18063 --bind 127.0.0.1 --tls-cert-file p384-chain.pem --tls-key-file p384.key --tls-ca-cert-file p384-ca.pem --tls-auth-clients no --save "" --dir /lab >/lab/redis.log 2>&1 & S=$!; sleep .6; echo " with OPENSSL_CONF Groups=X25519"; pr 18063; kill $S;wait $S 2>/dev/null
echo "## postfix"; postconf -d | egrep "^tls_(eecdh_auto_curves|ffdhe_auto_groups|config_file|config_name|preempt)|^smtpd_tls_eecdh|^smtp_tls_security_level|^smtpd_tls_security_level"; postconf mail_version
echo "## dovecot"; doveconf -d 2>/dev/null | egrep -i "curve|ssl_min"; dovecot --version
echo "## openvpn"; openvpn --show-groups | egrep -i "mlkem|x25519" ; openvpn --help | grep -A2 "tls-groups"
