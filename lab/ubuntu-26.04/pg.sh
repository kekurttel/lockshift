cd /lab; B=/usr/lib/postgresql/18/bin; rm -rf /lab/pgd; mkdir pgd; cp p384-chain.pem pgd/server.crt; cp p384.key pgd/server.key; chown -R postgres pgd; chmod 700 pgd; mkdir -p /lab/pgs; chown postgres /lab/pgs
mkdir pgd/d; chown postgres pgd/d
su postgres -c "$B/initdb -D /lab/pgd/d -A trust >/dev/null"; cp pgd/server.* pgd/d/; chown postgres pgd/d/server.*; chmod 600 pgd/d/server.key
printf "ssl=on\nport=18432\nlisten_addresses='127.0.0.1'\nunix_socket_directories='/lab/pgs'\n" >> pgd/d/postgresql.conf
su postgres -c "$B/pg_ctl -D /lab/pgd/d -l /lab/pgs/log -w start" | tail -1
q(){ echo -n "psql: "; PGSSLMODE=verify-full PGSSLROOTCERT=/lab/p384-ca.pem psql -h localhost -p 18432 -U postgres -Atc "select version, cipher from pg_stat_ssl where pid=pg_backend_pid()"; PGSSLMODE=verify-full PGSSLROOTCERT=/lab/p384-ca.pem psql -h localhost -p 18432 -U postgres -c "\conninfo" | egrep -i "ssl|kex|group"; for g in "" "-groups X25519" "-groups X25519:X25519MLKEM768" "-groups X25519MLKEM768" "-tls1_2"; do echo "client[$g] $(openssl s_client -starttls postgres -connect localhost:18432 -CAfile p384-ca.pem $g </dev/null 2>&1 | egrep "Negotiated|Peer Temp|alert" | tr '\n' ' ')"; done; }
echo "show: $(psql -h /lab/pgs -p 18432 -U postgres -Atc 'show ssl_groups')"; q
set_(){ echo "== ssl_groups=$1"; psql -h /lab/pgs -p 18432 -U postgres -Atc "alter system set ssl_groups='$1'" -c "select pg_reload_conf()"; sleep 1; tail -2 /lab/pgs/log; echo "show: $(psql -h /lab/pgs -p 18432 -U postgres -Atc 'show ssl_groups')"; q; }
set_ "X25519MLKEM768:X25519:prime256v1"
set_ "X25519MLKEM768/X25519:prime256v1:secp384r1"
set_ "X25519MLKEM76"
su postgres -c "$B/pg_ctl -D /lab/pgd/d -m fast stop" | tail -1
