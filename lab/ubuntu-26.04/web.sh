cd /lab; export LC_ALL=C
short(){ bash cli.sh $1 $2 | egrep "^(default|modern-classical|hrr |tls12|hybrid-only)" | cut -c1-150; }
ng(){ # name curveline
cat > ng.conf <<X
pid /lab/ng.pid; error_log /lab/ng.err notice; worker_processes 1;
events{}
http{ log_format kx '\$ssl_protocol \$ssl_curve offered=\$ssl_curves \$status'; access_log /lab/ng.acc kx;
server{ listen 127.0.0.1:18443 ssl; server_name localhost; ssl_certificate p384-chain.pem; ssl_certificate_key p384.key; ssl_protocols TLSv1.2 TLSv1.3; $2
location /{return 200 ok;} } }
X
echo "## nginx $1: $2"; nginx -p /lab -t -c /lab/ng.conf 2>&1 | tail -2; nginx -p /lab -c /lab/ng.conf 2>/dev/null || return; sleep .4; short 18443 p384-ca.pem; : > ng.acc; curl -s --cacert p384-ca.pem https://localhost:18443/ ; echo; curl -s --curves X25519 --cacert p384-ca.pem https://localhost:18443/ -o /dev/null; curl -s --tls-max 1.2 --cacert p384-ca.pem https://localhost:18443/ -o /dev/null; sleep .3; cat ng.acc; kill $(cat ng.pid); sleep .5; }
ng none ""
ng before "ssl_ecdh_curve X25519:prime256v1:secp384r1;"
ng after "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;"
ng after-tuple "ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1;"
ng after-opt "ssl_ecdh_curve ?X25519MLKEM768:X25519:prime256v1:secp384r1;"
ng auto "ssl_ecdh_curve auto;"
ng bad "ssl_ecdh_curve X25519MLKEM76:X25519;"
ng strict "ssl_ecdh_curve X25519MLKEM768;"
