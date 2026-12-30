cd /lab; export LC_ALL=C
short(){ bash cli.sh $1 $2 | egrep "^(default|modern-classical|hrr |tls12|hybrid-only)" | cut -c1-140; }
ap(){ cat > ap.conf <<X
ServerRoot /lab
PidFile /lab/ap.pid
ErrorLog /lab/ap.err
LoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule socache_shmcb_module /usr/lib/apache2/modules/mod_socache_shmcb.so
LoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so
ServerName localhost
Listen 127.0.0.1:18444
LogFormat "%{SSL_PROTOCOL}x %{SSL_CIPHER}x kx=%{SSL_SHARED_GROUP}x curve=%{SSL_KEY_EXCHANGE_GROUP}x" kx
CustomLog /lab/ap.acc kx
$2
<VirtualHost 127.0.0.1:18444>
SSLEngine on
SSLCertificateFile /lab/p384-chain.pem
SSLCertificateKeyFile /lab/p384.key
SSLProtocol -all +TLSv1.2 +TLSv1.3
</VirtualHost>
X
echo "## apache $1: $2"; : > ap.err; apache2 -t -f /lab/ap.conf 2>&1 | tail -3; apache2 -f /lab/ap.conf -k start 2>&1 | tail -3; sleep .7; short 18444 p384-ca.pem; tail -1 ap.acc 2>/dev/null; kill $(cat ap.pid) 2>/dev/null; sleep 1; grep -i error ap.err | head -3; }
ap none ""
ap before "SSLOpenSSLConfCmd Curves X25519:prime256v1"
ap after "SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:prime256v1:secp384r1"
ap bad "SSLOpenSSLConfCmd Groups X25519MLKEM76"
ha(){ cat > ha.cfg <<X
global
  log stdout format raw local0
  $2
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 5s
frontend f
  bind 127.0.0.1:18445 ssl crt /lab/p384-all.pem $3
  log global
  log-format "%sslv %sslc group=%[ssl_fc_curve] offered=%[ssl_fc_supported_groups_bin(1),be2dec(:,2)]"
  http-request return status 200 content-type text/plain string ok
X
sed "s/^  log-format.*/  log-format \"%sslv %sslc group=%[ssl_fc_curve]\"/" ha.cfg > ha2.cfg
echo "## haproxy $1: $2 $3"; haproxy -c -f ha2.cfg 2>&1 | tail -3; haproxy -db -f ha2.cfg > ha.log 2>&1 & S=$!; sleep .8; short 18445 p384-ca.pem;  curl -s --cacert p384-ca.pem https://localhost:18445/; echo; curl -s --curves X25519 --cacert p384-ca.pem https://localhost:18445/ >/dev/null; curl -s --tls-max 1.2 --cacert p384-ca.pem https://localhost:18445/ >/dev/null; sleep .2; grep group= ha.log | tail -3; kill $S; wait $S 2>/dev/null; }
ha none "" ""
ha before "ssl-default-bind-curves X25519:P-256" ""
ha after "ssl-default-bind-curves X25519MLKEM768/X25519:P-256:P-384" ""
ha bind-override "ssl-default-bind-curves X25519MLKEM768:X25519:P-256" "curves X25519:P-256"
ha ecdhe "" "ecdhe secp384r1"
ha bad "ssl-default-bind-curves X25519MLKEM76" ""
