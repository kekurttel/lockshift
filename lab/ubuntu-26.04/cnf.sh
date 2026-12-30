cd /lab
mkc(){ printf "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = sys\n[sys]\n$1\n" > pq.cnf; }
t(){ echo "## openssl.cnf: $1 ; app list: $2"; mkc "$1"; OPENSSL_CONF=/lab/pq.cnf openssl s_server -accept 18001 -cert p384.pem -key p384.key -www $2 >s.log 2>&1 & S=$!; sleep .4; bash cli.sh 18001 p384-ca.pem | egrep "^(default|hybrid-only|modern-cl|hrr )" | cut -c1-125; kill $S 2>/dev/null; wait $S 2>/dev/null; head -2 s.log | cut -c1-160; }
t "Groups = X25519:P-256:P-384"
t "Groups = X25519MLKEM768/X25519:P-256:P-384"
t "Groups = X25519:P-256" "-groups X25519MLKEM768:X25519"
t "Groups = X25519MLKEM768:DEFAULT"
t "Groups = X25519MLKEM76:X25519"
t "Groups = ?X25519MLKEM76:X25519"
echo "## client side via cnf"; openssl s_server -accept 18001 -cert p384.pem -key p384.key -www >/dev/null 2>&1 & S=$!; sleep .3
mkc "Groups = X25519"; OPENSSL_CONF=/lab/pq.cnf openssl s_client -connect localhost:18001 </dev/null 2>&1 | egrep "Negotiated|Peer Temp"
mkc "Groups = X25519"; OPENSSL_CONF=/lab/pq.cnf curl -sv --cacert p384-ca.pem https://localhost:18001/ 2>&1 | grep "SSL connection"
curl -sv --cacert p384-ca.pem https://localhost:18001/ 2>&1 | grep "SSL connection"
echo "## php"; php -r '$c=stream_context_create(["ssl"=>["cafile"=>"/lab/p384-ca.pem"]]); $s=stream_socket_client("tls://localhost:18001",$e,$m,5,STREAM_CLIENT_CONNECT,$c); fwrite($s,"GET / HTTP/1.0\r\n\r\n"); $r=stream_get_contents($s); preg_match("/^.*(Negotiated|Temp Key|Shared groups).*$/mi",$r,$x); print_r($x); print_r(stream_get_meta_data($s)["crypto"]); echo OPENSSL_VERSION_TEXT,"\n";' 2>&1 | head -20
echo "## server page"; curl -s --cacert p384-ca.pem https://localhost:18001/ | egrep -i "group|temp|protocol" | head
echo "## ruby"; ruby -ropenssl -rsocket -e 'c=OpenSSL::SSL::SSLContext.new; c.ca_file="/lab/p384-ca.pem"; s=OpenSSL::SSL::SSLSocket.new(TCPSocket.new("localhost",18001),c); s.hostname="localhost"; s.connect; puts s.ssl_version, (s.tmp_key.class rescue $!), OpenSSL::OPENSSL_LIBRARY_VERSION, OpenSSL::VERSION, (s.respond_to?(:group) ? s.group : "no group()")' 2>&1
ruby -ropenssl -rsocket -e 'c=OpenSSL::SSL::SSLContext.new; c.ecdh_curves="X25519MLKEM768:X25519"; c.ca_file="/lab/p384-ca.pem"; s=OpenSSL::SSL::SSLSocket.new(TCPSocket.new("localhost",18001),c); s.connect; s.puts "GET / HTTP/1.0\r\n\r\n"; puts s.read.lines.grep(/group/i).first(3)' 2>&1
echo "## python 3.14"; python3 - <<'P'
import ssl,socket,sys
c=ssl.create_default_context(cafile="/lab/p384-ca.pem")
s=c.wrap_socket(socket.create_connection(("localhost",18001)),server_hostname="localhost"); s.sendall(b"GET / HTTP/1.0\r\n\r\n")
d=b""
while True:
  b=s.recv(65536)
  if not b: break
  d+=b
print(sys.version.split()[0],ssl.OPENSSL_VERSION,[l for l in d.decode().splitlines() if "roup" in l][:3], hasattr(ssl.SSLContext,"set_groups"))
c=ssl.create_default_context(cafile="/lab/p384-ca.pem")
try: c.set_ecdh_curve("X25519MLKEM768"); print("set_ecdh_curve ok")
except Exception as e: print("set_ecdh_curve",repr(e))
P
echo "## gnutls"; echo | timeout 5 gnutls-cli --x509cafile=/lab/p384-ca.pem localhost:18001 2>&1 | egrep -i "Description|error|fatal"; gnutls-cli -l 2>/dev/null | egrep "^Groups"; echo | timeout 5 gnutls-cli --priority "NORMAL:-GROUP-ALL:+GROUP-X25519-MLKEM768" --x509cafile=/lab/p384-ca.pem localhost:18001 2>&1 | egrep -i "Description|error|fatal"
kill $S
