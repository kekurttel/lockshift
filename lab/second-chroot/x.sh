cd /lab
echo "=== openssl4 s_server"; openssl s_server -accept 18001 -cert p384.pem -key p384.key -www >/dev/null 2>&1 & S=$!; sleep .4; bash cli.sh 18001 p384-ca.pem
echo "=== py3.15"; cat > g.py <<'P'
import ssl,socket,sys
print(sys.version.split()[0], ssl.OPENSSL_VERSION)
def go(f=None):
  c=ssl.create_default_context(cafile="/lab/p384-ca.pem")
  if f: f(c)
  with c.wrap_socket(socket.create_connection(("localhost",18001)),server_hostname="localhost") as s: print(s.version(), s.group(), s.server_sigalg())
go(); 
def f(c): c.set_groups("X25519MLKEM768:X25519")
go(f); 
def f(c): c.set_groups("X25519")
go(f)
c=ssl.create_default_context(); print(c.get_groups())
P
python3.15 g.py
echo "=== gnutls"; gnutls-cli --version | head -1; gnutls-cli -l | grep ^Groups; echo | timeout 5 gnutls-cli --x509cafile=p384-ca.pem localhost:18001 2>&1 | egrep "Description|rror"
kill $S
echo "=== ssh mldsa"; rm -rf k; mkdir k; ssh-keygen -q -t mldsa44-ed25519 -N '' -f k/pq -C a@b; ssh-keygen -q -t ed25519 -N '' -f k/ed -C a@b; ssh-keygen -q -t rsa -b 3072 -N '' -f k/rsa -C a@b; ssh-keygen -q -t ecdsa -b 256 -N '' -f k/ec -C a@b; wc -c k/*; ssh-keygen -l -f k/pq.pub
for k in pq ed rsa ec; do echo hi > k/m; ssh-keygen -q -Y sign -f k/$k -n git k/m 2>/dev/null; echo "$k sshsig armored $(wc -c < k/m.sig)"; rm k/m.sig; done
ssh-keygen -q -t mldsa44-ed25519 -N '' -f k/ca -C ca; ssh-keygen -q -s k/ca -I alice -n alice -V +1d k/pq.pub; wc -c k/pq-cert.pub
/usr/sbin/sshd -V; mkdir -p /run/sshd
printf "Port 18022\nListenAddress 127.0.0.1\nHostKey /lab/k/pq\nHostKey /lab/k/ed\nPidFile /lab/k/pid\nAuthorizedKeysFile /lab/k/auth\nStrictModes no\nUsePAM no\nPermitRootLogin yes\nLogLevel DEBUG1\n" > k/conf; cp k/pq.pub k/auth; /usr/sbin/sshd -f /lab/k/conf -E k/log; sleep .4
for o in "" "-oHostKeyAlgorithms=ssh-mldsa44-ed25519"; do ssh -v -p 18022 -i k/pq -oStrictHostKeyChecking=no -oUserKnownHostsFile=/dev/null $o root@127.0.0.1 true 2>&1 | egrep "kex: algorithm|kex: host key|Server accepts key|Authenticated|Transferred|Bytes"; done
kill $(cat k/pid)
echo "=== git"; git --version; rm -rf g; git init -q g; cd g; git config user.name a; git config user.email a@b; git config gpg.format ssh; git config user.signingkey /lab/k/pq.pub; echo "a@b $(cat ../k/pq.pub)" > ../k/allowed; git config gpg.ssh.allowedSignersFile /lab/k/allowed; git commit -q -S --allow-empty -m x && git verify-commit HEAD; git cat-file commit HEAD | wc -c; git config user.signingkey /lab/k/ed.pub;  git commit -q -S --allow-empty -m x; git cat-file commit HEAD | wc -c
