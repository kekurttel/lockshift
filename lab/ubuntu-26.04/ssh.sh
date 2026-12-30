cd /lab; mkdir -p /run/sshd sshk; rm -f sshk/*; ssh-keygen -q -t ed25519 -N '' -f sshk/host; ssh-keygen -q -t ed25519 -N '' -f sshk/id; mkdir -p /root/.ssh; cp sshk/id.pub sshk/auth; chmod 700 /root/.ssh
sd(){ printf "Port 18022\nListenAddress 127.0.0.1\nHostKey /lab/sshk/host\nPidFile /lab/sshk/pid\nAuthorizedKeysFile /lab/sshk/auth\nStrictModes no\nUsePAM no\nPermitRootLogin yes\nLogLevel DEBUG1\n$1\n" > sshk/conf; echo "## sshd: $1"; /usr/sbin/sshd -t -f /lab/sshk/conf && /usr/sbin/sshd -f /lab/sshk/conf -E /lab/sshk/log; /usr/sbin/sshd -T -f /lab/sshk/conf 2>/dev/null | egrep -i "^(kexalgorithms|warnweak)"; sleep .5
for k in "" "-oKexAlgorithms=curve25519-sha256" "-oKexAlgorithms=ecdh-sha2-nistp256"; do echo "client[$k]: $(ssh -v -p 18022 -i sshk/id -oStrictHostKeyChecking=no -oUserKnownHostsFile=/dev/null $k root@127.0.0.1 true 2>&1 | egrep "kex: algorithm|WARNING|store now|upgraded|Unable to neg|no matching" | tr '\n' ' ')"; done; kill $(cat sshk/pid 2>/dev/null) 2>/dev/null; sleep .4; }
ssh -V; ssh -Q kex | tr '\n' ' '; echo; ssh -Q key-sig | tr '\n' ' '; echo
sd ""
sd "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256"
sd "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org"
sd "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
sd "KexAlgorithms mlkem768x2551"
