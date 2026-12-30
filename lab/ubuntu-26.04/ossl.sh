cd /lab
cat > pq.cnf <<X
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = sys
[sys]
Groups = $1
X
