cd /lab
mk(){ openssl req -x509 -newkey $2 $3 -nodes -keyout $1-ca.key -out $1-ca.pem -days 90 -subj "/CN=Lab $1 CA" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
 openssl req -newkey $2 $3 -nodes -keyout $1.key -out $1.csr -subj "/CN=localhost" 2>/dev/null
 printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid\n" > ext
 openssl x509 -req -in $1.csr -CA $1-ca.pem -CAkey $1-ca.key -days 60 -extfile ext -out $1.pem 2>/dev/null
 cat $1.pem $1-ca.pem > $1-chain.pem; cat $1.pem $1-ca.pem $1.key > $1-all.pem; chmod 644 $1.key; }
mk p384 ec "-pkeyopt ec_paramgen_curve:P-384"; mk p256 ec "-pkeyopt ec_paramgen_curve:P-256"; mk rsa rsa:2048 ""; mk mldsa44 ML-DSA-44 ""; mk mldsa65 ML-DSA-65 ""; mk mldsa87 ML-DSA-87 ""
