# usage: cli.sh port cafile ; runs client profiles
P=$1; CA=$2; H=${3:-localhost}; X="${4:-}"
run(){ n=$1; shift; o=$(echo Q | timeout 10 openssl s_client -connect $H:$P -servername localhost -CAfile $CA $X "$@" 2>&1); 
 g=$(echo "$o" | grep -m1 -E "Negotiated TLS1.3 group|Peer Temp Key|Server Temp Key"); v=$(echo "$o"| grep -m1 -oE "New, [^,]*, Cipher is .*"); b=$(echo "$o"|grep -m1 "has read"); e=$(echo "$o"|grep -m1 -iE "alert|:error:|errno"); 
 printf "%-18s | %s | %s | %s | %s\n" "$n" "$v" "$g" "$b" "$e"; }
run default
run hybrid-only -groups X25519MLKEM768
run modern-classical -groups X25519:P-256
run hrr -groups X25519:X25519MLKEM768 
run hrr2 -groups '*X25519:X25519MLKEM768'
run secp384mlkem1024 -groups SecP384r1MLKEM1024
run p256only -groups P-256
run tls12 -tls1_2
