package t
import ("crypto/tls";"crypto/x509";"fmt";"os";"net";"testing")
func pair(t *testing.T, name string, sc, cc *tls.Config){
 crt,err:=tls.LoadX509KeyPair("/tmp/stk/root/lab/p384-chain.pem","/tmp/stk/root/lab/p384.key"); if err!=nil{t.Fatal(err)}
 sc.Certificates=[]tls.Certificate{crt}; pool:=x509.NewCertPool(); b,_:=os.ReadFile("/tmp/stk/root/lab/p384-ca.pem"); pool.AppendCertsFromPEM(b); cc.RootCAs=pool; cc.ServerName="localhost"
 l,_:=tls.Listen("tcp","127.0.0.1:0",sc); defer l.Close()
 hrr:=false
 sc.GetConfigForClient=nil
 done:=make(chan error,1)
 go func(){c,e:=l.Accept(); if e!=nil{done<-e;return}; e=c.(*tls.Conn).Handshake(); done<-e; c.Close()}()
 nc,_:=net.Dial("tcp",l.Addr().String()); c:=tls.Client(nc,cc); err=c.Handshake(); s:=<-done
 st:=c.ConnectionState(); _ = hrr
 fmt.Printf("%-34s curve=%v hrr=%v ver=%x cliErr=%v srvErr=%v\n",name,st.CurveID,st.HelloRetryRequest,st.Version,err,s)
}
func TestX(t *testing.T){
 C:=func(c ...tls.CurveID)*tls.Config{return &tls.Config{CurvePreferences:c}}
 pair(t,"default/default",&tls.Config{},&tls.Config{})
 pair(t,"srv pinned X25519,P256",C(tls.X25519,tls.CurveP256),&tls.Config{})
 pair(t,"srv hybrid+classical",C(tls.X25519MLKEM768,tls.X25519,tls.CurveP256),&tls.Config{})
 pair(t,"srv hybrid only / classic client",C(tls.X25519MLKEM768),C(tls.X25519))
 pair(t,"srv default / classic client",&tls.Config{},C(tls.X25519,tls.CurveP256))
 pair(t,"srv default / tls12 client",&tls.Config{},&tls.Config{MaxVersion:tls.VersionTLS12})
 pair(t,"MLKEM1024 both",C(tls.MLKEM1024),C(tls.MLKEM1024))
 pair(t,"P384MLKEM1024 srv / default cli",C(tls.SecP384r1MLKEM1024),&tls.Config{})
 pair(t,"srv X25519MLKEM768 / cli P256MLKEM",C(tls.X25519MLKEM768),C(tls.SecP256r1MLKEM768))
}
