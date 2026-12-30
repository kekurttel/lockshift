package main
import ("crypto";"crypto/ecdsa";"crypto/ed25519";"crypto/elliptic";"crypto/hpke";"crypto/mldsa";"crypto/mlkem";"crypto/rand";"crypto/rsa";"crypto/sha256";"crypto/sha512";"crypto/x509";"crypto/x509/pkix";"encoding/base64";"encoding/json";"fmt";"math/big";"time";"encoding/pem")
func must[T any](v T, e error) T { if e != nil { panic(e) }; return v }
type kk struct{ n string; s crypto.Signer; h crypto.Hash }
func main(){
 for _,k:=range []struct{n string;f func()(int,int)}{
  {"ML-KEM-768",func()(int,int){d:=must(mlkem.GenerateKey768());_,c:=d.EncapsulationKey().Encapsulate();return len(d.EncapsulationKey().Bytes()),len(c)}},
  {"ML-KEM-1024",func()(int,int){d:=must(mlkem.GenerateKey1024());_,c:=d.EncapsulationKey().Encapsulate();return len(d.EncapsulationKey().Bytes()),len(c)}}}{ a,b:=k.f(); fmt.Println(k.n,"ek",a,"ct",b)}
 for n,k:=range map[string]hpke.KEM{"MLKEM768X25519":hpke.MLKEM768X25519(),"MLKEM768P256":hpke.MLKEM768P256(),"MLKEM1024P384":hpke.MLKEM1024P384(),"MLKEM768":hpke.MLKEM768(),"DHKEM X25519":hpke.DHKEM(nil)}{
  _ = n; _ = k }
 ks:=[]kk{
 {"RSA-2048",must(rsa.GenerateKey(rand.Reader,2048)),crypto.SHA256},{"RSA-3072",must(rsa.GenerateKey(rand.Reader,3072)),crypto.SHA256},{"RSA-4096",must(rsa.GenerateKey(rand.Reader,4096)),crypto.SHA256},
 {"P-256",must(ecdsa.GenerateKey(elliptic.P256(),rand.Reader)),crypto.SHA256},{"P-384",must(ecdsa.GenerateKey(elliptic.P384(),rand.Reader)),crypto.SHA384},
 {"Ed25519",func()crypto.Signer{_,p,_:=ed25519.GenerateKey(rand.Reader);return p}(),0},
 {"ML-DSA-44",must(mldsa.GenerateKey(mldsa.MLDSA44())),0},{"ML-DSA-65",must(mldsa.GenerateKey(mldsa.MLDSA65())),0},{"ML-DSA-87",must(mldsa.GenerateKey(mldsa.MLDSA87())),0}}
 for _,k:=range ks{
  spki:=must(x509.MarshalPKIXPublicKey(k.s.Public())); p8,e:=x509.MarshalPKCS8PrivateKey(k.s); if e!=nil{fmt.Println(e)}
  tpl:=func(cn string,ca bool)*x509.Certificate{t:=&x509.Certificate{SerialNumber:new(big.Int).Lsh(big.NewInt(1),126),Subject:pkix.Name{CommonName:cn,Organization:[]string{"Example"}},NotBefore:time.Unix(1.8e9,0),NotAfter:time.Unix(1.9e9,0),BasicConstraintsValid:true,IsCA:ca};if !ca{t.DNSNames=[]string{"www.example.com"};t.ExtKeyUsage=[]x509.ExtKeyUsage{1}};return t}
  root:=tpl("Root",true); inter:=tpl("Issuing CA 1",true); leaf:=tpl("www.example.com",false)
  rd:=must(x509.CreateCertificate(rand.Reader,root,root,k.s.Public(),k.s)); rc:=must(x509.ParseCertificate(rd))
  id:=must(x509.CreateCertificate(rand.Reader,inter,rc,k.s.Public(),k.s)); ic:=must(x509.ParseCertificate(id))
  ld:=must(x509.CreateCertificate(rand.Reader,leaf,ic,k.s.Public(),k.s)); lc:=must(x509.ParseCertificate(ld))
  pemn:=len(pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:ld}))
  // JWT
  alg:=map[string]string{"RSA-2048":"RS256","RSA-3072":"RS256","RSA-4096":"RS256","P-256":"ES256","P-384":"ES384","Ed25519":"Ed25519","ML-DSA-44":"ML-DSA-44","ML-DSA-65":"ML-DSA-65","ML-DSA-87":"ML-DSA-87"}[k.n]
  hd,_:=json.Marshal(map[string]string{"alg":alg,"typ":"JWT","kid":"2026-12-a"})
  cl:=`{"iss":"https://id.example.com","sub":"248289761001","aud":"api://orders","exp":1798300800,"iat":1798297200,"jti":"9f1c2f0a6b7d4e53","scope":"orders:read orders:write"}`
  raw:=map[string]int{"RSA-2048":256,"RSA-3072":384,"RSA-4096":512,"P-256":64,"P-384":96,"Ed25519":64,"ML-DSA-44":2420,"ML-DSA-65":3309,"ML-DSA-87":4627}[k.n]
  e64:=base64.RawURLEncoding
  tok:=e64.EncodedLen(len(hd))+1+e64.EncodedLen(len(cl))+1+e64.EncodedLen(raw)
  fmt.Printf("%-10s spki=%d pkcs8=%d certsig=%d root=%d inter=%d leaf=%d leaf+inter=%d leafPEM=%d jwt=%d jwtsig=%d\n",k.n,len(spki),len(p8),len(lc.Signature),len(rd),len(id),len(ld),len(id)+len(ld),pemn,tok,e64.EncodedLen(raw))
 }
 _,_=sha256.New(),sha512.New()
 _=ecdsa.PublicKey{}
}
