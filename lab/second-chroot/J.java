import javax.net.ssl.*; import java.security.*; import java.security.cert.*; import java.io.*; import java.util.*;
public class J { public static void main(String[] a) throws Exception {
 KeyStore ks=KeyStore.getInstance("PKCS12"); ks.load(null,null); int i=0; for (Object c: CertificateFactory.getInstance("X.509").generateCertificates(new FileInputStream(a[1]))) ks.setCertificateEntry("c"+i++,(java.security.cert.Certificate)c);
 TrustManagerFactory t=TrustManagerFactory.getInstance("PKIX"); t.init(ks); SSLContext x=SSLContext.getInstance("TLS"); x.init(null,t.getTrustManagers(),null);
 SSLSocket s=(SSLSocket)x.getSocketFactory().createSocket("localhost",Integer.parseInt(a[0]));
 SSLParameters p=s.getSSLParameters(); try{System.out.println("default namedGroups="+Arrays.toString(p.getNamedGroups()));}catch(Throwable e){System.out.println("no getNamedGroups");}
 if(a.length>2){p.setNamedGroups(a[2].split(","));s.setSSLParameters(p);}
 s.startHandshake(); s.getOutputStream().write("GET / HTTP/1.0\r\n\r\n".getBytes()); String r=new String(s.getInputStream().readAllBytes());
 System.out.println(Runtime.version()+" "+s.getSession().getProtocol()); for(String l: r.split("\n")) if(l.contains("group")||l.contains("Group")) System.out.println(l);
}}
