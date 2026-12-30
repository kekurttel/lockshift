// DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
package com.example.portal;

import javax.net.ssl.SSLContext;
import java.security.KeyPairGenerator;

public class TlsConfig {
    public SSLContext createLegacyContext() throws Exception {
        System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1");
        SSLContext ctx = SSLContext.getInstance("TLSv1.2");
        return ctx;
    }

    public KeyPairGenerator createPortalKeyGen() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg;
    }
}
