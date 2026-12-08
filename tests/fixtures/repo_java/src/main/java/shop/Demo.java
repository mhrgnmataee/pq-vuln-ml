package shop;

import javax.crypto.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

public class Demo {
    static final String ALG = "RSA";
    static final String XFORM = "AES/ECB/PKCS5Padding";

    void run(String cfgAlg) throws Exception {
        // Cipher.getInstance("DES") inside a comment must be ignored
        String note = "Cipher.getInstance(\"DES\") inside a string must be ignored";
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(ALG);
        kpg.initialize(1024);
        KeyPairGenerator kpg2 = KeyPairGenerator.getInstance("EC");
        kpg2.initialize(new ECGenParameterSpec("secp256r1"));
        Cipher c = Cipher.getInstance(XFORM);
        Cipher c2 = Cipher.getInstance("AES");
        Cipher c3 = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Cipher c4 = Cipher.getInstance(cfgAlg);
        Cipher c5 = Cipher.getInstance(System.getProperty("crypto.alg"));
        Signature s = Signature.getInstance("SHA256withECDSA");
        Signature s2 = Signature.getInstance("Ed25519");
        MessageDigest md = MessageDigest.getInstance("MD5");
        Mac mac = Mac.getInstance("HmacSHA256");
        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        SSLContext ctx = SSLContext.getInstance("TLSv1");
        sock.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
        Object g = new RSAKeyPairGenerator();
        String t = Jwts.builder().signWith(SignatureAlgorithm.RS256, key).compact();
    }
}
