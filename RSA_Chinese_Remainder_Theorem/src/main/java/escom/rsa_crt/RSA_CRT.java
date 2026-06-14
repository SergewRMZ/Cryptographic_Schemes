package escom.rsa_crt;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;

public class RSA_CRT {
  public static void generateKeyPair(String username, int bitlength) {
    SecureRandom rdm = new SecureRandom();
    
    BigInteger p = BigInteger.probablePrime(bitlength, rdm);
    BigInteger q = BigInteger.probablePrime(bitlength, rdm);
    
    BigInteger n = p.multiply(q);
    BigInteger phi = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
    BigInteger e = generateE(phi, rdm);
    
    BigInteger d = e.modInverse(phi);
    
    String publicKeyStr = Base64.getEncoder().encodeToString(e.toByteArray()) + "\n" +
            Base64.getEncoder().encodeToString(n.toByteArray());
    
    String privateKeyStr = Base64.getEncoder().encodeToString(d.toByteArray()) + "\n" +
            Base64.getEncoder().encodeToString(p.toByteArray()) + "\n" + 
            Base64.getEncoder().encodeToString(q.toByteArray());
    
    FileUtils.saveToFile(username + "_public_key_RSA_CRT", publicKeyStr);
    FileUtils.saveToFile(username + "_private_key_RSA_CRT", privateKeyStr);
  }
  
  public static BigInteger generateE (BigInteger phi, SecureRandom rdm) {
    BigInteger e;
    do {      
      e = new BigInteger(phi.bitLength() - 1, rdm);
    } while (!phi.gcd(e).equals(BigInteger.ONE));
    
    return e;
  }
  
  public static byte[] hashSHA256(byte[] input) throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    return md.digest(input);
  }
  
  public static BigInteger signCRT(BigInteger d, BigInteger p, BigInteger q, byte[] message) {
    BigInteger m = new BigInteger(1, message);
    BigInteger n = p.multiply(q);
    
    if(m.compareTo(n) >= 0) {
      throw new IllegalArgumentException("El mensaje es demasiado largo");
    }
    
    BigInteger dp = d.mod(p.subtract(BigInteger.ONE));
    BigInteger dq = d.mod(q.subtract(BigInteger.ONE));
    
    BigInteger xp = m.mod(p);
    BigInteger xq = m.mod(q);
    
    BigInteger yp = xp.modPow(dp, p);
    BigInteger yq = xq.modPow(dq, q);
    
    BigInteger cp = q.modInverse(p);
    BigInteger cq = p.modInverse(q);
    
    BigInteger s = q.multiply(cp).multiply(yp).add(p.multiply(cq).multiply(yq));
    BigInteger signature = s.mod(n);
    
    return signature;
  }
  
  public static boolean verifyCRT(BigInteger e, BigInteger n, byte [] signature, byte [] message) {
    BigInteger m = new BigInteger(1, message);
    BigInteger s = new BigInteger(1, signature);
    
    BigInteger recovered = s.modPow(e, n);
    System.out.println("recovered:" +  recovered);
    return recovered.equals(m);
  }
  
  public static PublicKeyCRT readPublicKey(File file) throws IOException {
    List<String> lines = Files.readAllLines(file.toPath());
    BigInteger e = new BigInteger(Base64.getDecoder().decode(lines.get(0)));
    BigInteger n = new BigInteger(Base64.getDecoder().decode(lines.get(1)));
    System.out.println("e: " + e);
    System.out.println("n: " + n);
    return new PublicKeyCRT(e, n);
  }
  
  public static PrivateKeyCRT readPrivateKey(File file) throws IOException {
    List<String> lines = Files.readAllLines(file.toPath());
    BigInteger d = new BigInteger(Base64.getDecoder().decode(lines.get(0)));
    BigInteger p = new BigInteger(Base64.getDecoder().decode(lines.get(1)));
    BigInteger q = new BigInteger(Base64.getDecoder().decode(lines.get(2)));
    
    System.out.println("d: " + d);
    System.out.println("p: " + p);
    System.out.println("q: " + q);
    
    return new PrivateKeyCRT(d, p, q);
  }
}
