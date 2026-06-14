package escom.rsa;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;

public class RSA {
  public static int bitlength = 1024;
  
  public static void generateKeyPair (String username) {
    SecureRandom rdm = new SecureRandom();
    BigInteger p = BigInteger.probablePrime(bitlength, rdm);
    BigInteger q = BigInteger.probablePrime(bitlength, rdm);
    
    BigInteger n = karatsuba(p, q);
    BigInteger phi = karatsuba(p.subtract(BigInteger.ONE), q.subtract(BigInteger.ONE));
    
    BigInteger e = generateE(phi, rdm);
    
    BigInteger d = e.modInverse(phi);
    
    // Convertiendo a base 64.
    String publicKeyStr = Base64.getEncoder().encodeToString(e.toByteArray()) + "\n" +
            Base64.getEncoder().encodeToString(n.toByteArray());
    
    String privateKeyStr = Base64.getEncoder().encodeToString(d.toByteArray()) + "\n" +
            Base64.getEncoder().encodeToString(n.toByteArray());
    
    // Guardar datos
    FileUtils.saveToFile(username + "_public_key_RSA", publicKeyStr);
    FileUtils.saveToFile(username + "_private_key_RSA", privateKeyStr);
  }
  
  public static void encryptFile(BigInteger e, BigInteger n, byte[] message, String filename) {
    BigInteger m = new BigInteger(1, message);
    System.out.println("Mensaje: " + m);
    if(m.compareTo(n) >= 0) {
      throw new IllegalArgumentException("El mensaje es demasiado largo");
    }
    BigInteger c = m.modPow(e, n);
    System.out.println("Cifrado: " + c);
    String cipherB64 = Base64.getEncoder().encodeToString(c.toByteArray());
    FileUtils.saveToFile(filename + "_RSA_c", cipherB64);
    System.out.println("MENSAJE CIFRADO CORRECTAMENTE");
  }
  
  public static void decryptFile(BigInteger d, BigInteger n, BigInteger c, String filename) {
    System.out.println("Cifrado recibido: " + c);
    BigInteger m = c.modPow(d, n);
    filename = filename.replace("_RSA_c", "_RSA_d");
    byte[] decodedBytes = m.toByteArray();
    System.out.println("Descifrado: " + m);
    FileUtils.saveBytesToFile(filename, decodedBytes);
    System.out.println("MENSAJE DESCIFRADO CORRECTAMENTE");
  }
 
  public static BigInteger[] readPublicKey(File file) throws IOException {
    List<String> lines = Files.readAllLines(file.toPath());
    BigInteger e = new BigInteger(Base64.getDecoder().decode(lines.get(0)));
    BigInteger n = new BigInteger(Base64.getDecoder().decode(lines.get(1)));
    System.out.println("e: " + e);
    System.out.println("n: " + n);
    return new BigInteger[] {e, n};
  }
  
  public static BigInteger[] readPrivateKey(File file) throws IOException {
    List<String> lines = Files.readAllLines(file.toPath());
    BigInteger d = new BigInteger(Base64.getDecoder().decode(lines.get(0)));
    BigInteger n = new BigInteger(Base64.getDecoder().decode(lines.get(1)));
    System.out.println("d: " + d);
    System.out.println("n: " + n);
    return new BigInteger[] {d, n};
  }
  
  public static BigInteger generateE (BigInteger phi, SecureRandom rnd) {
    BigInteger e;
    do {      
      e = new BigInteger(phi.bitLength() - 1, rnd);
    } while (!phi.gcd(e).equals(BigInteger.ONE));
    
    return e;
  }
  
  public static BigInteger karatsuba (BigInteger x, BigInteger y) {
    if (x.bitLength() <= 80 || y.bitLength() <= 80) {
      return x.multiply(y);
    }
    
    int N = Math.max(x.bitLength(), y.bitLength());
    int halfN = N/2;

    BigInteger x1 = x.shiftRight(halfN);
    BigInteger x0 = x.subtract(x1.shiftLeft(halfN));

    BigInteger y1 = y.shiftRight(halfN);
    BigInteger y0 = y.subtract(y1.shiftLeft(halfN));

    BigInteger z0 = karatsuba(x0, y0);
    BigInteger z2 = karatsuba(x1, y1);
    BigInteger z1 = karatsuba(x0.add(x1), y0.add(y1)).subtract(z2).subtract(z0);

    return z2.shiftLeft(2 * halfN).add(z1.shiftLeft(halfN)).add(z0);
  }
}
