package escom.rsa_oaep;

import java.io.File;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import javax.crypto.Cipher;

public class RSA_OAEP {
  public static void generateRSA_OAEPKeyPair(String username) throws Exception {
    KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
    keyGen.initialize(2048);

    KeyPair keyPair = keyGen.genKeyPair();
    PublicKey publicKey = keyPair.getPublic();
    PrivateKey privateKey = keyPair.getPrivate();

    String pubKeyB64 = Base64.getEncoder().encodeToString(publicKey.getEncoded());
    String privKeyB64 = Base64.getEncoder().encodeToString(privateKey.getEncoded());

    FileUtils.saveToFile(username + "_RSA_OAEP_publicKey", pubKeyB64);
    FileUtils.saveToFile(username + "_RSA_OAEP_privateKey", privKeyB64);
  }
  
  public static PublicKey loadPublicKey(File publicKeyFile) throws Exception {
    String publicKeyString = Files.readString(publicKeyFile.toPath());
    byte[] publicKeyBytes = Base64.getDecoder().decode(publicKeyString);
    
    X509EncodedKeySpec spec = new X509EncodedKeySpec(publicKeyBytes);
    KeyFactory keyFactory = KeyFactory.getInstance("RSA");
    return keyFactory.generatePublic(spec);
  }
  
  public static PrivateKey loadPrivateKey(File privateKeyFile) throws Exception {
    String privateKeyString = Files.readString(privateKeyFile.toPath());
    byte[] privateKeyBytes = Base64.getDecoder().decode(privateKeyString);
    
    PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(privateKeyBytes);
    KeyFactory keyFactory = KeyFactory.getInstance("RSA");
    return keyFactory.generatePrivate(spec);
  }
  
  public static byte [] encrypt(byte[] content, PublicKey publicKey) throws Exception {
    Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    cipher.init(Cipher.ENCRYPT_MODE, publicKey);
    return cipher.doFinal(content);
  }
  
  public static byte [] decrypt(byte[] ciphertext, PrivateKey privateKey) throws Exception {
    Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    cipher.init(Cipher.DECRYPT_MODE, privateKey);
    return cipher.doFinal(ciphertext);
  }
}
