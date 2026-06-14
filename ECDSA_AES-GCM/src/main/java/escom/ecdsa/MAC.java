package escom.ecdsa;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.*;
import java.util.Base64;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.macs.KMAC;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class MAC {
  static {
    Security.addProvider(new BouncyCastleProvider());
  }
  
  /**
   * Método para generar llave para un algoritmo MAC (KMAC, CMAC o HMAC)
   * @param algorithm Algoritmo que se va a utilizar
   * @throws Exception 
   */
  public static void generateKeyForMAC(String algorithm) throws Exception {
    SecretKey secretKey;
    KeyGenerator keyGen;
    
    switch(algorithm.toUpperCase()) {
      case "HMAC":
        keyGen = KeyGenerator.getInstance("HmacSHA256", "BC");
        keyGen.init(256, new SecureRandom());
        secretKey = keyGen.generateKey();
        break;
        
      case "CMAC":
        keyGen = KeyGenerator.getInstance("AES", "BC");
        keyGen.init(128);
        secretKey = keyGen.generateKey();
        break;
      
      case "KMAC":
        byte[] kmacKey = new byte[32];
        new SecureRandom().nextBytes(kmacKey);
        secretKey = new SecretKeySpec(kmacKey, "KMAC");
        break;

      default:
        throw new IllegalArgumentException("Algoritmo no válido: " + algorithm);
    }
    
    String keyB64 = Base64.getEncoder().encodeToString(secretKey.getEncoded());
    FileUtils.saveToFile("mac_key_" + algorithm.toUpperCase(), keyB64);
    System.out.println("Clave generada para " + algorithm.toUpperCase());
  }
  
  /**
   * Método para generar el tag
   * @param fileContent Contenido del archivo en bytes
   * @param keyBytes Llave
   * @param algorithm El algoritmo MAC a utilizar
   * @throws NoSuchAlgorithmException
   * @throws InvalidKeyException 
   */
  public static void generateTag(byte[] fileContent, byte[] keyBytes, String algorithm) throws NoSuchAlgorithmException, InvalidKeyException {
    byte[] tag;
    
    switch (algorithm.toUpperCase()) {
      case "HMAC":
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "HmacSHA256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(keySpec);
        tag = mac.doFinal(fileContent);
        break;
        
      case "CMAC":
        CMac cmac = new CMac(new AESEngine());
        cmac.init(new KeyParameter(keyBytes));
        cmac.update(fileContent, 0, fileContent.length);
        tag = new byte[cmac.getMacSize()];
        cmac.doFinal(tag, 0);
        break;
        
      case "KMAC":
        KMAC kmac = new KMAC(256, new byte[0]);
        kmac.init(new KeyParameter(keyBytes));
        kmac.update(fileContent, 0, fileContent.length);
        tag = new byte[32];
        kmac.doFinal(tag, 0);
        break;
        
      default:
        throw new AssertionError();
    }
    
    String tagB64 = Base64.getEncoder().encodeToString(tag);
    System.out.println("Generated Label: " + tagB64);
    FileUtils.saveToFile("tag_" + algorithm.toUpperCase(), tagB64);
  }
  
  public static boolean verifyTag(byte[] fileContent, byte[] keyBytes, String algorithm, byte[] providedTag) throws Exception {
    byte[] expectedTag;

    switch (algorithm.toUpperCase()) {
      case "HMAC":
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "HmacSHA256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(keySpec);
        expectedTag = mac.doFinal(fileContent);
        break;

      case "CMAC":
        CMac cmac = new CMac(new AESEngine());
        cmac.init(new KeyParameter(keyBytes));
        cmac.update(fileContent, 0, fileContent.length);
        expectedTag = new byte[cmac.getMacSize()];
        cmac.doFinal(expectedTag, 0);
        break;

      case "KMAC":
        KMAC kmac = new KMAC(256, new byte[0]);
        kmac.init(new KeyParameter(keyBytes));
        kmac.update(fileContent, 0, fileContent.length);
        expectedTag = new byte[32];
        kmac.doFinal(expectedTag, 0);
        break;
        
      default:
        throw new AssertionError();
    }

    return MessageDigest.isEqual(expectedTag, providedTag);
}

  
  /**
   * @param key? Read key file: Read tag file
   * @return array of bytes of the key or the tag
   * @throws IOException 
   */
  public static byte[] loadDataMAC(boolean key) throws IOException {
    String message = "";
    if (key) message = "Select the key file";
    else message = "Select the tag file";
    
    File fileMACKey = FileUtils.openFile(message);
    try(FileInputStream fis = new FileInputStream(fileMACKey)) {
      byte[] macKeyBytes = new byte[(int) fileMACKey.length()];
      fis.read(macKeyBytes);
      
      String keyMacTrim = new String(macKeyBytes).replaceAll("[\\n\\r]", "").trim();
      return Base64.getDecoder().decode(keyMacTrim);
    } catch (Exception e) {
      throw new IOException("Error al leer la llave");
    }
  }
}
