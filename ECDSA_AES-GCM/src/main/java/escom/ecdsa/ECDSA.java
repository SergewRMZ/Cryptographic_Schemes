package escom.ecdsa;
import static escom.ecdsa.FileUtils.saveToFile;
import java.io.File;
import java.io.FileInputStream;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class ECDSA {
  public static void generateKeysECDSA(String curve) throws Exception { 
      Security.addProvider(new BouncyCastleProvider());
      KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC", "BC");
      ECGenParameterSpec ecSpec = new ECGenParameterSpec(curve);

      keyGen.initialize(ecSpec, new SecureRandom());
      KeyPair keyPair = keyGen.generateKeyPair();
      PrivateKey privateKey = keyPair.getPrivate();
      PublicKey publicKey = keyPair.getPublic();

      String privateKeyBase64 = Base64.getEncoder().encodeToString(privateKey.getEncoded());
      String publicKeyBase64 = Base64.getEncoder().encodeToString(publicKey.getEncoded());

      saveToFile("private_key_ECDSA_" + curve, privateKeyBase64);
      saveToFile("public_key_ECDSA_" + curve, publicKeyBase64);
  }

  public static void signFile(byte [] hash, PrivateKey privateKey) throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    Signature signature = Signature.getInstance("SHA256withECDSA", "BC");
    signature.initSign(privateKey);

    signature.update(hash);
    byte[] signedData = signature.sign();
    String signatureString = Base64.getEncoder().encodeToString(signedData);
    saveToFile("signature_ECDSA", signatureString);
  }
  
  public static boolean verifySignature(byte[] hash, PublicKey publicKey) throws Exception {
    Signature signature = Signature.getInstance("SHA256withECDSA");
    
    signature.initVerify(publicKey);
    signature.update(hash);
    byte[] signatureBytes = loadSignature();
    return signature.verify(signatureBytes);  
  }

  public static byte[] hash_SHA_256 (byte[] fileContent) throws Exception {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      byte[] hashBytes = md.digest(fileContent);
      return hashBytes;
  }    
  
  public static byte[] loadSignature() throws Exception {
    File file = FileUtils.openFile("Select the ECDSA signature file:");
    try(FileInputStream fis = new FileInputStream(file)) {
      byte[] signatureBytes = new byte[(int) file.length()];
      fis.read(signatureBytes);
      
      String signatureTrim = new String(signatureBytes).replaceAll("[\\n\\r]", "").trim();
      return Base64.getDecoder().decode(signatureTrim);
    }
  }
}
