package escom.ecdsa;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class KeyUtils {
  public static PrivateKey loadPrivateKey(String PKFileName) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    File file = new File(PKFileName);
    try (FileInputStream fis = new FileInputStream(file)) {
        byte[] privateKeyBytes = new byte[(int) file.length()];
        fis.read(privateKeyBytes);

        String privateKeyBase64 = new String(privateKeyBytes).replaceAll("[\\n\\r]", "").trim();
        byte[] privateKey64 = Base64.getDecoder().decode(privateKeyBase64);

        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKey64);

        return keyFactory.generatePrivate(keySpec);
    } catch(IOException e) {
        throw new IOException("Error al leer el archivo de la llave privada", e);
    }
  }
  
  public static PublicKey loadPublicKey() throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    File file = FileUtils.openFile("Select the public key file:");
    try (FileInputStream fis = new FileInputStream(file)) {
      byte[] publicKeyBytes = new byte[(int) file.length()];
      fis.read(publicKeyBytes);

      String publicKeyTrim = new String(publicKeyBytes).replaceAll("[\\n\\r]", "").trim();
      byte[] publicKey64 = Base64.getDecoder().decode(publicKeyTrim);

      KeyFactory keyFactory = KeyFactory.getInstance("EC");
      X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKey64);

      return keyFactory.generatePublic(keySpec);
    } catch(IOException e) {
      throw new IOException("Error al leer el archivo de la llave pública", e);
    }
  }
}
