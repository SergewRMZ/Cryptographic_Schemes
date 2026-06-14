package escom.ecdsa;
import com.formdev.flatlaf.FlatLightLaf;
import java.io.File;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.Scanner;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

public class App {
  public static void main(String args[]) throws Exception {
    SwingUtilities.invokeLater(() -> {
      try {
        FlatLightLaf.setup();
        UIManager.setLookAndFeel(new FlatLightLaf());
        init();
      } catch (Exception e) {
        e.printStackTrace();
      }
    });
  }
  
  public static void init() throws Exception {    
    Scanner input = new Scanner(System.in);
    String curve = null;
    String mac_algorithm = null;
    
    while(true) {
      int option;
      System.out.println("1. Generate keys pair");
      System.out.println("2. Digital Signature (ECDSA)");
      System.out.println("3. Digital Signature Verification (ECDSA)");
      System.out.println("4. Generate keys pair (ECDH)");
      System.out.println("5. Generate shared key (ECDH)");
      System.out.println("6. Encrypt File (AES-GCM)");
      System.out.println("7. Decrypt File (AES-GCM)");
      System.out.println("8. Generate MAC key (HMAC, CMAC, KMAC)");
      System.out.println("9. Generate tag (HMAC, CMAC, KMAC)");
      System.out.println("10. Verify tag (HMAC, CMAC, KMAC)");
      System.out.println("Ingrese una opción: ");

      option = input.nextInt();
      
      if(option == -1) {
        System.out.println("Saliendo...");
        break;
      }
      
      switch (option) {
        case 1:
          curve = selectCurve(input);
          ECDSA.generateKeysECDSA(curve);
          System.out.println("Par de llaves generado.");
          break;

        case 2:
          File fileToSign = FileUtils.openFile("Selecciona el archivo a firmar:");
          if (fileToSign != null) {
              byte[] fileContent = FileUtils.readFile(fileToSign);
              byte[] hash = ECDSA.hash_SHA_256(fileContent);
              System.out.println("Hash generado: " + Base64.getEncoder().encodeToString(hash));
              PrivateKey privateKey = KeyUtils.loadPrivateKey("private_key_ECDSA_" + curve);
              ECDSA.signFile(hash, privateKey);
              System.out.println("Archivo firmado con éxito.");
          }
          break;

        case 3:
          File fileToVerify = FileUtils.openFile("Selecciona el archivo para verificar la firma:");
          if (fileToVerify != null) {
              byte[] fileContent = FileUtils.readFile(fileToVerify);
              byte[] hash = ECDSA.hash_SHA_256(fileContent);

              PublicKey publicKey = KeyUtils.loadPublicKey();
              if (ECDSA.verifySignature(hash, publicKey)) {
                  System.out.println("Firma digital verificada con éxito.");
              } else {
                  System.out.println("La firma digital NO es válida.");
              }
          }
          break;
          
        case 4:
          curve = selectCurve(input);
          ECDH.generatePublicKey(curve);
          System.out.println("Llave pública generada ECDH");
          break;
          
        case 5:
          if(curve == null) {
            curve = selectCurve(input);
          }
          
          PublicKey publicKey = KeyUtils.loadPublicKey();
          PrivateKey privateKey = KeyUtils.loadPrivateKey("private_key_ECDH_" + curve);

          byte[] sharedKey = ECDH.generateSharedKey(privateKey, publicKey);
          byte[] sharedKey_sha256 = ECDSA.hash_SHA_256(sharedKey);
          String sharedKey_sha256_b64 = Base64.getEncoder().encodeToString(sharedKey_sha256);
          System.out.println("Stored shared key: " + sharedKey_sha256_b64);
          
          input.nextLine();
          System.out.print("Ingresa el nombre del archivo para guardar la llave compartida: ");
          String fileName = input.nextLine();
          FileUtils.saveToFile(fileName + curve, sharedKey_sha256_b64);
          System.out.println("Llave compartida derivada con SHA-256 y almacenada como shared_key_ECDH_" + curve);
          break;
          
        case 6:
          byte[] aesKeyGCM = AES_GCM.readKeyAesGCM();
          File fileToEncrypt = FileUtils.openFile("Selecciona el archivo para cifrar:");
          String filename = fileToEncrypt.getName();
          
          if(fileToEncrypt != null) {
            byte[] content = FileUtils.readFile(fileToEncrypt);
            AES_GCM.encryptGCM(aesKeyGCM, content, filename);
            System.out.println("ARCHIVO CIFRADO CORRECTAMENTE");
          }
          break;
          
        case 7:
          AES_GCM.decryptGCM();
          System.out.println("ARCHIVO DESCIFRADO CORRECTAMENTE");
          break;
          
        case 8:
          mac_algorithm = selectMACAlgorithm(input);
          MAC.generateKeyForMAC(mac_algorithm);
          System.out.println("Llave generada para el algoritmo " + mac_algorithm);
          break;
          
        case 9:
          if(mac_algorithm == null) {
            mac_algorithm = selectMACAlgorithm(input);
          }
          
          File message = FileUtils.openFile("Select the message:");
          if(message != null) {
            byte[] fileContent = FileUtils.readFile(message);
            byte[] keyMAC = MAC.loadDataMAC(true);
            MAC.generateTag(fileContent, keyMAC, mac_algorithm);
          }
          break;
          
        case 10:
          if(mac_algorithm == null) {
            mac_algorithm = selectMACAlgorithm(input);
          }
          
          File messageToVerify = FileUtils.openFile("Select the message to verify:");
          if(messageToVerify != null) {
            byte[] fileContent = FileUtils.readFile(messageToVerify);
            byte[] keyBytesReceived = MAC.loadDataMAC(true);
            byte[] tag = MAC.loadDataMAC(false);
            if(MAC.verifyTag(fileContent, keyBytesReceived, mac_algorithm, tag)) {
              System.out.println("THE TAG IS VALID");
            } else {
              System.out.println("THE TAG IS NOT VALID");
            }
          }
          break;
      }
    }
  }
  
  public static String selectMACAlgorithm (Scanner input) {
    System.out.println("Seleccione el algoritmo");
    System.out.println("1. HMAC");
    System.out.println("2. CMAC");
    System.out.println("Ingrese la opción deseada: ");
    int macOption = input.nextInt();
    String algorithm = "";
     
    switch (macOption) {
      case 1:
        algorithm = "HMAC";
        break;
      
      case 2:
        algorithm = "CMAC";
        break;
        
      default:
        throw new AssertionError();
    }
    
    return algorithm;
  }
  
  public static String selectCurve(Scanner input) {
    System.out.println("Seleccione una curva:");
    System.out.println("1. secp256r1");
    System.out.println("2. secp384r1");
    System.out.println("3. secp521r1");
    System.out.println("4. secp224r1");
    System.out.print("Ingrese la opción de la curva: ");
    int curveOption = input.nextInt();
    String curveName = "";

    switch (curveOption) {
      case 1:
        curveName = "secp256r1";
        break;

      case 2:
        curveName = "secp384r1";
        break;

      case 3:
        curveName = "secp521r1";
        break;

      case 4:
        curveName = "secp224r1";
        break;

      default:
        throw new AssertionError();
    }
    
    return curveName;
  }
}
