package escom.rsa;

import com.formdev.flatlaf.FlatLightLaf;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Base64;
import java.util.Scanner;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

public class App {
  public static final Scanner input = new Scanner(System.in);
  
  public static void main(String args[]) throws Exception {
    int option = 0;
    SwingUtilities.invokeLater(() -> {
      try {
        FlatLightLaf.setup();
        UIManager.setLookAndFeel(new FlatLightLaf());
      } catch (Exception e) {
        e.printStackTrace();
      }
    });
    
    do {
      System.out.println("\tRSA ALGORITHM");
      System.out.println("1. Key pair RSA");
      System.out.println("2. Encrypt message");
      System.out.println("3. Decrypt message");
      System.out.println("\t AES GCM ALGORITHM");
      System.out.println("4. Generate key");
      System.out.println("5. Encrypt file");
      System.out.println("6. Decrypt file");
      System.out.println("\nSelect the option: ");
      option = input.nextInt();
      input.nextLine();
      
      menu(option);
    } while(option != -1);
  }
  
  public static void menu(int option) throws Exception {
    switch (option) {
      case 1:
        System.out.println("Enter your name: ");
        String username = input.nextLine();
        RSA.generateKeyPair(username);
        break;
        
      case 2:
        cipher();
        break;
        
      case 3:
        descipher();
        break;
        
      case 4:
        generateKeyAES();
        System.out.println("KEY GENERATED");
        break;
        
      case 5:
        cipherAES();
        System.out.println("FILE ENCRYPTED");
        break;
        
      case 6:
        decipherAES();
        System.out.println("FILE DECRYPTED");
        break;
        
      default:
        throw new AssertionError();
    }
  }
  
  public static void cipher() throws Exception {
    File messageFile = FileUtils.openFile("Selecciona el mensaje");
    String filename = messageFile.getName();
    filename = filename.replace(".txt", "");
    byte[] messageBytes = FileUtils.readFile(messageFile);
    
    File publicKeyFile = FileUtils.openFile("Select the public key RSA");
    BigInteger[] key = RSA.readPublicKey(publicKeyFile);
    BigInteger e = key[0];
    BigInteger n = key[1];

    RSA.encryptFile(e, n, messageBytes, filename);
  }
  
  public static void descipher() throws Exception {
    File encryptedFile = FileUtils.openFile("Selecciona el mensaje cifrado");
    String filename = encryptedFile.getName();
    
    byte[] msgbytes = FileUtils.readFile(encryptedFile);
    BigInteger c = new BigInteger(1, Base64.getDecoder().decode(msgbytes));
    
    File privateKeyFile = FileUtils.openFile("Select the private key RSA");

    BigInteger[] privateKey = RSA.readPrivateKey(privateKeyFile);
    BigInteger d = privateKey[0];
    BigInteger n = privateKey[1];
    
    RSA.decryptFile(d, n, c, filename);
  }
  
  public static void generateKeyAES() throws Exception {
    byte[] aesKey = AES_CBC.generateAesKey(128);
    FileUtils.saveBytesToFile("KeyAES", aesKey);
  }
  
  public static void cipherAES() throws Exception {
    File file = FileUtils.openFile("Select the file to encrypt");
    String filename = file.getName();
    
    byte[] fileContent = FileUtils.readFile(file);
    File keyAesWrapped = FileUtils.openFile("Select the AES-key");
    
    byte[] keyAesBytes = FileUtils.readFile(keyAesWrapped);
    
    AES_CBC.encryptCBC(keyAesBytes, fileContent, filename);
  }
  
  public static void decipherAES() throws Exception {
    File aesKeyFile = FileUtils.openFile("Select the AES-key");
    byte[] aesKeyGCM = FileUtils.readFile(aesKeyFile);
    AES_CBC.decryptCBC(aesKeyGCM);
  }
}
