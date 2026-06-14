package escom.rsa_crt;

import com.formdev.flatlaf.FlatLightLaf;
import java.io.File;
import java.math.BigInteger;
import java.util.Base64;
import java.util.Scanner;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

import javax.swing.SwingUtilities;
import javax.swing.UIManager;

public class App {
  public static Scanner input = new Scanner(System.in);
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
      System.out.println("\tRSA Chinese Remainder Theorem (CRT)");
      System.out.println("1. Key pair RSA CRT");
      System.out.println("2. Signature Generation");
      System.out.println("3. Signature Verification");
      
      System.out.println("Select the option");
      option = input.nextInt();
      input.nextLine();
      
      menu(option);
    } while(option != -1);
    
  }
  
  public static void menu (int option) throws Exception {
    switch (option) {
      case 1:
        System.out.println("Enter your name: ");
        String username = input.nextLine();
        int bitlength = bitLength();
        RSA_CRT.generateKeyPair(username, bitlength);
        break;
        
      case 2:
        signatureGeneration();
        break;
        
      case 3:
        verifySignature();
        break;
        
      default:
        throw new AssertionError();
    }
  }
  
  public static void signatureGeneration () throws Exception {
    File file = FileUtils.openFile("Select a file to sign");
    byte[] fileContent = FileUtils.readFile(file);

    String filename = file.getName();
    int index = filename.lastIndexOf(".");
    if(index > 0) filename = filename.substring(0, index);

    File privateKeyFile = FileUtils.openFile("Select the private key");
    PrivateKeyCRT privateKeyCRT = RSA_CRT.readPrivateKey(privateKeyFile);

    byte[] hash = RSA_CRT.hashSHA256(fileContent);
    BigInteger signature = RSA_CRT.signCRT(privateKeyCRT.d, privateKeyCRT.p, privateKeyCRT.q, hash);
    String signatureB64 = Base64.getEncoder().encodeToString(signature.toByteArray());
    FileUtils.saveToFile(filename + ".sig", signatureB64);
    System.out.println("Signature generated correctly");
  }
  
  public static void verifySignature() throws Exception {
    File file = FileUtils.openFile("Select the file to verify");
    byte[] fileContent = FileUtils.readFile(file);
    
    String filename = file.getName();
    filename = filename.replace(".sig", "");
    
    File fileSignature = FileUtils.openFile("Select the digital signature");
    byte[] signatureB64 = FileUtils.readFile(fileSignature);
    byte[] signature = Base64.getDecoder().decode(signatureB64);
    
    
    File publicKeyFile = FileUtils.openFile("Select the public key");
    PublicKeyCRT publicKeyCRT = RSA_CRT.readPublicKey(publicKeyFile);
    
    byte[] hash = RSA_CRT.hashSHA256(fileContent);
    if(RSA_CRT.verifyCRT(publicKeyCRT.e, publicKeyCRT.n, signature, hash)) {
      System.out.println("SIGNATURE VERIFIED SUCCESSFULLY");
    } else {
      System.out.println("SIGNATURE VERIFICATION FAILED");
    }
  }
  
  public static int bitLength() {
    int option = 0;
    
    System.out.println("\t1. 64");
    System.out.println("\t2. 128");
    System.out.println("\t3. 512");
    System.out.println("\tSelect the bit length");
    
    option = input.nextInt();
    int bit_length = 0;
    
    switch (option) {
      case 1:
        bit_length = 64;
        break;
        
      case 2:
        bit_length = 128;
        break;
        
      case 3:
        bit_length = 512;
        break;
        
      default:
        throw new AssertionError();
    }
    
    return bit_length;
  }
}

