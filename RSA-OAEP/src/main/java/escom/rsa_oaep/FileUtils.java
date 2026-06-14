package escom.rsa_oaep;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.PrintWriter;
import javax.swing.JFileChooser;
import javax.swing.JFrame;

public class FileUtils {
  
  // Permite seleccionar un archivo
  public static File openFile(String message) {
    JFrame frame = new JFrame();
    frame.setVisible(false);

    File dir = new File("C:\\Users\\serge\\OneDrive\\Escritorio\\ESCOM\\7 Semestre\\Selected Topics Cryptography\\RSA_OAEP");
    JFileChooser fileChooser = new JFileChooser();
    fileChooser.setDialogTitle(message);
    fileChooser.setCurrentDirectory(dir);
    int result = fileChooser.showOpenDialog(frame);
    frame.dispose();

    if(result == JFileChooser.APPROVE_OPTION) {
      return fileChooser.getSelectedFile();
    } else {
      System.out.println("No se seleccionó ningún archivo");
      return null;
    }
  }
  
  public static byte[] readFile(File file) throws Exception {
    int bytes = (int) file.length();
    byte[] fileContent = new byte[bytes];

    try (FileInputStream fis = new FileInputStream(file)) {
        int read = fis.read(fileContent);
        if (read != bytes) {
            throw new Exception("File was not fully read.");
        }
    }

    return fileContent;
  }
  
  public static void saveToFile(String filename, String key) {
    try (PrintWriter writer = new PrintWriter(new File(filename))) {
      writer.print(key);
    } catch (Exception e) {
      System.out.println("Error al guardar la llave en el archivo: " + e.getMessage());
    }
  }
  
  public static void saveBytesToFile(String filename, byte[] data) {
    File file = new File(filename);
    try (FileOutputStream fos = new FileOutputStream(file)) {
      fos.write(data);
      fos.flush();
    } catch (Exception e) {
    }
  }
}


