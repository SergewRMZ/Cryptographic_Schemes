package escom.rsa_oaep;

import com.formdev.flatlaf.FlatLightLaf;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;

public class App {
  public static void main(String args[]) throws Exception {
    SwingUtilities.invokeLater(() -> {
      try {
        FlatLightLaf.setup();
        UIManager.setLookAndFeel(new FlatLightLaf());
        Main.getInstance().setVisible(true);
      } catch (Exception e) {
        e.printStackTrace();
      }
    });
  }
}
