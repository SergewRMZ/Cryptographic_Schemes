package escom.rsa_crt;

import java.math.BigInteger;

public class PrivateKeyCRT {
  BigInteger d;
  BigInteger p;
  BigInteger q;
  
  public PrivateKeyCRT(BigInteger d, BigInteger p, BigInteger q) {
    this.d = d;
    this.p = p;
    this.q = q;
  }
}
