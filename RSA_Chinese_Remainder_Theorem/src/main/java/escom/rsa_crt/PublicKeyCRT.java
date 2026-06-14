package escom.rsa_crt;

import java.math.BigInteger;

public class PublicKeyCRT {
  BigInteger e;
  BigInteger n;
  
  public PublicKeyCRT(BigInteger e, BigInteger n) {
    this.e = e;
    this.n = n;
  }
}
