#include <stdio.h>

int main () {
  printf("Sizeof unsigned int: %zu\n", sizeof(unsigned int));
}

unsigned int gf2n_multiplication(unsigned int a, unsigned int b) {
  unsigned int result = 0;

  while (b) {
      if (b & 1) {
          result ^= a;
      }
      a = a << 1; 
      b = b >> 1;  // vamos al siguiente bit de b
  }

  return result;
}