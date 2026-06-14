#include "header.h"

/** Function that checks if a number is prime */
int isPrime(int numero) {
  if(numero <= 1) return 0;

  for(int i = 2; i * i <= numero; i++) {
    if(numero % i == 0) {
      return 0;
    }
  }
  return 1;
}

/** Function that find square_roots set.*/
void find_square_roots(int p) {
  if(p < 3) {
    printf("Input must be a prime number greater than or equal to 3.\n");
    return;
  }

  if(!isPrime(p)) return;

  for(int i = 1; i < (p / 2) + 1; i++) {
    int res = (i * i) % p;
    int inv = p - (i % p);
    printf("%d\t %d %d\n", res, i, inv);
  }
}

// Function that determines if is a non-singular function.
int nonSingular(int a, int b, int p) {
  int delta = (4 * a * a * a + 27 * b * b) % p;
  return (delta != 0) ? 1 : 0;
}

EC generate_elliptic_curve(int p) {
  if(p < 3) {
    printf("Input must be a prime number greater than or equal to 3.\n");
    EC ec = {0, 0, 0};
    return ec;
  }

  if(!isPrime(p)) {
    EC ec = {0, 0, 0};
    return ec;
  }

  srand(time(NULL));
  int a, b;
  do {
    a = rand() % p;
    b = rand() % p;
  } while(!nonSingular(a, b, p));

  EC ec = {a, b, p};
  return ec;
  printf("Elliptic curve parameters: a = %d, b = %d (mod %d)\n", a, b, p);
}

/**
 * This function takes as input the parameters of a non-singular function and a point of three coordinates
 * P = (x, y, z) and determines whether P e E or not.
 */

int point_belongs_curve(EC *ec, Point *p) {
  if(!nonSingular(ec->a, ec->b, ec->p)) {
    printf("The curve is singular");
    return 0;
  }

  if(p->x == 0 && p->y == 1 && p->z == 0) return 1;
  if(p->z != 1) return 0;

  int left = (p->y * p->y) % ec->p; // Dermines equality left
  int right = (p->x * p->x * p->x + ec->a * p->x + ec->b) % ec->p; // Determines equality right

  return (left == right);
}