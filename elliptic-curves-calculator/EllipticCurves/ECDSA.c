#include "header.h"

Point signatureGeneration (EC *ec,  Point *A, int ke, int q, int d, unsigned int hash) {
  Point *R = (Point *) malloc(sizeof(Point));
  Point signature;
  *R = multiply_point(ke, A, ec);
  int r = R->x;
  int inv_ke = mod_inv(ke, q);
  int s = ((hash + d*r) * (inv_ke)) % q;
  
  
  signature.x = r;
  signature.y = s;
  signature.z = 1;

  free(R);
  return signature;
}

int signatureVerification (EC *ec, Point *A, Point *B, int q, unsigned int hash, Point *signature) {
  int w = mod_inv(signature->y, q);
  int u1 = w*hash % q;
  int u2 = w*signature->x % q;

  Point p1 = multiply_point(u1, A, ec);
  Point p2 = multiply_point(u2, B, ec);
  Point P = add_points(&p1, &p2, ec);
  printf("P = (%d %d %d)\n", P.x, P.y, P.z);
  if (P.x == signature->x % q) return 1;
  else return 0;
}

unsigned int hash(const char *message, int q) {
  unsigned int hash = 0;
  int i = 0;

  while (message[i] != '\0') {
    hash += message[i];               
    hash += (hash << 10);             
    hash ^= (hash >> 6);          
    i++;
  }

  hash += (hash << 3);
  hash ^= (hash >> 11);
  hash += (hash << 15);
  return hash % q;
}

int readParametersOfECDSA (EC *ec, Point *G, Point *B, int *q) {
  FILE *file;

  file = fopen("public_key.txt", "r");
  if(file == NULL) {
    printf("No se pudo abrir el archivo.\n", stderr);
    return -1;
  }

  fscanf(file, "%d, %d, %d, %d, (%d, %d, %d), (%d, %d, %d)", &ec->p, &ec->a, &ec->b, q, &G->x, &G->y, &G->z, &B->x, &B->y, &B->z);
  fclose(file);
  return 1;
}

/**
 * q is the cardinality
 * d is the private Key
 */
void genPairOfKeysECDSA(EC *ec, Point *G, int q, int d) {
  Point *B = (Point *) malloc(sizeof(Point));
  *B = multiply_point(d, G, ec);
  FILE *file;
  file = fopen("public_key.txt", "w");
  if(file == NULL) {
    fprintf(stderr, "No se pudo crear el archivo.\n");
    free(B);
    return;
  }

  fprintf(file, 
    "%d, %d, %d, %d, (%d, %d, %d), (%d, %d, %d)\n", 
    ec->p, ec->a, ec->b, q, G->x, G->y, G->z, B->x, B->y, B->z);

  fclose(file);
  free(B);
}





