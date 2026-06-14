#ifndef HEADER_H
#define HEADER_H


#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
typedef struct EC {
  int a;
  int b;
  int p;
} EC;

typedef struct Point {
  int x;
  int y;
  int z;
} Point;

typedef struct Kpub {
  EC ec;
  int q;
  Point A;
  Point B;
} Kpub;

typedef struct Kpriv {
  int d;
} Kpriv;

int isPrime(int numero);
void find_square_roots(int p);
int nonSingular(int a, int b, int p);
EC generate_elliptic_curve(int p);
int point_belongs_curve(EC *ec, Point *point);

// point.functions.c
int extended_euclidean(int a, int b, int *x, int *y);
int mod_inv(int a, int p);


Point add_points(Point *P, Point *Q, EC *ec);
Point negative_point(Point *P, EC *ec);
Point double_point(Point *P, EC *ec);
void generateAllPoints(Point *P, EC *ec);
Point multiply_point(int n, Point *P, EC *ec);
int determineCardinality(Point *P, EC *ec);


// For search an elliptic curve to ecdsa.
int is_quadratic_residue(int n, int p);
Point find_first_point(EC *ec);
void generateECforECDSA(int p);

// ECDSA.c
int signatureVerification (EC *ec, Point *A, Point *B, int q, unsigned int hash, Point *signature);
Point signatureGeneration (EC *ec,  Point *A, int ke, int q, int d, unsigned int hash);
unsigned int hash(const char *message, int q);
int readParametersOfECDSA (EC *ec, Point *G, Point *B, int *q);
void genPairOfKeysECDSA(EC *ec, Point *G, int q, int d);

#endif