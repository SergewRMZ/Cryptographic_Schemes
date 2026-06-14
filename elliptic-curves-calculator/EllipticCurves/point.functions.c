#include "header.h"

int extended_euclidean(int a, int b, int *x, int *y) {
  if(b == 0) {
    *x = 1;
    *y = 0;
    return a;
  }

  int x1, y1;
  int gcd = extended_euclidean(b, a % b, &x1, &y1);
  *x = y1;
  *y = x1 - y1 * (a / b);
  return gcd;
}


int mod_inv(int a, int p) {
  int x, y;

  // When (X2 - X1) < 0 || 2y1 < 0
  if(a < 0) {
    a = p - (-a % p);
  }

  int gcd = extended_euclidean(a, p, &x, &y);
  if(gcd != 1) {
    return -1;
  }

  int inv = (x % p + p) % p; 
  return inv;
}


Point createPoint(int x, int y, int z, EC *ec) {
  Point *P = (Point *) malloc(sizeof(Point));
  if(x < 0) x = ec->p + x;
  if(y < 0) y = ec->p + y;
  P->x = x; 
  P->y = y; 
  P->z = z;
  return *P;
}

Point add_points(Point *P, Point *Q, EC *ec) {
  int lambda = 0;
  if (P->z == 0) {
    return *Q;
  }

  else if (Q->z == 0) {
    return *P;
  }

  else if(P->y < 0) negative_point(P, ec);
  else if(Q->y < 0) negative_point(Q, ec);

  // When the add is Infinity Point
  if(P->x == Q->x && (P->y + Q->y) % ec->p == 0) {
    return createPoint(0, 1, 0, ec);
  }

  lambda = ((Q->y - P->y) * mod_inv(Q->x - P->x, ec->p)) % ec->p;
  int x = (lambda * lambda - P->x - Q->x) % ec->p;
  int y = (lambda * (P->x - x) - P->y) % ec->p;
  return createPoint(x, y, 1, ec);
}

Point negative_point(Point *P, EC *ec) {
  if(point_belongs_curve(ec, P)) {
    if(P->x == 0 && P->y == 1 && P->z == 0) {
      return *P;
    }

    if(P->y < 0)
      P->y = (-1*P->y + ec->p) % ec->p;
    else P->y = P->y - ec->p;
    return *P;
  }
}

Point double_point(Point *P, EC *ec) {
  int lambda = 0;
  if(P->z == 0) {
    return *P;
  }

  lambda = ((3 * P->x * P->x + ec->a) * mod_inv(2 * P->y, ec->p)) % ec->p;
  int x = (lambda * lambda - 2 * P->x) % ec->p;
  int y = (lambda * (P->x - x) - P->y) % ec->p;
  return createPoint(x, y, 1, ec);
}

void generateAllPoints(Point *P, EC *ec) {
  Point current = *P;
  int n = 1;
  printf("Point %d: (%d, %d, %d)\n", n, current.x, current.y, current.z);

  while(1) {
    n++;
    current = multiply_point(n, P, ec);
    printf("Point %d: (%d, %d, %d)\n", n, current.x, current.y, current.z);
    if(current.x == 0 && current.y == 1 && current.z == 0) break;
  }
}

int determineCardinality(Point *P, EC *ec) {
  Point current = *P;
  int n = 1;
  while(1) {
    n++;
    current = multiply_point(n, P, ec);
    if(current.x == 0 && current.y == 1 && current.z == 0) break;
  }
  return n;
}

Point multiply_point(int n, Point *P, EC *ec) {
  Point result = {0, 1, 0};
  Point aux = *P;

  while(n > 0) {
    if(n % 2 == 1) {
      result = add_points(&result, &aux, ec);
    }

    aux = double_point(&aux, ec);
    n /= 2;
  }

  return result;
}

int is_quadratic_residue(int n, int p) {
  for(int y = 0; y < p; y++) {
    if((y * y) % p == n)
      return y; 
  }
  return -1; 
}

Point find_first_point(EC *ec) {
  int x, y;
  srand(time(NULL));

  do {
    x = rand() % ec->p;
    int rhs = (x*x*x + ec->a * x + ec->b) % ec->p;
    if(rhs < 0) rhs += ec->p;
    
    y = is_quadratic_residue(rhs, ec->p);
  } while(y == -1);

  return createPoint(x, y, 1, ec);
}

void generateECforECDSA(int p) {
  if(!isPrime(p)) return;
  EC ec;
  int q;
  Point point;
  
  do {
    ec = generate_elliptic_curve(p);
    point = find_first_point(&ec);   
    q = determineCardinality(&point, &ec);
    isPrime(q);
  } while(!isPrime(q));
  
  printf("a = %d, b = %d p = %d\n", ec.a, ec.b, ec.p);
  printf("Generator: (%d %d %d)\n", point.x, point.y, point.z);
  printf("Order: %d\n", q);
}
