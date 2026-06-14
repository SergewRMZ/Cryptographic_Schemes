#include "header.h"
int main() {
  int opt, p, escalar;
  generateECforECDSA(457);
  do {
    printf("\tElliptic Curve\n");
    printf("1. Quadratic Residues\n");
    printf("2. Generate a Elliptic Curve\n");
    printf("3. Determine if a point P belows in a elliptic curve\n");
    printf("4. Add points of a elliptic curve\n");
    printf("5. Double Point\n");
    printf("6. Multiply Point\n");
    printf("7. Generate all points\n");
    printf("8. Negative Point\n");
    printf("9. Diffie Hellman Elliptic Curve\n");
    printf("10. Generate DHEC shared key\n");
    printf("11. Generate public key of ECDSA\n");
    printf("12. Generate digital signature\n");
    printf("13. Verify digital signature\n");

    printf("Enter the option: ");
    scanf("%d", &opt);
    switch (opt) {
      case 1:
        printf("Enter a prime number: ");
        scanf("%d", &p);
        find_square_roots(p);
        break;

      case 2:
        printf("Enter a prime number: ");
        scanf("%d", &p);
        generate_elliptic_curve(p);
        break;

      case 3:
        EC *ec = (EC*) malloc(sizeof(EC));
        Point *point = (Point *) malloc(sizeof(Point));

        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Enter a point (x, y, z):\n");
        scanf("%d %d %d", &point->x, &point->y, &point->z);
        if(point_belongs_curve(ec, point)) printf("The point belongs in the Elliptic Curve\n");
        else printf("The point doesn't belong to the Elliptic Curve\n");

        free(ec);
        free(point);
        break;

      case 4:
        ec = (EC*) malloc(sizeof(EC));
        Point *P = (Point *) malloc(sizeof(Point));
        Point *Q = (Point *) malloc(sizeof(Point));

        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Point P:\n");
        scanf("%d %d %d", &P->x, &P->y, &P->z);
        printf("Point Q:\n");
        scanf("%d %d %d", &Q->x, &Q->y, &Q->z);

        if(point_belongs_curve(ec, P) && point_belongs_curve(ec, Q)) {
          printf("The points belongs in the Elliptic Curve\n");
          Point R = add_points(P, Q, ec);
          printf("Result: (%d, %d, %d)\n", R.x, R.y, R.z);
        }

        free(P);
        free(Q);
        free(ec);
        break;

      case 5:
        ec = (EC*) malloc(sizeof(EC));
        P = (Point *) malloc(sizeof(Point));
        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Point P: ");
        scanf("%d %d %d", &P->x, &P->y, &P->z);
        if(point_belongs_curve(ec, P)) {
          printf("The point belongs in the Elliptic Curve\n");
          Point R = double_point(P, ec);
          printf("Result: (%d, %d, %d)\n", R.x, R.y, R.z);
        }

        else {
          printf("The point doesn't belongs in the Elliptic Curve\n");
        }

        break;
      case 6: 
        ec = (EC*) malloc(sizeof(EC));
        P = (Point *) malloc(sizeof(Point));
        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Point P (x, y, z): ");
        scanf("%d %d %d", &P->x, &P->y, &P->z);
        printf("Enter de escalar n: ");
        scanf("%d", &escalar);
        if(point_belongs_curve(ec, P)) {
          printf("The point G belongs in the Elliptic Curve\n");
          Point R = multiply_point(escalar, P, ec);

          printf("Result: (%d, %d, %d)\n", R.x, R.y, R.z);
        }

        else printf("The point G doesn't belongs in the Elliptic Curve\n");
        break;

      case 7:
        ec = (EC*) malloc(sizeof(EC));
        P = (Point *) malloc(sizeof(Point));
        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Generator G: ");
        scanf("%d %d %d", &P->x, &P->y, &P->z);

        if(point_belongs_curve(ec, P)) {
          printf("The point G belongs in the Elliptic Curve\n");
          generateAllPoints(P, ec);
        }

        else printf("The point G doesn't belongs in the Elliptic Curve\n");
        break;

      case 8:
        ec = (EC*) malloc(sizeof(EC));
        P = (Point *) malloc(sizeof(Point));
        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Point P: ");
        scanf("%d %d %d", &P->x, &P->y, &P->z);
        Point R = negative_point(P, ec);
        printf("-P is: %d %d %d\n", R.x, R.y, R.z);
        break;

      case 9:
        ec = (EC *) malloc(sizeof(EC));
        P = (Point *) malloc(sizeof(Point));
        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Enter the generator G:\n");
        scanf("%d %d %d", &P->x, &P->y, &P->z);
        int cardinality = determineCardinality(P, ec);
        if(cardinality) {
          int ka = 0;
          printf("Enter the Ka:\n");
          scanf("%d", &ka);
          if (ka > 0 && ka < cardinality) {
            Point R = multiply_point(ka, P, ec);
            printf("(%d %d %d)\n", R.x, R.y, R.z);
          }
        }
        break;

      case 10:
        ec = (EC *) malloc(sizeof(EC));
        P = (Point *) malloc(sizeof(Point));
        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);
        printf("Enter the public Key:\n");
        scanf("%d %d %d", &P->x, &P->y, &P->z);
        printf("Enter the Ka:\n");
        int ka = 0;
        scanf("%d", &ka);
        Point message = multiply_point(ka, P, ec);
        printf("The shared key is: (%d %d %d)\n", message.x, message.y, message.z);
        break;

      // Key generation ECDSA
      case 11:
        ec = (EC *) malloc(sizeof(EC));
        P = (Point *) malloc(sizeof(Point));
        int q, d;

        printf("Enter the parameters of the Elliptic Curve (a, b, p):\n");
        scanf("%d %d %d", &ec->a, &ec->b, &ec->p);

        printf("Enter the generator:\n");
        scanf("%d %d %d", &P->x, &P->y, &P->z);
        if(!point_belongs_curve(ec, P)) {
          printf("The point doesnt belongs in the elliptic curve\n");
          break;
        }
        
        printf("Enter the order of the generator:\n");
        scanf("%d", &q);

        printf("Enter the private key:\n");
        scanf("%d", &d);
        if(d > 0 && d < q) {
          genPairOfKeysECDSA(ec, P, q, d);
        }
        break;

      // Digital Signature Generation
      case 12: 
        char msg[256]; 
        ec = (EC*) malloc(sizeof(EC));
        P = (Point*) malloc(sizeof(Point));
        Q = (Point*) malloc(sizeof(Point));

        printf("Enter a message: ");
        getchar();
        fgets(msg, sizeof(msg), stdin);

        size_t len = strlen(msg);
        if (len > 0 && msg[len - 1] == '\n') {
          msg[len - 1] = '\0';
        }

        readParametersOfECDSA(ec, P, Q, &q);

        unsigned int h = hash(msg, q);
        printf("Hash: %d\n", h);
        srand(time(NULL));
        int ke = rand() % q;
        printf("Ke: %d\n", ke);

        printf("Enter the private Key: ");
        scanf("%d", &d);
    
        Point signature = signatureGeneration(ec, P, ke, q, d, h);
        printf("Signature Generated:\n");
        printf("r = %d\n", signature.x);
        printf("s = %d\n", signature.y);
    
        break;
    
      // Digital Signature Verification
        case 13:
          int r, s;
          Point *stre = (Point *) malloc(sizeof(Point));
          ec = (EC*) malloc(sizeof(EC));
          P = (Point*) malloc(sizeof(Point));
          Q = (Point*) malloc(sizeof(Point));

          readParametersOfECDSA(ec, P, Q, &q);
          
          printf("Enter the h(x): ");
          scanf("%d", &h);

          printf("Enter the digital signature (r, s): ");
          scanf("%d %d", &r, &s);
          stre->x = r;
          stre->y = s;
          stre->z = 1;

          if(signatureVerification(ec, P, Q, q, h, stre)) {
            printf("The digital signature is valid\n");
          }

          else printf("The digital signature doesnt valid\n");
          break;
    

      default:
        break;
    }

    system("pause");
    system("cls");
  } while(opt != 0);
}