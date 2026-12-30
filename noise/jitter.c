// Separates each ring's own jitter from what all rings do together.
//
//   gcc -O3 -march=native -fopenmp -o jitter noise/jitter.c -lm
//   jitter FILE.hex ...        restart runs from noise/capture.tcl
//   jitter --test RHO COMMON   made-up data: own jitter and shared jitter, in
//                              ring periods, to check the method
//
// Model: at each restart one unknown number g (supply or clock moving all rings)
// decides every ring's chance of a one, p_r(g). g and the curves are fitted by
// expectation maximisation. As g grows a ring's curve goes through its edges: the
// distance between two edges is half a period, and their width is the ring's own
// jitter. Result: own jitter / period ("rho") per ring.
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { R = 64, G = 400, MAX = 65536, USE = 16384, ITER = 160 };
static uint64_t x[MAX];
static double p[R][G], prior[G], post[USE][G];

static double gauss(void) {
  double u = drand48(), v = drand48();
  return sqrt(-2 * log(u + 1e-300)) * cos(2 * M_PI * v);
}

static int by_value(const void *a, const void *b) {
  double d = *(const double *)a - *(const double *)b;
  return (d > 0) - (d < 0);
}

static void fit(const char *name, int n) {
  if (n > USE) n = USE;
  // Start: order the restarts along the direction in which rings vary together
  double mean[R] = {0}, w[R], *s = malloc(n * sizeof *s), *sorted = malloc(n * sizeof *s);
  for (int k = 0; k < n; k++)
    for (int r = 0; r < R; r++) mean[r] += (double)(x[k] >> r & 1) / n;
  for (int r = 0; r < R; r++) w[r] = gauss();
  for (int it = 0; it < 60; it++) {
    double next[R] = {0}, len = 0;
    for (int k = 0; k < n; k++) {
      double a = 0;
      for (int r = 0; r < R; r++) a += w[r] * ((double)(x[k] >> r & 1) - mean[r]);
      s[k] = a;
      for (int r = 0; r < R; r++) next[r] += a * ((double)(x[k] >> r & 1) - mean[r]);
    }
    for (int r = 0; r < R; r++) len += next[r] * next[r];
    for (int r = 0; r < R; r++) w[r] = next[r] / sqrt(len);
  }
  memcpy(sorted, s, n * sizeof *s);
  qsort(sorted, n, sizeof *s, by_value);
#pragma omp parallel for
  for (int k = 0; k < n; k++) {
    int lo = 0, hi = n;
    while (lo < hi) { int m = (lo + hi) / 2; if (sorted[m] < s[k]) lo = m + 1; else hi = m; }
    double at = (double)lo / n * G;
    for (int g = 0; g < G; g++) post[k][g] = exp(-(g - at) * (g - at) / (2 * 8.0 * 8.0));
  }
  double like = 0;
  for (int it = 0; it < ITER; it++) {
    // Curves from the guesses, smoothed less and less
    double width = it < 100 ? 6.0 * pow(0.95, it) + 1.0 : 1.0;
    static double num[R][G], den[G];
    memset(num, 0, sizeof num);
    memset(den, 0, sizeof den);
#pragma omp parallel for schedule(static)
    for (int g = 0; g < G; g++)
      for (int k = 0; k < n; k++) {
        double q = post[k][g];
        den[g] += q;
        for (uint64_t v = x[k]; v; v &= v - 1) num[__builtin_ctzll(v)][g] += q;
      }
    int reach = (int)(3 * width) + 1;
#pragma omp parallel for
    for (int r = 0; r < R; r++)
      for (int g = 0; g < G; g++) {
        double a = 0.5 * 0.01, b = 0.01;
        for (int d = -reach; d <= reach; d++) {
          if (g + d < 0 || g + d >= G) continue;
          double q = exp(-d * d / (2 * width * width));
          a += q * num[r][g + d];
          b += q * den[g + d];
        }
        p[r][g] = fmin(fmax(a / b, 1e-4), 1 - 1e-4);
      }
    static double one[R][G], none[G];
    for (int g = 0; g < G; g++) {
      none[g] = 0;
      for (int r = 0; r < R; r++) {
        none[g] += log(1 - p[r][g]);
        one[r][g] = log(p[r][g] / (1 - p[r][g]));
      }
    }
    like = 0;
#pragma omp parallel for reduction(+ : like)
    for (int k = 0; k < n; k++) {
      double l[G], top = -1e300, sum = 0;
      for (int g = 0; g < G; g++) l[g] = none[g];
      for (uint64_t v = x[k]; v; v &= v - 1) {
        double *o = one[__builtin_ctzll(v)];
        for (int g = 0; g < G; g++) l[g] += o[g];
      }
      for (int g = 0; g < G; g++) if (l[g] > top) top = l[g];
      for (int g = 0; g < G; g++) sum += l[g] = exp(l[g] - top);
      for (int g = 0; g < G; g++) post[k][g] = l[g] / sum;
      like += top + log(sum / G);
    }
  }
  // Edges of every curve
  double rho[R * 20];
  int found = 0;
  for (int r = 0; r < R; r++) {
    double last = -1, last_width = 0;
    for (int g = 5; g < G - 5; g++) {
      if ((p[r][g] - 0.5) * (p[r][g + 1] - 0.5) > 0) continue;
      double at = g + (0.5 - p[r][g]) / (p[r][g + 1] - p[r][g]);
      // Slope at the edge of a Gaussian step: 1 / (sigma sqrt(2 pi))
      double slope = fabs(p[r][g + 3] - p[r][g - 3]) / 6;
      double sigma = 1 / (slope * sqrt(2 * M_PI));
      if (last >= 0 && at - last > 8 && found < R * 20)
        rho[found++] = (sigma + last_width) / 2 / (2 * (at - last));
      last = at;
      last_width = sigma;
    }
  }
  // How much of the rings' moving together the model has explained
  double before = 0, after = 0, h = 0;
  int pairs = 0;
  static double res[R][USE];
#pragma omp parallel for
  for (int k = 0; k < n; k++)
    for (int r = 0; r < R; r++) {
      double q = 0;
      for (int g = 0; g < G; g++) q += post[k][g] * p[r][g];
      res[r][k] = (double)(x[k] >> r & 1) - q;
    }
  for (int r = 0; r < R; r++)
    for (int k = 0; k < n; k++) {
      double q = (double)(x[k] >> r & 1) - res[r][k];
      h -= log2(fmax(q, 1 - q)) / n / R;
    }
  for (int a = 0; a < R; a++)
    for (int b = 0; b < a; b++) {
      double ab = 0, aa = 1e-9, bb = 1e-9, mab = 0;
      for (int k = 0; k < n; k++) {
        double xa = (double)(x[k] >> a & 1) - mean[a], xb = (double)(x[k] >> b & 1) - mean[b];
        mab += xa * xb;
        ab += res[a][k] * res[b][k];
        aa += res[a][k] * res[a][k];
        bb += res[b][k] * res[b][k];
      }
      double va = mean[a] * (1 - mean[a]), vb = mean[b] * (1 - mean[b]);
      if (va * vb < 1e-4 || aa < n * 1e-3 || bb < n * 1e-3) continue;
      before += fabs(mab / n / sqrt(va * vb));
      after += fabs(ab / sqrt(aa * bb));
      pairs++;
    }
  qsort(rho, found, sizeof *rho, by_value);
  printf("%-10s edges %3d  rho quarter/median/3-quarter %.4f %.4f %.4f  "
         "moving together %.3f -> %.3f  own min-entropy per ring %.3f  fit %.3f\n",
         name, found, found ? rho[found / 4] : 0, found ? rho[found / 2] : 0,
         found ? rho[found * 3 / 4] : 0, before / pairs, after / pairs, h, like / n);
  fflush(stdout);
  free(s);
  free(sorted);
}

int main(int argc, char **argv) {
  srand48(1);
  if (argc == 4 && !strcmp(argv[1], "--test")) {
    double rho = atof(argv[2]), common = atof(argv[3]), f[R], phase[R];
    for (int r = 0; r < R; r++) f[r] = 1 / (1 + 0.33 * (r % 3)) * (1 + 0.05 * gauss()), phase[r] = drand48();
    for (int k = 0; k < USE; k++) {
      double g = common * gauss();
      x[k] = 0;
      for (int r = 0; r < R; r++) {
        double t = f[r] * g + phase[r] + rho * gauss();
        x[k] |= (uint64_t)(t - floor(t) < 0.5) << r;
      }
    }
    fit(argv[2], USE);
    double h = 0;
    for (int i = 0; i < 100000; i++) {
      double at = (i + 0.5) / 100000, one = 0;
      for (int m = -3; m <= 3; m++)
        one += 0.5 * (erf((at - m) / rho / sqrt(2)) - erf((at - m - 0.5) / rho / sqrt(2)));
      h -= log2(fmax(one, 1 - one)) / 100000;
    }
    printf("%-10s common %.2f: true own min-entropy per ring %.3f\n", argv[2], common, h);
    return 0;
  }
  for (int i = 1; i < argc; i++) {
    FILE *f = fopen(argv[i], "r");
    int n = 0;
    while (f && n < MAX && fscanf(f, "%lx", &x[n]) == 1) n++;
    if (f) fclose(f);
    char *name = strrchr(argv[i], '/');
    if (n) fit(name ? name + 1 : argv[i], n);
  }
}
