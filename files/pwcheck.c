/*
 * Password Strength & Similarity Checker  (DSA mini-project, C)
 * ------------------------------------------------------------------
 * Data structures / algorithms used
 *   - Hash table with chaining (djb2)      : common-password lookup
 *   - Rabin-Karp rolling hash              : dictionary words inside a password,
 *                                            longest repeated substring
 *   - Binary search on answer length       : longest repeated substring in O(n log n)
 *   - Open-addressing hash table           : detect equal rolling-hash windows
 *   - KMP (failure function)               : keyboard patterns, repeated blocks
 *   - FNV-1a hashing + sorted arrays       : trigram fingerprints, Jaccard similarity
 *   - Dynamic programming                  : longest common substring (compare mode)
 *
 * PRIVACY: no password is ever written to disk or kept in plain text.
 * Session history = sorted arrays of 32-bit trigram hashes, in RAM only,
 * wiped on exit.
 *
 * Build:  gcc -O2 -Wall -Wextra -o pwcheck pwcheck.c -lm
 * Run  :  ./pwcheck          (menu)      ./pwcheck --demo   (sample run)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdint.h>
#include <stdarg.h>
#include <math.h>

#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

#define MAX_LEN      128
#define MAX_HISTORY  10
#define TABLE_SIZE   127
#define RK_BASE      256ULL
#define RK_MOD       1000000007ULL
#define RK_TABLE     512

/* ===================== utilities ===================== */

static void secure_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static uint32_t djb2(const char *s) {
    uint32_t h = 5381;
    while (*s) h = ((h << 5) + h) + (unsigned char)*s++;
    return h;
}

static uint32_t fnv1a(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= (unsigned char)s[i]; h *= 16777619u; }
    return h;
}

/* lowercase + undo common "leet speak" so P@ssw0rd is treated like password */
static void normalize(const char *in, char *out) {
    size_t i = 0;
    for (; in[i]; i++) {
        char c = (char)tolower((unsigned char)in[i]);
        switch (c) {
            case '@': case '4': c = 'a'; break;
            case '0': c = 'o'; break;
            case '1': case '!': c = 'i'; break;
            case '3': c = 'e'; break;
            case '$': case '5': c = 's'; break;
            case '7': c = 't'; break;
            default: break;
        }
        out[i] = c;
    }
    out[i] = '\0';
}

static int is_alpha_only(const char *s) {
    for (; *s; s++) if (!isalpha((unsigned char)*s)) return 0;
    return 1;
}

/* ===================== hash table (chaining) ===================== */

static const char *WORDS[] = {
    "password", "123456", "12345678", "123456789", "qwerty", "qwertyuiop", "abc123",
    "monkey", "letmein", "dragon", "111111", "baseball", "iloveyou", "trustno1",
    "sunshine", "master", "welcome", "shadow", "ashley", "football", "michael",
    "ninja", "mustang", "admin", "administrator", "login", "princess", "starwars",
    "whatever", "hello", "freedom", "batman", "superman", "summer", "winter",
    "spring", "autumn", "secret", "computer", "internet", "cricket", "chennai",
    "krishna", "tamil", "india", "college", "student", "google", "facebook",
    "pokemon", "liverpool", "arsenal", "charlie", "jordan", "hunter", "harley",
    "ranger", "buster", "thomas", "robert", "soccer", "hockey", "killer",
    "access", "flower", "passw0rd", "p@ssword", "changeme", "default", "test1234",
    NULL
};

typedef struct Node { char word[32]; struct Node *next; } Node;
static Node *table[TABLE_SIZE];

static void ht_insert(const char *w) {
    unsigned idx = djb2(w) % TABLE_SIZE;
    Node *n = (Node *)malloc(sizeof(Node));
    if (!n) return;
    strncpy(n->word, w, sizeof(n->word) - 1);
    n->word[sizeof(n->word) - 1] = '\0';
    n->next = table[idx];
    table[idx] = n;
}

static int ht_contains(const char *w) {
    for (Node *n = table[djb2(w) % TABLE_SIZE]; n; n = n->next)
        if (strcmp(n->word, w) == 0) return 1;
    return 0;
}

static void ht_free(void) {
    for (int i = 0; i < TABLE_SIZE; i++) {
        Node *n = table[i];
        while (n) { Node *t = n->next; free(n); n = t; }
        table[i] = NULL;
    }
}

static void init_dictionary(void) {
    for (int i = 0; WORDS[i]; i++) ht_insert(WORDS[i]);
}

/* ===================== KMP ===================== */

static void kmp_failure(const char *p, int m, int *fail) {
    fail[0] = 0;
    for (int i = 1, k = 0; i < m; i++) {
        while (k > 0 && p[i] != p[k]) k = fail[k - 1];
        if (p[i] == p[k]) k++;
        fail[i] = k;
    }
}

/* index of first occurrence of pat in text, or -1 */
static int kmp_search(const char *text, int n, const char *pat, int m) {
    if (m == 0 || m > n) return -1;
    int fail[MAX_LEN + 1];
    kmp_failure(pat, m, fail);
    for (int i = 0, k = 0; i < n; i++) {
        while (k > 0 && text[i] != pat[k]) k = fail[k - 1];
        if (text[i] == pat[k]) k++;
        if (k == m) return i - m + 1;
    }
    return -1;
}

/* smallest period of s; "abcabc" -> 3, "abcab" -> 3 (not a full repeat) */
static int smallest_period(const char *s, int n) {
    int fail[MAX_LEN + 1];
    kmp_failure(s, n, fail);
    return n - fail[n - 1];
}

/* ===================== Rabin-Karp ===================== */

static int rabin_karp(const char *text, const char *pat) {
    int n = (int)strlen(text), m = (int)strlen(pat);
    if (m == 0 || m > n) return -1;
    uint64_t hpow = 1, p = 0, t = 0;
    for (int i = 1; i < m; i++) hpow = hpow * RK_BASE % RK_MOD;
    for (int i = 0; i < m; i++) {
        p = (p * RK_BASE + (unsigned char)pat[i]) % RK_MOD;
        t = (t * RK_BASE + (unsigned char)text[i]) % RK_MOD;
    }
    for (int i = 0; i <= n - m; i++) {
        if (p == t && memcmp(text + i, pat, (size_t)m) == 0) return i;
        if (i < n - m) {
            t = (t + RK_MOD - (unsigned char)text[i] * hpow % RK_MOD) % RK_MOD;
            t = (t * RK_BASE + (unsigned char)text[i + m]) % RK_MOD;
        }
    }
    return -1;
}

/* Is there a substring of length L that occurs twice without overlapping?
 * Rolling hash of every window goes into an open-addressing hash table. */
static int has_repeat(const char *s, int n, int L, int *at) {
    if (L < 1 || 2 * L > n) return 0;
    uint64_t hashes[MAX_LEN];
    int slot[RK_TABLE];
    uint64_t hpow = 1, h = 0;
    for (int i = 1; i < L; i++) hpow = hpow * RK_BASE % RK_MOD;
    for (int i = 0; i < L; i++) h = (h * RK_BASE + (unsigned char)s[i]) % RK_MOD;
    hashes[0] = h;
    for (int i = 1; i <= n - L; i++) {
        h = (h + RK_MOD - (unsigned char)s[i - 1] * hpow % RK_MOD) % RK_MOD;
        h = (h * RK_BASE + (unsigned char)s[i + L - 1]) % RK_MOD;
        hashes[i] = h;
    }
    for (int i = 0; i < RK_TABLE; i++) slot[i] = -1;
    for (int i = 0; i <= n - L; i++) {
        unsigned idx = (unsigned)(hashes[i] % RK_TABLE);
        while (slot[idx] != -1) {
            int j = slot[idx];
            if (hashes[j] == hashes[i] && i - j >= L && memcmp(s + i, s + j, (size_t)L) == 0) {
                *at = i;
                return 1;
            }
            idx = (idx + 1) % RK_TABLE;
        }
        slot[idx] = i;
    }
    return 0;
}

/* Longest non-overlapping repeated substring (length >= 3).
 * If length L repeats, so does L-1 -> binary search on L. O(n log n). */
static int longest_repeat(const char *s, int n, char *out) {
    int hi = n / 2, pos = 0;
    if (hi < 3 || !has_repeat(s, n, 3, &pos)) return 0;
    int best = 3, bestpos = pos, lo = 4;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        if (has_repeat(s, n, mid, &pos)) { best = mid; bestpos = pos; lo = mid + 1; }
        else hi = mid - 1;
    }
    memcpy(out, s + bestpos, (size_t)best);
    out[best] = '\0';
    return best;
}

/* ===================== pattern detectors ===================== */

static const char *ROWS[] = { "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "!@#$%^&*()" };

/* longest run (>=4) that is a substring of a keyboard row, forwards or backwards */
static int keyboard_run(const char *s, int n, char *out) {
    int best = 0;
    char win[MAX_LEN];
    for (int r = 0; r < 5; r++) {
        char rev[16];
        int rl = (int)strlen(ROWS[r]);
        for (int i = 0; i < rl; i++) rev[i] = ROWS[r][rl - 1 - i];
        rev[rl] = '\0';
        for (int i = 0; i < n; i++) {
            for (int L = 4; i + L <= n; L++) {
                memcpy(win, s + i, (size_t)L);
                win[L] = '\0';
                if (kmp_search(ROWS[r], rl, win, L) < 0 && kmp_search(rev, rl, win, L) < 0) break;
                if (L > best) { best = L; memcpy(out, win, (size_t)L + 1); }
            }
        }
    }
    return best;
}

static int same_class(char a, char b) {
    return (isdigit((unsigned char)a) && isdigit((unsigned char)b)) ||
           (isalpha((unsigned char)a) && isalpha((unsigned char)b));
}

/* abc, cba, 1234, 4321 ... longest run (>=3) */
static int sequence_run(const char *s, int n, char *out) {
    int best = 0;
    for (int i = 0; i + 1 < n; i++) {
        int d = s[i + 1] - s[i];
        if ((d != 1 && d != -1) || !same_class(s[i], s[i + 1])) continue;
        int j = i + 1;
        while (j + 1 < n && s[j + 1] - s[j] == d && same_class(s[j], s[j + 1])) j++;
        int len = j - i + 1;
        if (len >= 3 && len > best) { best = len; memcpy(out, s + i, (size_t)len); out[len] = '\0'; }
    }
    return best;
}

/* aaaa, 1111 ... longest run of one character */
static int char_run(const char *s, int n, char *c) {
    int best = 0;
    for (int i = 0; i < n;) {
        int j = i;
        while (j < n && s[j] == s[i]) j++;
        if (j - i > best) { best = j - i; *c = s[i]; }
        i = j;
    }
    return best;
}

/* ===================== fingerprints & similarity ===================== */

typedef struct { uint32_t *g; int n; } Fingerprint;

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return (x > y) - (x < y);
}

/* sorted, de-duplicated set of hashed 3-grams of the normalized password */
static Fingerprint make_fp(const char *norm) {
    Fingerprint fp = { NULL, 0 };
    int len = (int)strlen(norm);
    if (len < 3) return fp;
    fp.g = (uint32_t *)malloc((size_t)(len - 2) * sizeof(uint32_t));
    if (!fp.g) return fp;
    for (int i = 0; i + 3 <= len; i++) fp.g[i] = fnv1a(norm + i, 3);
    qsort(fp.g, (size_t)(len - 2), sizeof(uint32_t), cmp_u32);
    int k = 0;
    for (int i = 0; i < len - 2; i++)
        if (i == 0 || fp.g[i] != fp.g[i - 1]) fp.g[k++] = fp.g[i];
    fp.n = k;
    return fp;
}

static void free_fp(Fingerprint *fp) {
    if (fp->g) { secure_wipe(fp->g, (size_t)fp->n * sizeof(uint32_t)); free(fp->g); }
    fp->g = NULL; fp->n = 0;
}

/* |A ∩ B| / |A ∪ B| via merge of two sorted arrays */
static double jaccard(const Fingerprint *a, const Fingerprint *b) {
    if (!a->n || !b->n) return 0.0;
    int i = 0, j = 0, inter = 0;
    while (i < a->n && j < b->n) {
        if (a->g[i] == b->g[j]) { inter++; i++; j++; }
        else if (a->g[i] < b->g[j]) i++;
        else j++;
    }
    return (double)inter / (double)(a->n + b->n - inter);
}

static Fingerprint history[MAX_HISTORY];
static int hist_n = 0;

static void history_add(Fingerprint fp) {
    if (!fp.g) return;
    if (hist_n == MAX_HISTORY) {
        free_fp(&history[0]);
        memmove(&history[0], &history[1], sizeof(Fingerprint) * (MAX_HISTORY - 1));
        hist_n--;
    }
    history[hist_n++] = fp;
}

static void history_clear(void) {
    for (int i = 0; i < hist_n; i++) free_fp(&history[i]);
    hist_n = 0;
}

static int longest_common_substring(const char *a, const char *b) {
    int la = (int)strlen(a), lb = (int)strlen(b), best = 0;
    int prev[MAX_LEN + 1] = {0}, cur[MAX_LEN + 1] = {0};
    for (int i = 1; i <= la; i++) {
        for (int j = 1; j <= lb; j++) {
            cur[j] = (a[i - 1] == b[j - 1]) ? prev[j - 1] + 1 : 0;
            if (cur[j] > best) best = cur[j];
        }
        memcpy(prev, cur, sizeof(int) * (size_t)(lb + 1));
    }
    return best;
}

/* ===================== analysis ===================== */

static int g_penalty;

static void finding(int pen, const char *fmt, ...) {
    va_list ap;
    printf("  -%-2d  ", pen);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    g_penalty += pen;
}

static const char *label_for(int score) {
    if (score < 30) return "VERY WEAK";
    if (score < 50) return "WEAK";
    if (score < 70) return "FAIR";
    if (score < 85) return "STRONG";
    return "VERY STRONG";
}

static void print_bar(int score) {
    printf("  [");
    for (int i = 0; i < 20; i++) putchar(i < score / 5 ? '#' : '.');
    printf("] %d/100  %s\n", score, label_for(score));
}

static void analyze(const char *pw) {
    int n = (int)strlen(pw);
    if (n <= 0) { printf("  (empty password)\n"); return; }
    if (n >= MAX_LEN) n = MAX_LEN - 1;

    char lower[MAX_LEN], norm[MAX_LEN], buf[MAX_LEN];
    for (int i = 0; i < n; i++) lower[i] = (char)tolower((unsigned char)pw[i]);
    lower[n] = '\0';
    normalize(pw, norm);

    int has_l = 0, has_u = 0, has_d = 0, has_s = 0;
    for (int i = 0; i < n; i++) {
        unsigned char c = (unsigned char)pw[i];
        if (islower(c)) has_l = 1;
        else if (isupper(c)) has_u = 1;
        else if (isdigit(c)) has_d = 1;
        else has_s = 1;
    }
    int classes = has_l + has_u + has_d + has_s;
    int pool = has_l * 26 + has_u * 26 + has_d * 10 + has_s * 33;
    double bits = n * log2((double)pool);
    int score = (int)(bits * 100.0 / 72.0);
    if (score > 100) score = 100;

    printf("\n  Length: %d | Character types: %d/4 | Pool-based entropy: %.1f bits\n", n, classes, bits);
    printf("  Findings:\n");
    g_penalty = 0;
    int common = 0;

    if (n < 8) finding(20, "Too short (under 8 characters)");
    else if (n < 12) finding(5, "Under 12 characters; longer is better");
    if (classes < 3) finding(10, "Only %d character type(s) used", classes);

    /* hash table lookup */
    if (ht_contains(lower) || ht_contains(norm)) {
        common = 1;
        finding(60, "Found in the common-password hash table (even after leet-speak removal)");
    } else {
        /* Rabin-Karp: dictionary words hidden inside the password */
        int found = 0;
        for (int i = 0; WORDS[i] && found < 2; i++) {
            const char *w = WORDS[i];
            if (strlen(w) < 4) continue;
            int hit = rabin_karp(lower, w) >= 0 || (is_alpha_only(w) && rabin_karp(norm, w) >= 0);
            if (hit) { finding(15, "Contains common word \"%s\"", w); found++; }
        }
    }

    /* KMP: keyboard patterns */
    int k = keyboard_run(lower, n, buf);
    if (k >= 4) finding(15, "Keyboard pattern \"%s\"", buf);

    /* sequences abc / 1234 */
    int s = sequence_run(lower, n, buf);
    if (s >= 3) finding(10, "Sequential run \"%s\"", buf);

    /* repeated single character */
    char rc = 0;
    int r = char_run(lower, n, &rc);
    if (r >= 3) finding(10, "Character '%c' repeated %d times in a row", rc, r);

    /* KMP period: whole password is one block repeated */
    int period = smallest_period(lower, n);
    int block = (n >= 4 && period >= 2 && period < n && n % period == 0);
    if (block) {
        memcpy(buf, lower, (size_t)period);
        buf[period] = '\0';
        finding(25, "Whole password is the block \"%s\" repeated %d times", buf, n / period);
    } else {
        /* Rabin-Karp + binary search: longest repeated substring */
        int L = longest_repeat(lower, n, buf);
        if (L >= 3) {
            int pen = 5 + 2 * L;
            if (pen > 20) pen = 20;
            finding(pen, "Repeated substring \"%s\" (length %d) appears more than once", buf, L);
        }
    }

    /* year-like numbers */
    for (int i = 0; i + 4 <= n; i++) {
        if (isdigit((unsigned char)lower[i]) && isdigit((unsigned char)lower[i + 1]) &&
            isdigit((unsigned char)lower[i + 2]) && isdigit((unsigned char)lower[i + 3]) &&
            ((lower[i] == '1' && lower[i + 1] == '9') || (lower[i] == '2' && lower[i + 1] == '0'))) {
            finding(5, "Contains a year-like number (%.4s)", lower + i);
            break;
        }
    }

    /* similarity against hashed history of this session */
    Fingerprint fp = make_fp(norm);
    double maxsim = 0.0;
    for (int i = 0; i < hist_n; i++) {
        double sim = jaccard(&fp, &history[i]);
        if (sim > maxsim) maxsim = sim;
    }
    if (maxsim >= 0.8) finding(30, "Very similar to a password checked earlier (%.0f%% trigram overlap)", maxsim * 100);
    else if (maxsim >= 0.5) finding(15, "Somewhat similar to a password checked earlier (%.0f%% overlap)", maxsim * 100);

    if (g_penalty == 0) printf("  (no weaknesses found)\n");

    score -= g_penalty;
    if (common && score > 10) score = 10;
    if (score < 0) score = 0;
    printf("\n");
    print_bar(score);

    if (score < 70) printf("  Tip: use 14+ characters, e.g. a random multi-word passphrase, and avoid patterns.\n");

    history_add(fp);   /* only hashed trigrams are kept; fp ownership moves to history */
    secure_wipe(lower, sizeof lower);
    secure_wipe(norm, sizeof norm);
    secure_wipe(buf, sizeof buf);
}

static void compare(const char *a, const char *b) {
    char la[MAX_LEN], lb[MAX_LEN], na[MAX_LEN], nb[MAX_LEN];
    int n1 = (int)strlen(a), n2 = (int)strlen(b);
    if (n1 < 0 || n1 >= MAX_LEN || n2 < 0 || n2 >= MAX_LEN) return;
    for (int i = 0; i < n1; i++) la[i] = (char)tolower((unsigned char)a[i]);
    for (int i = 0; i < n2; i++) lb[i] = (char)tolower((unsigned char)b[i]);
    la[n1] = lb[n2] = '\0';
    normalize(a, na);
    normalize(b, nb);

    Fingerprint fa = make_fp(na), fb = make_fp(nb);
    double sim = jaccard(&fa, &fb);
    int lcs = longest_common_substring(la, lb);
    int shorter = n1 < n2 ? n1 : n2;

    printf("\n  Trigram (Jaccard) similarity : %.0f%%\n", sim * 100);
    printf("  Longest common substring     : %d characters (%.0f%% of the shorter password)\n",
           lcs, shorter ? 100.0 * lcs / shorter : 0.0);
    if (strcmp(la, lb) == 0) printf("  Verdict: identical (ignoring case) - reuse\n");
    else if (sim >= 0.8) printf("  Verdict: nearly the same password - do not reuse\n");
    else if (sim >= 0.5 || (shorter && lcs * 100 >= shorter * 60))
        printf("  Verdict: noticeably similar - a small tweak, not a new password\n");
    else printf("  Verdict: clearly different\n");

    free_fp(&fa); free_fp(&fb);
    secure_wipe(la, sizeof la); secure_wipe(lb, sizeof lb);
    secure_wipe(na, sizeof na); secure_wipe(nb, sizeof nb);
}

/* ===================== input ===================== */

static void read_password(const char *prompt, char *buf, size_t size) {
    printf("%s", prompt);
    fflush(stdout);
#ifdef _WIN32
    size_t i = 0;
    int c;
    while ((c = _getch()) != '\r' && c != '\n' && c != EOF) {
        if (c == 8) { if (i) i--; continue; }
        if (i + 1 < size) buf[i++] = (char)c;
    }
    buf[i] = '\0';
    printf("\n");
#else
    struct termios oldt, newt;
    int tty = isatty(STDIN_FILENO);
    if (tty) {
        tcgetattr(STDIN_FILENO, &oldt);
        newt = oldt;
        newt.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }
    if (!fgets(buf, (int)size, stdin)) buf[0] = '\0';
    if (tty) { tcsetattr(STDIN_FILENO, TCSANOW, &oldt); printf("\n"); }
    size_t len = strlen(buf);
    if (len && buf[len - 1] == '\n') buf[len - 1] = '\0';
    else if (len + 1 == size) { int c; while ((c = getchar()) != '\n' && c != EOF) {} }
#endif
}

/* ===================== demo & menu ===================== */

static void demo(void) {
    const char *samples[] = {
        "password", "P@ssw0rd2024", "qwerty12345", "abcabcabc", "aaaa1111",
        "Summer2024!", "Summer2025!", "xK9#mQ2$vL7!", "correct-horse-battery-staple"
    };
    int count = (int)(sizeof samples / sizeof samples[0]);
    printf("\nDemo: sample passwords are analyzed in order, so later ones are compared to earlier ones.\n");
    for (int i = 0; i < count; i++) {
        printf("\n=== %s ===", samples[i]);
        analyze(samples[i]);
    }
    printf("\nDemo: direct comparison of two passwords\n=== Summer2024! vs Winter2024! ===");
    compare("Summer2024!", "Winter2024!");
}

static void menu(void) {
    char line[16], a[MAX_LEN], b[MAX_LEN];
    for (;;) {
        printf("\n==== Password Strength & Similarity Checker ====\n");
        printf(" 1) Analyze a password (input hidden)\n");
        printf(" 2) Compare two passwords\n");
        printf(" 3) Session history (%d stored as hashed fingerprints) - clear\n", hist_n);
        printf(" 4) Run demo\n");
        printf(" 0) Exit\n> ");
        fflush(stdout);
        if (!fgets(line, sizeof line, stdin)) break;
        int ch = atoi(line);
        if (ch == 0 && line[0] != '0') continue;
        if (ch == 0) break;
        if (ch == 1) {
            read_password("Enter password: ", a, sizeof a);
            analyze(a);
        } else if (ch == 2) {
            read_password("First password : ", a, sizeof a);
            read_password("Second password: ", b, sizeof b);
            compare(a, b);
        } else if (ch == 3) {
            history_clear();
            printf("  History cleared.\n");
        } else if (ch == 4) {
            demo();
        }
        secure_wipe(a, sizeof a);
        secure_wipe(b, sizeof b);
    }
}

int main(int argc, char **argv) {
    init_dictionary();
    if (argc > 1 && strcmp(argv[1], "--demo") == 0) demo();
    else menu();
    history_clear();
    ht_free();
    return 0;
}
