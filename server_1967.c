/*
 * server_1967.c
 * IE2102 Network Programming Assignment
 * Registration: IT24101967
 * Port: 50967 | SID: 4101
 * Student: Anukshan
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ── Configuration ─────────────────────────────────────────── */
#define PORT            50967
#define SID             "4101"
#define MAX_PAYLOAD     4096
#define MAX_USERS       64
#define MAX_SESSIONS    64
#define MAX_CLIENTS     128
#define TOKEN_LEN       32
#define TOKEN_EXPIRE    300   /* 5 minutes in seconds */
#define MAX_LOGIN_TRIES 5
#define LOCKOUT_TIME    300   /* 5 minutes */
#define RATE_LIMIT_MAX  20    /* max requests per window */
#define RATE_WINDOW     60    /* 60 seconds */
#define DATA_DIR        "/srv/ie2102/IT24101967/shan/"
#define LOG_FILE        "server_IT24101967.log"

/* ── Data structures ────────────────────────────────────────── */
typedef struct {
    char username[64];
    char salt[17];
    char hashed[65];   /* hex SHA-256 (simulated with sdbm+salt) */
    int  failed_attempts;
    time_t lockout_until;
} User;

typedef struct {
    char token[TOKEN_LEN + 1];
    char username[64];
    time_t last_active;
    int  valid;
} Session;

typedef struct {
    char ip[INET_ADDRSTRLEN];
    int  req_count;
    time_t window_start;
} RateEntry;

/* Shared in-memory store (each child has its own copy — good enough for demo) */
static User      users[MAX_USERS];
static int       user_count = 0;
static Session   sessions[MAX_SESSIONS];
static RateEntry rate_table[MAX_CLIENTS];
static int       rate_count = 0;
static FILE     *logfp = NULL;

/* ── Logging ────────────────────────────────────────────────── */
void log_event(const char *client_ip, int client_port, pid_t pid,
               const char *username, const char *cmd, const char *result)
{
    time_t now = time(NULL);
    char tsbuf[32];
    struct tm *tm_info = localtime(&now);
    strftime(tsbuf, sizeof(tsbuf), "%Y-%m-%d %H:%M:%S", tm_info);

    FILE *fp = fopen(LOG_FILE, "a");
    if (!fp) return;
    fprintf(fp, "[%s] %s:%d PID=%d USER=%s CMD=%s RESULT=%s\n",
            tsbuf,
            client_ip ? client_ip : "-",
            client_port,
            pid,
            username ? username : "-",
            cmd ? cmd : "-",
            result ? result : "-");
    fflush(fp);
    fclose(fp);
}

/* ── Simple hash (sdbm + salt — not cryptographic, but demonstrates concept) */
static void compute_hash(const char *salt, const char *password, char *out_hex)
{
    /* Concatenate salt + password */
    char combined[256];
    snprintf(combined, sizeof(combined), "%s%s", salt, password);

    /* sdbm hash — in a real system use SHA-256 via OpenSSL */
    unsigned long hash = 0;
    int c;
    unsigned char *str = (unsigned char *)combined;
    while ((c = *str++))
        hash = c + (hash << 6) + (hash << 16) - hash;

    /* Also mix in a second pass for length */
    unsigned long hash2 = 5381;
    str = (unsigned char *)combined;
    while ((c = *str++))
        hash2 = ((hash2 << 5) + hash2) + c;

    snprintf(out_hex, 65, "%016lx%016lx%016lx%016lx", hash, hash2, hash^hash2, hash+hash2);
}

static void gen_salt(char *out, int len)
{
    const char chars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    for (int i = 0; i < len; i++)
        out[i] = chars[rand() % (sizeof(chars) - 1)];
    out[len] = '\0';
}

static void gen_token(char *out)
{
    const char chars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    srand((unsigned)time(NULL) ^ (unsigned)getpid() ^ (unsigned)rand());
    for (int i = 0; i < TOKEN_LEN; i++)
        out[i] = chars[rand() % (sizeof(chars) - 1)];
    out[TOKEN_LEN] = '\0';
}

/* ── Username validation ────────────────────────────────────── */
static int valid_username(const char *u)
{
    if (!u || strlen(u) < 3 || strlen(u) > 32) return 0;
    for (int i = 0; u[i]; i++)
        if (!isalnum((unsigned char)u[i]) && u[i] != '_') return 0;
    return 1;
}

/* ── Rate limiting ──────────────────────────────────────────── */
static int check_rate(const char *ip)
{
    time_t now = time(NULL);
    for (int i = 0; i < rate_count; i++) {
        if (strcmp(rate_table[i].ip, ip) == 0) {
            if (now - rate_table[i].window_start > RATE_WINDOW) {
                rate_table[i].req_count = 1;
                rate_table[i].window_start = now;
                return 1;
            }
            if (rate_table[i].req_count >= RATE_LIMIT_MAX) return 0;
            rate_table[i].req_count++;
            return 1;
        }
    }
    if (rate_count < MAX_CLIENTS) {
        strncpy(rate_table[rate_count].ip, ip, INET_ADDRSTRLEN - 1);
        rate_table[rate_count].req_count = 1;
        rate_table[rate_count].window_start = now;
        rate_count++;
    }
    return 1;
}

/* ── User lookup ────────────────────────────────────────────── */
static User *find_user(const char *username)
{
    for (int i = 0; i < user_count; i++)
        if (strcmp(users[i].username, username) == 0)
            return &users[i];
    return NULL;
}

/* ── Session lookup ─────────────────────────────────────────── */
static Session *find_session(const char *token)
{
    time_t now = time(NULL);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].valid && strcmp(sessions[i].token, token) == 0) {
            if (now - sessions[i].last_active > TOKEN_EXPIRE) {
                sessions[i].valid = 0;
                return NULL;
            }
            sessions[i].last_active = now;
            return &sessions[i];
        }
    }
    return NULL;
}

static Session *new_session(const char *username)
{
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].valid) {
            gen_token(sessions[i].token);
            strncpy(sessions[i].username, username, 63);
            sessions[i].last_active = time(NULL);
            sessions[i].valid = 1;
            return &sessions[i];
        }
    }
    return NULL;
}

/* ── Send helpers ───────────────────────────────────────────── */
static void send_ok(int fd, const char *code, const char *msg)
{
    char buf[512];
    snprintf(buf, sizeof(buf), "OK %s SID:%s %s\n", code, SID, msg);
    send(fd, buf, strlen(buf), 0);
}

static void send_err(int fd, const char *code, const char *msg)
{
    char buf[512];
    snprintf(buf, sizeof(buf), "ERR %s SID:%s %s\n", code, SID, msg);
    send(fd, buf, strlen(buf), 0);
}

/* ── Framed recv: reads LEN:<n>\n then exactly n bytes ─────── */
static int recv_framed(int fd, char *payload_out, int *len_out)
{
    /* Read header line: LEN:<n>\n */
    char hdr[64];
    int  hi = 0;
    while (hi < (int)sizeof(hdr) - 1) {
        char c;
        int r = recv(fd, &c, 1, 0);
        if (r <= 0) return -1;
        if (c == '\n') break;
        hdr[hi++] = c;
    }
    hdr[hi] = '\0';

    if (strncmp(hdr, "LEN:", 4) != 0) return -2; /* invalid frame */

    int n = atoi(hdr + 4);
    if (n <= 0 || n > MAX_PAYLOAD) return -3;     /* oversized / invalid */

    /* Read exactly n bytes (handle partial recv) */
    int received = 0;
    while (received < n) {
        int r = recv(fd, payload_out + received, n - received, 0);
        if (r <= 0) return -1;
        received += r;
    }
    payload_out[n] = '\0';
    *len_out = n;
    return 0;
}

/* ── Command handlers ───────────────────────────────────────── */
static void handle_register(int fd, char *args,
                             const char *ip, int port, pid_t pid)
{
    char uname[64], pass[128];
    if (sscanf(args, "%63s %127s", uname, pass) != 2) {
        send_err(fd, "400", "Usage: REGISTER <user> <pass>");
        log_event(ip, port, pid, uname, "REGISTER", "FAIL_USAGE");
        return;
    }
    if (!valid_username(uname)) {
        send_err(fd, "400", "Invalid username (3-32 alphanumeric/_)");
        log_event(ip, port, pid, uname, "REGISTER", "FAIL_INVALID_USER");
        return;
    }
    if (find_user(uname)) {
        send_err(fd, "409", "Username already exists");
        log_event(ip, port, pid, uname, "REGISTER", "FAIL_EXISTS");
        return;
    }
    if (user_count >= MAX_USERS) {
        send_err(fd, "503", "Server full");
        return;
    }
    User *u = &users[user_count++];
    strncpy(u->username, uname, 63);
    gen_salt(u->salt, 16);
    compute_hash(u->salt, pass, u->hashed);
    u->failed_attempts = 0;
    u->lockout_until   = 0;

    send_ok(fd, "201", "User registered successfully");
    log_event(ip, port, pid, uname, "REGISTER", "OK");
}

static void handle_login(int fd, char *args, char *current_token_out,
                          const char *ip, int port, pid_t pid)
{
    char uname[64], pass[128];
    if (sscanf(args, "%63s %127s", uname, pass) != 2) {
        send_err(fd, "400", "Usage: LOGIN <user> <pass>");
        return;
    }
    User *u = find_user(uname);
    if (!u) {
        send_err(fd, "401", "Invalid credentials");
        log_event(ip, port, pid, uname, "LOGIN", "FAIL_NO_USER");
        return;
    }
    /* Lockout check */
    if (u->lockout_until > time(NULL)) {
        send_err(fd, "429", "Account locked. Try again later.");
        log_event(ip, port, pid, uname, "LOGIN", "FAIL_LOCKED");
        return;
    }
    char attempt_hash[65];
    compute_hash(u->salt, pass, attempt_hash);
    if (strcmp(attempt_hash, u->hashed) != 0) {
        u->failed_attempts++;
        if (u->failed_attempts >= MAX_LOGIN_TRIES) {
            u->lockout_until = time(NULL) + LOCKOUT_TIME;
            send_err(fd, "429", "Too many failed attempts. Account locked 5 min.");
            log_event(ip, port, pid, uname, "LOGIN", "FAIL_LOCKED_NOW");
        } else {
            char msg[64];
            snprintf(msg, sizeof(msg), "Invalid credentials (%d/%d)",
                     u->failed_attempts, MAX_LOGIN_TRIES);
            send_err(fd, "401", msg);
            log_event(ip, port, pid, uname, "LOGIN", "FAIL_BAD_PASS");
        }
        return;
    }
    u->failed_attempts = 0;
    Session *s = new_session(uname);
    if (!s) {
        send_err(fd, "503", "Could not create session");
        return;
    }
    strncpy(current_token_out, s->token, TOKEN_LEN);
    char msg[128];
    snprintf(msg, sizeof(msg), "Login successful. Token: %s", s->token);
    send_ok(fd, "200", msg);
    log_event(ip, port, pid, uname, "LOGIN", "OK");
}

static void handle_logout(int fd, const char *token,
                           char *current_token_out,
                           const char *ip, int port, pid_t pid)
{
    if (!token || token[0] == '\0') {
        send_err(fd, "401", "Not logged in");
        return;
    }
    Session *s = find_session(token);
    if (!s) {
        send_err(fd, "401", "Invalid or expired session");
        return;
    }
    char uname[64];
    strncpy(uname, s->username, 63);
    s->valid = 0;
    current_token_out[0] = '\0';
    send_ok(fd, "200", "Logged out successfully");
    log_event(ip, port, pid, uname, "LOGOUT", "OK");
}

static void handle_whoami(int fd, const char *token,
                           const char *ip, int port, pid_t pid)
{
    if (!token || token[0] == '\0') {
        send_err(fd, "401", "Not logged in");
        return;
    }
    Session *s = find_session(token);
    if (!s) {
        send_err(fd, "401", "Invalid or expired token");
        return;
    }
    char msg[128];
    snprintf(msg, sizeof(msg), "You are: %s", s->username);
    send_ok(fd, "200", msg);
    log_event(ip, port, pid, s->username, "WHOAMI", "OK");
}

static void handle_echo(int fd, char *args, const char *token,
                         const char *ip, int port, pid_t pid)
{
    if (!token || token[0] == '\0') {
        send_err(fd, "401", "Login required");
        return;
    }
    Session *s = find_session(token);
    if (!s) {
        send_err(fd, "401", "Invalid or expired token");
        return;
    }
    send_ok(fd, "200", args);
    log_event(ip, port, pid, s->username, "ECHO", "OK");
}

/* ── Client session loop ────────────────────────────────────── */
static void handle_client(int fd, struct sockaddr_in *addr)
{
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr->sin_addr, ip, sizeof(ip));
    int  port = ntohs(addr->sin_port);
    pid_t pid = getpid();

    char current_token[TOKEN_LEN + 1];
    memset(current_token, 0, sizeof(current_token));

    log_event(ip, port, pid, NULL, "CONNECT", "OK");

    char payload[MAX_PAYLOAD + 1];
    int  plen;

    while (1) {
        memset(payload, 0, sizeof(payload));

        /* Rate limit check */
        if (!check_rate(ip)) {
            send_err(fd, "429", "Rate limit exceeded. Slow down.");
            log_event(ip, port, pid, NULL, "RATE_LIMIT", "BLOCKED");
            break;
        }

        int rc = recv_framed(fd, payload, &plen);
        if (rc == -1) break;                          /* client disconnected */
        if (rc == -2) {
            send_err(fd, "400", "Invalid frame. Use LEN:<n>\\n<payload>");
            continue;
        }
        if (rc == -3) {
            send_err(fd, "413", "Payload too large (max 4096 bytes)");
            continue;
        }

        /* Parse command */
        char cmd[32];
        char args[MAX_PAYLOAD];
        memset(cmd,  0, sizeof(cmd));
        memset(args, 0, sizeof(args));
        sscanf(payload, "%31s %4095[^\n]", cmd, args);

        /* Uppercase command */
        for (int i = 0; cmd[i]; i++) cmd[i] = toupper((unsigned char)cmd[i]);

        if (strcmp(cmd, "REGISTER") == 0) {
            handle_register(fd, args, ip, port, pid);
        } else if (strcmp(cmd, "LOGIN") == 0) {
            handle_login(fd, args, current_token, ip, port, pid);
        } else if (strcmp(cmd, "LOGOUT") == 0) {
            handle_logout(fd, current_token, current_token, ip, port, pid);
        } else if (strcmp(cmd, "WHOAMI") == 0) {
            handle_whoami(fd, current_token, ip, port, pid);
        } else if (strcmp(cmd, "ECHO") == 0) {
            handle_echo(fd, args, current_token, ip, port, pid);
        } else if (strcmp(cmd, "QUIT") == 0 || strcmp(cmd, "EXIT") == 0) {
            send_ok(fd, "200", "Goodbye");
            log_event(ip, port, pid, NULL, "QUIT", "OK");
            break;
        } else {
            send_err(fd, "404", "Unknown command. Try: REGISTER LOGIN LOGOUT WHOAMI ECHO QUIT");
            log_event(ip, port, pid, NULL, cmd, "UNKNOWN_CMD");
        }
    }

    log_event(ip, port, pid, NULL, "DISCONNECT", "OK");
    close(fd);
}

/* ── SIGCHLD handler — reap zombie children ─────────────────── */
static void sigchld_handler(int sig)
{
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0);
}

/* ── Main ───────────────────────────────────────────────────── */
int main(void)
{
    /* Set up SIGCHLD */
    struct sigaction sa;
    sa.sa_handler = sigchld_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);

    /* Create socket */
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); exit(1); }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(PORT);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); exit(1);
    }
    if (listen(server_fd, 10) < 0) {
        perror("listen"); exit(1);
    }

    printf("IE2102 Server running on port %d | SID:%s\n", PORT, SID);
    printf("Log file: %s\n", LOG_FILE);
    printf("Data dir: %s\n", DATA_DIR);
    printf("Waiting for connections...\n");
    fflush(stdout);

    log_event("0.0.0.0", 0, getpid(), NULL, "SERVER_START", "OK");

    while (1) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);

        int client_fd = accept(server_fd,
                               (struct sockaddr *)&client_addr,
                               &client_len);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue;
        }

        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            close(client_fd);
            continue;
        }
        if (pid == 0) {
            /* Child process */
            close(server_fd);
            handle_client(client_fd, &client_addr);
            exit(0);
        }
        /* Parent process — close client fd and keep accepting */
        close(client_fd);
    }

    close(server_fd);
    return 0;
}
