#include <ctype.h>
#include <dirent.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    int pid;
    int ppid;
    char state;
    long rss;
    char name[16];
    char cmd[61];
    int shown;
} ProcInfo;

static volatile sig_atomic_t stop_flag = 0;

void on_sigint(int sig) {
    (void)sig;
    stop_flag = 1;
}

int is_digit(char *s) {
    if (*s == '\0') return 0;
    for (int i = 0; s[i] != '\0'; i++) {
        if (!isdigit(s[i])) return 0;
    }
    return 1;
}

static int compare_pid(const void *a, const void *b) {
    const ProcInfo *pa = a;
    const ProcInfo *pb = b;
    if (pa->pid > pb->pid) {
        return 1;
    } else if (pa->pid < pb->pid) {
        return -1;
    }
    return 0;
}

int read_proc(int pid, ProcInfo *p) {
    char path[30];
    memset(p, 0, sizeof(*p));
    p->pid = pid;

    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Name:", 5) == 0) {
            sscanf(line + 6, "%255[^\n]", p->name);
        } else if (strncmp(line, "State:", 6) == 0) {
            sscanf(line + 7, "%c", &p->state);
        } else if (strncmp(line, "PPid:", 5) == 0) {
            sscanf(line + 6, "%d", &p->ppid);
        } else if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 7, "%ld", &p->rss);
        }
    }
    fclose(f);

    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    f = fopen(path, "rb");
    size_t n = 0;
    if (f) {
        n = fread(p->cmd, 1, sizeof(p->cmd) - 1, f);
        fclose(f);
    }

    if (n == 0) {
        snprintf(p->cmd, sizeof(p->cmd), "[%s]", p->name);
    } else {
        for (size_t i = 0; i < n; i++) {
            if (p->cmd[i] == '\0') p->cmd[i] = ' ';
        }
        p->cmd[n] = '\0';
        while (n > 0 && p->cmd[n - 1] == ' ') {
            n--;
            p->cmd[n] = '\0';
        }
    }
    return 0;
}

int is_exist(const ProcInfo *pids, size_t n, int pid) {
    for (size_t i = 0; i < n; i++) {
        if (pids[i].pid == pid) return 1;
    }
    return 0;
}

void print_tree(ProcInfo *arr, size_t n, int parent_pid, int spacing) {
    for (size_t i = 0; i < n; i++) {
        if (arr[i].shown) continue;

        int is_root_pass = (parent_pid == -1)
            ? (arr[i].ppid == 0 || !is_exist(arr, n, arr[i].ppid))
            : (arr[i].ppid == parent_pid);

        if (!is_root_pass) continue;

        arr[i].shown = 1;
        for (int d = 0; d < spacing; d++) printf("  ");
        printf("%d %s", arr[i].pid, arr[i].name);
        if (arr[i].state == 'T' || arr[i].state == 'Z') {
            printf(" [%c]", arr[i].state);
        }
        printf("\n");

        print_tree(arr, n, arr[i].pid, spacing + 1);
    }
}

void print_once(char *states, int pid_filter, int tree_mode) {
    DIR *dir = opendir("/proc");
    if (!dir) {
        perror("opendir /proc");
        exit(1);
    }

    size_t count = 0, cap = 128;
    ProcInfo *arr = malloc(128 * sizeof(ProcInfo));

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (!is_digit(ent->d_name)) continue;

        int pid = atoi(ent->d_name);
        if (!tree_mode && pid_filter != -1 && pid != pid_filter) continue;

        ProcInfo p;
        if (read_proc(pid, &p) != 0) continue;

            if (!tree_mode && states && !strchr(states, p.state)) continue;

        if (count == cap) {
            size_t newcap = cap * 2;
            ProcInfo *tmp = realloc(arr, newcap * sizeof(ProcInfo));
            if (tmp == NULL) {
                free(arr);
                exit(1);
            }
            arr = tmp;
            cap = newcap;
        }
        arr[count++] = p;
    }
    closedir(dir);

    qsort(arr, count, sizeof(ProcInfo), compare_pid);

    if (tree_mode) {
        print_tree(arr, count, -1, 0);
        free(arr);
        return;
    }

    printf("%7s %7s %s %9s %-15s %s\n", "PID", "PPID", "S", "RSS(KiB)", "NAME", "CMD");
    for (size_t i = 0; i < count; i++) {
        printf("%7d %7d %c %9ld %-15s %s\n",
               arr[i].pid, arr[i].ppid, arr[i].state, arr[i].rss, arr[i].name, arr[i].cmd);
    }
    printf("Total: %zu\n", count);
    free(arr);
}

int main(int argc, char *argv[]) {
    char *states = NULL;
    int pid_filter = -1;
    int tree_mode = 0;
    int watch_sec = 0;

    int opt;
    while ((opt = getopt(argc, argv, "s:p:tw:")) != -1) {
        switch (opt) {
            case 's': states = optarg; break;
            case 'p': pid_filter = atoi(optarg); break;
            case 't': tree_mode = 1; break;
            case 'w': watch_sec = atoi(optarg); break;
            default:
                fprintf(stderr, "Usage: %s [-s STATES] [-p PID] [-t] [-w SEC]\n", argv[0]);
                return 2;
        }
    }

    if (watch_sec <= 0) {
        print_once(states, pid_filter, tree_mode);
        if (!tree_mode && pid_filter != -1) {
            char path[64];
            snprintf(path, sizeof(path), "/proc/%d/status", pid_filter);
            if (access(path, F_OK) != 0) return 3;
        }
        return 0;
    }

    signal(SIGINT, on_sigint);
    while (!stop_flag) {
        printf("\033[H\033[J");
        fflush(stdout);
        print_once(states, pid_filter, tree_mode);
        if (stop_flag) break;
        sleep((unsigned int)watch_sec);
    }

    fprintf(stderr, "bye\n");
    return 130;
}
