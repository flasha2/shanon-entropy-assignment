#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_READ_BYTES (1024 * 1024) /* 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return 0.0;
    }

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[buf[i]]++;
    }

    double entropy = 0.0;
    double dlen = (double)len;

    for (size_t i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / dlen;
            entropy -= p * log2(p);
        }
    }

    /* Avoid returning -0.0 */
    return (entropy == 0.0) ? 0.0 : entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL) {
        return -1;
    }

    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ_BYTES);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < MAX_READ_BYTES) {
        ssize_t n = read(fd, buf + total, MAX_READ_BYTES - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    close(fd);

    if (total == 0) {
        free(buf);
        return 0;
    }

    double ent = shannon_entropy(buf, total);
    free(buf);

    return (ent >= threshold) ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int has_slash = (dir_len > 0 && dir[dir_len - 1] == '/');

    struct dirent *ent;
    while (count < max && (ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(ent->d_name);
        size_t path_len = dir_len + (has_slash ? 0 : 1) + name_len + 1;
        char *full_path = malloc(path_len);
        if (full_path == NULL) {
            continue;
        }

        snprintf(full_path, path_len, has_slash ? "%s%s" : "%s/%s", dir, ent->d_name);

        if (looks_encrypted(full_path, threshold) == 1) {
            flagged[count++] = full_path;
        } else {
            free(full_path);
        }
    }

    closedir(d);
    return count;
}

/* Bonus Task: Flag a directory if at least `min_files` jump from
 * low entropy (< low_thresh) to high entropy (>= high_thresh)
 * within `window_sec` seconds. Returns 1 if flagged, 0 otherwise. */
int detect_entropy_spike(const char *dir, double low_thresh,
                         double high_thresh, unsigned int window_sec,
                         size_t min_files)
{
    if (dir == NULL || min_files == 0) {
        return 0;
    }

    DIR *d = opendir(dir);
    if (d == NULL) {
        return 0;
    }

    char **low_files = NULL;
    size_t low_count = 0;
    size_t capacity = 0;

    size_t dir_len = strlen(dir);
    int has_slash = (dir_len > 0 && dir[dir_len - 1] == '/');

    /* Snapshot 1: collect files that currently have LOW entropy */
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        size_t name_len = strlen(ent->d_name);
        size_t path_len = dir_len + (has_slash ? 0 : 1) + name_len + 1;
        char *full_path = malloc(path_len);
        if (full_path == NULL) {
            continue;
        }

        snprintf(full_path, path_len, has_slash ? "%s%s" : "%s/%s", dir, ent->d_name);

        if (looks_encrypted(full_path, low_thresh) == 0) {
            if (low_count == capacity) {
                size_t new_cap = (capacity == 0) ? 16 : capacity * 2;
                char **tmp = realloc(low_files, new_cap * sizeof(char *));
                if (tmp == NULL) {
                    free(full_path);
                    break;
                }
                low_files = tmp;
                capacity = new_cap;
            }
            low_files[low_count++] = full_path;
        } else {
            free(full_path);
        }
    }
    closedir(d);

    /* If fewer than min_files started low, a spike is impossible */
    if (low_count < min_files) {
        for (size_t i = 0; i < low_count; i++) {
            free(low_files[i]);
        }
        free(low_files);
        return 0;
    }

    /* Wait for the time window */
    sleep(window_sec);

    /* Snapshot 2: check how many of those files jumped to HIGH entropy */
    size_t jumped = 0;
    for (size_t i = 0; i < low_count; i++) {
        if (looks_encrypted(low_files[i], high_thresh) == 1) {
            jumped++;
        }
        free(low_files[i]);
    }
    free(low_files);

    return (jumped >= min_files) ? 1 : 0;
}