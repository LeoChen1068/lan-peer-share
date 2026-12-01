#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <openssl/sha.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <cjson/cJSON.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define CHUNK_SIZE (500u * 1024u)
#define HASH_HEX_LEN 64
#define BUFFER_SIZE 65535
#define HEADER_BUFFER_SIZE 2048

typedef struct
{
    char **items;
    size_t len, cap;
} strvec_t;

/* One peer endpoint returned by the server metadata */
typedef struct
{
    char ip[INET_ADDRSTRLEN];
    int port;
} PeerInfo;

/* Dynamic list of peers that can serve a file */
typedef struct
{
    PeerInfo *items;
    size_t len, cap;
} peervec_t;

/* Metadata for one file discovered from server responses */
typedef struct
{
    char filename[256];
    long fileSize;
    char fullFileHash[65];
    int numberOfChunks;
    strvec_t chunkHashes;
    peervec_t peers;
} QueryFileInfo;

typedef struct
{
    QueryFileInfo *items;
    size_t len, cap;
} filevec_t;

/* Metadata for files that this client can serve to other peers */
typedef struct
{
    char filename[256];
    char fullFileHash[65];
    char chunksDir[PATH_MAX];
    int numberOfChunks;
    strvec_t chunkHashes;
} LocalFileInfo;

typedef struct
{
    LocalFileInfo *items;
    size_t len, cap;
} localfilevec_t;

/* Terminate on unrecoverable local errors */
static void die(const char *msg)
{
    perror(msg);
    exit(EXIT_FAILURE);
}

static bool is_directory(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Check whether the input path is a regular file */
static bool is_regular_file(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

/* Create a directory unless it already exists */
static int ensure_dir_exists(const char *path)
{
    if (mkdir(path, 0755) == 0)
        return 0;
    return (errno == EEXIST && is_directory(path)) ? 0 : -1;
}

/* Build a path string like dir/file */
static void join_path(char out[PATH_MAX], const char *a, const char *b)
{
    snprintf(out, PATH_MAX, (a[strlen(a) - 1] == '/') ? "%s%s" : "%s/%s", a, b);
}

/* Convert a binary SHA-256 digest into a hex string */
static void sha256_to_hex(const unsigned char d[SHA256_DIGEST_LENGTH],
                          char out[HASH_HEX_LEN + 1])
{
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
    {
        out[i * 2] = hex[(d[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[d[i] & 0xF];
    }
    out[HASH_HEX_LEN] = '\0';
}

static void strvec_init(strvec_t *v)
{
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

/* Append a string to a growable vector */
static void strvec_push(strvec_t *v, const char *s)
{
    if (v->len == v->cap)
    {
        size_t new_cap = v->cap ? v->cap * 2 : 8;
        char **tmp = realloc(v->items, new_cap * sizeof(*tmp));
        if (!tmp)
            die("realloc");
        v->items = tmp;
        v->cap = new_cap;
    }

    v->items[v->len] = strdup(s);
    if (!v->items[v->len])
        die("strdup");
    v->len++;
}

static void strvec_free(strvec_t *v)
{
    for (size_t i = 0; i < v->len; i++)
        free(v->items[i]);
    free(v->items);
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static void peervec_init(peervec_t *v)
{
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

/* Check whether the same peer endpoint is already stored */
static int peervec_contains(const peervec_t *v, const char *ip, int port)
{
    for (size_t i = 0; i < v->len; i++)
    {
        if (strcmp(v->items[i].ip, ip) == 0 && v->items[i].port == port)
            return 1;
    }
    return 0;
}

static void peervec_push_unique(peervec_t *v, const char *ip, int port)
{
    if (peervec_contains(v, ip, port))
        return;

    if (v->len == v->cap)
    {
        size_t new_cap = v->cap ? v->cap * 2 : 8;
        PeerInfo *tmp = realloc(v->items, new_cap * sizeof(*tmp));
        if (!tmp)
            die("realloc");
        v->items = tmp;
        v->cap = new_cap;
    }

    memset(&v->items[v->len], 0, sizeof(v->items[v->len]));
    strncpy(v->items[v->len].ip, ip, sizeof(v->items[v->len].ip) - 1);
    v->items[v->len].port = port;
    v->len++;
}

static void peervec_free(peervec_t *v)
{
    free(v->items);
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static void query_file_info_init(QueryFileInfo *file)
{
    memset(file, 0, sizeof(*file));
    strvec_init(&file->chunkHashes);
    peervec_init(&file->peers);
}

/* Release dynamic fields inside one query result entry */
static void query_file_info_free(QueryFileInfo *file)
{
    strvec_free(&file->chunkHashes);
    peervec_free(&file->peers);
}

static void filevec_init(filevec_t *v)
{
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static int filevec_find_by_hash(const filevec_t *v, const char *hash)
{
    /* The file hash is the unique identifier across server replies */
    for (size_t i = 0; i < v->len; i++)
    {
        if (strcmp(v->items[i].fullFileHash, hash) == 0)
            return (int)i;
    }
    return -1;
}

static QueryFileInfo *filevec_get_or_add(filevec_t *v,
                                         const char *filename,
                                         long fileSize,
                                         const char *hash,
                                         int numberOfChunks)
{
    /* Merge repeated server responses for the same file hash */
    int index = filevec_find_by_hash(v, hash);
    if (index >= 0)
    {
        QueryFileInfo *existing = &v->items[index];
        if (existing->filename[0] == '\0')
            strncpy(existing->filename, filename, sizeof(existing->filename) - 1);
        if (existing->fileSize == 0)
            existing->fileSize = fileSize;
        if (existing->numberOfChunks == 0)
            existing->numberOfChunks = numberOfChunks;
        return existing;
    }

    if (v->len == v->cap)
    {
        size_t new_cap = v->cap ? v->cap * 2 : 8;
        QueryFileInfo *tmp = realloc(v->items, new_cap * sizeof(*tmp));
        if (!tmp)
            die("realloc");
        v->items = tmp;
        v->cap = new_cap;
    }

    query_file_info_init(&v->items[v->len]);
    strncpy(v->items[v->len].filename, filename, sizeof(v->items[v->len].filename) - 1);
    strncpy(v->items[v->len].fullFileHash, hash, sizeof(v->items[v->len].fullFileHash) - 1);
    v->items[v->len].fileSize = fileSize;
    v->items[v->len].numberOfChunks = numberOfChunks;
    v->len++;
    return &v->items[v->len - 1];
}

static void filevec_clear(filevec_t *v)
{
    for (size_t i = 0; i < v->len; i++)
        query_file_info_free(&v->items[i]);
    free(v->items);
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static void local_file_info_init(LocalFileInfo *file)
{
    memset(file, 0, sizeof(*file));
    strvec_init(&file->chunkHashes);
}

/* Release chunk-hash state for one local file */
static void local_file_info_free(LocalFileInfo *file)
{
    strvec_free(&file->chunkHashes);
}

static void localfilevec_init(localfilevec_t *v)
{
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static LocalFileInfo *localfilevec_find_by_hash(localfilevec_t *v, const char *hash)
{
    /* Look up a locally shared file by its full-file hash */
    for (size_t i = 0; i < v->len; i++)
    {
        if (strcmp(v->items[i].fullFileHash, hash) == 0)
            return &v->items[i];
    }
    return NULL;
}

static void localfilevec_add(localfilevec_t *v,
                             const char *filename,
                             const char *fullHash,
                             const char *chunksDir,
                             const strvec_t *chunkHashes)
{
    /* Keep local chunk metadata so this client can serve peers later */
    if (localfilevec_find_by_hash(v, fullHash) != NULL)
        return;

    if (v->len == v->cap)
    {
        size_t new_cap = v->cap ? v->cap * 2 : 8;
        LocalFileInfo *tmp = realloc(v->items, new_cap * sizeof(*tmp));
        if (!tmp)
            die("realloc");
        v->items = tmp;
        v->cap = new_cap;
    }

    local_file_info_init(&v->items[v->len]);
    strncpy(v->items[v->len].filename, filename, sizeof(v->items[v->len].filename) - 1);
    snprintf(v->items[v->len].fullFileHash, sizeof(v->items[v->len].fullFileHash), "%s", fullHash);
    strncpy(v->items[v->len].chunksDir, chunksDir, sizeof(v->items[v->len].chunksDir) - 1);
    v->items[v->len].numberOfChunks = (int)chunkHashes->len;

    for (size_t i = 0; i < chunkHashes->len; i++)
        strvec_push(&v->items[v->len].chunkHashes, chunkHashes->items[i]);

    v->len++;
}

static void localfilevec_free(localfilevec_t *v)
{
    for (size_t i = 0; i < v->len; i++)
        local_file_info_free(&v->items[i]);
    free(v->items);
    v->items = NULL;
    v->len = 0;
    v->cap = 0;
}

static int write_chunk_if_new(const char *path, const unsigned char *data, size_t len)
{
    /* Reuse an existing chunk file if it was already cached earlier */
    if (access(path, F_OK) == 0)
        return 0;

    int fd = open(path, O_CREAT | O_WRONLY | O_EXCL, 0644);
    if (fd < 0)
        return (errno == EEXIST) ? 0 : -1;

    size_t off = 0;
    while (off < len)
    {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0)
        {
            close(fd);
            unlink(path);
            return -1;
        }
        off += (size_t)n;
    }

    if (close(fd) < 0)
    {
        unlink(path);
        return -1;
    }

    return 0;
}

static bool is_multicast_ipv4(struct in_addr addr)
{
    uint32_t ip = ntohl(addr.s_addr);
    return ip >= 0xE0000000u && ip <= 0xEFFFFFFFu;
}

/* Parse and validate a TCP/UDP port number */
static int parse_port(const char *s, int *port_out)
{
    char *end = NULL;
    long port = strtol(s, &end, 10);

    if (*s == '\0' || *end != '\0' || port < 1 || port > 65535)
        return -1;

    *port_out = (int)port;
    return 0;
}

static int send_all(int fd, const void *buf, size_t len)
{
    const unsigned char *p = buf;
    size_t sent = 0;

    /* Loop until the full buffer is written to the socket */
    while (sent < len)
    {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n <= 0)
            return -1;
        sent += (size_t)n;
    }

    return 0;
}

static int recv_all(int fd, void *buf, size_t len)
{
    unsigned char *p = buf;
    size_t received = 0;

    /* Loop until the expected number of bytes is received */
    while (received < len)
    {
        ssize_t n = recv(fd, p + received, len - received, 0);
        if (n <= 0)
            return -1;
        received += (size_t)n;
    }

    return 0;
}

static int read_header_line(int fd, char *buffer, size_t size)
{
    size_t used = 0;

    /* The peer sends one JSON header line before raw chunk bytes */
    while (used + 1 < size)
    {
        ssize_t n = recv(fd, buffer + used, 1, 0);
        if (n <= 0)
            return -1;

        if (buffer[used] == '\n')
        {
            buffer[used] = '\0';
            return 0;
        }

        used++;
    }

    return -1;
}

static int read_request_json(int fd, char *buffer, size_t size)
{
    size_t used = 0;

    /* Read the request body until the peer closes its write side */
    while (used + 1 < size)
    {
        ssize_t n = recv(fd, buffer + used, size - used - 1, 0);
        if (n < 0)
            return -1;
        if (n == 0)
            break;
        used += (size_t)n;
    }

    buffer[used] = '\0';
    return used > 0 ? 0 : -1;
}

static cJSON *process_file(const char *dirpath,
                           const char *chunks_dir,
                           const char *filename,
                           const char *peer_ip,
                           int peer_port,
                           localfilevec_t *local_files)
{
    char filepath[PATH_MAX];
    char chunk_path[PATH_MAX];
    join_path(filepath, dirpath, filename);

    struct stat st;
    if (stat(filepath, &st) != 0 || !S_ISREG(st.st_mode))
        return NULL;

    /* Skip anything that is not a regular file */
    FILE *fp = fopen(filepath, "rb");
    if (!fp)
        return NULL;

    unsigned char *buf = malloc(CHUNK_SIZE);
    if (!buf)
    {
        fclose(fp);
        die("malloc");
    }

    SHA256_CTX full_ctx;
    SHA256_Init(&full_ctx);

    strvec_t hashes;
    strvec_init(&hashes);

    /* Chunk the file, hash each chunk, and cache it in CHUNKS */
    while (1)
    {
        size_t n = fread(buf, 1, CHUNK_SIZE, fp);
        if (n == 0)
        {
            if (ferror(fp))
            {
                fprintf(stderr, "Read error: %s\n", filepath);
                strvec_free(&hashes);
                free(buf);
                fclose(fp);
                return NULL;
            }
            break;
        }

        SHA256_Update(&full_ctx, buf, n);

        unsigned char chunk_digest[SHA256_DIGEST_LENGTH];
        char chunk_hex[HASH_HEX_LEN + 1];
        SHA256(buf, n, chunk_digest);
        sha256_to_hex(chunk_digest, chunk_hex);

        join_path(chunk_path, chunks_dir, chunk_hex);
        if (write_chunk_if_new(chunk_path, buf, n) != 0)
        {
            fprintf(stderr, "Failed to write chunk %s\n", chunk_path);
            strvec_free(&hashes);
            free(buf);
            fclose(fp);
            return NULL;
        }

        strvec_push(&hashes, chunk_hex);
        printf("Created Chunk: %s\n", chunk_hex);
    }

    unsigned char full_digest[SHA256_DIGEST_LENGTH];
    char full_hex[HASH_HEX_LEN + 1];
    SHA256_Final(full_digest, &full_ctx);
    sha256_to_hex(full_digest, full_hex);

    free(buf);
    fclose(fp);

    cJSON *obj = cJSON_CreateObject();
    cJSON *arr = cJSON_CreateArray();
    if (!obj || !arr)
    {
        cJSON_Delete(obj);
        cJSON_Delete(arr);
        strvec_free(&hashes);
        return NULL;
    }

    cJSON_AddStringToObject(obj, "requestType", "upload");
    cJSON_AddStringToObject(obj, "filename", filename);
    cJSON_AddNumberToObject(obj, "fileSize", (double)st.st_size);
    cJSON_AddNumberToObject(obj, "numberOfChunks", (double)hashes.len);
    cJSON_AddStringToObject(obj, "peerIP", peer_ip);
    cJSON_AddNumberToObject(obj, "peerPort", peer_port);

    for (size_t i = 0; i < hashes.len; i++)
        cJSON_AddItemToArray(arr, cJSON_CreateString(hashes.items[i]));

    cJSON_AddItemToObject(obj, "chunk_hashes", arr);
    cJSON_AddStringToObject(obj, "fullFileHash", full_hex);

    printf("Filename: %s\n", filename);
    printf("Full Hash: %s\n", full_hex);
    printf("numberOfChunks: %zu\n", hashes.len);
    printf("Peer endpoint: %s:%d\n", peer_ip, peer_port);

    localfilevec_add(local_files, filename, full_hex, chunks_dir, &hashes);
    strvec_free(&hashes);
    return obj;
}

static char *build_file_list_json(const char *dirpath,
                                  const char *peer_ip,
                                  int peer_port,
                                  localfilevec_t *local_files)
{
    char chunks_dir[PATH_MAX];
    join_path(chunks_dir, dirpath, "CHUNKS");

    if (ensure_dir_exists(chunks_dir) != 0)
    {
        fprintf(stderr, "Cannot create/access %s\n", chunks_dir);
        return NULL;
    }

    DIR *dir = opendir(dirpath);
    if (!dir)
    {
        perror("opendir");
        return NULL;
    }

    cJSON *root = cJSON_CreateArray();
    if (!root)
    {
        closedir(dir);
        fprintf(stderr, "Failed to create JSON array\n");
        return NULL;
    }

    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL)
    {
        const char *name = entry->d_name;

        /* Ignore directory markers and the local chunk cache directory */
        if (!strcmp(name, ".") || !strcmp(name, "..") || !strcmp(name, "CHUNKS"))
            continue;

        cJSON *obj = process_file(dirpath, chunks_dir, name, peer_ip, peer_port, local_files);
        if (obj)
            cJSON_AddItemToArray(root, obj);
    }

    closedir(dir);

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

static char *build_single_file_json(const char *filepath,
                                    const char *peer_ip,
                                    int peer_port,
                                    localfilevec_t *local_files)
{
    char dirpath[PATH_MAX];
    char filename[PATH_MAX];
    char chunks_dir[PATH_MAX];

    strncpy(dirpath, filepath, PATH_MAX - 1);
    dirpath[PATH_MAX - 1] = '\0';

    char *slash = strrchr(dirpath, '/');

    /* Split "dir/file" into the parent directory and file name */
    if (slash == NULL)
    {
        strncpy(filename, filepath, PATH_MAX - 1);
        filename[PATH_MAX - 1] = '\0';
        strcpy(dirpath, ".");
    }
    else
    {
        strncpy(filename, slash + 1, PATH_MAX - 1);
        filename[PATH_MAX - 1] = '\0';
        *slash = '\0';
    }

    join_path(chunks_dir, dirpath, "CHUNKS");

    if (ensure_dir_exists(chunks_dir) != 0)
    {
        fprintf(stderr, "Cannot create/access %s\n", chunks_dir);
        return NULL;
    }

    cJSON *root = process_file(dirpath, chunks_dir, filename, peer_ip, peer_port, local_files);
    if (!root)
    {
        fprintf(stderr, "Failed to process file %s\n", filepath);
        return NULL;
    }

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

static int send_multicast_json(const char *ip_str, int port, const char *json)
{
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0)
    {
        perror("socket");
        return -1;
    }

    unsigned char ttl = 1;
    setsockopt(sockfd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);

    if (inet_pton(AF_INET, ip_str, &addr.sin_addr) != 1)
    {
        fprintf(stderr, "Invalid IPv4 address\n");
        close(sockfd);
        return -1;
    }

    if (!is_multicast_ipv4(addr.sin_addr))
    {
        fprintf(stderr, "Not a multicast address\n");
        close(sockfd);
        return -1;
    }

    /* Send upload metadata to all listening servers in the group */
    if (sendto(sockfd, json, strlen(json), 0,
               (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
        perror("sendto");
        close(sockfd);
        return -1;
    }

    close(sockfd);
    return 0;
}

static void parse_query_response(const char *json_string, filevec_t *files)
{
    cJSON *root = cJSON_Parse(json_string);
    if (!root || !cJSON_IsObject(root))
    {
        cJSON_Delete(root);
        return;
    }

    cJSON *requestType = cJSON_GetObjectItemCaseSensitive(root, "requestType");
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(root, "files");
    if (!cJSON_IsString(requestType) ||
        strcmp(requestType->valuestring, "queryResponse") != 0 ||
        !cJSON_IsArray(arr))
    {
        cJSON_Delete(root);
        return;
    }

    int count = cJSON_GetArraySize(arr);
    for (int i = 0; i < count; i++)
    {
        /* Combine metadata from multiple servers into one file entry */
        cJSON *file = cJSON_GetArrayItem(arr, i);
        cJSON *filename = cJSON_GetObjectItemCaseSensitive(file, "filename");
        cJSON *fileSize = cJSON_GetObjectItemCaseSensitive(file, "fileSize");
        cJSON *fullFileHash = cJSON_GetObjectItemCaseSensitive(file, "fullFileHash");
        cJSON *numberOfChunks = cJSON_GetObjectItemCaseSensitive(file, "numberOfChunks");
        cJSON *chunkHashes = cJSON_GetObjectItemCaseSensitive(file, "chunk_hashes");
        cJSON *peers = cJSON_GetObjectItemCaseSensitive(file, "peers");

        if (!cJSON_IsString(filename) || !cJSON_IsNumber(fileSize) || !cJSON_IsString(fullFileHash))
            continue;

        QueryFileInfo *dest = filevec_get_or_add(files,
                                                 filename->valuestring,
                                                 (long)fileSize->valuedouble,
                                                 fullFileHash->valuestring,
                                                 cJSON_IsNumber(numberOfChunks) ? numberOfChunks->valueint : 0);

        if (dest->chunkHashes.len == 0 && cJSON_IsArray(chunkHashes))
        {
            int chunkCount = cJSON_GetArraySize(chunkHashes);
            for (int j = 0; j < chunkCount; j++)
            {
                cJSON *chunkHash = cJSON_GetArrayItem(chunkHashes, j);
                if (cJSON_IsString(chunkHash))
                    strvec_push(&dest->chunkHashes, chunkHash->valuestring);
            }
        }

        if (cJSON_IsArray(peers))
        {
            int peerCount = cJSON_GetArraySize(peers);
            for (int j = 0; j < peerCount; j++)
            {
                cJSON *peer = cJSON_GetArrayItem(peers, j);
                cJSON *ip = cJSON_GetObjectItemCaseSensitive(peer, "ip");
                cJSON *port = cJSON_GetObjectItemCaseSensitive(peer, "port");
                if (cJSON_IsString(ip) && cJSON_IsNumber(port))
                    peervec_push_unique(&dest->peers, ip->valuestring, port->valueint);
            }
        }
    }

    cJSON_Delete(root);
}

static void print_available_files(const filevec_t *files)
{
    if (files->len == 0)
    {
        printf("\nNo files received from servers.\n\n");
        return;
    }

    /* Show a compact selection table for the interactive menu */
    printf("\nStored File Information:\n");
    printf("----------------------------------------------------------------------------------------------------\n");
    printf("%-6s | %-24s | %-8s | %-6s | %-5s | %-64s\n", "Choice", "Filename", "Size", "Chunks", "Peers", "Full Hash");
    printf("----------------------------------------------------------------------------------------------------\n");

    for (size_t i = 0; i < files->len; i++)
    {
        printf("%-6zu | %-24s | %-8ld | %-6d | %-5zu | %-64s\n",
               i + 1,
               files->items[i].filename,
               files->items[i].fileSize,
               files->items[i].numberOfChunks,
               files->items[i].peers.len,
               files->items[i].fullFileHash);
    }

    printf("\n");
}

static void query_servers_collect(const char *ip_str, int port, filevec_t *files)
{
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0)
    {
        perror("socket");
        return;
    }

    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    local_addr.sin_port = htons(0);

    if (bind(sockfd, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0)
    {
        perror("bind");
        close(sockfd);
        return;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);

    if (inet_pton(AF_INET, ip_str, &addr.sin_addr) != 1)
    {
        fprintf(stderr, "Invalid IPv4 address\n");
        close(sockfd);
        return;
    }

    if (!is_multicast_ipv4(addr.sin_addr))
    {
        fprintf(stderr, "Not a multicast address\n");
        close(sockfd);
        return;
    }

    cJSON *query = cJSON_CreateObject();
    cJSON_AddStringToObject(query, "requestType", "query");
    char *json = cJSON_PrintUnformatted(query);
    cJSON_Delete(query);

    if (!json)
    {
        close(sockfd);
        return;
    }

    if (sendto(sockfd, json, strlen(json), 0, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
        perror("sendto query");
        free(json);
        close(sockfd);
        return;
    }

    printf("\nSent query request to multicast group %s:%d\n", ip_str, port);
    free(json);

    while (1)
    {
        fd_set readfds;
        struct timeval tv;
        FD_ZERO(&readfds);
        FD_SET(sockfd, &readfds);
        tv.tv_sec = 2;
        tv.tv_usec = 0;

        /* Stop collecting after a short quiet period */
        int ready = select(sockfd + 1, &readfds, NULL, NULL, &tv);
        if (ready <= 0)
            break;

        if (!FD_ISSET(sockfd, &readfds))
            continue;

        char buffer[BUFFER_SIZE + 1];
        struct sockaddr_in sender_addr;
        socklen_t sender_len = sizeof(sender_addr);

        ssize_t n = recvfrom(sockfd,
                             buffer,
                             BUFFER_SIZE,
                             0,
                             (struct sockaddr *)&sender_addr,
                             &sender_len);

        if (n < 0)
            break;

        buffer[n] = '\0';
        parse_query_response(buffer, files);
    }

    print_available_files(files);
    close(sockfd);
}

static int determine_local_ip(const char *multicast_ip, int port, char out[INET_ADDRSTRLEN])
{
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0)
        return -1;

    /* Ask the OS which local interface would reach the multicast group */
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);

    if (inet_pton(AF_INET, multicast_ip, &addr.sin_addr) != 1)
    {
        close(sockfd);
        return -1;
    }

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
        close(sockfd);
        return -1;
    }

    struct sockaddr_in local_addr;
    socklen_t len = sizeof(local_addr);
    if (getsockname(sockfd, (struct sockaddr *)&local_addr, &len) < 0)
    {
        close(sockfd);
        return -1;
    }

    if (!inet_ntop(AF_INET, &local_addr.sin_addr, out, INET_ADDRSTRLEN))
    {
        close(sockfd);
        return -1;
    }

    close(sockfd);
    return 0;
}

static int create_peer_listener(int *peer_port_out)
{
    int listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenfd < 0)
        return -1;

    /* Bind to an ephemeral TCP port for peer-to-peer chunk requests */
    int reuse = 1;
    setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(0);

    if (bind(listenfd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
        close(listenfd);
        return -1;
    }

    if (listen(listenfd, 8) < 0)
    {
        close(listenfd);
        return -1;
    }

    socklen_t len = sizeof(addr);
    if (getsockname(listenfd, (struct sockaddr *)&addr, &len) < 0)
    {
        close(listenfd);
        return -1;
    }

    *peer_port_out = ntohs(addr.sin_port);
    return listenfd;
}

static void send_error_response(int connfd, const char *message)
{
    cJSON *root = cJSON_CreateObject();
    char *json = NULL;

    /* Return a small JSON error so the requester can fail cleanly */
    if (!root)
        return;

    cJSON_AddStringToObject(root, "status", "error");
    cJSON_AddStringToObject(root, "message", message);
    json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    if (!json)
        return;

    send_all(connfd, json, strlen(json));
    send_all(connfd, "\n", 1);
    free(json);
}

static void handle_chunk_connection(int connfd, localfilevec_t *local_files)
{
    char buffer[HEADER_BUFFER_SIZE];
    if (read_request_json(connfd, buffer, sizeof(buffer)) != 0)
    {
        close(connfd);
        return;
    }

    cJSON *root = cJSON_Parse(buffer);
    if (!root)
    {
        send_error_response(connfd, "invalid json");
        close(connfd);
        return;
    }

    cJSON *requestType = cJSON_GetObjectItemCaseSensitive(root, "requestType");
    cJSON *fullFileHash = cJSON_GetObjectItemCaseSensitive(root, "fullFileHash");
    cJSON *chunkIndex = cJSON_GetObjectItemCaseSensitive(root, "chunkIndex");

    if (!cJSON_IsString(requestType) ||
        strcmp(requestType->valuestring, "chunkRequest") != 0 ||
        !cJSON_IsString(fullFileHash) ||
        !cJSON_IsNumber(chunkIndex))
    {
        cJSON_Delete(root);
        send_error_response(connfd, "invalid request");
        close(connfd);
        return;
    }

    LocalFileInfo *file = localfilevec_find_by_hash(local_files, fullFileHash->valuestring);
    if (!file || chunkIndex->valueint < 0 || chunkIndex->valueint >= file->numberOfChunks)
    {
        cJSON_Delete(root);
        send_error_response(connfd, "chunk not found");
        close(connfd);
        return;
    }

    const char *chunk_hash = file->chunkHashes.items[chunkIndex->valueint];
    char chunk_path[PATH_MAX];
    join_path(chunk_path, file->chunksDir, chunk_hash);

    /* Open the requested chunk directly from the local chunk cache */
    int fd = open(chunk_path, O_RDONLY);
    if (fd < 0)
    {
        cJSON_Delete(root);
        send_error_response(connfd, "cannot open chunk");
        close(connfd);
        return;
    }

    struct stat st;
    if (fstat(fd, &st) != 0)
    {
        close(fd);
        cJSON_Delete(root);
        send_error_response(connfd, "cannot stat chunk");
        close(connfd);
        return;
    }

    cJSON *response = cJSON_CreateObject();
    char *header = NULL;
    if (!response)
    {
        close(fd);
        cJSON_Delete(root);
        close(connfd);
        return;
    }

    cJSON_AddStringToObject(response, "status", "ok");
    cJSON_AddStringToObject(response, "chunkHash", chunk_hash);
    cJSON_AddNumberToObject(response, "dataLength", (double)st.st_size);
    header = cJSON_PrintUnformatted(response);
    cJSON_Delete(response);
    cJSON_Delete(root);

    if (!header)
    {
        close(fd);
        close(connfd);
        return;
    }

    if (send_all(connfd, header, strlen(header)) != 0 || send_all(connfd, "\n", 1) != 0)
    {
        free(header);
        close(fd);
        close(connfd);
        return;
    }

    free(header);

    char filebuf[8192];
    /* Stream raw chunk bytes after the JSON header line */
    while (1)
    {
        ssize_t bytes = read(fd, filebuf, sizeof(filebuf));
        if (bytes < 0)
            break;
        if (bytes == 0)
            break;
        if (send_all(connfd, filebuf, (size_t)bytes) != 0)
            break;
    }

    close(fd);
    close(connfd);
}

static int request_chunk_from_peer(const PeerInfo *peer,
                                   const QueryFileInfo *file,
                                   int chunk_index,
                                   unsigned char **chunk_data_out,
                                   size_t *chunk_len_out)
{
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0)
        return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)peer->port);

    if (inet_pton(AF_INET, peer->ip, &addr.sin_addr) != 1)
    {
        close(sockfd);
        return -1;
    }

    if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0)
    {
        close(sockfd);
        return -1;
    }

    /* Ask one peer for one specific chunk index */
    cJSON *request = cJSON_CreateObject();
    char *json = NULL;
    if (!request)
    {
        close(sockfd);
        return -1;
    }

    cJSON_AddStringToObject(request, "requestType", "chunkRequest");
    cJSON_AddStringToObject(request, "fullFileHash", file->fullFileHash);
    cJSON_AddNumberToObject(request, "chunkIndex", chunk_index);
    json = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);

    if (!json)
    {
        close(sockfd);
        return -1;
    }

    if (send_all(sockfd, json, strlen(json)) != 0)
    {
        free(json);
        close(sockfd);
        return -1;
    }
    free(json);
    shutdown(sockfd, SHUT_WR);

    char header[HEADER_BUFFER_SIZE];
    if (read_header_line(sockfd, header, sizeof(header)) != 0)
    {
        close(sockfd);
        return -1;
    }

    cJSON *response = cJSON_Parse(header);
    if (!response)
    {
        close(sockfd);
        return -1;
    }

    cJSON *status = cJSON_GetObjectItemCaseSensitive(response, "status");
    cJSON *chunkHash = cJSON_GetObjectItemCaseSensitive(response, "chunkHash");
    cJSON *dataLength = cJSON_GetObjectItemCaseSensitive(response, "dataLength");

    if (!cJSON_IsString(status) ||
        strcmp(status->valuestring, "ok") != 0 ||
        !cJSON_IsString(chunkHash) ||
        !cJSON_IsNumber(dataLength))
    {
        cJSON_Delete(response);
        close(sockfd);
        return -1;
    }

    size_t data_len = (size_t)dataLength->valuedouble;
    unsigned char *data = malloc(data_len);
    if (!data)
    {
        cJSON_Delete(response);
        close(sockfd);
        return -1;
    }

    if (recv_all(sockfd, data, data_len) != 0)
    {
        free(data);
        cJSON_Delete(response);
        close(sockfd);
        return -1;
    }

    /* Validate the received bytes against both peer and server metadata */
    unsigned char digest[SHA256_DIGEST_LENGTH];
    char digest_hex[HASH_HEX_LEN + 1];
    SHA256(data, data_len, digest);
    sha256_to_hex(digest, digest_hex);

    if (strcmp(digest_hex, chunkHash->valuestring) != 0 ||
        chunk_index >= (int)file->chunkHashes.len ||
        strcmp(digest_hex, file->chunkHashes.items[chunk_index]) != 0)
    {
        free(data);
        cJSON_Delete(response);
        close(sockfd);
        return -1;
    }

    *chunk_data_out = data;
    *chunk_len_out = data_len;

    cJSON_Delete(response);
    close(sockfd);
    return 0;
}

static int reconstruct_file(const char *downloads_dir,
                            const QueryFileInfo *file,
                            unsigned char **chunks,
                            size_t *chunk_lens)
{
    if (ensure_dir_exists(downloads_dir) != 0)
    {
        fprintf(stderr, "Cannot create/access %s\n", downloads_dir);
        return -1;
    }

    char output_path[PATH_MAX];
    join_path(output_path, downloads_dir, file->filename);

    FILE *fp = fopen(output_path, "wb");
    if (!fp)
    {
        perror("fopen");
        return -1;
    }

    /* Rebuild the file in chunk order while computing the final hash */
    SHA256_CTX file_ctx;
    SHA256_Init(&file_ctx);

    for (int i = 0; i < file->numberOfChunks; i++)
    {
        if (fwrite(chunks[i], 1, chunk_lens[i], fp) != chunk_lens[i])
        {
            fclose(fp);
            return -1;
        }
        SHA256_Update(&file_ctx, chunks[i], chunk_lens[i]);
    }

    if (fclose(fp) != 0)
        return -1;

    unsigned char digest[SHA256_DIGEST_LENGTH];
    char digest_hex[HASH_HEX_LEN + 1];
    SHA256_Final(digest, &file_ctx);
    sha256_to_hex(digest, digest_hex);

    if (strcmp(digest_hex, file->fullFileHash) != 0)
    {
        fprintf(stderr, "Final file hash mismatch for %s\n", file->filename);
        unlink(output_path);
        return -1;
    }

    printf("Reconstructed file saved to %s\n", output_path);
    printf("Final file hash validated: %s\n", digest_hex);
    return 0;
}

static int download_file_from_peers(const QueryFileInfo *file)
{
    if (file->numberOfChunks <= 0 || file->chunkHashes.len == 0 || file->peers.len == 0)
    {
        fprintf(stderr, "Not enough metadata to download file %s\n", file->filename);
        return -1;
    }

    unsigned char **chunks = calloc((size_t)file->numberOfChunks, sizeof(*chunks));
    size_t *chunk_lens = calloc((size_t)file->numberOfChunks, sizeof(*chunk_lens));
    if (!chunks || !chunk_lens)
    {
        free(chunks);
        free(chunk_lens);
        return -1;
    }

    int status = -1;

    /* Retrieve chunks in order so reconstruction stays simple */
    for (int i = 0; i < file->numberOfChunks; i++)
    {
        int retrieved = 0;
        for (size_t p = 0; p < file->peers.len; p++)
        {
            printf("Requesting chunk %d/%d from %s:%d\n",
                   i + 1,
                   file->numberOfChunks,
                   file->peers.items[p].ip,
                   file->peers.items[p].port);

            if (request_chunk_from_peer(&file->peers.items[p], file, i, &chunks[i], &chunk_lens[i]) == 0)
            {
                printf("Validated chunk %d hash %s\n", i, file->chunkHashes.items[i]);
                retrieved = 1;
                break;
            }
        }

        if (!retrieved)
        {
            fprintf(stderr, "Failed to retrieve chunk %d for file %s\n", i, file->filename);
            goto cleanup;
        }
    }

    status = reconstruct_file("DOWNLOADS", file, chunks, chunk_lens);

cleanup:
    for (int i = 0; i < file->numberOfChunks; i++)
        free(chunks[i]);
    free(chunks);
    free(chunk_lens);
    return status;
}

static void print_menu(void)
{
    /* Simple interactive menu for querying and downloading */
    printf("\nSelect an option:\n");
    printf("1. Request JSON of files from servers\n");
    printf("2. Download a file from peers\n");
    printf("3. Exit\n");
    printf("> ");
    fflush(stdout);
}

int main(int argc, char *argv[])
{
    if (argc != 4)
    {
        fprintf(stderr, "Usage: %s <directory_or_file_path> <multicast_ip> <port>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *path = argv[1];
    const char *ip_str = argv[2];
    int port;

    if (parse_port(argv[3], &port) != 0)
    {
        fprintf(stderr, "Invalid port\n");
        return EXIT_FAILURE;
    }

    int peer_port = 0;
    int listenfd = create_peer_listener(&peer_port);
    if (listenfd < 0)
        die("create_peer_listener");

    char peer_ip[INET_ADDRSTRLEN];
    if (determine_local_ip(ip_str, port, peer_ip) != 0)
        die("determine_local_ip");

    localfilevec_t local_files;
    localfilevec_init(&local_files);

    char *json = NULL;
    if (is_directory(path))
    {
        /* Share every regular file in the directory */
        json = build_file_list_json(path, peer_ip, peer_port, &local_files);
    }
    else if (is_regular_file(path))
    {
        /* Share exactly one file */
        json = build_single_file_json(path, peer_ip, peer_port, &local_files);
    }
    else
    {
        fprintf(stderr, "Error: %s is not a valid directory or file\n", path);
        close(listenfd);
        localfilevec_free(&local_files);
        return EXIT_FAILURE;
    }

    if (!json)
    {
        close(listenfd);
        localfilevec_free(&local_files);
        return EXIT_FAILURE;
    }

    if (send_multicast_json(ip_str, port, json) != 0)
    {
        free(json);
        close(listenfd);
        localfilevec_free(&local_files);
        return EXIT_FAILURE;
    }

    printf("The file is sent as bytes\n");
    printf("Sent %zu bytes\n", strlen(json));
    printf("Sent JSON to multicast group %s:%d\n", ip_str, port);
    printf("Peer server listening on %s:%d\n", peer_ip, peer_port);
    free(json);

    filevec_t queried_files;
    filevec_init(&queried_files);

    print_menu();

    while (1)
    {
        /* Wait for either user input or an incoming peer connection */
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(STDIN_FILENO, &readfds);
        FD_SET(listenfd, &readfds);

        int maxfd = (listenfd > STDIN_FILENO) ? listenfd : STDIN_FILENO;
        if (select(maxfd + 1, &readfds, NULL, NULL, NULL) < 0)
        {
            if (errno == EINTR)
                continue;
            perror("select");
            break;
        }

        if (FD_ISSET(listenfd, &readfds))
        {
            struct sockaddr_in peer_addr;
            socklen_t peer_len = sizeof(peer_addr);
            int connfd = accept(listenfd, (struct sockaddr *)&peer_addr, &peer_len);
            if (connfd >= 0)
                handle_chunk_connection(connfd, &local_files);
        }

        if (FD_ISSET(STDIN_FILENO, &readfds))
        {
            /* Process one menu choice from the terminal */
            char line[64];
            if (!fgets(line, sizeof(line), stdin))
                break;

            int choice = atoi(line);

            if (choice == 1)
            {
                filevec_clear(&queried_files);
                filevec_init(&queried_files);
                query_servers_collect(ip_str, port, &queried_files);
            }
            else if (choice == 2)
            {
                if (queried_files.len == 0)
                {
                    printf("Query the servers first.\n");
                }
                else
                {
                    char selection_line[64];
                    printf("Enter file number to download: ");
                    fflush(stdout);
                    if (fgets(selection_line, sizeof(selection_line), stdin))
                    {
                        long selection = strtol(selection_line, NULL, 10);
                        if (selection < 1 || (size_t)selection > queried_files.len)
                        {
                            printf("Invalid file selection.\n");
                        }
                        else if (download_file_from_peers(&queried_files.items[selection - 1]) != 0)
                        {
                            printf("Download failed.\n");
                        }
                    }
                }
            }
            else if (choice == 3)
            {
                break;
            }
            else
            {
                printf("Invalid option\n");
            }

            print_menu();
        }
    }

    filevec_clear(&queried_files);
    localfilevec_free(&local_files);
    close(listenfd);
    return EXIT_SUCCESS;
}
