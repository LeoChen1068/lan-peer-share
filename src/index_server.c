#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cjson/cJSON.h>

/* Maximum size of UDP datagram we expect */
#define BUFFER_SIZE 65535
#define MAXPEERS 100
#define MAX_CHUNKS 4096

/* Structure to store file metadata and the peers that own the file */
typedef struct FileInfo {
    char filename[100];                     /* File name */
    char fullFileHash[65];                  /* SHA-256 hash of the whole file */
    long fileSize;                          /* File size in bytes */
    int numberOfChunks;                     /* Number of chunks in the file */
    char chunkHashes[MAX_CHUNKS][65];       /* Chunk hashes in order */
    char clientIP[MAXPEERS][INET_ADDRSTRLEN]; /* Peer IP addresses */
    int clientPort[MAXPEERS];               /* Peer ports */
    int numberOfPeers;                      /* Number of peers for this file */
    struct FileInfo *next;                  /* Pointer to next node in list */
} FileInfo;

/* Head of linked list storing all files */
static FileInfo *fileList = NULL;

/* Print an error message and terminate the program */
static void die(const char *msg) {
    perror(msg);
    exit(EXIT_FAILURE);
}

/* Find a file in the linked list by its full file hash */
static FileInfo *find_file_by_hash(const char *hash)
{
    FileInfo *current = fileList;

    while (current != NULL) {
        if (strcmp(current->fullFileHash, hash) == 0) {
            return current;
        }
        current = current->next;
    }

    return NULL;
}

/* Check whether a peer with the same IP and port is already stored */
static int peer_already_exists(FileInfo *file, const char *ip, int port)
{
    for (int i = 0; i < file->numberOfPeers; i++) {
        if (strcmp(file->clientIP[i], ip) == 0 && file->clientPort[i] == port) {
            return 1;
        }
    }
    return 0;
}

/* Add a new file record to the linked list */
static void add_new_file(const char *filename,
                         const char *hash,
                         long fileSize,
                         int numberOfChunks,
                         cJSON *chunkHashes,
                         const char *ip,
                         int port)
{
    /* Create a new metadata record for a file not seen before */
    FileInfo *newNode = malloc(sizeof(FileInfo));
    if (newNode == NULL) {
        perror("malloc");
        return;
    }

    memset(newNode, 0, sizeof(FileInfo));

    strncpy(newNode->filename, filename, sizeof(newNode->filename) - 1);
    strncpy(newNode->fullFileHash, hash, sizeof(newNode->fullFileHash) - 1);
    strncpy(newNode->clientIP[0], ip, INET_ADDRSTRLEN - 1);

    newNode->fileSize = fileSize;
    newNode->numberOfChunks = numberOfChunks;
    newNode->clientPort[0] = port;
    newNode->numberOfPeers = 1;

    if (chunkHashes != NULL && cJSON_IsArray(chunkHashes)) {
        int limit = cJSON_GetArraySize(chunkHashes);
        if (limit > MAX_CHUNKS) {
            limit = MAX_CHUNKS;
        }

        for (int i = 0; i < limit; i++) {
            cJSON *chunkHash = cJSON_GetArrayItem(chunkHashes, i);
            if (cJSON_IsString(chunkHash)) {
                strncpy(newNode->chunkHashes[i],
                        chunkHash->valuestring,
                        sizeof(newNode->chunkHashes[i]) - 1);
            }
        }
    }

    newNode->next = fileList;
    fileList = newNode;
}

/* Register file information from a client
   If the file is new, add it.
   If the file already exists, only add the peer if it is not duplicated. */
static void register_file(const char *filename,
                          const char *hash,
                          long fileSize,
                          int numberOfChunks,
                          cJSON *chunkHashes,
                          const char *ip,
                          int port)
{
    /* Reuse an existing file entry when multiple peers share the same file */
    FileInfo *file = find_file_by_hash(hash);

    if (file == NULL) {
        add_new_file(filename, hash, fileSize, numberOfChunks, chunkHashes, ip, port);
        return;
    }

    if (file->numberOfChunks == 0 && numberOfChunks > 0) {
        file->numberOfChunks = numberOfChunks;
    }

    if (chunkHashes != NULL &&
        cJSON_IsArray(chunkHashes) &&
        file->chunkHashes[0][0] == '\0') {
        int limit = cJSON_GetArraySize(chunkHashes);
        if (limit > MAX_CHUNKS) {
            limit = MAX_CHUNKS;
        }

        for (int i = 0; i < limit; i++) {
            cJSON *chunkHash = cJSON_GetArrayItem(chunkHashes, i);
            if (cJSON_IsString(chunkHash)) {
                strncpy(file->chunkHashes[i],
                        chunkHash->valuestring,
                        sizeof(file->chunkHashes[i]) - 1);
            }
        }
    }

    if (!peer_already_exists(file, ip, port)) {
        if (file->numberOfPeers < MAXPEERS) {
            strncpy(file->clientIP[file->numberOfPeers], ip, INET_ADDRSTRLEN - 1);
            file->clientPort[file->numberOfPeers] = port;
            file->numberOfPeers++;
        } else {
            printf("Maximum peers reached for file %s\n", file->filename);
        }
    }
}

/* Print all stored file information on the server */
static void print_stored_files(void)
{
    FileInfo *current = fileList;

    printf("\nStored File Information:\n\n");

    while (current != NULL) {
        printf("Filename: %s\n", current->filename);
        printf("Full Hash: %s\n", current->fullFileHash);
        printf("File Size: %ld\n", current->fileSize);
        printf("Number of Chunks: %d\n", current->numberOfChunks);
        for (int i = 0; i < current->numberOfChunks && i < MAX_CHUNKS; i++) {
            if (current->chunkHashes[i][0] != '\0') {
                printf("Chunk %d Hash: %s\n", i, current->chunkHashes[i]);
            }
        }

        for (int i = 0; i < current->numberOfPeers; i++) {
            printf("Client IP: %s  Client Port: %d\n",
                   current->clientIP[i],
                   current->clientPort[i]);
        }

        printf("\n");
        current = current->next;
    }
}

/* Process one JSON file object received from a client */
static void process_file_object(cJSON *file, const char *client_ip, int client_port)
{
    cJSON *filename = cJSON_GetObjectItemCaseSensitive(file, "filename");
    cJSON *fullFileHash = cJSON_GetObjectItemCaseSensitive(file, "fullFileHash");
    cJSON *numberOfChunks = cJSON_GetObjectItemCaseSensitive(file, "numberOfChunks");
    cJSON *fileSize = cJSON_GetObjectItemCaseSensitive(file, "fileSize");
    cJSON *chunkHashes = cJSON_GetObjectItemCaseSensitive(file, "chunk_hashes");
    cJSON *peerIP = cJSON_GetObjectItemCaseSensitive(file, "peerIP");
    cJSON *peerPort = cJSON_GetObjectItemCaseSensitive(file, "peerPort");

    if (!cJSON_IsString(filename) || !cJSON_IsString(fullFileHash)) {
        printf("Invalid file JSON object\n");
        return;
    }

    int chunks = 0;
    long size = 0;

    if (cJSON_IsNumber(numberOfChunks)) {
        chunks = numberOfChunks->valueint;
    }

    if (cJSON_IsNumber(fileSize)) {
        size = (long)fileSize->valuedouble;
    }

    const char *stored_ip = client_ip;
    int stored_port = client_port;

    /* Prefer the peer endpoint advertised by the client itself */
    if (cJSON_IsString(peerIP)) {
        stored_ip = peerIP->valuestring;
    }
    if (cJSON_IsNumber(peerPort)) {
        stored_port = peerPort->valueint;
    }

    register_file(filename->valuestring,
                  fullFileHash->valuestring,
                  size,
                  chunks,
                  chunkHashes,
                  stored_ip,
                  stored_port);
}

/* Build a JSON response that contains all stored files */
static char *build_query_response_json(void)
{
    cJSON *root = cJSON_CreateObject();
    cJSON *files = cJSON_CreateArray();

    if (!root || !files) {
        cJSON_Delete(root);
        cJSON_Delete(files);
        return NULL;
    }

    cJSON_AddStringToObject(root, "requestType", "queryResponse");
    cJSON_AddItemToObject(root, "files", files);

    FileInfo *current = fileList;
    while (current != NULL) {
        /* Return enough metadata for clients to download chunks directly */
        cJSON *file = cJSON_CreateObject();
        if (!file) {
            cJSON_Delete(root);
            return NULL;
        }

        cJSON_AddStringToObject(file, "filename", current->filename);
        cJSON_AddNumberToObject(file, "fileSize", (double)current->fileSize);
        cJSON_AddStringToObject(file, "fullFileHash", current->fullFileHash);
        cJSON_AddNumberToObject(file, "numberOfChunks", current->numberOfChunks);

        cJSON *chunkHashes = cJSON_CreateArray();
        cJSON *peers = cJSON_CreateArray();
        if (!chunkHashes || !peers) {
            cJSON_Delete(chunkHashes);
            cJSON_Delete(peers);
            cJSON_Delete(file);
            cJSON_Delete(root);
            return NULL;
        }

        for (int i = 0; i < current->numberOfChunks && i < MAX_CHUNKS; i++) {
            if (current->chunkHashes[i][0] != '\0') {
                cJSON_AddItemToArray(chunkHashes, cJSON_CreateString(current->chunkHashes[i]));
            }
        }

        for (int i = 0; i < current->numberOfPeers; i++) {
            cJSON *peer = cJSON_CreateObject();
            if (!peer) {
                cJSON_Delete(file);
                cJSON_Delete(root);
                return NULL;
            }
            cJSON_AddStringToObject(peer, "ip", current->clientIP[i]);
            cJSON_AddNumberToObject(peer, "port", current->clientPort[i]);
            cJSON_AddItemToArray(peers, peer);
        }

        cJSON_AddItemToObject(file, "chunk_hashes", chunkHashes);
        cJSON_AddItemToObject(file, "peers", peers);
        cJSON_AddItemToArray(files, file);

        current = current->next;
    }

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

/* Send query response back to the client that requested it */
static void send_query_response(int sockfd, const struct sockaddr_in *client_addr)
{
    char *json = build_query_response_json();
    if (!json) {
        printf("Failed to build query response JSON\n");
        return;
    }

    if (sendto(sockfd,
               json,
               strlen(json),
               0,
               (const struct sockaddr *)client_addr,
               sizeof(*client_addr)) < 0) {
        perror("sendto queryResponse");
        free(json);
        return;
    }

    printf("Sent queryResponse to %s:%d\n",
           inet_ntoa(client_addr->sin_addr),
           ntohs(client_addr->sin_port));

    free(json);
}

/* Handle an incoming JSON message
   - JSON array: multiple uploaded files
   - JSON object with "query": client is asking for stored file list
   - JSON object with file info: register one file */
static void handle_message(const char *json_string,
                           const char *client_ip,
                           int client_port,
                           int sockfd,
                           const struct sockaddr_in *sender_addr)
{
    cJSON *root = cJSON_Parse(json_string);
    if (root == NULL)
    {
        printf("Failed to parse JSON\n");
        return;
    }

    if (cJSON_IsArray(root))
    {
        int count = cJSON_GetArraySize(root);

        for (int i = 0; i < count; i++)
        {
            cJSON *file = cJSON_GetArrayItem(root, i);
            if (cJSON_IsObject(file)) {
                process_file_object(file, client_ip, client_port);
            }
        }

        print_stored_files();
    }
    else if (cJSON_IsObject(root))
    {
        cJSON *requestType = cJSON_GetObjectItemCaseSensitive(root, "requestType");

        if (cJSON_IsString(requestType) &&
            strcmp(requestType->valuestring, "query") == 0) {
            send_query_response(sockfd, sender_addr);
        }
        else if (cJSON_IsString(requestType) &&
                 strcmp(requestType->valuestring, "queryResponse") == 0) {
            /* Ignore query responses on server side */
        }
        else {
            process_file_object(root, client_ip, client_port);
            print_stored_files();
        }
    }
    else
    {
        printf("Expected JSON array or object\n");
    }

    cJSON_Delete(root);
}

/* Main server function:
   - create UDP socket
   - join multicast group
   - receive and process messages forever */
int main(int argc, char *argv[]) {

    if (argc != 3) {
        fprintf(stderr, "Usage: %s <multicast_ip> <port>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *multicast_ip = argv[1];
    int port = atoi(argv[2]);

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        die("socket");
    }

    int reuse = 1;
    if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        die("setsockopt SO_REUSEADDR");
    }

    struct sockaddr_in local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.sin_family = AF_INET;
    local_addr.sin_port = htons((unsigned short)port);
    local_addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(sockfd, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0) {
        die("bind");
    }

    struct ip_mreq mreq;
    mreq.imr_multiaddr.s_addr = inet_addr(multicast_ip);
    mreq.imr_interface.s_addr = htonl(INADDR_ANY);

    if (setsockopt(sockfd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        die("setsockopt IP_ADD_MEMBERSHIP");
    }

    printf("Listening on multicast group %s:%d\n", multicast_ip, port);

    while (1) {
        /* Wait for the UDP socket to become readable before recvfrom */
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(sockfd, &readfds);

        if (select(sockfd + 1, &readfds, NULL, NULL, NULL) < 0) {
            perror("select");
            continue;
        }

        if (!FD_ISSET(sockfd, &readfds)) {
            continue;
        }

        char buffer[BUFFER_SIZE + 1];
        struct sockaddr_in sender_addr;
        socklen_t sender_len = sizeof(sender_addr);

        ssize_t n = recvfrom(sockfd,
                             buffer,
                             BUFFER_SIZE,
                             0,
                             (struct sockaddr *)&sender_addr,
                             &sender_len);

        if (n < 0) {
            perror("recvfrom");
            continue;
        }

        buffer[n] = '\0';

        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &sender_addr.sin_addr, client_ip, sizeof(client_ip));
        int client_port = ntohs(sender_addr.sin_port);

        handle_message(buffer, client_ip, client_port, sockfd, &sender_addr);
    }

    close(sockfd);
    return 0;
}
