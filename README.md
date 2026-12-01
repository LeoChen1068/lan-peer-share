# LAN Peer Share

LAN Peer Share is a C command-line tool for sharing files on a trusted IPv4 LAN. An index server keeps track of which peers have each file. A receiving peer queries the index, downloads chunks directly from a serving peer over TCP, and verifies each chunk and the assembled file with SHA-256. The project originated in a CSE 5462 networking lab.

## Build and try it

On Debian or Ubuntu with a working IPv4 multicast interface, run the following from the project root.

```sh
sudo apt-get install build-essential libcjson-dev libssl-dev python3
make
make demo
```

The demo starts one index and two peers on the same Linux machine. It generates a 600 KiB file, transfers it in two chunks, and prints the independently computed source and destination hashes. Matching hashes indicate success. The demo uses a temporary directory and stops its processes on exit. Python 3 and GNU `stdbuf` are used only by the demo.

## Share a file interactively

Run these commands in three terminals on the same Linux machine, starting each in the project root. Use the same multicast group and UDP port for all three processes.

**1. Start the index.**

```sh
./build/index-server 239.255.46.2 45462
```

**2. Share a sample from the first peer.** Keep this terminal open while downloading.

```sh
mkdir -p build/sender
dd if=/dev/urandom of=build/sender/sample.bin bs=1024 count=600 status=none
./build/peer build/sender/sample.bin 239.255.46.2 45462
```

**3. Download from the second peer.** Give it an empty directory so it has nothing of its own to advertise.

```sh
mkdir -p build/receiver/share
cd build/receiver
../peer share 239.255.46.2 45462
```

Enter `1` to list files, then `2` to download. Enter the number shown beside `sample.bin`. After the peer reports the final hash, enter `3` to exit. From the same terminal, compare both copies.

```sh
sha256sum ../sender/sample.bin DOWNLOADS/sample.bin
```

Exit the serving peer with `3` and stop the index with Ctrl+C.

## How it works

- **Registration and discovery.** A peer accepts one file or a directory of regular files. It caches 500 KiB chunks under `CHUNKS/` beside the shared file or inside the shared directory. It announces filenames, hashes and its TCP endpoint to the multicast group as JSON. The index stores these records in memory.
- **Transfer and verification.** The receiver queries the index over UDP, then requests chunks over TCP from the listed peers. It checks each chunk against the advertised hash, reconstructs the file under `DOWNLOADS/` in its working directory, and checks the whole-file hash.
- **Operating limits.** Use a trusted LAN with multicast support. Peers use dynamically assigned TCP ports. Metadata must fit in a UDP datagram, and the receiver holds the downloaded chunks in memory during reconstruction. Transfers are unauthenticated and unencrypted. Start the index before the sharing peers and restart those peers to register again after an index restart.

The two executables are built from `src/index_server.c` and `src/peer.c`. Run `make clean` to remove the executables.
