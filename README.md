<picture>
  <source media="(max-width: 600px)" srcset="assets/readme/hero-narrow.svg">
  <img src="assets/readme/hero-wide.svg" width="100%" alt="Sockets App: TLS messaging and file transfer in C. The SKP/1 header is 24 bytes: magic, version, type, length and session id.">
</picture>

# Sockets App

<img src="https://img.shields.io/badge/C-11-14365C?style=flat-square&logo=c&logoColor=white" alt="C: 11"> <img src="https://img.shields.io/badge/TLS-1.2%20or%20later-1F5A8A?style=flat-square&logo=openssl&logoColor=white" alt="TLS: 1.2 or later"> <img src="https://img.shields.io/badge/platform-Linux-3A4A5C?style=flat-square&logo=linux&logoColor=white" alt="platform: Linux"> <img src="https://img.shields.io/badge/build-CMake-C4472D?style=flat-square&logo=cmake&logoColor=white" alt="build: CMake">

Multi-client text messaging and file transfer over TLS. One program acts as server or client, chosen from a menu. Underneath is **SKP/1**, a small binary protocol with its own [written specification](docs/PROTOCOL.md).

| § | Contents | § | Contents |
|--:|:--|--:|:--|
| 1 | [Design](#1-design) | 5 | [Two machines on a LAN](#5-two-machines-on-a-lan) |
| 2 | [The protocol](#2-the-protocol) | 6 | [Using the client](#6-using-the-client) |
| 3 | [Install and build](#3-install-and-build) | 7 | [Configuration and tests](#7-configuration-and-tests) |
| 4 | [Server setup](#4-server-setup) | 8 | [Security and limitations](#8-security-and-limitations) |

## 1. Design

```mermaid
flowchart LR
    A["Client A"] <-->|TLS| S["Server<br/>poll() loop"]
    B["Client B"] <-->|TLS| S
    S --- U[("config/users.db<br/>scrypt hashes")]
```

- Both sides are single-threaded with non-blocking sockets, so there are no locks.
- The server relays file chunks **without storing them**.
- It stops reading from a sender when the recipient falls behind (backpressure).
- Received data goes to a temporary file, renamed only after size and SHA-256 match.

## 2. The protocol

All integers are big-endian. A TCP read may hold part of a frame or several, so receivers buffer until `24 + n` bytes are present. A wrong magic, version or length is fatal, because the stream cannot be resynchronised.

```mermaid
sequenceDiagram
    participant A as Sender
    participant S as Server
    participant B as Recipient
    A->>S: FILE_OFFER
    S->>B: FILE_OFFER
    S-->>A: FILE_PENDING
    B->>S: FILE_ACCEPT
    S->>A: FILE_ACCEPT
    A->>S: FILE_DATA (repeated)
    S->>B: FILE_DATA (relayed)
    A->>S: FILE_COMPLETE (SHA-256)
    S->>B: FILE_COMPLETE
    B->>B: verify size and hash
    B->>S: FILE_RESULT
    S->>A: FILE_RESULT
```

All message types, payload layouts and error rules are in [docs/PROTOCOL.md](docs/PROTOCOL.md).

## 3. Install and build

Ubuntu, Debian or Raspberry Pi OS, on each machine:

```sh
sudo apt update
sudo apt install build-essential cmake libssl-dev openssl
sudo apt install python3        # only for the tests

git clone https://github.com/blacfangs/Communication-with-sockets.git
cd Communication-with-sockets
mkdir -p build
cd build
cmake ..
cmake --build . -j$(nproc)
cd ..
```

The program is `build/bin/sockets_app`. **Run it from the project root**, because the default paths (`certs/`, `config/`, `received/`) are relative.

Debug build: `cmake -S . -B build-debug -DCMAKE_BUILD_TYPE=Debug` (add `-DENABLE_SANITIZERS=ON` for AddressSanitizer and UBSan).

## 4. Server setup

Create a private certificate authority and server certificate, once. Pass every address or name clients will use besides `localhost` and `127.0.0.1`:

```sh
hostname -I                              # find the LAN address
scripts/gen_certs.sh 192.168.1.20        # use your address
```

If the address changes, run the script again and restart the server. The CA is kept, so clients do not need a new copy.

Create accounts: run `build/bin/sockets_app`, choose **3. Add a user**, and repeat for each person. Passwords are stored as salted scrypt hashes in `config/users.db`. To remove a user, delete their line and restart the server to disconnect an active session.

| File | Where it belongs |
|:--|:--|
| `certs/ca.crt` | Server and every client (public) |
| `certs/server.crt`, `certs/server.key` | Server only (`.key` is secret) |
| `certs/ca.key` | Secret; only needed to issue certificates |

**Try it on one machine:** terminal 1 chooses `1` (server), `1` (localhost), then Enter for the port. Terminals 2 and 3 choose `2` (client), `1` (localhost), Enter to accept the defaults, then log in as two different users. Give each a different receive directory.

## 5. Two machines on a LAN

Example: laptop server, Raspberry Pi client. On the laptop, run `scripts/gen_certs.sh <laptop IP>`, start the program, choose `1` then `2` (LAN, binds to all IPv4 interfaces). Open the port to your subnet only:

```sh
sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp
# firewalld instead:
sudo firewall-cmd --add-port=8443/tcp
```

> [!CAUTION]
> Do not forward this port on your router.

On the Pi, build the project, then copy **only** the CA certificate:

```sh
mkdir -p certs
scp you@192.168.1.20:/path/to/Communication-with-sockets/certs/ca.crt certs/
```

`scp` needs an SSH server on the laptop; a USB stick also works. Run the program, choose `2`, `2`, and enter the laptop's IP address.

<details>
<summary><b>Troubleshooting</b></summary>

| Symptom | Likely cause |
|:--|:--|
| `Connection timed out` | Firewall, wrong IP, or guest Wi-Fi client isolation |
| `Connection refused` | Server not running, wrong port, or not in LAN mode |
| `certificate rejected: IP address mismatch` | Rerun `gen_certs.sh` with that IP, restart the server |
| `certificate is not yet valid` | Pi clock is wrong: `timedatectl` |
| `unable to get local issuer certificate` | Wrong or stale `ca.crt` on the client |
| `TLS handshake failed` | Connection or login-failure limit hit; wait a minute |

</details>

## 6. Using the client

The menu offers messaging, file sending, transfer status, the online user list and disconnect. Leave the recipient blank to message everyone. Files go to one named user, who must accept.

- An offer that arrives while you are typing is shown when you return to the menu. Offers expire after 60 seconds.
- If the file already exists, you choose between overwriting and keeping both.
- Partial files are deleted.
- File names that are hidden (leading `.`) or contain `/ \ : * ? " < > |` or control characters are refused. Folders cannot be sent.

## 7. Configuration and tests

```sh
cp config/app.conf.example config/app.conf
```

Every setting (limits, timeouts, paths) is documented there. Use another file with `sockets_app -c FILE`.

```sh
python3 tests/run_tests.py build/bin/sockets_app
```

The tests start real servers and clients on random ports with throwaway certificates. They cover messaging, multiple clients, file transfer and rejection, disconnects, timeouts, limits, authentication, certificate checks, malformed input, LAN-mode binding and shutdown. They do not replace a test between two physical machines.

```text
main.c            menus and configuration
include/          protocol and configuration headers
common/           packet format, TLS connection, config, utilities
server/           poll() loop, sessions, file relay, users, rate limits
client/           interactive session, file sending and receiving
docs/PROTOCOL.md  wire format
```

## 8. Security and limitations

- TLS 1.2 or later; clients always verify the certificate chain and host or IP.
- Logged-in users can list users, message them and offer files.
- **There is no end-to-end encryption.** The server can read everything it relays.
- Connection, login, message-rate and transfer limits reduce abuse. They do **not** make the server DDoS-proof, and a hostile LAN host can occupy the slots for clients that have not logged in.
- Password checks run in the event loop and briefly pause other clients (likely longer on a Pi).
- Transfers cannot resume; a disconnect cancels them. No offline messages.
- IPv4 only. No certificate revocation.
- **Linux only.** `common/platform.h` has a starting Winsock mapping, but `net_init`, keyboard polling and file handling are POSIX, and CMake stops on Windows.
