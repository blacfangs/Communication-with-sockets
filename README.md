# Sockets App

Multi-client text messaging and file transfer over TLS, in C. One program acts
as server or client, chosen from a menu.

## 1. Install (Ubuntu, Debian, Raspberry Pi OS)

    sudo apt update
    sudo apt install build-essential cmake libssl-dev openssl
    sudo apt install python3        # only for the tests

## 2. Build (on each machine)

    mkdir -p build
    cd build
    cmake ..
    cmake --build . -j$(nproc)
    cd ..

The program is `build/bin/sockets_app`. **Run it from the project root**, because
the default paths (`certs/`, `config/`, `received/`) are relative.

Debug build: `cmake -S . -B build-debug -DCMAKE_BUILD_TYPE=Debug`
(add `-DENABLE_SANITIZERS=ON` for AddressSanitizer and UBSan).

## 3. Set up the server machine (once)

Create a private certificate authority and server certificate. Pass every
address or name clients will use besides `localhost` and `127.0.0.1`:

    hostname -I                              # find the LAN address
    scripts/gen_certs.sh 192.168.1.20        # use your address

If the address changes, run the script again and restart the server. The CA is
kept, so clients do not need a new copy.

Create the accounts: run `build/bin/sockets_app`, choose **3. Add a user**, and
repeat for each person. Passwords are stored as salted scrypt hashes in
`config/users.db`. To remove a user, delete their line (restart the server to
disconnect an active session).

| File | Where it belongs |
|---|---|
| `certs/ca.crt` | server and every client (public) |
| `certs/server.crt`, `certs/server.key` | server only (`.key` is secret) |
| `certs/ca.key` | secret; only needed to issue certificates |

## 4. Run on one machine

Terminal 1: `1` (server), `1` (localhost), Enter for the port.
Terminals 2 and 3: `2` (client), `1` (localhost), Enter to accept the defaults,
then log in as two different users. To keep their downloads apart, type a
different receive directory in each.

## 5. LAN: laptop server, Raspberry Pi client

On the laptop, run `scripts/gen_certs.sh <laptop IP>`, start the program, choose
`1` then `2` (LAN, binds to all IPv4 interfaces).

Open the port, limited to your subnet (adjust to match your network):

    sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp
    # firewalld instead:
    sudo firewall-cmd --add-port=8443/tcp

Do not forward this port on your router.

On the Pi, extract and build the project, then copy **only** the CA certificate:

    mkdir -p certs
    scp you@192.168.1.20:/path/to/Sockets-app/certs/ca.crt certs/

(`scp` needs an SSH server on the laptop; a USB stick also works.) Run the
program, choose `2`, `2`, and enter the laptop's IP address.

### Troubleshooting

| Symptom | Likely cause |
|---|---|
| `Connection timed out` | firewall, wrong IP, or guest Wi-Fi client isolation |
| `Connection refused` | server not running, wrong port, or not in LAN mode |
| `certificate rejected: IP address mismatch` | rerun `gen_certs.sh` with that IP, restart server |
| `certificate is not yet valid` | Pi clock is wrong: `timedatectl` |
| `unable to get local issuer certificate` | wrong or stale `ca.crt` on the client |
| `TLS handshake failed` | connection or login-failure limit hit; wait a minute |

## 6. Using the client

The menu offers messaging, file sending, transfer status, the list of online
users and disconnect. Leave the recipient blank to message everyone. Files go to
one named user, who must accept.

- An offer that arrives while you are typing is shown when you return to the menu.
  Offers expire after 60 seconds.
- If the file already exists you choose between overwriting and keeping both.
- Data is written to a temporary file and only takes its real name after the size
  and SHA-256 checksum match. Partial files are deleted.
- File names that are hidden (leading `.`) or contain `/ \ : * ? " < > |` or
  control characters are refused. Folders cannot be sent.

## 7. Configuration

    cp config/app.conf.example config/app.conf

Every setting is documented there (limits, timeouts, paths). Use another file
with `sockets_app -c FILE`.

## 8. Tests

    python3 tests/run_tests.py build/bin/sockets_app

This starts real servers and clients on random ports with throwaway certificates.
It covers messaging, multiple clients, file transfer and rejection, disconnects,
timeouts, limits, authentication, certificate checks, malformed input, LAN-mode
binding and shutdown. It does not replace a test between two physical machines.

## 9. Architecture

    main.c            menus and configuration
    include/          protocol and configuration headers
    common/           packet format, TLS connection, config, utilities
    server/           poll() loop, sessions, file relay, users, rate limits
    client/           interactive session, file sending and receiving
    docs/PROTOCOL.md  wire format

Both sides are single-threaded with non-blocking sockets, so there are no locks.
The server relays file chunks without storing them, and stops reading from a
sender when its recipient falls behind.

## 10. Security and limitations

- TLS 1.2 or later; clients always verify the certificate chain and host/IP.
- Users are trusted with each other's names: anyone logged in can list users,
  message them and offer files. The server can read everything it relays (there
  is no end-to-end encryption).
- Connection, login, message-rate and transfer limits reduce abuse. They **do not
  make the server DDoS-proof**: floods that exhaust bandwidth or the kernel's
  connection queue happen before this program can act. A hostile LAN host can
  also occupy the slots for not-yet-logged-in clients.
- Password checks run in the event loop and pause other clients briefly (likely
  longer on a Pi than on a laptop).
- Transfers cannot resume; a disconnect cancels them. No offline messages.
- IPv4 only. No certificate revocation.

## 11. Portability

Linux only. `common/platform.h` contains a starting Winsock mapping, but
`net_init`, keyboard polling and file handling are POSIX, and CMake stops on
Windows. A port needs those parts written and tested.
