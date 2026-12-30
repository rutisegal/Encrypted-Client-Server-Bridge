# Encrypted Client-Server Bridge

A multi-threaded client-server file transfer and backup system featuring hybrid encryption (**RSA** key exchange & **AES** payload encryption), client reconnection handling, and **CRC** integrity validation.

## Overview

The project consists of a **Python** server and a **C++ (Windows)** client communicating over TCP using a custom binary protocol:

* **Hybrid Encryption:** Clients generate an RSA key pair and send their public key to the server. The server generates an AES session key, encrypts it with the client's RSA public key, and all subsequent file transfers are encrypted with AES.
* **Multi-threading:** The server handles multiple concurrent client connections safely.
* **Integrity & Reliability:** File transfers are verified using CRC checksums with retry logic on failure.
* **Persistence:** Client registration and reconnect flows are supported across sessions.

## Tech Stack

* **Server:** Python 3, `socket`, `threading`, `struct`, `PyCryptodome`
* **Client:** C++ (Windows), `Winsock`, `Crypto++` (AES/RSA/Base64 wrappers), `nlohmann/json`

## Project Structure

```text
.
├── server.py               # Multi-threaded Python server
├── client/                 # C++ Windows client source and project files
│   ├── client.cpp
│   ├── AESWrapper.h / .cpp
│   ├── Base64Wrapper.h
│   └── json.hpp
├── cryptopp_wrapper/       # Crypto++ wrapper project
└── port.info               # Server port configuration

```

## Getting Started

### Prerequisites

* **Server:** Python 3.x and `pycryptodome` (`pip install pycryptodome`)
* **Client:** Windows with Visual Studio (C++ Desktop Development) and `Crypto++`

### Running the Server

```bash
python server.py

```

### Running the Client

1. Open the client solution/project in **Visual Studio**.
2. Build and run the project (`x64` / `Debug` or `Release`).
3. Ensure `transfer.json` / configuration files are in the working directory as needed.
