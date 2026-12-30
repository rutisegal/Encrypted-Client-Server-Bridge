import os
import socket
import struct
import threading
import uuid
from enum import IntEnum
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA

import cksum

# Protocol and server configuration constants
SERVER_VERSION = 3
DEFAULT_PORT = 1369
HOST = '127.0.0.1'

CLIENT_ID_SIZE = 16
NAME_SIZE = 255
PUBLIC_KEY_SIZE = 160
# 16 (client_id) + 1 (version) + 2 (code) + 4 (payload_size)
REQUEST_HEADER_SIZE = 23
AES_KEY_SIZE = 32         # 256-bit AES key
FILE_NAME_SIZE = 255
CLIENT_TIMEOUT = 300.0    # 5-minute socket inactivity timeout


class RequestCode(IntEnum):
    REGISTER = 825
    SEND_PUB_KEY = 826
    RECONNECT = 827
    SEND_FILE = 828
    CRC_OK = 900
    CRC_RETRY = 901
    CRC_ABORT = 902


class ResponseCode(IntEnum):
    REGISTER_SUCCESS = 1600
    REGISTER_FAILED = 1601
    PUB_KEY_RECEIVED = 1602
    FILE_RECEIVED_CRC = 1603
    MESSAGE_ACK = 1604
    RECONNECT_SUCCESS = 1605
    RECONNECT_REJECTED = 1606
    GENERAL_ERROR = 1607


def recvall(conn, length: int) -> bytes:
    """Reads an exact number of bytes from the TCP socket stream."""
    data = bytearray()
    while len(data) < length:
        packet = conn.recv(length - len(data))
        if not packet:
            return None
        data.extend(packet)
    return bytes(data)


class Server:
    def __init__(self):
        self.port = self._get_port()
        self.host = HOST
        self.clients = {}
        self._load_clients()

        # Dispatch table mapping protocol request codes to handler methods
        self.routes = {
            RequestCode.REGISTER: self._handle_registration,
            RequestCode.SEND_PUB_KEY: self._handle_public_key,
            RequestCode.RECONNECT: self._handle_reconnect,
            RequestCode.SEND_FILE: self._handle_send_file,
            RequestCode.CRC_OK: self._handle_crc_ack,
            RequestCode.CRC_RETRY: self._handle_crc_retry,
            RequestCode.CRC_ABORT: self._handle_crc_ack,
        }

    def _get_port(self):
        """Loads server listening port from port.info or uses default."""
        if not os.path.exists('port.info'):
            print(f"Warning: port.info not found. "
                  f"Using default {DEFAULT_PORT}")
            return DEFAULT_PORT
        try:
            with open('port.info', 'r') as f:
                return int(f.read().strip())
        except Exception:
            return DEFAULT_PORT

    def _load_clients(self):
        """Restores registered client records and keys from clients.info."""
        if os.path.exists('clients.info'):
            try:
                with open('clients.info', 'r') as f:
                    for line in f:
                        parts = line.strip().split(':')
                        if len(parts) >= 2:
                            c_id = bytes.fromhex(parts[0])
                            name = parts[1]
                            aes_parts = parts[2] \
                                if len(parts) >= 3 and parts[2] else ""
                            aes_key = bytes.fromhex(aes_parts) \
                                if aes_parts else b""
                            pub_parts = parts[3] \
                                if len(parts) >= 4 and parts[3] else ""
                            pub_key = bytes.fromhex(pub_parts) \
                                if pub_parts else b""
                            self.clients[c_id] = {
                                "name": name,
                                "aes": aes_key,
                                "pub_key": pub_key
                            }
                print(f"Loaded {len(self.clients)} clients from backup.")
            except Exception:
                print("Warning: Could not read clients.info properly.")

    def _save_all_clients(self):
        """Persists all registered client records and keys to clients.info."""
        try:
            with open('clients.info', 'w') as f:
                for c_id, data in self.clients.items():
                    aes_hex = data['aes'].hex() \
                        if data['aes'] else ""
                    pub_hex = data['pub_key'].hex() \
                        if data['pub_key'] else ""
                    f.write(f"{c_id.hex()}:{data['name']}:"
                            f"{aes_hex}:{pub_hex}\n")
        except Exception:
            print("Error writing to clients.info")

    def _send_general_error(self, conn):
        """Sends a general error response header (Code 1607) to the client."""
        res_hdr = struct.pack(
            '<B H I',
            SERVER_VERSION,
            ResponseCode.GENERAL_ERROR,
            0
        )
        conn.sendall(res_hdr)

    def start(self):
        """
        Binds the server socket and spawns a daemon thread
        per incoming connection.
        """
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((self.host, self.port))
            s.listen()
            print(f"Server is listening on {self.host}:{self.port}...")

            while True:
                conn, addr = s.accept()
                client_thread = threading.Thread(
                    target=self._handle_client,
                    args=(conn, addr)
                )
                client_thread.daemon = True
                client_thread.start()

    def _handle_client(self, conn, addr):
        """Main request loop for a connected client session."""
        conn.settimeout(CLIENT_TIMEOUT)
        try:
            with conn:
                while True:
                    header_data = recvall(conn, REQUEST_HEADER_SIZE)
                    if not header_data:
                        break

                    client_id, _version, code, payload_size = struct.unpack(
                        '<16s B H I', header_data
                    )

                    handler = self.routes.get(code)
                    if handler:
                        handler(conn, client_id, payload_size)
                    else:
                        print(f"Error: Unknown request code {code}")
                        self._send_general_error(conn)
                        break
        except socket.timeout:
            print(f"Client {addr} timed "
                  f"out after 5 minutes.")
        except Exception as e:
            print(f"Error handling client {addr}: {e}")
            try:
                self._send_general_error(conn)
            except Exception:
                pass

    def _handle_registration(self, conn, client_id, payload_size):
        """
        Handles new user registration (Code 825)
        and assigns a unique 16-byte UUID.
        """
        payload = recvall(conn, payload_size)
        if not payload or len(payload) != NAME_SIZE:
            self._send_general_error(conn)
            return

        name_bytes = struct.unpack(f'<{NAME_SIZE}s', payload)[0]
        user_name = name_bytes.decode('ascii').split('\x00', 1)[0]

        # Reject registration if username is already taken
        if any(c["name"] == user_name for c in self.clients.values()):
            print(f"Registration failed: User '{user_name}' exists.")
            res_hdr = struct.pack(
                '<B H I',
                SERVER_VERSION,
                ResponseCode.REGISTER_FAILED,
                0
            )
            conn.sendall(res_hdr)
            return

        new_uuid = uuid.uuid4().bytes
        self.clients[new_uuid] = {
            "name": user_name,
            "aes": b"",
            "pub_key": b""
        }
        self._save_all_clients()

        print(f"Registered new user: {user_name}")
        res_hdr = struct.pack(
            '<B H I',
            SERVER_VERSION,
            ResponseCode.REGISTER_SUCCESS,
            CLIENT_ID_SIZE
        )
        conn.sendall(res_hdr + new_uuid)

    def _handle_public_key(self, conn, client_id, payload_size):
        """
        Stores client's RSA public key (Code 826)
        and replies with an RSA-encrypted AES key.
        """
        expected_size = NAME_SIZE + PUBLIC_KEY_SIZE
        payload = recvall(conn, payload_size)
        if not payload or len(payload) != expected_size:
            self._send_general_error(conn)
            return

        fmt = f'<{NAME_SIZE}s {PUBLIC_KEY_SIZE}s'
        name_bytes, pub_key_bytes = struct.unpack(fmt, payload)
        user_name = name_bytes.decode('ascii').split('\x00', 1)[0]
        print(f"Received public key from user: {user_name}")

        aes_key = os.urandom(AES_KEY_SIZE)

        if client_id in self.clients:
            self.clients[client_id]["pub_key"] = pub_key_bytes
            self.clients[client_id]["aes"] = aes_key
            self._save_all_clients()

        try:
            rsa_key = RSA.import_key(pub_key_bytes)
            cipher_rsa = PKCS1_OAEP.new(rsa_key)
            encrypted_aes = cipher_rsa.encrypt(aes_key)

            payload_res = client_id + encrypted_aes
            res_hdr = struct.pack(
                '<B H I',
                SERVER_VERSION,
                ResponseCode.PUB_KEY_RECEIVED,
                len(payload_res)
            )

            conn.sendall(res_hdr + payload_res)
            print("AES key generated, encrypted and sent successfully.")
        except Exception as e:
            print(f"Encryption error: {e}")
            self._send_general_error(conn)

    def _handle_reconnect(self, conn, client_id, payload_size):
        """
        Validates returning client credentials (Code 827)
        and issues a fresh AES session key.
        """
        payload = recvall(conn, payload_size)
        if not payload or len(payload) != NAME_SIZE:
            self._send_general_error(conn)
            return

        name_bytes = struct.unpack(f'<{NAME_SIZE}s', payload)[0]
        user_name = name_bytes.decode('ascii').split('\x00', 1)[0]

        client = self.clients.get(client_id)
        if not client or not client.get("pub_key"):
            print(f"Reconnect rejected for user: {user_name}")
            res_hdr = struct.pack(
                '<B H I',
                SERVER_VERSION,
                ResponseCode.RECONNECT_REJECTED,
                CLIENT_ID_SIZE
            )
            conn.sendall(res_hdr + client_id)
            return

        print(f"Reconnecting existing user: {user_name}")

        aes_key = os.urandom(AES_KEY_SIZE)
        client["aes"] = aes_key
        self._save_all_clients()

        try:
            rsa_key = RSA.import_key(client["pub_key"])
            cipher_rsa = PKCS1_OAEP.new(rsa_key)
            encrypted_aes = cipher_rsa.encrypt(aes_key)

            payload_res = client_id + encrypted_aes
            res_hdr = struct.pack(
                '<B H I',
                SERVER_VERSION,
                ResponseCode.RECONNECT_SUCCESS,
                len(payload_res)
            )
            conn.sendall(res_hdr + payload_res)
            print("New AES key sent for reconnected user.")
        except Exception as e:
            print(f"Reconnect encryption error: {e}")
            self._send_general_error(conn)

    def _handle_send_file(self, conn, client_id, payload_size):
        """
        Decrypts incoming AES-CBC file chunks (Code 828)
        and computes CRC on the final packet.
        """
        fmt = f'<I I H H {FILE_NAME_SIZE}s'
        header_struct_size = struct.calcsize(fmt)

        payload = recvall(conn, payload_size)
        if not payload or len(payload) < header_struct_size:
            self._send_general_error(conn)
            return

        (
            content_size,
            orig_size,
            packet_num,
            total_packets,
            file_name_bytes
        ) = struct.unpack(fmt, payload[:header_struct_size])

        file_name = file_name_bytes.decode('ascii').split('\x00', 1)[0]
        encrypted_content = payload[header_struct_size:]

        client = self.clients.get(client_id)
        if not client or not client.get("aes"):
            print(f"Error: Missing AES key for client {client_id.hex()}")
            self._send_general_error(conn)
            return

        try:
            # Decrypt chunk using AES-CBC with zeroed IV
            # and trim PKCS#7 padding to orig_size
            iv = b'\x00' * 16
            cipher_aes = AES.new(client["aes"], AES.MODE_CBC, iv=iv)
            decrypted_data = cipher_aes.decrypt(encrypted_content)[:orig_size]

            output_dir = "server_files"
            os.makedirs(output_dir, exist_ok=True)
            file_path = os.path.join(output_dir, os.path.basename(file_name))

            # Overwrite on first packet, append on subsequent packets
            file_mode = "wb" if packet_num == 1 else "ab"
            with open(file_path, file_mode) as f:
                f.write(decrypted_data)

            # Calculate full-file POSIX CRC32 checksum once all packets arrive
            if packet_num == total_packets:
                with open(file_path, "rb") as f:
                    full_file_data = f.read()
                crc_val = cksum.memcrc(full_file_data)
                print(f"Received final packet {packet_num}/{total_packets} "
                      f"for '{file_name}' ({len(full_file_data)} B).")
                print(f"Calculated CRC: {crc_val}")
            else:
                crc_val = 0
                print(f"Received packet {packet_num}/{total_packets} "
                      f"for '{file_name}'.")

            payload_res = struct.pack(
                f'<16s I {FILE_NAME_SIZE}s I',
                client_id,
                content_size,
                file_name_bytes,
                crc_val
            )
            res_hdr = struct.pack(
                '<B H I',
                SERVER_VERSION,
                ResponseCode.FILE_RECEIVED_CRC,
                len(payload_res)
            )
            conn.sendall(res_hdr + payload_res)

        except Exception as e:
            print(f"File decryption/processing error: {e}")
            self._send_general_error(conn)

    def _handle_crc_retry(self, conn, client_id, payload_size):
        """
        Logs client CRC mismatch notification (Code 901)
        prior to retransmission.
        """
        payload = recvall(conn, payload_size)
        if payload and len(payload) == FILE_NAME_SIZE:
            file_name = payload.decode('ascii').split('\x00', 1)[0]
            print(f"Client reported CRC mismatch "
                  f"(Code 901) for '{file_name}'. Waiting for re-send...")

    def _handle_crc_ack(self, conn, client_id, payload_size):
        """
        Acknowledges final CRC verification status (Codes 900/902)
        with Code 1604.
        """
        payload = recvall(conn, payload_size)
        if not payload or len(payload) != FILE_NAME_SIZE:
            self._send_general_error(conn)
            return

        file_name_bytes = struct.unpack(f'<{FILE_NAME_SIZE}s', payload)[0]
        file_name = file_name_bytes.decode('ascii').split('\x00', 1)[0]
        print(f"CRC status confirmation received for file: {file_name}")

        res_hdr = struct.pack(
            '<B H I',
            SERVER_VERSION,
            ResponseCode.MESSAGE_ACK,
            CLIENT_ID_SIZE
        )
        conn.sendall(res_hdr + client_id)


def main():
    server = Server()
    server.start()


if __name__ == '__main__':
    main()
