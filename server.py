import os
import socket
import struct
import threading
import uuid
from enum import IntEnum
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA

# קבועים מרכזיים במערכת (מניעת מספרי קסם)
SERVER_VERSION = 3  # גרסת השרת
DEFAULT_PORT = 1369  # פורט ברירת מחדל
HOST = '127.0.0.1'

CLIENT_ID_SIZE = 16  # גודל מזהה ייחודי (UUID) בבתים
NAME_SIZE = 255  # אורך מקסימלי לשם משתמש
PUBLIC_KEY_SIZE = 160  # גודל מפתח RSA ציבורי בבתים
REQUEST_HEADER_SIZE = 23  # גודל כותרת בקשה (16 + 1 + 2 + 4)
AES_KEY_SIZE = 32  # גודל מפתח AES (256 ביט)
FILE_NAME_SIZE = 255  # אורך שם קובץ


class RequestCode(IntEnum):
    REGISTER = 825  # רישום
    SEND_PUB_KEY = 826  # שליחת מפתח ציבורי
    RECONNECT = 827  # התחברות חוזרת
    SEND_FILE = 828  # שליחת קובץ
    CRC_OK = 900  # CRC תקין
    CRC_RETRY = 901  # CRC לא תקין, שליחה חוזרת
    CRC_ABORT = 902  # CRC לא תקין בפעם ה-4, ביטול


class ResponseCode(IntEnum):
    REGISTER_SUCCESS = 1600  # רישום הצליח
    REGISTER_FAILED = 1601  # רישום נכשל
    PUB_KEY_RECEIVED = 1602  # מפתח ציבורי התקבל
    FILE_RECEIVED_CRC = 1603  # קובץ התקבל תקין עם CRC
    MESSAGE_ACK = 1604  # מאשר קבלת הודעה (900 / 902)
    RECONNECT_SUCCESS = 1605  # התחברות חוזרת אושרה
    RECONNECT_REJECTED = 1606  # התחברות חוזרת נדחתה


def calculate_cksum(data: bytes) -> int:
    """מחשב CRC32 לפי תקן POSIX cksum של לינוקס"""
    crc = 0
    length = len(data)

    for byte in data:
        crc ^= (byte << 24)
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF

    while length > 0:
        crc ^= ((length & 0xFF) << 24)
        length >>= 8
        for _ in range(8):
            if crc & 0x80000000:
                crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF
            else:
                crc = (crc << 1) & 0xFFFFFFFF

    return ~crc & 0xFFFFFFFF


class Server:
    def __init__(self):
        self.port = self._get_port()
        self.host = HOST
        self.clients = {}
        self._load_clients()

        # טבלת הניתוב לבקשות הלקוח
        self.routes = {
            RequestCode.REGISTER: self._handle_registration,
            RequestCode.SEND_PUB_KEY: self._handle_public_key,
            RequestCode.RECONNECT: self._handle_reconnect,
            RequestCode.SEND_FILE: self._handle_send_file,
            RequestCode.CRC_OK: self._handle_crc_ack,
            RequestCode.CRC_ABORT: self._handle_crc_ack,
        }

    def _get_port(self):
        """קורא את מספר הפורט מקובץ port.info"""
        if not os.path.exists('port.info'):
            msg = f"Warning: port.info not found. Using default {DEFAULT_PORT}"
            print(msg)
            return DEFAULT_PORT
        try:
            with open('port.info', 'r') as f:
                return int(f.read().strip())
        except Exception:
            return DEFAULT_PORT

    def _load_clients(self):
        """טוען את נתוני הלקוחות השמורים"""
        if os.path.exists('clients.info'):
            try:
                with open('clients.info', 'r') as f:
                    for line in f:
                        parts = line.strip().split(':')
                        if len(parts) >= 2:
                            c_id = bytes.fromhex(parts[0])
                            name = parts[1]
                            aes_key = b""
                            if len(parts) == 3 and parts[2]:
                                aes_key = bytes.fromhex(parts[2])
                            self.clients[c_id] = {
                                "name": name,
                                "aes": aes_key,
                                "pub_key": b""
                            }
                print(f"Loaded {len(self.clients)} clients from backup.")
            except Exception:
                print("Warning: Could not read clients.info properly.")

    def _save_all_clients(self):
        """שומר את נתוני הלקוחות לקובץ הגיבוי"""
        try:
            with open('clients.info', 'w') as f:
                for c_id, data in self.clients.items():
                    aes_hex = data['aes'].hex() if data['aes'] else ""
                    f.write(f"{c_id.hex()}:{data['name']}:{aes_hex}\n")
        except Exception:
            print("Error writing to clients.info")

    def start(self):
        """מפעילה את השרת בלולאה ראשית התומכת בריבוי לקוחות במקביל"""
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
        """מטפל בתקשורת מול לקוח בודד תוך הגדרת ניתוק לאחר 5 דקות"""
        conn.settimeout(300.0)
        try:
            with conn:
                header_data = conn.recv(REQUEST_HEADER_SIZE)
                if not header_data or len(header_data) < REQUEST_HEADER_SIZE:
                    return

                client_id, _version, code, payload_size = struct.unpack(
                    '<16s B H I', header_data
                )

                handler = self.routes.get(code)
                if handler:
                    handler(conn, client_id, payload_size)
                else:
                    print(f"Error: Unknown request code {code}")
        except socket.timeout:
            print(f"Client {addr} timed out after 5 minutes.")
        except Exception as e:
            print(f"Error handling client {addr}: {e}")

    def _handle_registration(self, conn, client_id, payload_size):
        """מטפל בבקשת רישום משתמש חדש (825)"""
        payload = conn.recv(payload_size)
        if len(payload) == NAME_SIZE:
            name_bytes = struct.unpack(f'<{NAME_SIZE}s', payload)[0]
            user_name = name_bytes.decode('ascii').rstrip('\x00')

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
        """מטפל בקבלת מפתח RSA ציבורי ושליחת מפתח AES מוצפן (826)"""
        expected_size = NAME_SIZE + PUBLIC_KEY_SIZE
        payload = conn.recv(payload_size)
        if len(payload) != expected_size:
            return

        fmt = f'<{NAME_SIZE}s {PUBLIC_KEY_SIZE}s'
        name_bytes, pub_key_bytes = struct.unpack(fmt, payload)
        user_name = name_bytes.decode('ascii').rstrip('\x00')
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

    def _handle_reconnect(self, conn, client_id, payload_size):
        """מטפל בבקשת התחברות חוזרת למשתמש רשום (827)"""
        payload = conn.recv(payload_size)
        if len(payload) != NAME_SIZE:
            return

        name_bytes = struct.unpack(f'<{NAME_SIZE}s', payload)[0]
        user_name = name_bytes.decode('ascii').rstrip('\x00')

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

    def _handle_send_file(self, conn, client_id, payload_size):
        """מטפל בקבלת קובץ מוצפן, פענוחו, שמירתו וחישוב CRC (828)"""
        fmt = f'<I I H H {FILE_NAME_SIZE}s'
        header_struct_size = struct.calcsize(fmt)

        payload = conn.recv(payload_size)
        if len(payload) < header_struct_size:
            return

        (
            content_size,
            orig_size,
            _packet_num,
            _total_packets,
            file_name_bytes
        ) = struct.unpack(fmt, payload[:header_struct_size])

        file_name = file_name_bytes.decode('ascii').rstrip('\x00')
        encrypted_content = payload[header_struct_size:]

        client = self.clients.get(client_id)
        if not client or not client.get("aes"):
            print(f"Error: Missing AES key for client {client_id.hex()}")
            return

        try:
            iv = b'\x00' * 16
            cipher_aes = AES.new(client["aes"], AES.MODE_CBC, iv=iv)
            decrypted_data = cipher_aes.decrypt(encrypted_content)[:orig_size]

            output_dir = "server_files"
            os.makedirs(output_dir, exist_ok=True)
            file_path = os.path.join(output_dir, os.path.basename(file_name))

            with open(file_path, "wb") as f:
                f.write(decrypted_data)

            crc_val = calculate_cksum(decrypted_data)
            print(f"Received file '{file_name}' ({len(decrypted_data)} B).")
            print(f"Calculated CRC: {crc_val}")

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

    def _handle_crc_ack(self, conn, client_id, payload_size):
        """מטפל בהודעות אישור/ביטול CRC (900/902) ומחזיר ACK (1604)"""
        payload = conn.recv(payload_size)
        if len(payload) == FILE_NAME_SIZE:
            file_name_bytes = struct.unpack(f'<{FILE_NAME_SIZE}s', payload)[0]
            file_name = file_name_bytes.decode('ascii').rstrip('\x00')
            print(f"CRC status confirmation received for file: {file_name}")

            res_hdr = struct.pack(
                '<B H I',
                SERVER_VERSION,
                ResponseCode.MESSAGE_ACK,
                CLIENT_ID_SIZE
            )
            conn.sendall(res_hdr + client_id)


def main():
    """פונקציה ראשית להפעלת תוכנית השרת"""
    server = Server()
    server.start()


if __name__ == '__main__':
    main()
