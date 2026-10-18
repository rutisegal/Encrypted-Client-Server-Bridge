import os
import socket
import struct
import uuid
from enum import IntEnum
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

# הגדרת הקודים בצורה חכמה וקריאה
class RequestCode(IntEnum):
    REGISTER = 825
    SEND_PUB_KEY = 826

class ResponseCode(IntEnum):
    REGISTER_SUCCESS = 2100
    REGISTER_FAILED = 2101
    PUB_KEY_RECEIVED = 2102

DEFAULT_PORT = 1369
HOST = '127.0.0.1'

class Server:
    def __init__(self):
        self.port = self._get_port()
        self.host = HOST
        self.clients = {} 
        self._load_clients()
        
        # טבלת הניתוב
        self.routes = {
            RequestCode.REGISTER: self._handle_registration,
            RequestCode.SEND_PUB_KEY: self._handle_public_key
        }

    def _get_port(self):
        if not os.path.exists('port.info'):
            print(f"Warning: port.info not found. Using default {DEFAULT_PORT}")
            return DEFAULT_PORT
        try:
            with open('port.info', 'r') as f:
                return int(f.read().strip())
        except Exception:
            return DEFAULT_PORT

    # def _load_clients(self):
    #     """טוען את המשתמשים מקובץ הגיבוי אם הוא קיים"""
    #     if os.path.exists('clients.info'):
    #         try:
    #             with open('clients.info', 'r') as f:
    #                 for line in f:
    #                     parts = line.strip().split(':')
    #                     if len(parts) == 2:
    #                         client_id_hex, name = parts
    #                         self.clients[bytes.fromhex(client_id_hex)] = name
    #             print(f"Loaded {len(self.clients)} clients from backup.")
    #         except Exception:
    #             print("Warning: Could not read clients.info properly.")
    def _load_clients(self):
        if os.path.exists('clients.info'):
            try:
                with open('clients.info', 'r') as f:
                    for line in f:
                        parts = line.strip().split(':')
                        if len(parts) >= 2:
                            c_id = bytes.fromhex(parts[0])
                            name = parts[1]
                            # נבדק אם יש חלק שלישי (המפתח) והוא לא ריק
                            aes_key = bytes.fromhex(parts[2]) if len(parts) == 3 and parts[2] else b""
                            # שמירה למילון החדש
                            self.clients[c_id] = {"name": name, "aes": aes_key}
                print(f"Loaded {len(self.clients)} clients from backup.")
            except Exception:
                print("Warning: Could not read clients.info properly.")
    # def _save_client(self, client_uuid, user_name):
    #     """שומר משתמש חדש לקובץ הגיבוי"""
    #     try:
    #         with open('clients.info', 'a') as f:
    #             f.write(f"{client_uuid.hex()}:{user_name}\n")
    #     except Exception:
    #         print("Error writing to clients.info")

    def _save_all_clients(self):
        """דורסת את הקובץ ושומרת את המצב המעודכן ביותר של כל הלקוחות"""
        try:
            with open('clients.info', 'w') as f:
                for c_id, data in self.clients.items():
                    # אם עדיין אין מפתח, נשמור מחרוזת ריקה
                    aes_hex = data['aes'].hex() if data['aes'] else ""
                    f.write(f"{c_id.hex()}:{data['name']}:{aes_hex}\n")
        except Exception:
            print("Error writing to clients.info")

    def start(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((self.host, self.port))
            s.listen()
            print(f"Server is listening on {self.host}:{self.port}...")
            
            while True:
                conn, addr = s.accept()
                self._handle_client(conn, addr)

    def _handle_client(self, conn, addr):
        with conn:
            header_data = conn.recv(23)
            if not header_data or len(header_data) < 23:
                return
                
            client_id, version, code, payload_size = struct.unpack('<16s B H I', header_data)
            
            handler = self.routes.get(code)
            if handler:
                handler(conn, client_id, payload_size)
            else:
                print(f"Error: Unknown request code {code}")

    def _handle_registration(self, conn, client_id, payload_size):
        payload = conn.recv(payload_size)
        if len(payload) == 255:
            name_bytes = struct.unpack('<255s', payload)[0]
            user_name = name_bytes.decode('ascii').rstrip('\x00')
            
            new_uuid = uuid.uuid4().bytes
            self.clients[new_uuid] = {"name": user_name, "aes": b""}
            self._save_all_clients()
            
            
            print(f"Registered new user: {user_name}")
            
            response_header = struct.pack('<B H I', 3, ResponseCode.REGISTER_SUCCESS, 16)
            conn.sendall(response_header + new_uuid)

    def _handle_public_key(self, conn, client_id, payload_size):
        payload = conn.recv(payload_size)
        if len(payload) != 415: # 255 לשם + 160 למפתח פומבי
            return
            
        name_bytes, pub_key_bytes = struct.unpack('<255s 160s', payload)
        user_name = name_bytes.decode('ascii').rstrip('\x00')
        print(f"Received public key from user: {user_name}")
        
        # יצירת מפתח AES אקראי
        aes_key = os.urandom(32)
        
        # שמירת המפתח במילון שלנו ובגיבוי!
        if client_id in self.clients:
            self.clients[client_id]["aes"] = aes_key
            self._save_all_clients()
        
        try:
            # טעינת המפתח הפומבי והצפנת ה-AES
            rsa_key = RSA.import_key(pub_key_bytes)
            cipher_rsa = PKCS1_OAEP.new(rsa_key)
            encrypted_aes = cipher_rsa.encrypt(aes_key)
            
            # בניית התשובה ללקוח
            payload_res = client_id + encrypted_aes
            response_header = struct.pack('<B H I', 3, ResponseCode.PUB_KEY_RECEIVED, len(payload_res))
            
            conn.sendall(response_header + payload_res)
            print("AES key generated, encrypted and sent successfully.")
            
        except Exception as e:
            print(f"Encryption error: {e}")

if __name__ == '__main__':
    server = Server()
    server.start()