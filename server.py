import os
import socket
import struct
import uuid

DEFAULT_PORT = 1369
HOST = '127.0.0.1'

class Server:
    def __init__(self):
        self.port = self._get_port()
        self.host = HOST
        self.clients = {} 
        self._load_clients() # קורא את הגיבוי מיד כשהשרת עולה

    def _get_port(self):
        if not os.path.exists('port.info'):
            print(f"Warning: port.info not found. Using default {DEFAULT_PORT}")
            return DEFAULT_PORT
        try:
            with open('port.info', 'r') as f:
                return int(f.read().strip())
        except Exception:
            return DEFAULT_PORT

    def _load_clients(self):
        """טוען את המשתמשים מקובץ הגיבוי אם הוא קיים"""
        if os.path.exists('clients.info'):
            try:
                with open('clients.info', 'r') as f:
                    for line in f:
                        parts = line.strip().split(':')
                        if len(parts) == 2:
                            client_id_hex, name = parts
                            # ממירים את ההקסדצימלי חזרה לבתים בינאריים
                            self.clients[bytes.fromhex(client_id_hex)] = name
                print(f"Loaded {len(self.clients)} clients from backup.")
            except Exception:
                print("Warning: Could not read clients.info properly.")

    def _save_client(self, client_uuid, user_name):
        """שומר משתמש חדש לקובץ הגיבוי"""
        try:
            # 'a' (Append) - מוסיף שורה בסוף במקום לדרוס את הקובץ
            with open('clients.info', 'a') as f:
                f.write(f"{client_uuid.hex()}:{user_name}\n")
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
            
            if code == 825:
                self._handle_registration(conn, payload_size)

    def _handle_registration(self, conn, payload_size):
        payload = conn.recv(payload_size)
        if len(payload) == 255:
            name_bytes = struct.unpack('<255s', payload)[0]
            user_name = name_bytes.decode('ascii').rstrip('\x00')
            
            new_uuid = uuid.uuid4().bytes
            self.clients[new_uuid] = user_name
            self._save_client(new_uuid, user_name) # שומר לקובץ!
            
            print(f"Registered new user: {user_name}")
            
            response_header = struct.pack('<B H I', 3, 2100, 16)
            conn.sendall(response_header + new_uuid)

if __name__ == '__main__':
    server = Server()
    server.start()