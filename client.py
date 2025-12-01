"""
Client (K2) for challenge-response authentication system.
Handles login and challenge-response via socket connection.
"""

import socket
import json
import db


HOST = 'localhost'
PORT = 9999
BUFFER_SIZE = 4096


class AuthClient:
    """Authentication client for connecting to server."""
    
    def __init__(self, host=HOST, port=PORT):
        self.host = host
        self.port = port
        self.on_event_callback = None
        
    def set_event_callback(self, callback):
        """Set callback for client events (for GUI updates)."""
        self.on_event_callback = callback
        
    def notify_event(self, event_type, data):
        """Notify GUI about events."""
        if self.on_event_callback:
            self.on_event_callback(event_type, data)
    
    def send_request(self, request):
        """Send request to server and get response."""
        try:
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client_socket.connect((self.host, self.port))
            client_socket.send(json.dumps(request).encode('utf-8'))
            
            response_data = client_socket.recv(BUFFER_SIZE).decode('utf-8')
            client_socket.close()
            
            return json.loads(response_data)
        except Exception as e:
            self.notify_event('error', {'message': f'Connection error: {str(e)}'})
            return {'success': False, 'message': f'Connection error: {str(e)}'}
    
    def register(self, login, password):
        """Register a new user."""
        request = {
            'action': 'register',
            'login': login,
            'password': password
        }
        
        response = self.send_request(request)
        
        self.notify_event('register', {
            'login': login,
            'password': password,
            'pass_hash': response.get('pass_hash'),
            'success': response.get('success'),
            'message': response.get('message')
        })
        
        return response
    
    def login(self, login, password):
        """
        Perform full login with challenge-response.
        1. Send login to get challenge
        2. Compute super_hash = SHA1(SHA1(password) + ch_hash)
        3. Send super_hash to verify
        """
        # Step 1: Request challenge
        login_request = {
            'action': 'login',
            'login': login
        }
        
        login_response = self.send_request(login_request)
        
        if not login_response.get('success'):
            self.notify_event('login_failed', {
                'login': login,
                'message': login_response.get('message')
            })
            return login_response
        
        ch_hash = login_response.get('ch_hash')
        expires = login_response.get('expires')
        
        # Step 2: Compute super_hash
        # super_hash = SHA1(SHA1(entered_password) + ch_hash)
        pass_hash = db.sha1_hash(password)  # SHA1 of entered password
        super_hash = db.sha1_hash(pass_hash + ch_hash)  # SHA1(pass_hash + ch_hash)
        
        self.notify_event('challenge_received', {
            'login': login,
            'password': password,
            'pass_hash': pass_hash,
            'ch_hash': ch_hash,
            'expires': expires,
            'super_hash': super_hash
        })
        
        # Step 3: Send verification
        verify_request = {
            'action': 'verify',
            'login': login,
            'super_hash': super_hash
        }
        
        verify_response = self.send_request(verify_request)
        
        self.notify_event('verify_result', {
            'login': login,
            'password': password,
            'pass_hash': pass_hash,
            'ch_hash': ch_hash,
            'expires': expires,
            'super_hash': super_hash,
            'server_super_hash': verify_response.get('server_super_hash'),
            'success': verify_response.get('success'),
            'message': verify_response.get('message')
        })
        
        return verify_response


def run_client_demo():
    """Run client demo."""
    client = AuthClient()
    
    print("=== Challenge-Response Auth Client Demo ===")
    print()
    
    while True:
        print("1. Register")
        print("2. Login")
        print("3. Exit")
        choice = input("Choose action: ").strip()
        
        if choice == '1':
            login = input("Enter login: ").strip()
            password = input("Enter password: ").strip()
            response = client.register(login, password)
            print(f"Response: {response}")
            
        elif choice == '2':
            login = input("Enter login: ").strip()
            password = input("Enter password: ").strip()
            response = client.login(login, password)
            print(f"Response: {response}")
            
        elif choice == '3':
            break
        
        print()


if __name__ == '__main__':
    run_client_demo()
