"""
Server (K1) for challenge-response authentication system.
Handles registration and authentication via socket connection.
"""

import socket
import json
import threading
import db


HOST = 'localhost'
PORT = 9999
BUFFER_SIZE = 4096
ACCEPT_TIMEOUT = 1.0


class AuthServer:
    """Authentication server handling socket connections."""
    
    def __init__(self, host=HOST, port=PORT):
        self.host = host
        self.port = port
        self.server_socket = None
        self.running = False
        self.on_event_callback = None
        
    def set_event_callback(self, callback):
        """Set callback for server events (for GUI updates)."""
        self.on_event_callback = callback
        
    def notify_event(self, event_type, data):
        """Notify GUI about events."""
        if self.on_event_callback:
            self.on_event_callback(event_type, data)
    
    def start(self):
        """Start the server."""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        self.running = True
        
        self.notify_event('server_started', {'host': self.host, 'port': self.port})
        
        while self.running:
            try:
                self.server_socket.settimeout(ACCEPT_TIMEOUT)
                try:
                    client_socket, address = self.server_socket.accept()
                    thread = threading.Thread(
                        target=self.handle_client, 
                        args=(client_socket, address)
                    )
                    thread.daemon = True
                    thread.start()
                except socket.timeout:
                    continue
            except Exception as e:
                if self.running:
                    self.notify_event('error', {'message': str(e)})
                break
    
    def stop(self):
        """Stop the server."""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        self.notify_event('server_stopped', {})
    
    def handle_client(self, client_socket, address):
        """Handle client connection."""
        try:
            data = client_socket.recv(BUFFER_SIZE).decode('utf-8')
            if not data:
                return
            
            request = json.loads(data)
            action = request.get('action')
            
            if action == 'register':
                response = self.handle_register(request)
            elif action == 'login':
                response = self.handle_login(request)
            elif action == 'verify':
                response = self.handle_verify(request)
            else:
                response = {'success': False, 'message': 'Unknown action'}
            
            client_socket.send(json.dumps(response).encode('utf-8'))
            
        except Exception as e:
            self.notify_event('error', {'message': f'Client error: {str(e)}'})
        finally:
            client_socket.close()
    
    def handle_register(self, request):
        """Handle user registration."""
        login = request.get('login')
        password = request.get('password')
        
        if not login or not password:
            return {'success': False, 'message': 'Login and password required'}
        
        success, message = db.register_user(login, password)
        pass_hash = db.sha1_hash(password) if success else None
        
        self.notify_event('register', {
            'login': login,
            'password': password,
            'pass_hash': pass_hash,
            'success': success,
            'message': message
        })
        
        return {
            'success': success, 
            'message': message,
            'pass_hash': pass_hash
        }
    
    def handle_login(self, request):
        """Handle login request - create challenge."""
        login = request.get('login')
        
        if not login:
            return {'success': False, 'message': 'Login required'}
        
        ch_hash, expires = db.create_challenge(login)
        
        if ch_hash is None:
            return {'success': False, 'message': expires}  # expires contains error msg
        
        user = db.get_user(login)
        
        self.notify_event('login_challenge', {
            'login': login,
            'ch_hash': ch_hash,
            'expires': expires,
            'pass_hash': user['pass_hash'] if user else None
        })
        
        return {
            'success': True,
            'ch_hash': ch_hash,
            'expires': expires,
            'message': 'Challenge created'
        }
    
    def handle_verify(self, request):
        """Handle challenge verification."""
        login = request.get('login')
        super_hash = request.get('super_hash')
        
        if not login or not super_hash:
            return {'success': False, 'message': 'Login and super_hash required'}
        
        success, message, server_super = db.verify_challenge(login, super_hash)
        
        user = db.get_user(login)
        challenge = db.get_active_challenge(login)
        
        self.notify_event('verify', {
            'login': login,
            'client_super_hash': super_hash,
            'server_super_hash': server_super,
            'success': success,
            'message': message,
            'pass_hash': user['pass_hash'] if user else None,
            'ch_hash': challenge['ch_hash'] if challenge else None
        })
        
        return {
            'success': success,
            'message': message,
            'server_super_hash': server_super
        }


def run_server():
    """Run server standalone."""
    server = AuthServer()
    print(f"Starting server on {HOST}:{PORT}")
    try:
        server.start()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        server.stop()


if __name__ == '__main__':
    run_server()
