"""
Server GUI (K1) for challenge-response authentication system.
Shows login/password fields and a table with authentication data.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
from datetime import datetime

from server import AuthServer
import db


class ServerGUI:
    """GUI for authentication server."""
    
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("K1 - Authentication Server")
        self.root.geometry("1000x600")
        
        self.server = AuthServer()
        self.server.set_event_callback(self.on_server_event)
        self.server_thread = None
        
        self.setup_ui()
        self.update_table()
        
    def setup_ui(self):
        """Setup the user interface."""
        # Top frame - Controls
        control_frame = ttk.LabelFrame(self.root, text="Server Control", padding=10)
        control_frame.pack(fill=tk.X, padx=10, pady=5)
        
        # Server status
        self.status_label = ttk.Label(control_frame, text="Server: Stopped", 
                                       font=('Arial', 12, 'bold'))
        self.status_label.pack(side=tk.LEFT, padx=10)
        
        # Start/Stop buttons
        self.start_btn = ttk.Button(control_frame, text="Start Server", 
                                     command=self.start_server)
        self.start_btn.pack(side=tk.LEFT, padx=5)
        
        self.stop_btn = ttk.Button(control_frame, text="Stop Server", 
                                    command=self.stop_server, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=5)
        
        # Manual registration frame
        reg_frame = ttk.LabelFrame(self.root, text="Manual Registration", padding=10)
        reg_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(reg_frame, text="Login:").pack(side=tk.LEFT, padx=5)
        self.login_entry = ttk.Entry(reg_frame, width=20)
        self.login_entry.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(reg_frame, text="Password:").pack(side=tk.LEFT, padx=5)
        self.password_entry = ttk.Entry(reg_frame, width=20, show="*")
        self.password_entry.pack(side=tk.LEFT, padx=5)
        
        self.reg_btn = ttk.Button(reg_frame, text="Register", 
                                   command=self.register_user)
        self.reg_btn.pack(side=tk.LEFT, padx=10)
        
        # Users table frame
        users_frame = ttk.LabelFrame(self.root, text="Users Database", padding=10)
        users_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Users table
        columns = ('login', 'pass_hash')
        self.users_tree = ttk.Treeview(users_frame, columns=columns, show='headings', 
                                        height=5)
        self.users_tree.heading('login', text='Login')
        self.users_tree.heading('pass_hash', text='Password Hash (SHA1)')
        self.users_tree.column('login', width=150)
        self.users_tree.column('pass_hash', width=400)
        
        users_scroll = ttk.Scrollbar(users_frame, orient=tk.VERTICAL, 
                                      command=self.users_tree.yview)
        self.users_tree.configure(yscrollcommand=users_scroll.set)
        
        self.users_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        users_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Challenges table frame
        challenges_frame = ttk.LabelFrame(self.root, 
                                           text="Challenges & Authentication Log", 
                                           padding=10)
        challenges_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Challenges table
        ch_columns = ('login', 'ch_hash', 'expires', 'active', 'super_hash')
        self.challenges_tree = ttk.Treeview(challenges_frame, columns=ch_columns, 
                                             show='headings', height=8)
        self.challenges_tree.heading('login', text='Login')
        self.challenges_tree.heading('ch_hash', text='Challenge Hash')
        self.challenges_tree.heading('expires', text='Expires')
        self.challenges_tree.heading('active', text='Active')
        self.challenges_tree.heading('super_hash', text='Super Hash')
        
        self.challenges_tree.column('login', width=100)
        self.challenges_tree.column('ch_hash', width=300)
        self.challenges_tree.column('expires', width=150)
        self.challenges_tree.column('active', width=60)
        self.challenges_tree.column('super_hash', width=300)
        
        ch_scroll = ttk.Scrollbar(challenges_frame, orient=tk.VERTICAL, 
                                   command=self.challenges_tree.yview)
        self.challenges_tree.configure(yscrollcommand=ch_scroll.set)
        
        self.challenges_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ch_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Event log frame
        log_frame = ttk.LabelFrame(self.root, text="Event Log", padding=10)
        log_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.log_text = tk.Text(log_frame, height=5, state=tk.DISABLED)
        log_scroll = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, 
                                    command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        
        self.log_text.pack(side=tk.LEFT, fill=tk.X, expand=True)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Store super_hash for display (login -> super_hash)
        self.super_hashes = {}
        
    def log_message(self, message):
        """Add message to log."""
        self.log_text.config(state=tk.NORMAL)
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)
        
    def start_server(self):
        """Start the server in a thread."""
        self.server_thread = threading.Thread(target=self.server.start, daemon=True)
        self.server_thread.start()
        
        self.status_label.config(text="Server: Running", foreground='green')
        self.start_btn.config(state=tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.log_message("Server started on localhost:9999")
        
    def stop_server(self):
        """Stop the server."""
        self.server.stop()
        
        self.status_label.config(text="Server: Stopped", foreground='red')
        self.start_btn.config(state=tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.log_message("Server stopped")
        
    def register_user(self):
        """Register user manually."""
        login = self.login_entry.get().strip()
        password = self.password_entry.get().strip()
        
        if not login or not password:
            messagebox.showerror("Error", "Please enter login and password")
            return
        
        success, message = db.register_user(login, password)
        
        if success:
            self.log_message(f"Registered user: {login}")
            self.update_table()
            self.login_entry.delete(0, tk.END)
            self.password_entry.delete(0, tk.END)
            messagebox.showinfo("Success", message)
        else:
            messagebox.showerror("Error", message)
            
    def update_table(self):
        """Update both tables with current data."""
        # Update users table
        for item in self.users_tree.get_children():
            self.users_tree.delete(item)
        
        for user in db.get_all_users():
            self.users_tree.insert('', tk.END, values=(
                user['login'],
                user['pass_hash']
            ))
        
        # Update challenges table
        for item in self.challenges_tree.get_children():
            self.challenges_tree.delete(item)
        
        for challenge in db.get_all_challenges():
            expires_str = datetime.fromtimestamp(challenge['expires']).strftime(
                "%H:%M:%S")
            active_str = "Yes" if challenge['active'] else "No"
            super_hash = self.super_hashes.get(
                f"{challenge['login']}_{challenge['ch_hash']}", "")
            
            self.challenges_tree.insert('', tk.END, values=(
                challenge['login'],
                challenge['ch_hash'],
                expires_str,
                active_str,
                super_hash
            ))
        
    def on_server_event(self, event_type, data):
        """Handle server events."""
        self.root.after(0, lambda: self._handle_event(event_type, data))
        
    def _handle_event(self, event_type, data):
        """Handle event on main thread."""
        if event_type == 'register':
            self.log_message(f"Registration: {data['login']} - {data['message']}")
            self.update_table()
            
        elif event_type == 'login_challenge':
            self.log_message(f"Challenge created for: {data['login']}")
            self.update_table()
            
        elif event_type == 'verify':
            # Store super_hash for display
            if data.get('ch_hash'):
                key = f"{data['login']}_{data['ch_hash']}"
                self.super_hashes[key] = data.get('server_super_hash', '')
            
            status = "SUCCESS" if data['success'] else "FAILED"
            self.log_message(f"Verification for {data['login']}: {status}")
            self.update_table()
            
        elif event_type == 'error':
            self.log_message(f"Error: {data['message']}")
            
    def run(self):
        """Run the GUI."""
        # Auto-refresh table periodically
        def refresh():
            self.update_table()
            self.root.after(2000, refresh)
        
        self.root.after(2000, refresh)
        self.root.mainloop()


if __name__ == '__main__':
    app = ServerGUI()
    app.run()
