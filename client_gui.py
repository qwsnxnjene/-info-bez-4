"""
Client GUI (K2) for challenge-response authentication system.
Shows login/password fields and a table with authentication data.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import threading
from datetime import datetime

from client import AuthClient
import db


HASH_DISPLAY_LENGTH = 20


class ClientGUI:
    """GUI for authentication client."""
    
    def __init__(self):
        self.root = tk.Tk()
        self.root.title("K2 - Authentication Client")
        self.root.geometry("1100x500")
        
        self.client = AuthClient()
        self.client.set_event_callback(self.on_client_event)
        
        # Store authentication data for table
        self.auth_data = []
        
        self.setup_ui()
        
    def setup_ui(self):
        """Setup the user interface."""
        # Top frame - Connection status
        status_frame = ttk.LabelFrame(self.root, text="Connection", padding=10)
        status_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.status_label = ttk.Label(status_frame, 
                                       text="Server: localhost:9999", 
                                       font=('Arial', 10))
        self.status_label.pack(side=tk.LEFT, padx=10)
        
        # Login/Register frame
        auth_frame = ttk.LabelFrame(self.root, text="Authentication", padding=10)
        auth_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(auth_frame, text="Login:").pack(side=tk.LEFT, padx=5)
        self.login_entry = ttk.Entry(auth_frame, width=20)
        self.login_entry.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(auth_frame, text="Password:").pack(side=tk.LEFT, padx=5)
        self.password_entry = ttk.Entry(auth_frame, width=20, show="*")
        self.password_entry.pack(side=tk.LEFT, padx=5)
        
        self.show_pass_var = tk.BooleanVar()
        self.show_pass_cb = ttk.Checkbutton(auth_frame, text="Show", 
                                             variable=self.show_pass_var,
                                             command=self.toggle_password)
        self.show_pass_cb.pack(side=tk.LEFT, padx=5)
        
        self.reg_btn = ttk.Button(auth_frame, text="Register", 
                                   command=self.register)
        self.reg_btn.pack(side=tk.LEFT, padx=10)
        
        self.login_btn = ttk.Button(auth_frame, text="Login", 
                                     command=self.login)
        self.login_btn.pack(side=tk.LEFT, padx=5)
        
        # Authentication data table frame
        table_frame = ttk.LabelFrame(self.root, text="Authentication Data", padding=10)
        table_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        # Table columns as per requirements:
        # login, password, pass_hash, challenge, ch_hash, expires, super_hash
        columns = ('login', 'password', 'pass_hash', 'ch_hash', 'expires', 
                   'super_hash', 'result')
        self.data_tree = ttk.Treeview(table_frame, columns=columns, 
                                       show='headings', height=10)
        
        self.data_tree.heading('login', text='Login')
        self.data_tree.heading('password', text='Password')
        self.data_tree.heading('pass_hash', text='SHA1(Password)')
        self.data_tree.heading('ch_hash', text='Challenge Hash')
        self.data_tree.heading('expires', text='Expires')
        self.data_tree.heading('super_hash', text='Super Hash')
        self.data_tree.heading('result', text='Result')
        
        self.data_tree.column('login', width=80)
        self.data_tree.column('password', width=80)
        self.data_tree.column('pass_hash', width=180)
        self.data_tree.column('ch_hash', width=180)
        self.data_tree.column('expires', width=80)
        self.data_tree.column('super_hash', width=180)
        self.data_tree.column('result', width=100)
        
        data_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, 
                                     command=self.data_tree.yview)
        self.data_tree.configure(yscrollcommand=data_scroll.set)
        
        self.data_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        data_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Event log frame
        log_frame = ttk.LabelFrame(self.root, text="Event Log", padding=10)
        log_frame.pack(fill=tk.X, padx=10, pady=5)
        
        self.log_text = tk.Text(log_frame, height=5, state=tk.DISABLED)
        log_scroll = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, 
                                    command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        
        self.log_text.pack(side=tk.LEFT, fill=tk.X, expand=True)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Clear button
        clear_btn = ttk.Button(self.root, text="Clear Table", 
                                command=self.clear_table)
        clear_btn.pack(pady=5)
        
    def toggle_password(self):
        """Toggle password visibility."""
        if self.show_pass_var.get():
            self.password_entry.config(show="")
        else:
            self.password_entry.config(show="*")
            
    def log_message(self, message):
        """Add message to log."""
        self.log_text.config(state=tk.NORMAL)
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.insert(tk.END, f"[{timestamp}] {message}\n")
        self.log_text.see(tk.END)
        self.log_text.config(state=tk.DISABLED)
        
    def add_table_row(self, data):
        """Add row to table."""
        expires_str = ""
        if data.get('expires'):
            expires_str = datetime.fromtimestamp(data['expires']).strftime("%H:%M:%S")
        
        self.data_tree.insert('', tk.END, values=(
            data.get('login', ''),
            data.get('password', ''),
            data.get('pass_hash', '')[:HASH_DISPLAY_LENGTH] + '...' if data.get('pass_hash') else '',
            data.get('ch_hash', '')[:HASH_DISPLAY_LENGTH] + '...' if data.get('ch_hash') else '',
            expires_str,
            data.get('super_hash', '')[:HASH_DISPLAY_LENGTH] + '...' if data.get('super_hash') else '',
            data.get('result', '')
        ))
        
        # Auto-scroll to bottom
        children = self.data_tree.get_children()
        if children:
            self.data_tree.see(children[-1])
        
    def clear_table(self):
        """Clear the table."""
        for item in self.data_tree.get_children():
            self.data_tree.delete(item)
        self.auth_data = []
        
    def register(self):
        """Register user."""
        login = self.login_entry.get().strip()
        password = self.password_entry.get().strip()
        
        if not login or not password:
            messagebox.showerror("Error", "Please enter login and password")
            return
        
        def do_register():
            response = self.client.register(login, password)
            self.root.after(0, lambda: self._on_register_complete(response))
            
        threading.Thread(target=do_register, daemon=True).start()
        self.log_message(f"Registering user: {login}...")
        
    def _on_register_complete(self, response):
        """Handle registration completion."""
        if response.get('success'):
            messagebox.showinfo("Success", response.get('message'))
        else:
            messagebox.showerror("Error", response.get('message'))
            
    def login(self):
        """Perform login."""
        login = self.login_entry.get().strip()
        password = self.password_entry.get().strip()
        
        if not login or not password:
            messagebox.showerror("Error", "Please enter login and password")
            return
        
        def do_login():
            response = self.client.login(login, password)
            self.root.after(0, lambda: self._on_login_complete(response))
            
        threading.Thread(target=do_login, daemon=True).start()
        self.log_message(f"Logging in as: {login}...")
        
    def _on_login_complete(self, response):
        """Handle login completion."""
        if response.get('success'):
            messagebox.showinfo("Success", "Authentication successful!")
        else:
            messagebox.showerror("Failed", response.get('message'))
            
    def on_client_event(self, event_type, data):
        """Handle client events."""
        self.root.after(0, lambda: self._handle_event(event_type, data))
        
    def _handle_event(self, event_type, data):
        """Handle event on main thread."""
        if event_type == 'register':
            self.log_message(f"Registration: {data.get('message')}")
            self.add_table_row({
                'login': data.get('login'),
                'password': data.get('password'),
                'pass_hash': data.get('pass_hash'),
                'result': 'REGISTERED' if data.get('success') else 'REG FAILED'
            })
            
        elif event_type == 'challenge_received':
            self.log_message(f"Challenge received for: {data.get('login')}")
            self.log_message(f"  pass_hash = SHA1(password)")
            self.log_message(f"  super_hash = SHA1(pass_hash + ch_hash)")
            self.add_table_row({
                'login': data.get('login'),
                'password': data.get('password'),
                'pass_hash': data.get('pass_hash'),
                'ch_hash': data.get('ch_hash'),
                'expires': data.get('expires'),
                'super_hash': data.get('super_hash'),
                'result': 'VERIFYING...'
            })
            
        elif event_type == 'verify_result':
            status = 'SUCCESS' if data.get('success') else 'FAILED'
            self.log_message(f"Verification: {status} - {data.get('message')}")
            self.add_table_row({
                'login': data.get('login'),
                'password': data.get('password'),
                'pass_hash': data.get('pass_hash'),
                'ch_hash': data.get('ch_hash'),
                'expires': data.get('expires'),
                'super_hash': data.get('super_hash'),
                'result': status
            })
            
        elif event_type == 'login_failed':
            self.log_message(f"Login failed: {data.get('message')}")
            self.add_table_row({
                'login': data.get('login'),
                'result': 'FAILED'
            })
            
        elif event_type == 'error':
            self.log_message(f"Error: {data.get('message')}")
            
    def run(self):
        """Run the GUI."""
        self.root.mainloop()


if __name__ == '__main__':
    app = ClientGUI()
    app.run()
