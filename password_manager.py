"""
Secure Offline Password Manager - Main Application
"""
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import hashlib
import threading
from typing import Optional
from crypto_utils import CryptoManager
from database_manager import DatabaseManager
from password_utils import PasswordGenerator, PasswordStrengthMeter


class PasswordManagerApp:
    """Main Password Manager Application"""

    def __init__(self, root):
        self.root = root
        self.root.title("Secure Password Manager")
        self.root.geometry("900x600")
        self.root.resizable(True, True)

        # Initialize managers
        self.crypto = CryptoManager()
        self.db = DatabaseManager()
        self.password_gen = PasswordGenerator()
        self.strength_meter = PasswordStrengthMeter()

        # Application state
        self.encryption_key = None
        self.is_authenticated = False
        self.clipboard_clear_timer = None

        # Check if master password exists
        master_creds = self.db.get_master_credentials()
        if master_creds:
            self.show_login_screen()
        else:
            self.show_setup_screen()

    def show_setup_screen(self):
        """Show initial setup screen for creating master password"""
        setup_frame = tk.Frame(self.root, bg='#f0f0f0')
        setup_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Title
        title = tk.Label(
            setup_frame,
            text="Welcome to Secure Password Manager",
            font=('Arial', 18, 'bold'),
            bg='#f0f0f0'
        )
        title.pack(pady=20)

        subtitle = tk.Label(
            setup_frame,
            text="Create a strong master password to secure your vault",
            font=('Arial', 12),
            bg='#f0f0f0'
        )
        subtitle.pack(pady=10)

        # Master password input
        tk.Label(setup_frame, text="Master Password:", bg='#f0f0f0', font=('Arial', 11)).pack(pady=5)
        master_password_entry = tk.Entry(setup_frame, show='*', width=40, font=('Arial', 11))
        master_password_entry.pack(pady=5)

        tk.Label(setup_frame, text="Confirm Master Password:", bg='#f0f0f0', font=('Arial', 11)).pack(pady=5)
        confirm_password_entry = tk.Entry(setup_frame, show='*', width=40, font=('Arial', 11))
        confirm_password_entry.pack(pady=5)

        # Strength indicator
        strength_label = tk.Label(setup_frame, text="", bg='#f0f0f0', font=('Arial', 10))
        strength_label.pack(pady=5)

        def update_strength(*args):
            password = master_password_entry.get()
            if password:
                strength = self.strength_meter.calculate_strength(password)
                strength_label.config(
                    text=f"Strength: {strength['level']} ({strength['score']}/100)",
                    fg=strength['color']
                )
            else:
                strength_label.config(text="")

        master_password_entry.bind('<KeyRelease>', update_strength)

        def create_master_password():
            password = master_password_entry.get()
            confirm = confirm_password_entry.get()

            if not password:
                messagebox.showerror("Error", "Please enter a master password")
                return

            if password != confirm:
                messagebox.showerror("Error", "Passwords do not match")
                return

            strength = self.strength_meter.calculate_strength(password)
            if strength['score'] < 50:
                result = messagebox.askyesno(
                    "Weak Password",
                    f"Your password is {strength['level']}. Do you want to continue anyway?"
                )
                if not result:
                    return

            # Generate salt and derive key
            salt = self.crypto.generate_salt()
            key = self.crypto.derive_key(password, salt)

            # Hash password for storage
            password_hash = hashlib.sha256(password.encode()).hexdigest()

            # Store master password
            self.db.set_master_password(password_hash, salt)
            self.encryption_key = key

            messagebox.showinfo("Success", "Master password created successfully!")
            setup_frame.destroy()
            self.is_authenticated = True
            self.show_main_screen()

        create_btn = tk.Button(
            setup_frame,
            text="Create Master Password",
            command=create_master_password,
            bg='#4CAF50',
            fg='white',
            font=('Arial', 12, 'bold'),
            padx=20,
            pady=10
        )
        create_btn.pack(pady=20)

    def show_login_screen(self):
        """Show login screen"""
        login_frame = tk.Frame(self.root, bg='#f0f0f0')
        login_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Title
        title = tk.Label(
            login_frame,
            text="Secure Password Manager",
            font=('Arial', 18, 'bold'),
            bg='#f0f0f0'
        )
        title.pack(pady=40)

        tk.Label(login_frame, text="Enter Master Password:", bg='#f0f0f0', font=('Arial', 12)).pack(pady=10)
        password_entry = tk.Entry(login_frame, show='*', width=40, font=('Arial', 11))
        password_entry.pack(pady=10)
        password_entry.focus()

        def authenticate():
            password = password_entry.get()
            if not password:
                messagebox.showerror("Error", "Please enter your master password")
                return

            # Get stored credentials
            master_creds = self.db.get_master_credentials()
            if not master_creds:
                messagebox.showerror("Error", "No master password found")
                return

            stored_hash, salt = master_creds
            password_hash = hashlib.sha256(password.encode()).hexdigest()

            if password_hash == stored_hash:
                # Derive encryption key
                self.encryption_key = self.crypto.derive_key(password, salt)
                self.is_authenticated = True
                login_frame.destroy()
                self.show_main_screen()
            else:
                messagebox.showerror("Error", "Incorrect master password")
                password_entry.delete(0, tk.END)

        login_btn = tk.Button(
            login_frame,
            text="Login",
            command=authenticate,
            bg='#2196F3',
            fg='white',
            font=('Arial', 12, 'bold'),
            padx=30,
            pady=10
        )
        login_btn.pack(pady=20)

        password_entry.bind('<Return>', lambda e: authenticate())

    def show_main_screen(self):
        """Show main password manager interface"""
        # Create menu bar
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)

        file_menu = tk.Menu(menubar, tearoff=0)
        menubar.add_cascade(label="File", menu=file_menu)
        file_menu.add_command(label="Change Master Password", command=self.change_master_password)
        file_menu.add_separator()
        file_menu.add_command(label="Lock", command=self.lock_application)
        file_menu.add_command(label="Exit", command=self.root.quit)

        # Main container
        main_frame = tk.Frame(self.root)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Toolbar
        toolbar = tk.Frame(main_frame)
        toolbar.pack(fill=tk.X, pady=(0, 10))

        tk.Button(
            toolbar,
            text="➕ Add Password",
            command=self.add_credential,
            bg='#4CAF50',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=10,
            pady=5
        ).pack(side=tk.LEFT, padx=5)

        tk.Button(
            toolbar,
            text="🔄 Refresh",
            command=self.refresh_credentials,
            bg='#2196F3',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=10,
            pady=5
        ).pack(side=tk.LEFT, padx=5)

        # Search bar
        search_frame = tk.Frame(toolbar)
        search_frame.pack(side=tk.RIGHT, padx=5)

        tk.Label(search_frame, text="Search:", font=('Arial', 10)).pack(side=tk.LEFT, padx=5)
        self.search_var = tk.StringVar()
        self.search_var.trace('w', lambda *args: self.search_credentials())
        search_entry = tk.Entry(search_frame, textvariable=self.search_var, width=30, font=('Arial', 10))
        search_entry.pack(side=tk.LEFT)

        # Credentials list
        list_frame = tk.Frame(main_frame)
        list_frame.pack(fill=tk.BOTH, expand=True)

        # Treeview for credentials
        columns = ('service', 'username', 'url')
        self.tree = ttk.Treeview(list_frame, columns=columns, show='tree headings', height=15)

        self.tree.heading('#0', text='ID')
        self.tree.heading('service', text='Service')
        self.tree.heading('username', text='Username')
        self.tree.heading('url', text='URL')

        self.tree.column('#0', width=50, stretch=False)
        self.tree.column('service', width=200)
        self.tree.column('username', width=200)
        self.tree.column('url', width=300)

        # Scrollbar
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Context menu
        self.tree.bind('<Double-1>', lambda e: self.view_credential())
        self.tree.bind('<Button-3>', self.show_context_menu)

        # Action buttons
        action_frame = tk.Frame(main_frame)
        action_frame.pack(fill=tk.X, pady=(10, 0))

        tk.Button(
            action_frame,
            text="View/Edit",
            command=self.view_credential,
            bg='#2196F3',
            fg='white',
            font=('Arial', 10),
            padx=15,
            pady=5
        ).pack(side=tk.LEFT, padx=5)

        tk.Button(
            action_frame,
            text="Copy Username",
            command=lambda: self.copy_to_clipboard('username'),
            bg='#FF9800',
            fg='white',
            font=('Arial', 10),
            padx=15,
            pady=5
        ).pack(side=tk.LEFT, padx=5)

        tk.Button(
            action_frame,
            text="Copy Password",
            command=lambda: self.copy_to_clipboard('password'),
            bg='#FF9800',
            fg='white',
            font=('Arial', 10),
            padx=15,
            pady=5
        ).pack(side=tk.LEFT, padx=5)

        tk.Button(
            action_frame,
            text="Delete",
            command=self.delete_credential,
            bg='#f44336',
            fg='white',
            font=('Arial', 10),
            padx=15,
            pady=5
        ).pack(side=tk.LEFT, padx=5)

        # Load credentials
        self.refresh_credentials()

    def refresh_credentials(self):
        """Refresh credentials list"""
        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)

        # Load all credentials
        credentials = self.db.get_all_credentials()

        for cred in credentials:
            cred_id, service, username, encrypted_password, url, notes, created_at, updated_at = cred
            self.tree.insert('', tk.END, text=str(cred_id), values=(service, username, url))

    def search_credentials(self):
        """Search credentials based on search query"""
        query = self.search_var.get()

        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)

        if query:
            credentials = self.db.search_credentials(query)
        else:
            credentials = self.db.get_all_credentials()

        for cred in credentials:
            cred_id, service, username, encrypted_password, url, notes, created_at, updated_at = cred
            self.tree.insert('', tk.END, text=str(cred_id), values=(service, username, url))

    def add_credential(self):
        """Show dialog to add new credential"""
        dialog = CredentialDialog(self.root, self, mode='add')
        self.root.wait_window(dialog.top)

        if dialog.result:
            service, username, password, url, notes = dialog.result

            # Encrypt password
            encrypted_password = self.crypto.encrypt(password, self.encryption_key)

            # Save to database
            self.db.add_credential(service, username, encrypted_password, url, notes)
            self.refresh_credentials()
            messagebox.showinfo("Success", "Credential added successfully!")

    def view_credential(self):
        """View and edit selected credential"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a credential to view")
            return

        item = self.tree.item(selection[0])
        cred_id = int(item['text'])

        # Get credential from database
        credential = self.db.get_credential_by_id(cred_id)
        if not credential:
            messagebox.showerror("Error", "Credential not found")
            return

        _, service, username, encrypted_password, url, notes, _, _ = credential

        # Decrypt password
        try:
            password = self.crypto.decrypt(encrypted_password, self.encryption_key)
        except ValueError as e:
            messagebox.showerror("Error", str(e))
            return

        # Show dialog
        dialog = CredentialDialog(
            self.root, self, mode='edit',
            initial_data=(service, username, password, url, notes)
        )
        self.root.wait_window(dialog.top)

        if dialog.result:
            service, username, password, url, notes = dialog.result

            # Encrypt password
            encrypted_password = self.crypto.encrypt(password, self.encryption_key)

            # Update in database
            self.db.update_credential(cred_id, service, username, encrypted_password, url, notes)
            self.refresh_credentials()
            messagebox.showinfo("Success", "Credential updated successfully!")

    def delete_credential(self):
        """Delete selected credential"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a credential to delete")
            return

        result = messagebox.askyesno("Confirm Delete", "Are you sure you want to delete this credential?")
        if not result:
            return

        item = self.tree.item(selection[0])
        cred_id = int(item['text'])

        self.db.delete_credential(cred_id)
        self.refresh_credentials()
        messagebox.showinfo("Success", "Credential deleted successfully!")

    def copy_to_clipboard(self, field: str):
        """Copy credential field to clipboard"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a credential")
            return

        item = self.tree.item(selection[0])
        cred_id = int(item['text'])

        credential = self.db.get_credential_by_id(cred_id)
        if not credential:
            messagebox.showerror("Error", "Credential not found")
            return

        _, service, username, encrypted_password, url, notes, _, _ = credential

        # Copy to clipboard
        self.root.clipboard_clear()
        if field == 'username':
            self.root.clipboard_append(username)
            messagebox.showinfo("Copied", "Username copied to clipboard")
        elif field == 'password':
            try:
                password = self.crypto.decrypt(encrypted_password, self.encryption_key)
                self.root.clipboard_append(password)
                messagebox.showinfo("Copied", "Password copied to clipboard\nWill be cleared in 30 seconds")

                # Clear clipboard after 30 seconds
                if self.clipboard_clear_timer:
                    self.clipboard_clear_timer.cancel()

                self.clipboard_clear_timer = threading.Timer(30.0, self.clear_clipboard)
                self.clipboard_clear_timer.start()
            except ValueError as e:
                messagebox.showerror("Error", str(e))

    def clear_clipboard(self):
        """Clear clipboard"""
        self.root.clipboard_clear()

    def show_context_menu(self, event):
        """Show context menu on right click"""
        selection = self.tree.selection()
        if not selection:
            return

        menu = tk.Menu(self.root, tearoff=0)
        menu.add_command(label="View/Edit", command=self.view_credential)
        menu.add_command(label="Copy Username", command=lambda: self.copy_to_clipboard('username'))
        menu.add_command(label="Copy Password", command=lambda: self.copy_to_clipboard('password'))
        menu.add_separator()
        menu.add_command(label="Delete", command=self.delete_credential)

        menu.post(event.x_root, event.y_root)

    def change_master_password(self):
        """Change master password"""
        dialog = ChangeMasterPasswordDialog(self.root, self)
        self.root.wait_window(dialog.top)

    def lock_application(self):
        """Lock the application"""
        self.is_authenticated = False
        self.encryption_key = None

        # Clear main screen
        for widget in self.root.winfo_children():
            if isinstance(widget, tk.Menu):
                continue
            widget.destroy()

        # Clear menu
        self.root.config(menu=tk.Menu(self.root))

        # Show login screen
        self.show_login_screen()


class CredentialDialog:
    """Dialog for adding/editing credentials"""

    def __init__(self, parent, app, mode='add', initial_data=None):
        self.result = None
        self.app = app

        self.top = tk.Toplevel(parent)
        self.top.title("Add Credential" if mode == 'add' else "Edit Credential")
        self.top.geometry("600x550")
        self.top.resizable(False, False)
        self.top.transient(parent)
        self.top.grab_set()

        # Center window
        self.top.update_idletasks()
        x = (self.top.winfo_screenwidth() // 2) - (600 // 2)
        y = (self.top.winfo_screenheight() // 2) - (550 // 2)
        self.top.geometry(f'600x550+{x}+{y}')

        # Form fields
        tk.Label(self.top, text="Service/Website Name:", font=('Arial', 10, 'bold')).pack(pady=(20, 5))
        self.service_entry = tk.Entry(self.top, width=50, font=('Arial', 10))
        self.service_entry.pack(pady=5)

        tk.Label(self.top, text="Username/Email:", font=('Arial', 10, 'bold')).pack(pady=(10, 5))
        self.username_entry = tk.Entry(self.top, width=50, font=('Arial', 10))
        self.username_entry.pack(pady=5)

        tk.Label(self.top, text="Password:", font=('Arial', 10, 'bold')).pack(pady=(10, 5))

        password_frame = tk.Frame(self.top)
        password_frame.pack(pady=5)

        self.password_entry = tk.Entry(password_frame, show='*', width=40, font=('Arial', 10))
        self.password_entry.pack(side=tk.LEFT, padx=5)

        self.show_password_var = tk.BooleanVar()
        tk.Checkbutton(
            password_frame,
            text="Show",
            variable=self.show_password_var,
            command=self.toggle_password_visibility
        ).pack(side=tk.LEFT)

        # Password strength indicator
        self.strength_label = tk.Label(self.top, text="", font=('Arial', 9))
        self.strength_label.pack(pady=5)

        self.password_entry.bind('<KeyRelease>', self.update_password_strength)

        # Password generator button
        tk.Button(
            self.top,
            text="🎲 Generate Password",
            command=self.show_password_generator,
            bg='#9C27B0',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=15,
            pady=5
        ).pack(pady=10)

        tk.Label(self.top, text="URL (optional):", font=('Arial', 10, 'bold')).pack(pady=(10, 5))
        self.url_entry = tk.Entry(self.top, width=50, font=('Arial', 10))
        self.url_entry.pack(pady=5)

        tk.Label(self.top, text="Notes (optional):", font=('Arial', 10, 'bold')).pack(pady=(10, 5))
        self.notes_text = tk.Text(self.top, width=50, height=5, font=('Arial', 10))
        self.notes_text.pack(pady=5)

        # Buttons
        button_frame = tk.Frame(self.top)
        button_frame.pack(pady=20)

        tk.Button(
            button_frame,
            text="Save",
            command=self.save,
            bg='#4CAF50',
            fg='white',
            font=('Arial', 11, 'bold'),
            padx=30,
            pady=8
        ).pack(side=tk.LEFT, padx=10)

        tk.Button(
            button_frame,
            text="Cancel",
            command=self.top.destroy,
            bg='#f44336',
            fg='white',
            font=('Arial', 11, 'bold'),
            padx=30,
            pady=8
        ).pack(side=tk.LEFT, padx=10)

        # Load initial data if editing
        if initial_data:
            service, username, password, url, notes = initial_data
            self.service_entry.insert(0, service)
            self.username_entry.insert(0, username)
            self.password_entry.insert(0, password)
            self.url_entry.insert(0, url or '')
            self.notes_text.insert('1.0', notes or '')
            self.update_password_strength()

    def toggle_password_visibility(self):
        """Toggle password visibility"""
        if self.show_password_var.get():
            self.password_entry.config(show='')
        else:
            self.password_entry.config(show='*')

    def update_password_strength(self, event=None):
        """Update password strength indicator"""
        password = self.password_entry.get()
        if password:
            strength = self.app.strength_meter.calculate_strength(password)
            self.strength_label.config(
                text=f"Strength: {strength['level']} ({strength['score']}/100)",
                fg=strength['color']
            )
        else:
            self.strength_label.config(text="")

    def show_password_generator(self):
        """Show password generator dialog"""
        gen_dialog = PasswordGeneratorDialog(self.top, self.app)
        self.top.wait_window(gen_dialog.top)

        if gen_dialog.result:
            self.password_entry.delete(0, tk.END)
            self.password_entry.insert(0, gen_dialog.result)
            self.update_password_strength()

    def save(self):
        """Save credential"""
        service = self.service_entry.get().strip()
        username = self.username_entry.get().strip()
        password = self.password_entry.get()
        url = self.url_entry.get().strip()
        notes = self.notes_text.get('1.0', tk.END).strip()

        if not service:
            messagebox.showerror("Error", "Service name is required")
            return

        if not username:
            messagebox.showerror("Error", "Username is required")
            return

        if not password:
            messagebox.showerror("Error", "Password is required")
            return

        self.result = (service, username, password, url, notes)
        self.top.destroy()


class PasswordGeneratorDialog:
    """Password generator dialog"""

    def __init__(self, parent, app):
        self.result = None
        self.app = app

        self.top = tk.Toplevel(parent)
        self.top.title("Password Generator")
        self.top.geometry("500x450")
        self.top.resizable(False, False)
        self.top.transient(parent)
        self.top.grab_set()

        # Center window
        self.top.update_idletasks()
        x = (self.top.winfo_screenwidth() // 2) - (500 // 2)
        y = (self.top.winfo_screenheight() // 2) - (450 // 2)
        self.top.geometry(f'500x450+{x}+{y}')

        tk.Label(self.top, text="Password Length:", font=('Arial', 11, 'bold')).pack(pady=(20, 5))

        length_frame = tk.Frame(self.top)
        length_frame.pack(pady=5)

        self.length_var = tk.IntVar(value=16)
        self.length_scale = tk.Scale(
            length_frame,
            from_=8,
            to=64,
            orient=tk.HORIZONTAL,
            variable=self.length_var,
            length=300,
            command=lambda v: self.generate_password()
        )
        self.length_scale.pack(side=tk.LEFT)

        tk.Label(length_frame, textvariable=self.length_var, font=('Arial', 11)).pack(side=tk.LEFT, padx=10)

        # Options
        tk.Label(self.top, text="Include:", font=('Arial', 11, 'bold')).pack(pady=(20, 10))

        self.use_uppercase = tk.BooleanVar(value=True)
        self.use_lowercase = tk.BooleanVar(value=True)
        self.use_digits = tk.BooleanVar(value=True)
        self.use_symbols = tk.BooleanVar(value=True)

        options_frame = tk.Frame(self.top)
        options_frame.pack(pady=5)

        tk.Checkbutton(
            options_frame,
            text="Uppercase (A-Z)",
            variable=self.use_uppercase,
            font=('Arial', 10),
            command=self.generate_password
        ).pack(anchor=tk.W, pady=2)

        tk.Checkbutton(
            options_frame,
            text="Lowercase (a-z)",
            variable=self.use_lowercase,
            font=('Arial', 10),
            command=self.generate_password
        ).pack(anchor=tk.W, pady=2)

        tk.Checkbutton(
            options_frame,
            text="Numbers (0-9)",
            variable=self.use_digits,
            font=('Arial', 10),
            command=self.generate_password
        ).pack(anchor=tk.W, pady=2)

        tk.Checkbutton(
            options_frame,
            text="Symbols (!@#$%...)",
            variable=self.use_symbols,
            font=('Arial', 10),
            command=self.generate_password
        ).pack(anchor=tk.W, pady=2)

        # Generated password display
        tk.Label(self.top, text="Generated Password:", font=('Arial', 11, 'bold')).pack(pady=(20, 5))

        password_display_frame = tk.Frame(self.top)
        password_display_frame.pack(pady=5)

        self.password_display = tk.Entry(
            password_display_frame,
            width=40,
            font=('Courier', 11),
            justify='center'
        )
        self.password_display.pack(side=tk.LEFT, padx=5)

        tk.Button(
            password_display_frame,
            text="📋 Copy",
            command=self.copy_password,
            font=('Arial', 9),
            padx=5
        ).pack(side=tk.LEFT)

        # Strength indicator
        self.strength_label = tk.Label(self.top, text="", font=('Arial', 10, 'bold'))
        self.strength_label.pack(pady=5)

        # Buttons
        button_frame = tk.Frame(self.top)
        button_frame.pack(pady=20)

        tk.Button(
            button_frame,
            text="🔄 Regenerate",
            command=self.generate_password,
            bg='#2196F3',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=8
        ).pack(side=tk.LEFT, padx=10)

        tk.Button(
            button_frame,
            text="Use This Password",
            command=self.use_password,
            bg='#4CAF50',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=8
        ).pack(side=tk.LEFT, padx=10)

        tk.Button(
            button_frame,
            text="Cancel",
            command=self.top.destroy,
            bg='#f44336',
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=8
        ).pack(side=tk.LEFT, padx=10)

        # Generate initial password
        self.generate_password()

    def generate_password(self, event=None):
        """Generate a new password"""
        length = self.length_var.get()
        password = self.app.password_gen.generate(
            length=length,
            use_uppercase=self.use_uppercase.get(),
            use_lowercase=self.use_lowercase.get(),
            use_digits=self.use_digits.get(),
            use_symbols=self.use_symbols.get()
        )

        self.password_display.delete(0, tk.END)
        self.password_display.insert(0, password)

        # Update strength
        strength = self.app.strength_meter.calculate_strength(password)
        self.strength_label.config(
            text=f"Strength: {strength['level']} ({strength['score']}/100)",
            fg=strength['color']
        )

    def copy_password(self):
        """Copy password to clipboard"""
        password = self.password_display.get()
        self.top.clipboard_clear()
        self.top.clipboard_append(password)
        messagebox.showinfo("Copied", "Password copied to clipboard!", parent=self.top)

    def use_password(self):
        """Use generated password"""
        self.result = self.password_display.get()
        self.top.destroy()


class ChangeMasterPasswordDialog:
    """Dialog for changing master password"""

    def __init__(self, parent, app):
        self.app = app

        self.top = tk.Toplevel(parent)
        self.top.title("Change Master Password")
        self.top.geometry("500x400")
        self.top.resizable(False, False)
        self.top.transient(parent)
        self.top.grab_set()

        # Center window
        self.top.update_idletasks()
        x = (self.top.winfo_screenwidth() // 2) - (500 // 2)
        y = (self.top.winfo_screenheight() // 2) - (400 // 2)
        self.top.geometry(f'500x400+{x}+{y}')

        tk.Label(
            self.top,
            text="Change Master Password",
            font=('Arial', 14, 'bold')
        ).pack(pady=20)

        tk.Label(self.top, text="Current Password:", font=('Arial', 10, 'bold')).pack(pady=(10, 5))
        self.current_password = tk.Entry(self.top, show='*', width=40, font=('Arial', 10))
        self.current_password.pack(pady=5)

        tk.Label(self.top, text="New Password:", font=('Arial', 10, 'bold')).pack(pady=(10, 5))
        self.new_password = tk.Entry(self.top, show='*', width=40, font=('Arial', 10))
        self.new_password.pack(pady=5)

        tk.Label(self.top, text="Confirm New Password:", font=('Arial', 10, 'bold')).pack(pady=(10, 5))
        self.confirm_password = tk.Entry(self.top, show='*', width=40, font=('Arial', 10))
        self.confirm_password.pack(pady=5)

        # Strength indicator
        self.strength_label = tk.Label(self.top, text="", font=('Arial', 10))
        self.strength_label.pack(pady=5)

        self.new_password.bind('<KeyRelease>', self.update_strength)

        # Buttons
        button_frame = tk.Frame(self.top)
        button_frame.pack(pady=30)

        tk.Button(
            button_frame,
            text="Change Password",
            command=self.change_password,
            bg='#4CAF50',
            fg='white',
            font=('Arial', 11, 'bold'),
            padx=20,
            pady=8
        ).pack(side=tk.LEFT, padx=10)

        tk.Button(
            button_frame,
            text="Cancel",
            command=self.top.destroy,
            bg='#f44336',
            fg='white',
            font=('Arial', 11, 'bold'),
            padx=20,
            pady=8
        ).pack(side=tk.LEFT, padx=10)

    def update_strength(self, event=None):
        """Update password strength"""
        password = self.new_password.get()
        if password:
            strength = self.app.strength_meter.calculate_strength(password)
            self.strength_label.config(
                text=f"Strength: {strength['level']} ({strength['score']}/100)",
                fg=strength['color']
            )
        else:
            self.strength_label.config(text="")

    def change_password(self):
        """Change master password"""
        current = self.current_password.get()
        new = self.new_password.get()
        confirm = self.confirm_password.get()

        if not current or not new or not confirm:
            messagebox.showerror("Error", "All fields are required", parent=self.top)
            return

        if new != confirm:
            messagebox.showerror("Error", "New passwords do not match", parent=self.top)
            return

        # Verify current password
        master_creds = self.app.db.get_master_credentials()
        if not master_creds:
            messagebox.showerror("Error", "Master password not found", parent=self.top)
            return

        stored_hash, old_salt = master_creds
        current_hash = hashlib.sha256(current.encode()).hexdigest()

        if current_hash != stored_hash:
            messagebox.showerror("Error", "Current password is incorrect", parent=self.top)
            return

        # Get all credentials and re-encrypt with new password
        credentials = self.app.db.get_all_credentials()

        # Derive old and new keys
        old_key = self.app.crypto.derive_key(current, old_salt)
        new_salt = self.app.crypto.generate_salt()
        new_key = self.app.crypto.derive_key(new, new_salt)

        try:
            # Re-encrypt all passwords
            for cred in credentials:
                cred_id, service, username, encrypted_password, url, notes, created_at, updated_at = cred

                # Decrypt with old key
                password = self.app.crypto.decrypt(encrypted_password, old_key)

                # Encrypt with new key
                new_encrypted_password = self.app.crypto.encrypt(password, new_key)

                # Update in database
                self.app.db.update_credential(cred_id, service, username, new_encrypted_password, url, notes)

            # Update master password
            new_hash = hashlib.sha256(new.encode()).hexdigest()
            self.app.db.set_master_password(new_hash, new_salt)

            # Update app encryption key
            self.app.encryption_key = new_key

            messagebox.showinfo("Success", "Master password changed successfully!", parent=self.top)
            self.top.destroy()

        except Exception as e:
            messagebox.showerror("Error", f"Failed to change password: {str(e)}", parent=self.top)


def main():
    """Main entry point"""
    root = tk.Tk()
    app = PasswordManagerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
