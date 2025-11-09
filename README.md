# Secure Offline Password Manager

A secure offline password manager that encrypts all saved credentials with AES encryption and stores them in a local database. It provides a password generator, strength meter, and quick search features for convenience. Built using Python's cryptography and tkinter libraries, it ensures maximum privacy by keeping all sensitive data offline.

## Features

### Security
- **AES-256 Encryption**: All passwords are encrypted using industry-standard AES encryption via the Fernet symmetric encryption scheme
- **Master Password Protection**: Single master password protects your entire vault
- **PBKDF2 Key Derivation**: Master password is strengthened using PBKDF2 with 100,000 iterations
- **Completely Offline**: No internet connection required or used - all data stays on your device
- **Local Database**: Credentials stored in encrypted local SQLite database

### Password Management
- **Add/Edit/Delete Credentials**: Full CRUD operations for your passwords
- **Search Functionality**: Quick search across service names and usernames
- **Organize by Service**: Store credentials for unlimited services
- **Additional Fields**: Store URLs, usernames, and notes for each credential

### Password Tools
- **Password Generator**:
  - Customizable length (8-64 characters)
  - Toggle uppercase, lowercase, numbers, and symbols
  - Real-time password strength indicator
  - One-click regeneration
- **Password Strength Meter**:
  - Real-time strength analysis
  - Visual color-coded feedback (Very Weak to Very Strong)
  - Actionable suggestions for improvement
  - Checks for common patterns and weak passwords

### Convenience Features
- **Secure Clipboard**: Copy usernames and passwords to clipboard
- **Auto-Clear Clipboard**: Automatically clears copied passwords after 30 seconds
- **Master Password Change**: Change your master password and automatically re-encrypt all stored credentials
- **Lock Functionality**: Quickly lock the vault without closing the application
- **User-Friendly GUI**: Clean, intuitive interface built with tkinter

## Installation

### Requirements
- Python 3.6 or higher
- pip (Python package manager)

### Setup

1. Clone or download this repository:
```bash
git clone https://github.com/yourusername/password-vault-offline.git
cd password-vault-offline
```

2. Install required dependencies:
```bash
pip install -r requirements.txt
```

3. Run the application:
```bash
python password_manager.py
```

## First-Time Setup

1. On first launch, you'll be prompted to create a **master password**
2. Choose a strong, memorable master password (you'll need this every time you open the app)
3. The strength meter will help you create a secure master password
4. **IMPORTANT**: There is no password recovery! If you forget your master password, you cannot access your stored credentials

## Usage

### Adding a Password
1. Click the "➕ Add Password" button
2. Fill in the required fields:
   - Service/Website Name (required)
   - Username/Email (required)
   - Password (required)
   - URL (optional)
   - Notes (optional)
3. Use the "🎲 Generate Password" button to create a strong random password
4. Click "Save" to store the credential

### Viewing/Editing a Password
1. Double-click on a credential in the list, or
2. Select a credential and click "View/Edit"
3. Modify the fields as needed
4. Click "Save" to update

### Deleting a Password
1. Select a credential from the list
2. Click the "Delete" button
3. Confirm the deletion

### Copying Credentials
1. Select a credential from the list
2. Click "Copy Username" or "Copy Password"
3. Passwords are automatically cleared from clipboard after 30 seconds

### Searching
- Use the search bar in the top-right corner
- Search works across service names and usernames
- Results update in real-time as you type

### Changing Master Password
1. Go to File → Change Master Password
2. Enter your current master password
3. Enter and confirm your new master password
4. All stored credentials will be automatically re-encrypted

### Locking the Vault
- Go to File → Lock
- This locks the vault without closing the application
- You'll need to enter your master password to unlock

## File Structure

```
password-vault-offline/
├── password_manager.py      # Main application GUI
├── crypto_utils.py           # Encryption/decryption utilities
├── database_manager.py       # Database operations
├── password_utils.py         # Password generator and strength meter
├── requirements.txt          # Python dependencies
├── README.md                 # This file
└── passwords.db              # Encrypted database (created on first run)
```

## Security Considerations

### Best Practices
1. **Master Password**: Use a strong, unique master password that you don't use anywhere else
2. **Backups**: Regularly backup your `passwords.db` file to a secure location
3. **Physical Security**: Keep your computer physically secure as the database is stored locally
4. **Regular Updates**: Keep Python and dependencies updated for security patches

### What's Encrypted
- All passwords stored in the database
- Uses Fernet (symmetric encryption) with AES-128 in CBC mode
- Encryption key derived from master password using PBKDF2

### What's NOT Encrypted
- Service names
- Usernames
- URLs
- Notes
- These are stored in plaintext in the SQLite database for search functionality

If you need these fields encrypted too, consider storing sensitive information in the Notes field using your own encoding.

## Technical Details

### Encryption
- **Algorithm**: Fernet (AES-128 in CBC mode with HMAC authentication)
- **Key Derivation**: PBKDF2-HMAC-SHA256 with 100,000 iterations
- **Salt**: Random 16-byte salt for each master password

### Database Schema

**master table**:
- `id`: Primary key (always 1)
- `password_hash`: SHA-256 hash of master password
- `salt`: Salt for key derivation
- `created_at`: Timestamp

**credentials table**:
- `id`: Auto-increment primary key
- `service`: Service/website name
- `username`: Username or email
- `password`: Encrypted password
- `url`: Optional URL
- `notes`: Optional notes
- `created_at`: Creation timestamp
- `updated_at`: Last update timestamp

## Troubleshooting

### "Decryption failed" Error
- This usually means your master password is incorrect
- Ensure Caps Lock is off
- If you've forgotten your master password, there is no recovery option

### Database Corruption
- Keep regular backups of `passwords.db`
- Avoid force-closing the application while it's writing to the database

### GUI Issues
- Ensure tkinter is installed (usually comes with Python)
- On Linux, you may need to install: `sudo apt-get install python3-tk`

## Privacy

This password manager is designed with privacy in mind:
- **No Internet Connection**: Never connects to the internet
- **No Telemetry**: No data collection or tracking
- **No Third Parties**: All data stays on your local machine
- **Open Source**: You can review the code to verify security claims

## Limitations

- No cloud sync (by design for security)
- No mobile app (desktop only)
- No password recovery if master password is forgotten
- No automatic backup (must be done manually)

## Contributing

Contributions are welcome! Please feel free to submit pull requests or open issues for bugs and feature requests.

## License

This project is open source and available under the MIT License.

## Disclaimer

This software is provided "as is" without warranty of any kind. While it uses industry-standard encryption, the authors are not responsible for any data loss or security breaches. Always maintain backups of your password database.

## Acknowledgments

Built with:
- [cryptography](https://cryptography.io/) - Cryptographic recipes and primitives
- [tkinter](https://docs.python.org/3/library/tkinter.html) - Python's standard GUI package
- SQLite3 - Lightweight embedded database

---

**Remember**: Your master password is the key to all your credentials. Choose wisely and never forget it!
