import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import sqlite3
import hashlib
import socket
import json
import threading
from datetime import datetime
import uuid
import os
import base64
import time

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False
    print("Warning: 'cryptography' library not found. Encryption disabled.")

# ================= GUI =================
class SecureMessagingApp:
    def __init__(self, root):
        self.root = root
        self.root.title("💬 SecureChat")
        self.root.geometry("1100x800")
        self.root.configure(bg='#0f172a')
        
        if not CRYPTO_AVAILABLE:
            messagebox.showwarning("Attention", "La librairie 'cryptography' n'est pas installée.\nLe chiffrement sera désactivé.")

        # Modern Color Palette
        self.colors = {
            'bg': '#0f172a',
            'sidebar': '#1e293b',
            'chat_bg': '#0f172a',
            'input_bg': '#334155',
            'primary': '#3b82f6',
            'primary_hover': '#2563eb',
            'text': '#f1f5f9',
            'text_muted': '#94a3b8',
            'success': '#10b981',
            'error': '#ef4444',
            'bubble_sent': '#3b82f6',
            'bubble_recv': '#1e293b'
        }
        
        self.setup_database()
        
        self.default_font = ('Segoe UI', 10)
        self.root.option_add('*Font', self.default_font)
        self.main_container = tk.Frame(root, bg=self.colors['bg'])
        self.main_container.pack(fill=tk.BOTH, expand=True)
        
        self.current_user = None
        self.server_host = "127.0.0.1"
        self.server_port = 9999
        self.server_socket = None
        self.is_connected = False
        self.receive_thread = None
        self.running = False

        # Encryption Keys
        self.private_key = None
        self.public_key_pem = None
        self.known_public_keys = {}
        self.generate_keys()
        
        self.network_devices = []
        self.current_chat_partner = None
        self.current_chat_ip = None
        
        # Pour le polling automatique
        self.poll_job = None
        
        self.show_login_screen()

    # ================= DATABASE & UTILS =================
    def generate_keys(self):
        if not CRYPTO_AVAILABLE:
            self.public_key_pem = "NO_CRYPTO"
            return
            
        try:
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048
            )
            public_key = self.private_key.public_key()
            self.public_key_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
            print("✅ Clés RSA générées avec succès")
        except Exception as e:
            messagebox.showerror("Erreur Crypto", f"Erreur génération clés: {e}")

    def encrypt_hybrid(self, message, target_pub_pem):
        if not CRYPTO_AVAILABLE:
            messagebox.showerror("Erreur", "Module de chiffrement manquant")
            return None
            
        try:
            print(f"\n{'='*60}")
            print(f"🔐 DÉBUT DU CHIFFREMENT HYBRIDE")
            print(f"{'='*60}")
            
            # 1. Generate AES Session Key
            aes_key = os.urandom(32)
            nonce = os.urandom(12)
            print(f"✅ Génération clé AES-256: {len(aes_key)*8} bits")
            print(f"✅ Génération nonce GCM: {len(nonce)*8} bits")
            
            # 2. Encrypt Message with AES-GCM
            cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce))
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(message.encode()) + encryptor.finalize()
            tag = encryptor.tag
            print(f"✅ Message chiffré avec AES-GCM")
            print(f"   - Taille originale: {len(message)} octets")
            print(f"   - Taille chiffrée: {len(ciphertext)} octets")
            print(f"   - Tag d'authentification: {len(tag)} octets")
            
            # 3. Encrypt AES Key with RSA
            target_pub_key = serialization.load_pem_public_key(target_pub_pem.encode())
            encrypted_aes_key = target_pub_key.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            print(f"✅ Clé AES chiffrée avec RSA-2048")
            print(f"   - Taille clé chiffrée: {len(encrypted_aes_key)} octets")
            
            bundle = {
                "encrypted_key": base64.b64encode(encrypted_aes_key).decode('utf-8'),
                "nonce": base64.b64encode(nonce).decode('utf-8'),
                "tag": base64.b64encode(tag).decode('utf-8'),
                "ciphertext": base64.b64encode(ciphertext).decode('utf-8')
            }
            
            print(f"✅ Encodage Base64 terminé")
            print(f"{'='*60}")
            print(f"🔐 CHIFFREMENT TERMINÉ AVEC SUCCÈS")
            print(f"{'='*60}\n")
            
            return bundle
        except Exception as e:
            print(f"❌ Encryption error: {e}")
            messagebox.showerror("Erreur Encryption", f"Echec chiffrement: {e}")
            return None

    def decrypt_hybrid(self, encrypted_bundle):
        if not CRYPTO_AVAILABLE:
            return "[Chiffrement impossible - Biblio manquante]"
        
        try:
            print(f"\n{'='*60}")
            print(f"🔓 DÉBUT DU DÉCHIFFREMENT HYBRIDE")
            print(f"{'='*60}")
            
            # Decode b64
            enc_key = base64.b64decode(encrypted_bundle['encrypted_key'])
            nonce = base64.b64decode(encrypted_bundle['nonce'])
            tag = base64.b64decode(encrypted_bundle['tag'])
            ciphertext = base64.b64decode(encrypted_bundle['ciphertext'])
            
            print(f"✅ Décodage Base64 terminé")
            print(f"   - Clé chiffrée: {len(enc_key)} octets")
            print(f"   - Nonce: {len(nonce)} octets")
            print(f"   - Tag: {len(tag)} octets")
            print(f"   - Ciphertext: {len(ciphertext)} octets")
            
            # 1. Decrypt AES Key with RSA
            aes_key = self.private_key.decrypt(
                enc_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            print(f"✅ Clé AES déchiffrée avec RSA-2048")
            
            # 2. Decrypt Content with AES-GCM
            cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce, tag))
            decryptor = cipher.decryptor()
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            
            print(f"✅ Message déchiffré avec AES-GCM")
            print(f"✅ Vérification d'intégrité réussie (tag validé)")
            print(f"{'='*60}")
            print(f"🔓 DÉCHIFFREMENT TERMINÉ AVEC SUCCÈS")
            print(f"{'='*60}\n")
            
            return plaintext.decode('utf-8')
        except Exception as e:
            print(f"❌ Decryption error: {e}")
            print(f"{'='*60}\n")
            return "[Erreur de déchiffrement]"

    def setup_database(self):
        self.conn = sqlite3.connect('secure_messaging.db', check_same_thread=False)
        self.cursor = self.conn.cursor()
        
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        self.cursor.execute('''
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT,
                receiver TEXT,
                message TEXT,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                is_sent INTEGER DEFAULT 0
            )
        ''')
        self.conn.commit()
    
    def hash_password(self, password):
        return hashlib.sha256(password.encode()).hexdigest()
    
    def clear_window(self):
        for widget in self.main_container.winfo_children():
            widget.destroy()
            
    def get_mac_address(self):
        return ':'.join(['{:02x}'.format((uuid.getnode() >> i) & 0xff) for i in range(0, 48, 8)][::-1])

    # ================= NETWORKING =================
    def connect_to_server(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.settimeout(5)
            self.server_socket.connect((self.server_host, self.server_port))
            
            reg_data = json.dumps({
                "action": "REGISTER",
                "username": self.current_user[1],
                "mac": self.get_mac_address(),
                "public_key": self.public_key_pem
            })
            self.server_socket.send((reg_data + "\n").encode())
            
            resp_data = self.server_socket.recv(4096).decode()
            if not resp_data:
                return False
            
            if "\n" in resp_data:
                resp_data = resp_data.split("\n")[0]
            
            try:
                resp = json.loads(resp_data)
            except:
                return False

            if resp.get("status") == "OK":
                self.is_connected = True
                self.server_socket.settimeout(None)
                self.running = True
                
                # Démarrer le thread de réception
                self.receive_thread = threading.Thread(target=self.receive_messages, daemon=True)
                self.receive_thread.start()
                
                print("✅ Connecté au serveur")
                
                # Récupérer immédiatement la liste des clients
                time.sleep(0.2)
                self.get_clients_from_server()
                
                return True
        except Exception as e:
            messagebox.showerror("Erreur Connexion", f"Impossible de joindre le serveur.\n{e}")
            return False
        return False

    def receive_messages(self):
        buffer = b""
        while self.running and self.is_connected:
            try:
                data = self.server_socket.recv(4096)
                if not data:
                    print("⚠️ Connexion fermée par le serveur")
                    break
                
                buffer += data
                
                while b"\n" in buffer:
                    line_bytes, buffer = buffer.split(b"\n", 1)
                    line = line_bytes.decode('utf-8').strip()
                    if not line:
                        continue
                    
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError as e:
                        print(f"❌ Client JSON Error: {line[:100]}")
                        continue

                    action = msg.get("action")
                    
                    if action == "NEW_MESSAGE":
                        print(f"📩 Nouveau message reçu de {msg.get('from')}")
                        self.save_received_message(msg)
                        self.root.after(0, lambda m=msg: self.on_message_received(m))
                        
                    elif action == "CLIENT_LIST":
                        users = msg.get("connected_users", [])
                        print(f"📋 Liste clients reçue: {len(users)} utilisateurs")
                        
                        # Mettre à jour les clés publiques
                        for u in users:
                            if u.get('public_key') and u['username'] != self.current_user[1]:
                                self.known_public_keys[u['username']] = u['public_key']
                                print(f"🔑 Clé publique reçue pour {u['username']}")
                        
                        self.network_devices = msg.get("network_devices", [])
                        
                        self.root.after(0, lambda users=users: self.update_client_list(users))
                        self.root.after(0, self.update_network_list)
                    
                    elif action == "ACK":
                        status = msg.get("status")
                        if status == "ERROR":
                            err_msg = msg.get("msg", "Erreur inconnue")
                            print(f"❌ Erreur serveur: {err_msg}")
                            self.root.after(0, lambda err=err_msg: messagebox.showerror("Erreur Envoi", f"Échec: {err}"))
                        elif status == "SENT":
                            print("✅ Message envoyé avec succès")
                    
            except Exception as e:
                if self.running:
                    print(f"❌ Receive loop error: {e}")
                break
        
        self.is_connected = False
        print("🔌 Thread de réception terminé")

    def save_received_message(self, msg):
        try:
            # NE PAS déchiffrer ici - garder le message chiffré
            sender = msg.get('from', 'Unknown')
            
            if 'encrypted_content' in msg:
                # Sauvegarder le bundle chiffré en JSON
                encrypted_data = json.dumps(msg['encrypted_content'])
                self.cursor.execute('INSERT INTO messages (sender, receiver, message, is_sent) VALUES (?, ?, ?, 0)',
                                  (sender, self.current_user[1], encrypted_data))
                print(f"💾 Message chiffré sauvegardé: {sender} -> {self.current_user[1]}")
            elif 'message' in msg:
                # Support legacy plaintext si besoin
                self.cursor.execute('INSERT INTO messages (sender, receiver, message, is_sent) VALUES (?, ?, ?, 0)',
                                  (sender, self.current_user[1], msg['message']))
            
            self.conn.commit()
        except Exception as e:
            print(f"❌ Save error: {e}")
            
    def on_message_received(self, msg):
        sender = msg.get('from')
        print(f"🔔 Notification: Message de {sender}")
        
        # Rafraîchir le chat si on discute avec l'expéditeur
        if hasattr(self, 'current_chat_partner') and self.current_chat_partner == sender:
            print(f"🔄 Rafraîchissement du chat avec {sender}")
            self.display_chat_history(self.current_chat_partner)
        else:
            # Notification si on n'est pas dans le chat
            messagebox.showinfo("Nouveau Message", f"Message de {sender}")

    def send_message_to_client(self, target_ip, message, target_username):
        if not self.is_connected:
            messagebox.showerror("Erreur", "Non connecté au serveur")
            return False
        
        # Vérifier la clé publique
        target_pem = self.known_public_keys.get(target_username)
        if not target_pem:
            print(f"⚠️ Clé publique manquante pour {target_username}")
            self.get_clients_from_server()
            messagebox.showwarning("Clé manquante", f"Récupération de la clé de {target_username}...\nRéessayez dans 2 secondes.")
            return False
        
        print(f"🔐 Chiffrement du message pour {target_username}")
        encrypted_bundle = self.encrypt_hybrid(message, target_pem)
        if not encrypted_bundle:
            return False

        try:
            payload = json.dumps({
                "action": "SEND_MESSAGE",
                "target_username": target_username,
                "encrypted_content": encrypted_bundle
            })
            self.server_socket.send((payload + "\n").encode())
            print(f"📤 Message envoyé vers {target_username}")
            return True
        except Exception as e:
            print(f"❌ Send Error: {e}")
            messagebox.showerror("Erreur Serveur", f"Erreur lors de l'envoi: {e}")
            return False

    # ================= POLLING AUTOMATIQUE =================
    def start_polling(self):
        """Récupère régulièrement la liste des clients"""
        if self.is_connected and self.running:
            self.get_clients_from_server()
            # Répéter toutes les 5 secondes
            self.poll_job = self.root.after(5000, self.start_polling)
    
    def stop_polling(self):
        """Arrête le polling"""
        if self.poll_job:
            self.root.after_cancel(self.poll_job)
            self.poll_job = None

    # ================= UTILS UI =================
    def create_modern_entry(self, parent, show=None):
        entry_frame = tk.Frame(parent, bg=self.colors['input_bg'], padx=10, pady=5)
        entry_frame.pack(fill=tk.X, pady=(0, 15))
        
        entry = tk.Entry(entry_frame, font=('Segoe UI', 11), bg=self.colors['input_bg'],
                        fg=self.colors['text'], relief=tk.FLAT, insertbackground=self.colors['primary'], show=show)
        entry.pack(fill=tk.X)
        
        tk.Frame(parent, bg=self.colors['primary'], height=2).pack(fill=tk.X, pady=(0, 15), padx=2)
        return entry

    def create_modern_btn(self, parent, text, cmd, bg=None):
        if bg is None:
            bg = self.colors['primary']
        btn = tk.Button(parent, text=text, font=('Segoe UI', 11, 'bold'),
                      bg=bg, fg='white',
                      activebackground=self.colors['primary_hover'], activeforeground='white',
                      relief=tk.FLAT, cursor='hand2', command=cmd, pady=10)
        btn.pack(fill=tk.X, pady=5)
        return btn

    # ================= SCREENS =================
    def show_login_screen(self):
        self.clear_window()
        
        center_frame = tk.Frame(self.main_container, bg=self.colors['bg'])
        center_frame.place(relx=0.5, rely=0.5, anchor='center')
        
        tk.Label(center_frame, text="👋", font=('Segoe UI', 48), bg=self.colors['bg']).pack()
        tk.Label(center_frame, text="Bienvenue", font=('Segoe UI', 28, 'bold'), fg=self.colors['text'], bg=self.colors['bg']).pack(pady=(0, 5))
        tk.Label(center_frame, text="Connectez-vous pour continuer", font=('Segoe UI', 11), fg=self.colors['text_muted'], bg=self.colors['bg']).pack(pady=(0, 30))
        
        form_card = tk.Frame(center_frame, bg=self.colors['sidebar'], padx=40, pady=40)
        form_card.pack(ipadx=20)
        
        tk.Label(form_card, text="Nom d'utilisateur", font=('Segoe UI', 10, 'bold'), fg=self.colors['text_muted'], bg=self.colors['sidebar']).pack(anchor='w')
        self.login_user = self.create_modern_entry(form_card)
        
        tk.Label(form_card, text="Mot de passe", font=('Segoe UI', 10, 'bold'), fg=self.colors['text_muted'], bg=self.colors['sidebar']).pack(anchor='w')
        self.login_pass = self.create_modern_entry(form_card, show="•")
        
        self.create_modern_btn(form_card, "Se connecter", self.login)
        
        footer = tk.Frame(form_card, bg=self.colors['sidebar'])
        footer.pack(pady=20)
        tk.Label(footer, text="Pas de compte ?", fg=self.colors['text_muted'], bg=self.colors['sidebar']).pack(side=tk.LEFT)
        link = tk.Label(footer, text="Créer un compte", fg=self.colors['primary'], bg=self.colors['sidebar'], cursor="hand2", font=('Segoe UI', 10, 'bold'))
        link.pack(side=tk.LEFT, padx=5)
        link.bind("<Button-1>", lambda e: self.show_signup_screen())

    def show_signup_screen(self):
        self.clear_window()
        center_frame = tk.Frame(self.main_container, bg=self.colors['bg'])
        center_frame.place(relx=0.5, rely=0.5, anchor='center')
        
        tk.Label(center_frame, text="🚀", font=('Segoe UI', 48), bg=self.colors['bg']).pack()
        tk.Label(center_frame, text="Nouveau Compte", font=('Segoe UI', 24, 'bold'), fg=self.colors['text'], bg=self.colors['bg']).pack(pady=(0, 30))
        
        form_card = tk.Frame(center_frame, bg=self.colors['sidebar'], padx=40, pady=40)
        form_card.pack(ipadx=20)
        
        fields = [("Nom d'utilisateur", 'reg_user', False), ("Email", 'reg_email', False), 
                  ("Mot de passe", 'reg_pass', True), ("Confirmation", 'reg_conf', True)]
        
        for lbl, attr, is_pass in fields:
            tk.Label(form_card, text=lbl, font=('Segoe UI', 10, 'bold'), fg=self.colors['text_muted'], bg=self.colors['sidebar']).pack(anchor='w')
            setattr(self, attr, self.create_modern_entry(form_card, show="•" if is_pass else None))
             
        self.create_modern_btn(form_card, "S'inscrire", self.signup, bg=self.colors['success'])
        
        tk.Button(form_card, text="Retour à la connexion", bg=self.colors['sidebar'], fg=self.colors['text_muted'],
                 relief=tk.FLAT, cursor='hand2', command=self.show_login_screen).pack(pady=10)

    # ================= AUTH LOGIC =================
    def login(self):
        user = self.login_user.get()
        pwd = self.login_pass.get()
        if not user or not pwd:
            return
        
        hashed = self.hash_password(pwd)
        self.cursor.execute("SELECT * FROM users WHERE (username=? OR email=?) AND password=?", (user, user, hashed))
        res = self.cursor.fetchone()
        
        if res:
            self.current_user = res
            if self.connect_to_server():
                self.show_main_screen()
            else:
                messagebox.showerror("Erreur", "Serveur inaccessible")
        else:
            messagebox.showerror("Erreur", "Identifiants incorrects")

    def signup(self):
        u, e = self.reg_user.get(), self.reg_email.get()
        p, c = self.reg_pass.get(), self.reg_conf.get()
        
        if not all([u, e, p, c]):
            return messagebox.showerror("Erreur", "Remplissez tout")
        if p != c:
            return messagebox.showerror("Erreur", "Mots de passe différents")
        
        try:
            self.cursor.execute("INSERT INTO users (username, email, password) VALUES (?,?,?)", 
                              (u, e, self.hash_password(p)))
            self.conn.commit()
            messagebox.showinfo("Succès", "Compte créé !")
            self.show_login_screen()
        except:
            messagebox.showerror("Erreur", "Utilisateur déjà existant")

    # ================= MAIN APP =================
    def show_main_screen(self):
        self.clear_window()
        
        # Sidebar
        sidebar = tk.Frame(self.main_container, bg=self.colors['sidebar'], width=300)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)
        
        # Sidebar Header
        sb_header = tk.Frame(sidebar, bg=self.colors['sidebar'], height=80, pady=20)
        sb_header.pack(fill=tk.X)
        tk.Label(sb_header, text="💬 SecureChat", font=('Segoe UI', 18, 'bold'), fg=self.colors['text'], bg=self.colors['sidebar']).pack()
        tk.Label(sb_header, text=f"@{self.current_user[1]}", fg=self.colors['success'], bg=self.colors['sidebar']).pack()
        
        # Client List Area
        tk.Label(sidebar, text="MEMBRES EN LIGNE", font=('Segoe UI', 10, 'bold'), fg=self.colors['text_muted'], bg=self.colors['sidebar']).pack(anchor='w', padx=20, pady=(20, 10))
        
        self.client_list_frame = tk.Frame(sidebar, bg=self.colors['sidebar'])
        self.client_list_frame.pack(fill=tk.BOTH, expand=True, padx=10)
        
        # Refresh Button
        tk.Button(sidebar, text="↻ Actualiser", bg=self.colors['input_bg'], fg=self.colors['text'],
                 relief=tk.FLAT, command=self.refresh_clients).pack(fill=tk.X, padx=20, pady=10)
        
        # Network Discovery Area
        net_frame = tk.Frame(sidebar, bg=self.colors['sidebar'])
        net_frame.pack(side=tk.BOTTOM, fill=tk.BOTH, expand=True, pady=(0, 10))
        
        tk.Label(net_frame, text="DÉCOUVERTE RÉSEAU", font=('Segoe UI', 10, 'bold'), 
                fg=self.colors['text_muted'], bg=self.colors['sidebar']).pack(anchor='w', padx=20, pady=(20, 10))
        
        self.network_list_frame = tk.Frame(net_frame, bg=self.colors['sidebar'])
        self.network_list_frame.pack(fill=tk.BOTH, expand=True, padx=10)
        
        # Logout
        tk.Button(sidebar, text="Déconnexion", bg=self.colors['error'], fg='white', relief=tk.FLAT,
                 command=self.logout_app).pack(fill=tk.X, side=tk.BOTTOM)

        # Chat Area
        self.chat_area = tk.Frame(self.main_container, bg=self.colors['chat_bg'])
        self.chat_area.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Default State
        self.no_chat_label = tk.Label(self.chat_area, text="Sélectionnez un contact pour discuter", 
                                    font=('Segoe UI', 14), fg=self.colors['text_muted'], bg=self.colors['chat_bg'])
        self.no_chat_label.place(relx=0.5, rely=0.5, anchor='center')
        
        # Démarrer le polling automatique
        self.start_polling()
        
        self.refresh_clients()

    def update_network_list(self):
        try:
            for w in self.network_list_frame.winfo_children():
                w.destroy()
             
            if not self.network_devices:
                tk.Label(self.network_list_frame, text="🔍 Scan en cours...", 
                        fg=self.colors['text_muted'], bg=self.colors['sidebar'], 
                        font=('Segoe UI', 9, 'italic')).pack(pady=10)
                return
            
            # En-tête avec compteur
            header = tk.Frame(self.network_list_frame, bg=self.colors['sidebar'])
            header.pack(fill=tk.X, pady=(0, 5))
            tk.Label(header, text=f"🌐 {len(self.network_devices)} dispositif(s) détecté(s)", 
                    font=('Segoe UI', 9, 'bold'), bg=self.colors['sidebar'], 
                    fg=self.colors['success']).pack()
                 
            for i, dev in enumerate(self.network_devices, 1):
                # Device Item avec style amélioré
                device_card = tk.Frame(self.network_list_frame, bg='#334155', relief=tk.RAISED, borderwidth=1)
                device_card.pack(fill=tk.X, pady=3, padx=5)
                
                # Numéro du dispositif
                tk.Label(device_card, text=f"#{i}", font=('Segoe UI', 8, 'bold'), 
                        bg='#334155', fg='#3b82f6', width=3).pack(side=tk.LEFT, padx=5)
                
                info_frame = tk.Frame(device_card, bg='#334155')
                info_frame.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5, pady=5)
                
                tk.Label(info_frame, text=f"IP: {dev['ip']}", font=('Segoe UI', 8, 'bold'), 
                        fg='#f1f5f9', bg='#334155').pack(anchor='w')
                tk.Label(info_frame, text=f"MAC: {dev['mac']}", font=('Segoe UI', 7), 
                        fg='#94a3b8', bg='#334155').pack(anchor='w')
                
            # Footer info
            footer = tk.Frame(self.network_list_frame, bg=self.colors['sidebar'])
            footer.pack(fill=tk.X, pady=(10, 0))
            tk.Label(footer, text="🔄 Mise à jour automatique toutes les 30s", 
                    font=('Segoe UI', 7, 'italic'), bg=self.colors['sidebar'], 
                    fg=self.colors['text_muted']).pack()
        except Exception as e:
            print(f"❌ Erreur update_network_list: {e}")

    def refresh_clients(self):
        self.get_clients_from_server()

    def update_client_list(self, clients):
        try:
            for w in self.client_list_frame.winfo_children():
                w.destroy()
            
            if not clients:
                tk.Label(self.client_list_frame, text="Aucun contact en ligne", fg=self.colors['text_muted'], bg=self.colors['sidebar']).pack()
                return
            
            online_count = 0
            for c in clients:
                if c['username'] == self.current_user[1]:
                    continue
                
                online_count += 1
                btn = tk.Button(self.client_list_frame, text=f"👤  {c['username']}", 
                              font=('Segoe UI', 11), bg=self.colors['sidebar'], fg=self.colors['text'],
                              anchor='w', relief=tk.FLAT, padx=15, pady=10,
                              activebackground=self.colors['input_bg'], activeforeground='white')
                btn.pack(fill=tk.X, pady=1)
                btn.configure(command=lambda u=c['username'], ip=c['ip']: self.open_chat(u, ip))
            
            print(f"👥 {online_count} utilisateurs en ligne affichés")
        except Exception as e:
            print(f"❌ Erreur update_client_list: {e}")

    def get_clients_from_server(self):
        try:
            if self.is_connected:
                self.server_socket.send((json.dumps({"action": "GET_CLIENTS"}) + "\n").encode())
                print("📡 Demande de liste clients envoyée")
        except Exception as e:
            print(f"❌ Erreur get_clients: {e}")

    def open_chat(self, username, ip):
        self.current_chat_partner = username
        self.current_chat_ip = ip
        
        print(f"💬 Ouverture du chat avec {username}")
        
        # Clean chat area
        for w in self.chat_area.winfo_children():
            w.destroy()
        
        # Chat Header
        header = tk.Frame(self.chat_area, bg=self.colors['sidebar'], height=70)
        header.pack(fill=tk.X)
        header.pack_propagate(False)
        
        tk.Label(header, text=f"Discussion avec {username}", font=('Segoe UI', 14, 'bold'), 
                fg=self.colors['text'], bg=self.colors['sidebar']).pack(side=tk.LEFT, padx=20, pady=20)
        
        # Messages Box
        msg_container = tk.Frame(self.chat_area, bg=self.colors['chat_bg'])
        msg_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)
        
        self.msg_canvas = tk.Canvas(msg_container, bg=self.colors['chat_bg'], highlightthickness=0)
        self.msg_frame = tk.Frame(self.msg_canvas, bg=self.colors['chat_bg'])
        
        scrollbar = ttk.Scrollbar(msg_container, orient="vertical", command=self.msg_canvas.yview)
        
        self.msg_canvas.configure(yscrollcommand=scrollbar.set)
        self.msg_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        canvas_frame = self.msg_canvas.create_window((0,0), window=self.msg_frame, anchor="nw")
        
        def configure_scroll(event):
            self.msg_canvas.configure(scrollregion=self.msg_canvas.bbox("all"))
            canvas_width = event.width
            self.msg_canvas.itemconfig(canvas_frame, width=canvas_width)
        
        self.msg_frame.bind("<Configure>", configure_scroll)
        self.msg_canvas.bind("<Configure>", configure_scroll)
        
        # Input Area
        input_frame = tk.Frame(self.chat_area, bg=self.colors['sidebar'], height=100, pady=15, padx=20)
        input_frame.pack(fill=tk.X, side=tk.BOTTOM)
        input_frame.pack_propagate(False)
        
        # Indicateur de chiffrement
        crypto_indicator = tk.Frame(input_frame, bg=self.colors['sidebar'])
        crypto_indicator.pack(fill=tk.X, pady=(0, 5))
        
        tk.Label(crypto_indicator, text="🔒", font=('Segoe UI', 10), 
                bg=self.colors['sidebar'], fg=self.colors['success']).pack(side=tk.LEFT)
        tk.Label(crypto_indicator, text="Chiffrement activé (AES-256-GCM + RSA-2048)", 
                font=('Segoe UI', 8), bg=self.colors['sidebar'], 
                fg=self.colors['success']).pack(side=tk.LEFT, padx=5)
        
        # Zone de saisie
        input_box = tk.Frame(input_frame, bg=self.colors['sidebar'])
        input_box.pack(fill=tk.X)
        
        self.txt_msg = tk.Entry(input_box, font=('Segoe UI', 12), bg=self.colors['input_bg'], 
                              fg=self.colors['text'], relief=tk.FLAT, insertbackground=self.colors['primary'])
        self.txt_msg.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 15))
        self.txt_msg.bind("<Return>", lambda e: self.send_curr_msg())
        self.txt_msg.focus()
        
        btn_send = tk.Button(input_box, text="🔐 Envoyer", bg=self.colors['primary'], fg='white', 
                           font=('Segoe UI', 10, 'bold'), relief=tk.FLAT, command=self.send_curr_msg, padx=20)
        btn_send.pack(side=tk.RIGHT)
        
        self.display_chat_history(username)

    def display_chat_history(self, partner):
        # Clear existing bubbles
        for w in self.msg_frame.winfo_children():
            w.destroy()
        
        self.cursor.execute("SELECT sender, message, timestamp FROM messages WHERE (sender=? AND receiver=?) OR (sender=? AND receiver=?) ORDER BY timestamp ASC",
                          (self.current_user[1], partner, partner, self.current_user[1]))
        msgs = self.cursor.fetchall()
        
        print(f"📜 Affichage de {len(msgs)} messages avec {partner}")
        
        for sender, msg_data, time in msgs:
            is_me = (sender == self.current_user[1])
            
            if is_me:
                # Message envoyé - afficher en clair
                self.create_chat_bubble(msg_data, True, encrypted_data=None)
            else:
                # Message reçu - déchiffrer et afficher le processus
                try:
                    encrypted_bundle = json.loads(msg_data)
                    # Déchiffrer côté client lors de l'affichage
                    decrypted_text = self.decrypt_hybrid(encrypted_bundle)
                    self.create_chat_bubble(decrypted_text, False, encrypted_data=encrypted_bundle)
                except (json.JSONDecodeError, KeyError):
                    # Message en clair (legacy)
                    self.create_chat_bubble(msg_data, False, encrypted_data=None)
        
        # Scroll to bottom
        self.root.update_idletasks()
        self.msg_canvas.yview_moveto(1.0)

    def create_chat_bubble(self, text, is_me, encrypted_data=None):
        wrapper = tk.Frame(self.msg_frame, bg=self.colors['chat_bg'])
        wrapper.pack(fill=tk.X, pady=5, padx=10)
        
        bg_col = self.colors['bubble_sent'] if is_me else self.colors['bubble_recv']
        fg_col = 'white' if is_me else self.colors['text']
        anchor = 'e' if is_me else 'w'
        
        # Créer un container pour le message
        bubble_container = tk.Frame(wrapper, bg=self.colors['chat_bg'])
        bubble_container.pack(side=tk.RIGHT if is_me else tk.LEFT, anchor=anchor)
        
        # Pour les messages reçus chiffrés, afficher le processus complet
        if encrypted_data and not is_me and CRYPTO_AVAILABLE:
            # === SECTION 1: TRANSPORT CHIFFRÉ ===
            transport_frame = tk.Frame(bubble_container, bg=bg_col, relief=tk.RAISED, borderwidth=1)
            transport_frame.pack(fill=tk.X, pady=(0, 2))
            
            # En-tête
            header = tk.Frame(transport_frame, bg='#dc2626')
            header.pack(fill=tk.X)
            tk.Label(header, text="🔒 TRANSPORT CHIFFRÉ (Reçu du réseau)", 
                    font=('Segoe UI', 9, 'bold'), bg='#dc2626', fg='white', 
                    padx=10, pady=5).pack()
            
            # Détails du chiffrement
            details_frame = tk.Frame(transport_frame, bg=bg_col)
            details_frame.pack(fill=tk.X, padx=10, pady=5)
            
            tk.Label(details_frame, text="📦 Composants du chiffrement hybride:", 
                    font=('Segoe UI', 8, 'bold'), bg=bg_col, fg='#fbbf24').pack(anchor='w')
            
            # Clé AES chiffrée (RSA)
            tk.Label(details_frame, text="• Clé AES chiffrée (RSA-2048-OAEP):", 
                    font=('Segoe UI', 7), bg=bg_col, fg='#94a3b8').pack(anchor='w', padx=10)
            key_preview = encrypted_data['encrypted_key'][:80] + "..."
            tk.Label(details_frame, text=f"  {key_preview}", 
                    font=('Courier New', 7), bg=bg_col, fg='#64748b').pack(anchor='w', padx=20)
            
            # Nonce GCM
            tk.Label(details_frame, text=f"• Nonce GCM: {encrypted_data['nonce'][:40]}...", 
                    font=('Courier New', 7), bg=bg_col, fg='#64748b').pack(anchor='w', padx=10)
            
            # Tag d'authentification
            tk.Label(details_frame, text=f"• Tag d'authentification: {encrypted_data['tag'][:40]}...", 
                    font=('Courier New', 7), bg=bg_col, fg='#64748b').pack(anchor='w', padx=10)
            
            # Message chiffré (AES-GCM)
            tk.Label(details_frame, text="• Message chiffré (AES-256-GCM):", 
                    font=('Segoe UI', 7), bg=bg_col, fg='#94a3b8').pack(anchor='w', padx=10)
            cipher_preview = encrypted_data['ciphertext'][:120] + "..."
            tk.Label(details_frame, text=f"  {cipher_preview}", 
                    font=('Courier New', 7), bg=bg_col, fg='#64748b', wraplength=380).pack(anchor='w', padx=20)
            
            # === SECTION 2: PROCESSUS DE DÉCHIFFREMENT ===
            process_frame = tk.Frame(bubble_container, bg=bg_col, relief=tk.RAISED, borderwidth=1)
            process_frame.pack(fill=tk.X, pady=(2, 2))
            
            header2 = tk.Frame(process_frame, bg='#ea580c')
            header2.pack(fill=tk.X)
            tk.Label(header2, text="⚙️ DÉCHIFFREMENT CÔTÉ CLIENT", 
                    font=('Segoe UI', 9, 'bold'), bg='#ea580c', fg='white', 
                    padx=10, pady=5).pack()
            
            steps_frame = tk.Frame(process_frame, bg=bg_col)
            steps_frame.pack(fill=tk.X, padx=10, pady=5)
            
            tk.Label(steps_frame, text="1️⃣ Déchiffrement de la clé AES avec RSA privée", 
                    font=('Segoe UI', 7, 'bold'), bg=bg_col, fg='#f97316').pack(anchor='w')
            tk.Label(steps_frame, text="2️⃣ Vérification du tag d'authentification GCM", 
                    font=('Segoe UI', 7, 'bold'), bg=bg_col, fg='#f97316').pack(anchor='w')
            tk.Label(steps_frame, text="3️⃣ Déchiffrement du message avec AES-256-GCM", 
                    font=('Segoe UI', 7, 'bold'), bg=bg_col, fg='#f97316').pack(anchor='w')
            
            # === SECTION 3: MESSAGE DÉCHIFFRÉ ===
            decrypted_frame = tk.Frame(bubble_container, bg=bg_col, relief=tk.RAISED, borderwidth=1)
            decrypted_frame.pack(fill=tk.X)
            
            header3 = tk.Frame(decrypted_frame, bg='#059669')
            header3.pack(fill=tk.X)
            tk.Label(header3, text="✅ MESSAGE DÉCHIFFRÉ (Contenu authentifié)", 
                    font=('Segoe UI', 9, 'bold'), bg='#059669', fg='white', 
                    padx=10, pady=5).pack()
            
            # Message en clair
            tk.Label(decrypted_frame, text=text, font=('Segoe UI', 11), bg=bg_col, fg=fg_col, 
                    padx=15, pady=10, wraplength=380, justify=tk.LEFT).pack()
            
        else:
            # Message envoyé ou sans chiffrement
            if is_me:
                # Indicateur d'envoi chiffré
                header = tk.Frame(bubble_container, bg=bg_col)
                header.pack(fill=tk.X)
                tk.Label(header, text="🔐 Envoyé chiffré (AES-256-GCM + RSA-2048)", 
                        font=('Segoe UI', 8), bg=bg_col, fg='#10b981', 
                        padx=10, pady=3).pack(anchor='e')
            
            bubble = tk.Label(bubble_container, text=text, font=('Segoe UI', 11), bg=bg_col, fg=fg_col, 
                            padx=15, pady=10, wraplength=400, justify=tk.LEFT)
            bubble.pack()

    def send_curr_msg(self):
        txt = self.txt_msg.get().strip()
        if not txt:
            return
        
        print(f"📝 Envoi du message: {txt[:50]}...")
        
        if self.send_message_to_client(self.current_chat_ip, txt, self.current_chat_partner):
            # Save local (en clair pour l'expéditeur)
            self.cursor.execute("INSERT INTO messages (sender, receiver, message, is_sent) VALUES (?,?,?,1)",
                              (self.current_user[1], self.current_chat_partner, txt))
            self.conn.commit()
            
            # Afficher le message envoyé
            self.create_chat_bubble(txt, True, encrypted_data=None)
            self.txt_msg.delete(0, tk.END)
            
            # Scroll to bottom
            self.root.update_idletasks()
            self.msg_canvas.yview_moveto(1.0)
            
            print(f"✅ Message enregistré et affiché")
        else:
            messagebox.showerror("Erreur", "Échec de l'envoi du message")

    def logout_app(self):
        self.running = False
        self.stop_polling()
        try:
            if self.server_socket:
                self.server_socket.close()
        except:
            pass
        self.show_login_screen()

if __name__ == "__main__":
    root = tk.Tk()
    app = SecureMessagingApp(root)
    root.mainloop() 