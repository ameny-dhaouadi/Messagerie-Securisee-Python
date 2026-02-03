# ================= IMPORTS =================
# Importer le module socket pour la communication réseau TCP/IP
import socket
# Importer threading pour exécuter plusieurs tâches en parallèle
import threading
# Importer json pour encoder/décoder les données au format JSON
import json
# Importer tkinter pour créer l'interface graphique
import tkinter as tk
# Importer les widgets avancés de tkinter (Treeview, ScrolledText, etc.)
from tkinter import ttk, scrolledtext

# Bloc try/except pour vérifier si scapy est installé
try:
    # Importer les classes nécessaires de scapy pour le scan ARP
    from scapy.all import ARP, Ether, srp
    # Variable booléenne indiquant que scapy est disponible
    SCAPY_AVAILABLE = True
except ImportError:
    # Si scapy n'est pas installé, on le signale
    SCAPY_AVAILABLE = False
    # Afficher un message d'avertissement dans la console
    print("Warning: Scapy not installed. Network scanning will be disabled.")

# Importer datetime pour gérer les timestamps
from datetime import datetime

# ================= CONFIGURATION SERVEUR =================
# Adresse IP du serveur - 0.0.0.0 signifie "écouter sur toutes les interfaces réseau"
HOST = "0.0.0.0"
# Port d'écoute du serveur (9999)
PORT = 9999

# ================= VARIABLES GLOBALES =================
# Dictionnaire pour stocker les clients connectés {socket: {infos_client}}
clients = {}
# Lock (verrou) pour synchroniser l'accès au dictionnaire clients (thread-safe)
lock = threading.Lock()

# Liste globale pour stocker les dispositifs détectés par ARP scan
network_devices = []

# ================= FONCTION ARP SCAN =================
def arp_scan_loop(interval=30):
    """
    Fonction qui effectue un scan ARP périodique du réseau local.
    
    Args:
        interval: Intervalle en secondes entre chaque scan (par défaut 30s)
    """
    # Déclarer qu'on veut modifier la variable globale network_devices
    global network_devices
    
    # Boucle infinie pour scanner continuellement
    while True:
        # Vérifier si scapy est disponible
        if SCAPY_AVAILABLE:
            try:
                # === CONSTRUCTION DU PAQUET ARP ===
                # Ether() crée une trame Ethernet avec destination broadcast (FF:FF:FF:FF:FF:FF)
                # ARP() crée une requête ARP pour toutes les IPs du sous-réseau 192.168.1.0/24
                # Le "/" combine les deux couches (Ethernet + ARP)
                packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst="192.168.1.0/24")
                
                # === ENVOI DU PAQUET ET RÉCEPTION DES RÉPONSES ===
                # srp() envoie le paquet au niveau de la couche liaison (layer 2)
                # timeout=2 : attendre 2 secondes maximum pour les réponses
                # verbose=False : ne pas afficher les détails dans la console
                # [0] récupère la première partie du résultat (liste des réponses)
                result = srp(packet, timeout=2, verbose=False)[0]
                
                # Liste temporaire pour stocker les nouveaux dispositifs détectés
                new_devices = []
                
                # Parcourir chaque réponse reçue
                # _ ignore le paquet envoyé, received est la réponse
                for _, received in result:
                    # Ajouter un dictionnaire avec l'IP et le MAC du dispositif
                    new_devices.append({
                        "ip": received.psrc,      # IP source de la réponse ARP
                        "mac": received.hwsrc     # Adresse MAC source
                    })
                
                # Mettre à jour la liste globale avec les nouveaux dispositifs
                # (thread-safe car c'est une assignation simple)
                network_devices = new_devices
                
            except Exception as e:
                # En cas d'erreur (permissions, interface réseau, etc.)
                print(f"ARP Scan error: {e}")
        
        # Attendre 'interval' secondes avant le prochain scan
        # threading.Event().wait() est une attente interruptible
        threading.Event().wait(interval)

# ================= GESTION DES CLIENTS =================
def handle_client(conn, addr, gui):
    """
    Fonction qui gère la communication avec un client spécifique.
    Exécutée dans un thread séparé pour chaque client.
    
    Args:
        conn: Socket de connexion avec le client
        addr: Tuple (ip, port) du client
        gui: Instance de l'interface graphique pour afficher les logs
    """
    # Variable pour stocker le nom d'utilisateur (initialement inconnu)
    username = "Unknown"
    
    # Buffer pour stocker les données reçues incomplètes
    buffer = b""
    
    try:
        # Boucle principale de réception des messages
        while True:
            # === RÉCEPTION DES DONNÉES ===
            # Recevoir jusqu'à 4096 octets de données du client
            data = conn.recv(4096)
            
            # Si data est vide, le client s'est déconnecté
            if not data:
                break
            
            # Ajouter les nouvelles données au buffer
            buffer += data
            
            # === TRAITEMENT DES MESSAGES LIGNE PAR LIGNE ===
            # Tant qu'il y a des lignes complètes (terminées par \n) dans le buffer
            while b"\n" in buffer:
                # Séparer la première ligne du reste du buffer
                # split avec maxsplit=1 pour ne diviser qu'une fois
                line_bytes, buffer = buffer.split(b"\n", 1)
                
                # Décoder la ligne de bytes en string UTF-8
                line = line_bytes.decode('utf-8').strip()
                
                # Si la ligne est vide, passer à la suivante
                if not line: 
                    continue
                
                # === PARSING JSON ===
                try:
                    # Convertir la string JSON en dictionnaire Python
                    req = json.loads(line)
                except json.JSONDecodeError:
                    # Si le JSON est invalide, afficher l'erreur et continuer
                    print(f"JSON Error: {line}")
                    continue

                # === TRAITEMENT DES DIFFÉRENTES ACTIONS ===
                
                # --- ACTION: REGISTER (Enregistrement d'un nouveau client) ---
                if req["action"] == "REGISTER":
                    # Récupérer le nom d'utilisateur de la requête
                    username = req["username"]
                    # Récupérer la clé publique RSA du client
                    public_key = req.get("public_key", "")
                    
                    # === ENREGISTREMENT THREAD-SAFE ===
                    # Acquérir le verrou pour modifier le dictionnaire clients
                    with lock:
                        # Stocker les informations du client dans le dictionnaire
                        clients[conn] = {
                            "username": username,           # Nom d'utilisateur
                            "ip": addr[0],                  # Adresse IP
                            "mac": req.get("mac", "Unknown"), # Adresse MAC
                            "public_key": public_key,       # Clé publique RSA
                            "conn": conn                    # Socket de connexion
                        }
                    
                    # Mettre à jour l'affichage de la liste des clients dans l'interface
                    gui.update_clients()
                    
                    # Afficher un log de succès dans l'interface
                    gui.log(f"✅ {username} enregistré (IP: {addr[0]})", "success")
                    
                    # Envoyer une réponse de confirmation au client
                    # dumps() convertit le dict en JSON, +"\n" ajoute le délimiteur
                    conn.send((json.dumps({"status": "OK"}) + "\n").encode())

                # --- ACTION: GET_CLIENTS (Demande de la liste des clients) ---
                elif req["action"] == "GET_CLIENTS":
                    # Copier la liste globale des dispositifs réseau
                    current_devices = list(network_devices)
                    
                    # === CONSTRUCTION DE LA LISTE DES UTILISATEURS ===
                    # Acquérir le verrou pour lire le dictionnaire clients
                    with lock:
                        # Liste pour stocker les infos de chaque utilisateur
                        users = []
                        # Parcourir tous les clients connectés
                        for c in clients.values():
                            # Ajouter un dictionnaire avec les infos du client
                            users.append({
                                "username": c["username"],
                                "ip": c["ip"],
                                "mac": c["mac"],
                                "public_key": c.get("public_key", "") # Clé publique RSA
                            })
                    
                    # === CONSTRUCTION DE LA RÉPONSE ===
                    # Dictionnaire contenant la liste des utilisateurs et des dispositifs
                    response = {
                        "action": "CLIENT_LIST",
                        "connected_users": users,           # Liste des utilisateurs
                        "network_devices": current_devices  # Liste des dispositifs ARP
                    }
                    
                    # Envoyer la réponse au client
                    conn.send((json.dumps(response) + "\n").encode())

                # --- ACTION: SEND_MESSAGE (Envoi d'un message chiffré) ---
                elif req["action"] == "SEND_MESSAGE":
                    # Récupérer le nom d'utilisateur du destinataire
                    target_username = req.get("target_username")
                    # Log de débogage pour tracer l'envoi
                    print(f"DEBUG: SEND_MESSAGE request from {username} to {target_username}")
                    
                    # Récupérer le contenu chiffré (bundle hybride)
                    encrypted_content = req.get("encrypted_content")

                    # === VÉRIFICATION: Empêcher l'envoi à soi-même ===
                    if target_username == username:
                        print(f"DEBUG: {username} tried to message self")
                        # Envoyer une erreur au client
                        conn.send((json.dumps({"action": "ACK", "status": "ERROR", "msg": "Cannot message self"}) + "\n").encode())
                        continue

                    # === RECHERCHE DU DESTINATAIRE ===
                    # Acquérir le verrou pour lire le dictionnaire clients
                    with lock:
                        # Variable pour stocker la connexion du destinataire
                        target_conn = None
                        # Parcourir tous les clients pour trouver le destinataire
                        for c, info in clients.items():
                            if info["username"] == target_username:
                                # Destinataire trouvé !
                                target_conn = c
                                break
                        
                        # === ROUTAGE DU MESSAGE ===
                        if target_conn:
                            # Destinataire connecté
                            print(f"DEBUG: Found target connection for {target_username}")
                            try:
                                # Construction du message à transférer
                                forward_msg = {
                                    "action": "NEW_MESSAGE",
                                    "from": username,                    # Expéditeur
                                    "from_ip": addr[0],                  # IP de l'expéditeur
                                    "encrypted_content": encrypted_content, # Message chiffré
                                    "timestamp": datetime.now().isoformat() # Timestamp
                                }
                                
                                # Envoyer le message au destinataire
                                target_conn.send((json.dumps(forward_msg) + "\n").encode())
                                
                                # Envoyer un ACK de succès à l'expéditeur
                                conn.send((json.dumps({"action": "ACK", "status": "SENT"}) + "\n").encode())
                                
                                # Log dans l'interface serveur
                                gui.log(f"📨 Message chiffré: {username} -> {target_username}", "info")
                                
                            except Exception as e:
                                # Erreur lors de l'envoi (destinataire déconnecté brusquement)
                                conn.send((json.dumps({"action": "ACK", "status": "ERROR", "msg": "Target offline"}) + "\n").encode())
                                gui.log(f"⚠️ Erreur envoi vers {target_username}: {e}", "warning")
                        else:
                            # Destinataire non trouvé
                            print(f"DEBUG: Target {target_username} NOT found. Connected: {[i['username'] for i in clients.values()]}")
                            conn.send((json.dumps({"action": "ACK", "status": "ERROR", "msg": "Target not found"}) + "\n").encode())

                # --- ACTION: DISCONNECT (Déconnexion propre) ---
                elif req["action"] == "DISCONNECT":
                    # Sortir de la boucle de réception
                    break

    # === GESTION DES ERREURS DE CONNEXION ===
    except ConnectionResetError:
        # Le client s'est déconnecté brusquement (fermeture forcée)
        pass
    except Exception as e:
        # Autre erreur inattendue
        gui.log(f"❌ Erreur socket ({username}): {str(e)}", "error")
    
    # === NETTOYAGE À LA DÉCONNEXION ===
    finally:
        # Acquérir le verrou pour modifier le dictionnaire clients
        with lock:
            # Vérifier si le client est encore dans le dictionnaire
            if conn in clients:
                # Log de déconnexion
                gui.log(f"🔌 {clients[conn]['username']} déconnecté", "warning")
                # Retirer le client du dictionnaire
                del clients[conn]
        
        # Mettre à jour l'affichage de la liste des clients
        gui.update_clients()
        
        # Fermer proprement la socket
        try:
            conn.close()
        except:
            pass

# ================= DÉMARRAGE DU SERVEUR =================
def start_server(gui):
    """
    Fonction qui démarre le serveur et accepte les connexions.
    
    Args:
        gui: Instance de l'interface graphique
    """
    try:
        # === CRÉATION DE LA SOCKET SERVEUR ===
        # Créer une socket TCP/IP (AF_INET = IPv4, SOCK_STREAM = TCP)
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        
        # Option SO_REUSEADDR permet de réutiliser immédiatement le port après fermeture
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        
        # Lier la socket à l'adresse et au port
        server.bind((HOST, PORT))
        
        # Mettre la socket en mode écoute (max 5 connexions en attente)
        server.listen(5)
        
        # Log de démarrage réussi
        gui.log(f"🚀 Serveur actif sur {HOST}:{PORT}", "success")
        
        # === BOUCLE D'ACCEPTATION DES CLIENTS ===
        while True:
            try:
                # Attendre qu'un client se connecte (bloquant)
                # conn = nouvelle socket pour ce client, addr = (ip, port) du client
                conn, addr = server.accept()
                
                # Créer un nouveau thread pour gérer ce client
                threading.Thread(
                    target=handle_client,      # Fonction à exécuter
                    args=(conn, addr, gui),    # Arguments de la fonction
                    daemon=True                # Thread daemon (se termine avec le programme)
                ).start()
                
            except Exception as e:
                # Erreur lors de l'acceptation d'une connexion
                gui.log(f"❌ Erreur accept: {e}", "error")
                
    except Exception as e:
        # Erreur critique lors du démarrage du serveur
        gui.log(f"‼️ CRITICAL: Impossible de démarrer le serveur: {e}", "error")

# ================= INTERFACE GRAPHIQUE =================
class ServerGUI:
    """Classe représentant l'interface graphique du serveur."""
    
    def __init__(self, root):
        """
        Initialisation de l'interface graphique.
        
        Args:
            root: Fenêtre principale Tkinter
        """
        # Stocker la référence à la fenêtre principale
        self.root = root
        
        # Définir le titre de la fenêtre
        self.root.title("🔐 Secure Messaging Server Admin")
        
        # Définir la taille de la fenêtre (largeur x hauteur)
        self.root.geometry("1000x700")
        
        # Définir la couleur de fond de la fenêtre
        self.root.configure(bg='#0f172a')
        
        # === PALETTE DE COULEURS ===
        # Dictionnaire contenant toutes les couleurs du thème
        self.colors = {
            'bg': '#0f172a',        # Fond principal (bleu très foncé)
            'card': '#1e293b',      # Fond des cartes (bleu foncé)
            'header': '#1e293b',    # Fond de l'en-tête
            'primary': '#3b82f6',   # Couleur principale (bleu)
            'success': '#10b981',   # Couleur de succès (vert)
            'warning': '#f59e0b',   # Couleur d'avertissement (orange)
            'error': '#ef4444',     # Couleur d'erreur (rouge)
            'text': '#f8fafc',      # Couleur du texte principal (blanc cassé)
            'subtext': '#94a3b8'    # Couleur du texte secondaire (gris)
        }

        # === CONFIGURATION DES STYLES ===
        # Créer un objet Style pour personnaliser les widgets ttk
        self.style = ttk.Style()
        
        # Utiliser le thème 'clam' comme base
        self.style.theme_use('clam')
        
        # Appeler la méthode qui configure tous les styles
        self.configure_styles()
        
        # Créer tous les widgets de l'interface
        self.create_widgets()
        
        # === DÉMARRAGE DU SERVEUR DANS UN THREAD ===
        # Créer un thread pour le serveur (ne bloque pas l'interface)
        server_thread = threading.Thread(
            target=start_server,    # Fonction à exécuter
            args=(self,),           # Passer l'instance GUI
            daemon=True             # Thread daemon
        )
        # Démarrer le thread
        server_thread.start()
        
        # Démarrer la mise à jour de l'affichage réseau
        self.update_network()
        
        # === DÉMARRAGE DU SCAN ARP DANS UN THREAD ===
        # Créer un thread pour le scan ARP périodique
        scan_thread = threading.Thread(
            target=arp_scan_loop,   # Fonction à exécuter
            daemon=True             # Thread daemon
        )
        # Démarrer le thread
        scan_thread.start()

    def configure_styles(self):
        """Configure les styles visuels des widgets ttk."""
        
        # Style pour les frames modernes
        self.style.configure('Modern.TFrame', background=self.colors['card'])
        
        # === STYLE DU TREEVIEW (TABLEAUX) ===
        # Configuration générale du Treeview
        self.style.configure('Treeview',
                           background=self.colors['card'],      # Fond des lignes
                           foreground=self.colors['text'],      # Couleur du texte
                           fieldbackground=self.colors['card'], # Fond des champs
                           borderwidth=0,                       # Pas de bordure
                           font=('Segoe UI', 10),              # Police de caractères
                           rowheight=35)                        # Hauteur des lignes
        
        # Configuration des en-têtes du Treeview
        self.style.configure('Treeview.Heading',
                           background='#334155',                # Fond des en-têtes
                           foreground=self.colors['text'],      # Couleur du texte
                           borderwidth=0,                       # Pas de bordure
                           font=('Segoe UI', 10, 'bold'))      # Police en gras
        
        # Configuration des états du Treeview (sélection, hover, etc.)
        self.style.map('Treeview',
                      background=[('selected', self.colors['primary'])],  # Fond quand sélectionné
                      foreground=[('selected', 'white')])                 # Texte quand sélectionné

        # === STYLE DE LA SCROLLBAR ===
        self.style.configure('Vertical.TScrollbar',
                           background=self.colors['header'],    # Fond de la scrollbar
                           troughcolor=self.colors['bg'],       # Fond de la zone de défilement
                           bordercolor=self.colors['bg'],       # Couleur de la bordure
                           arrowcolor=self.colors['text'])      # Couleur des flèches

    def create_widgets(self):
        """Crée tous les widgets (éléments visuels) de l'interface."""
        
        # === EN-TÊTE ===
        # Frame pour l'en-tête (bandeau du haut)
        header = tk.Frame(self.root, bg=self.colors['header'], height=80)
        # Placer l'en-tête en haut et le remplir horizontalement
        header.pack(fill=tk.X, side=tk.TOP)
        # Empêcher l'en-tête de se redimensionner selon son contenu
        header.pack_propagate(False)
        
        # --- LOGO ET TITRE ---
        # Frame pour le logo à gauche
        logo_frame = tk.Frame(header, bg=self.colors['header'])
        logo_frame.pack(side=tk.LEFT, padx=30, pady=10)
        
        # Emoji comme logo
        tk.Label(logo_frame, text="🛡️", font=('Segoe UI', 30), bg=self.colors['header']).pack(side=tk.LEFT, padx=(0,15))
        
        # Frame pour les textes du titre
        title_box = tk.Frame(logo_frame, bg=self.colors['header'])
        title_box.pack(side=tk.LEFT)
        
        # Titre principal
        tk.Label(title_box, text="Serveur Master", font=('Segoe UI', 18, 'bold'), fg=self.colors['text'], bg=self.colors['header']).pack(anchor='w')
        # Sous-titre avec le port
        tk.Label(title_box, text=f"Port d'écoute: {PORT}", font=('Segoe UI', 10), fg=self.colors['subtext'], bg=self.colors['header']).pack(anchor='w')

        # --- BADGE DE STATUT ---
        # Frame pour le badge de statut à droite
        status_frame = tk.Frame(header, bg=self.colors['header'])
        status_frame.pack(side=tk.RIGHT, padx=30)
        
        # Label avec le statut "ONLINE"
        tk.Label(status_frame, text="🟢 ONLINE", font=('Segoe UI', 10, 'bold'), fg=self.colors['success'], bg='#064e3b', padx=10, pady=5).pack()

        # === CONTENU PRINCIPAL ===
        # Frame principal contenant toutes les sections
        main_content = tk.Frame(self.root, bg=self.colors['bg'])
        main_content.pack(fill=tk.BOTH, expand=True, padx=25, pady=25)

        # Configuration de la grille (2 colonnes, 2 lignes)
        main_content.grid_columnconfigure(0, weight=1)  # Colonne 0 expansible
        main_content.grid_columnconfigure(1, weight=1)  # Colonne 1 expansible
        main_content.grid_rowconfigure(0, weight=3)     # Ligne 0 (listes) 3x plus grande
        main_content.grid_rowconfigure(1, weight=1)     # Ligne 1 (logs) 1x

        # === PANNEAU GAUCHE: CLIENTS CONNECTÉS ===
        # Créer une carte pour la liste des clients
        pnl_clients = self.create_modern_card(main_content, "Utilisateurs Connectés")
        # Placer dans la grille: ligne 0, colonne 0
        pnl_clients.grid(row=0, column=0, sticky="nsew", padx=(0,12), pady=(0,15))

        # Créer le Treeview (tableau) pour afficher les clients
        # columns: définit les colonnes, show="headings": cache la première colonne (ID)
        self.client_tree = ttk.Treeview(pnl_clients, columns=("User", "IP", "MAC"), show="headings", height=8)
        
        # Définir les en-têtes des colonnes
        self.client_tree.heading("User", text="Utilisateur")
        self.client_tree.heading("IP", text="Adresse IP")
        self.client_tree.heading("MAC", text="MAC")
        
        # Définir la largeur des colonnes
        self.client_tree.column("User", width=120)
        self.client_tree.column("IP", width=120)
        self.client_tree.column("MAC", width=140)
        
        # Placer le Treeview dans la carte
        self.client_tree.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)

        # === PANNEAU DROIT: DÉCOUVERTE RÉSEAU ===
        # Créer une carte pour la découverte réseau
        pnl_network = self.create_modern_card(main_content, "Découverte Réseau")
        # Placer dans la grille: ligne 0, colonne 1
        pnl_network.grid(row=0, column=1, sticky="nsew", padx=(12,0), pady=(0,15))

        # Label indiquant que le scan est automatique
        tk.Label(pnl_network, text="Scan automatique en cours...", 
                font=('Segoe UI', 9, 'italic'), fg=self.colors['success'], bg=self.colors['card']).pack(pady=5)

        # Créer le Treeview pour afficher les dispositifs réseau
        self.net_tree = ttk.Treeview(pnl_network, columns=("IP", "MAC"), show="headings", height=8)
        
        # Définir les en-têtes
        self.net_tree.heading("IP", text="Adresse IP")
        self.net_tree.heading("MAC", text="Adresse MAC")
        
        # Définir la largeur des colonnes
        self.net_tree.column("IP", width=150)
        self.net_tree.column("MAC", width=150)
        
        # Placer le Treeview
        self.net_tree.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)

        # === PANNEAU BAS: LOGS SYSTÈME ===
        # Créer une carte pour les logs (sur 2 colonnes)
        pnl_logs = self.create_modern_card(main_content, "Logs Système")
        # Placer dans la grille: ligne 1, colonnes 0-1
        pnl_logs.grid(row=1, column=0, columnspan=2, sticky="nsew")

        # Créer un widget ScrolledText pour afficher les logs
        # state='disabled': lecture seule par défaut
        self.log_widget = scrolledtext.ScrolledText(pnl_logs, height=8, state='disabled',
                                                  bg=self.colors['bg'], fg=self.colors['text'],
                                                  font=('Consolas', 10), relief=tk.FLAT,
                                                  padx=10, pady=10)
        self.log_widget.pack(fill=tk.BOTH, expand=True, padx=20, pady=15)
        
        # === CONFIGURATION DES TAGS POUR LES COULEURS DES LOGS ===
        # Tag pour les messages de succès (vert)
        self.log_widget.tag_config('success', foreground=self.colors['success'])
        # Tag pour les messages d'erreur (rouge)
        self.log_widget.tag_config('error', foreground=self.colors['error'])
        # Tag pour les avertissements (orange)
        self.log_widget.tag_config('warning', foreground=self.colors['warning'])
        # Tag pour les informations (blanc)
        self.log_widget.tag_config('info', foreground=self.colors['text'])
        # Tag pour les timestamps (gris)
        self.log_widget.tag_config('time', foreground=self.colors['subtext'])

    def create_modern_card(self, parent, title):
        """
        Crée une carte moderne avec un titre.
        
        Args:
            parent: Widget parent
            title: Titre de la carte
            
        Returns:
            Frame de la carte
        """
        # Créer le frame principal de la carte
        card = tk.Frame(parent, bg=self.colors['card'])
        
        # === EN-TÊTE DE LA CARTE ===
        # Frame pour l'en-tête
        header = tk.Frame(card, bg=self.colors['card'])
        header.pack(fill=tk.X, padx=20, pady=(15,5))
        
        # Label avec le titre
        tk.Label(header, text=title, font=('Segoe UI', 11, 'bold'),
                fg=self.colors['subtext'], bg=self.colors['card']).pack(anchor='w')
        
        # Ligne de séparation horizontale
        tk.Frame(card, bg='#334155', height=1).pack(fill=tk.X, padx=20, pady=5)
        
        # Retourner le frame de la carte
        return card

    def log(self, message, level='info'):
        """
        Ajoute un message dans la zone de logs.
        
        Args:
            message: Texte du message
            level: Niveau du log ('info', 'success', 'warning', 'error')
        """
        # Créer un timestamp au format [HH:MM:SS]
        timestamp = datetime.now().strftime("[%H:%M:%S]")
        
        # Activer l'édition du widget (il est en lecture seule par défaut)
        self.log_widget.config(state='normal')
        
        # Insérer le timestamp avec le tag 'time' (couleur grise)
        self.log_widget.insert(tk.END, f"{timestamp} ", 'time')
        
        # Insérer le message avec le tag correspondant au niveau (couleur appropriée)
        self.log_widget.insert(tk.END, f"{message}\n", level)
        
        # Scroller automatiquement vers la fin pour voir le dernier message
        self.log_widget.see(tk.END)
        
        # Remettre le widget en lecture seule
        self.log_widget.config(state='disabled')

    def update_clients(self):
        """Met à jour l'affichage de la liste des clients connectés."""
        
        # Supprimer toutes les lignes existantes du Treeview
        for item in self.client_tree.get_children():
            self.client_tree.delete(item)
        
        # Acquérir le verrou pour lire le dictionnaire clients en toute sécurité
        with lock:
            # Parcourir tous les clients connectés
            for client in clients.values():
                # Insérer une nouvelle ligne dans le Treeview
                # "" = position (vide = à la fin), tk.END = index
                # values = tuple avec les valeurs des colonnes
                self.client_tree.insert("", tk.END, values=(
                    client["username"],  # Colonne "User"
                    client["ip"],        # Colonne "IP"
                    client["mac"]        # Colonne "MAC"
                ))
    
    def update_network(self):
        """Met à jour l'affichage de la liste des dispositifs réseau."""
        
        def update_ui():
            """Fonction interne pour mettre à jour l'interface."""
            
            # Supprimer toutes les lignes existantes
            for item in self.net_tree.get_children():
                self.net_tree.delete(item)
            
            # Copier la liste globale des dispositifs
            current_devices = list(network_devices)
            
            # Parcourir chaque dispositif détecté
            for dev in current_devices:
                # Insérer une ligne dans le Treeview
                self.net_tree.insert("", tk.END, values=(dev["ip"], dev["mac"]))
        
        # Mettre à jour l'interface
        update_ui()
        
        # Programmer une nouvelle mise à jour dans 5 secondes
        # root.after(ms, fonction) exécute la fonction après un délai
        self.root.after(5000, self.update_network)

# ================= POINT D'ENTRÉE DU PROGRAMME =================
if __name__ == "__main__":
    """Code exécuté uniquement si ce fichier est lancé directement."""
    
    # Créer la fenêtre principale Tkinter
    root = tk.Tk()
    
    # === CENTRER LA FENÊTRE SUR L'ÉCRAN ===
    # Dimensions souhaitées de la fenêtre
    w = 1100  # Largeur
    h = 750   # Hauteur
    
    # Récupérer les dimensions de l'écran
    ws = root.winfo_screenwidth()   # Largeur de l'écran
    hs = root.winfo_screenheight()  # Hauteur de l'écran
    
    # Calculer la position x (centre horizontal)
    x = (ws/2) - (w/2)
    # Calculer la position y (centre vertical)
    y = (hs/2) - (h/2)
    
    # Définir la géométrie de la fenêtre: largeur x hauteur + position_x + position_y
    root.geometry('%dx%d+%d+%d' % (w, h, x, y))
    
    # Créer l'instance de l'interface graphique
    app = ServerGUI(root)
    
    # Lancer la boucle d'événements Tkinter (attend les actions de l'utilisateur)
    # Cette fonction bloque jusqu'à la fermeture de la fenêtre
    root.mainloop()