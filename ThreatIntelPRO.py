import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import customtkinter as ctk
import requests
import re
import threading
import base64
import webbrowser
from datetime import datetime
import os
import sys
from urllib.parse import urlparse, quote, unquote
import csv
import ipaddress
import socket
from collections import Counter
import json
import time
import logging

# --- IMPORTS FOR EMAIL ---
import email
from email import policy
from email.parser import BytesParser

# --- IMPORTS FOR CACHE ---
import sqlite3

# --- IMPORTS FOR MULTI-THREADING ---
import concurrent.futures 

# --- IMPORTS FOR SANDBOX ---
import hashlib
import math

# --- IMPORTS FOR PE ANALYSIS ---
try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

# --- IMPORTS FOR YARA ---
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

# --- AI LIBRARY ---
try:
    from openai import OpenAI
    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False

# --- OPTIONAL LIBRARIES ---
try:
    import whois
    import dns.resolver
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False

try:
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

# --- GRAPHICS ---
from PIL import Image, ImageTk
from io import BytesIO
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# CONFIG
ctk.set_appearance_mode("Dark")   
ctk.set_default_color_theme("blue")

THEME = {
    "bg_root": "#121212",
    "bg_container": "#1e1e1e",
    "bg_table_header": "#2d2d2d",
    "accent_color": "#3b82f6",
    "text_primary": "#ffffff",
    "text_secondary": "#a0a0a0",
    "critical": "#ef4444", 
    "high": "#f59e0b",      
    "medium": "#f97316",    
    "safe": "#10b981",
    "info": "#3b82f6",
    "font_mono": ("Consolas", 11)
}

# --- PATH MANAGEMENT ---
if getattr(sys, 'frozen', False):
    SCRIPT_DIR = os.path.dirname(sys.executable)
else:
    SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))

HISTORY_FILE = os.path.join(SCRIPT_DIR, "search_history.txt")
CONFIG_FILE = os.path.join(SCRIPT_DIR, "config.json")
YARA_RULES_FILE = os.path.join(SCRIPT_DIR, "rules.yar")
CACHE_FILE = os.path.join(SCRIPT_DIR, "ioc_cache.db")
LOG_FILE = os.path.join(SCRIPT_DIR, "threatintel.log")

# --- LOGGING SETUP ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE, encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# --- KEYS ---
DEFAULT_VT_KEY = ""
DEFAULT_ABUSE_KEY = ""
DEFAULT_SHODAN_KEY = ""
DEFAULT_URLSCAN_KEY = ""
DEFAULT_OPENAI_KEY = ""
DEFAULT_GREYNOISE_KEY = ""
DEFAULT_HA_KEY = ""
DEFAULT_OTX_KEY = ""
DEFAULT_HIBP_KEY = ""


# --- SECURE KEY STORAGE (Windows DPAPI) ---
class SecureKeyStorage:
    """Secure API key storage using Windows DPAPI encryption."""

    def __init__(self, config_path: str):
        self.config_path = config_path
        self._dpapi_available = self._check_dpapi()

    def _check_dpapi(self) -> bool:
        """Check if Windows DPAPI is available."""
        try:
            import ctypes
            ctypes.windll.crypt32
            return True
        except Exception:
            return False

    def _encrypt_dpapi(self, data: str):
        """Encrypt data using Windows DPAPI."""
        if not self._dpapi_available:
            return None
        try:
            import ctypes
            from ctypes import wintypes

            crypt32 = ctypes.windll.crypt32
            kernel32 = ctypes.windll.kernel32

            class DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

            data_bytes = data.encode('utf-8')
            input_blob = DATA_BLOB(len(data_bytes), ctypes.cast(ctypes.create_string_buffer(data_bytes), ctypes.POINTER(ctypes.c_char)))
            output_blob = DATA_BLOB()

            if crypt32.CryptProtectData(ctypes.byref(input_blob), None, None, None, None, 0, ctypes.byref(output_blob)):
                encrypted = ctypes.string_at(output_blob.pbData, output_blob.cbData)
                kernel32.LocalFree(output_blob.pbData)
                return base64.b64encode(encrypted).decode('utf-8')
        except Exception as e:
            logger.warning(f"DPAPI encryption failed: {e}")
        return None

    def _decrypt_dpapi(self, encrypted_data: str):
        """Decrypt data using Windows DPAPI."""
        if not self._dpapi_available:
            return None
        try:
            import ctypes
            from ctypes import wintypes

            crypt32 = ctypes.windll.crypt32
            kernel32 = ctypes.windll.kernel32

            class DATA_BLOB(ctypes.Structure):
                _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

            encrypted_bytes = base64.b64decode(encrypted_data)
            input_blob = DATA_BLOB(len(encrypted_bytes), ctypes.cast(ctypes.create_string_buffer(encrypted_bytes), ctypes.POINTER(ctypes.c_char)))
            output_blob = DATA_BLOB()

            if crypt32.CryptUnprotectData(ctypes.byref(input_blob), None, None, None, None, 0, ctypes.byref(output_blob)):
                decrypted = ctypes.string_at(output_blob.pbData, output_blob.cbData)
                kernel32.LocalFree(output_blob.pbData)
                return decrypted.decode('utf-8')
        except Exception as e:
            logger.warning(f"DPAPI decryption failed: {e}")
        return None

    def _obfuscate(self, data: str) -> str:
        """Fallback obfuscation if DPAPI unavailable."""
        return base64.b64encode(data.encode('utf-8')[::-1]).decode('utf-8')

    def _deobfuscate(self, data: str) -> str:
        """Reverse fallback obfuscation."""
        try:
            return base64.b64decode(data.encode('utf-8')).decode('utf-8')[::-1]
        except Exception:
            return ""

    def save_keys(self, api_keys: dict) -> bool:
        """Save all API keys securely."""
        try:
            encrypted_keys = {}
            encryption_type = "dpapi" if self._dpapi_available else "obfuscated"

            for key_name, key_value in api_keys.items():
                if key_value and key_value.strip():
                    encrypted = self._encrypt_dpapi(key_value)
                    if encrypted:
                        encrypted_keys[key_name] = encrypted
                    else:
                        encrypted_keys[key_name] = self._obfuscate(key_value)
                else:
                    encrypted_keys[key_name] = ""

            config_data = {"keys_encrypted": encrypted_keys, "encryption": encryption_type}

            with open(self.config_path, 'w', encoding='utf-8') as f:
                json.dump(config_data, f, indent=4)
            logger.info("API keys saved securely")
            return True
        except Exception as e:
            logger.error(f"Failed to save API keys: {e}")
            return False

    def load_keys(self, default_keys: dict) -> dict:
        """Load API keys securely."""
        result = default_keys.copy()

        if not os.path.exists(self.config_path):
            return result

        try:
            with open(self.config_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

            # Handle legacy plaintext keys - migrate them
            if "keys_encrypted" not in data:
                logger.info("Migrating plaintext API keys to encrypted storage")
                for key_name in default_keys:
                    if key_name in data and data[key_name].strip():
                        result[key_name] = data[key_name].strip()
                # Save encrypted version
                self.save_keys(result)
                return result

            encrypted_keys = data.get("keys_encrypted", {})
            encryption_type = data.get("encryption", "")

            for key_name in default_keys:
                encrypted_value = encrypted_keys.get(key_name, "")
                if not encrypted_value:
                    continue

                if encryption_type == "dpapi":
                    decrypted = self._decrypt_dpapi(encrypted_value)
                    if decrypted:
                        result[key_name] = decrypted
                else:
                    result[key_name] = self._deobfuscate(encrypted_value)

        except Exception as e:
            logger.error(f"Failed to load API keys: {e}")

        return result


# Initialize secure storage
key_storage = SecureKeyStorage(CONFIG_FILE)


# --- CACHE MANAGER CLASS ---
class CacheManager:
    def __init__(self, db_file=CACHE_FILE, ttl_hours=24):
        self.db_file = db_file
        self.ttl_seconds = ttl_hours * 3600
        self._init_db()

    def _init_db(self):
        try:
            with sqlite3.connect(self.db_file) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS ioc_cache (
                        ioc TEXT PRIMARY KEY,
                        data TEXT,
                        timestamp REAL
                    )
                """)
        except Exception as e:
            print(f"Cache Init Error: {e}")

    def get(self, ioc):
        try:
            with sqlite3.connect(self.db_file) as conn:
                cursor = conn.execute("SELECT data, timestamp FROM ioc_cache WHERE ioc = ?", (ioc,))
                row = cursor.fetchone()
                if row:
                    data_json, timestamp = row
                    if time.time() - timestamp < self.ttl_seconds:
                        return json.loads(data_json)
                    else:
                        conn.execute("DELETE FROM ioc_cache WHERE ioc = ?", (ioc,))
        except Exception as e:
            print(f"Cache Get Error: {e}")
        return None

    def save(self, ioc, data):
        try:
            with sqlite3.connect(self.db_file) as conn:
                conn.execute("INSERT OR REPLACE INTO ioc_cache (ioc, data, timestamp) VALUES (?, ?, ?)",
                             (ioc, json.dumps(data), time.time()))
        except Exception as e:
            print(f"Cache Save Error: {e}")

# --- MAIN APP ---
class ModernFloatSOC(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Threat Intelligence Platform | V1.0")
        self.geometry("1600x950")
        self.configure(fg_color=THEME["bg_root"])
        
        # --- SAFE EXIT PROTOCOL ---
        self.protocol("WM_DELETE_WINDOW", self.on_closing)
        
        try:
            self.iconbitmap("icon.ico")
        except:
            pass 
        
        self.api_keys = {
            "VT_API_KEY": DEFAULT_VT_KEY,
            "ABUSE_API_KEY": DEFAULT_ABUSE_KEY,
            "SHODAN_API_KEY": DEFAULT_SHODAN_KEY,
            "URLSCAN_API_KEY": DEFAULT_URLSCAN_KEY,
            "OPENAI_API_KEY": DEFAULT_OPENAI_KEY,
            "GREYNOISE_API_KEY": DEFAULT_GREYNOISE_KEY,
            "HA_API_KEY": DEFAULT_HA_KEY,
            "OTX_API_KEY": DEFAULT_OTX_KEY,
            "HIBP_API_KEY": DEFAULT_HIBP_KEY 
        }
        
        self.load_config()
        self.scan_results = []
        self.dash_window = None 
        
        self.cache_manager = CacheManager()

        self.current_sb_file = None
        self.current_sha256 = None
        
        self.search_var = tk.StringVar()
        self.filter_critical_only = tk.BooleanVar(value=False)
        self.filter_vt = tk.BooleanVar(value=False)
        self.filter_abuse = tk.BooleanVar(value=False)
        self.filter_shodan = tk.BooleanVar(value=False)
        self.filter_urlscan = tk.BooleanVar(value=False)
        
        self._setup_table_styles()
        self._build_interface()
        self._create_context_menu()

        self.search_var.trace_add("write", self.apply_filters)

        if not AI_AVAILABLE:
            print("Notice: 'openai' library missing. AI features disabled.")

    def on_closing(self):
        """Handles application closure gracefully."""
        try:
            logger.info("Application closing...")
            self.quit()
            self.destroy()
        except Exception as e:
            logger.warning(f"Error during shutdown: {e}")
        finally:
            sys.exit(0)

    # --- SETTINGS ---
    def load_config(self):
        """Load API keys from secure storage."""
        self.api_keys = key_storage.load_keys(self.api_keys)
        key_count = sum(1 for v in self.api_keys.values() if v)
        logger.info(f"Config loaded. {key_count} API keys configured.")

    def save_config(self):
        """Save API keys to secure storage."""
        if key_storage.save_keys(self.api_keys):
            logger.info("Configuration saved successfully")
        else:
            messagebox.showerror("Error", "Failed to save configuration")

    def open_settings_window(self):
        win = ctk.CTkToplevel(self)
        win.title("API Settings")
        win.geometry("600x850")
        win.attributes('-topmost', True)

        ctk.CTkLabel(win, text="API Key Configuration", font=("Segoe UI", 20, "bold")).pack(pady=20)

        # Encryption status
        encryption_status = "DPAPI Encrypted" if key_storage._dpapi_available else "Obfuscated"
        status_color = "#10b981" if key_storage._dpapi_available else "#f59e0b"
        ctk.CTkLabel(win, text=f"Storage: {encryption_status}", font=("Segoe UI", 11, "bold"), text_color=status_color).pack(pady=(0, 10))
        
        entries = {}
        content_frame = ctk.CTkScrollableFrame(win, fg_color="transparent")
        content_frame.pack(fill="both", expand=True, padx=10, pady=10)

        for k, v in self.api_keys.items():
            f = ctk.CTkFrame(content_frame, fg_color="transparent")
            f.pack(fill="x", padx=20, pady=5)
            ctk.CTkLabel(f, text=k.replace("_", " "), text_color=THEME["accent_color"]).pack(anchor="w")
            e = ctk.CTkEntry(f, width=400, show="*")
            e.insert(0, v)
            e.pack(pady=2)
            entries[k] = e
            
        def save():
            for k, e in entries.items(): self.api_keys[k] = e.get().strip()
            self.save_config()
            win.destroy()
            messagebox.showinfo("Saved", "Configuration updated.")
            
        ctk.CTkButton(win, text="SAVE CONFIGURATION", command=save, fg_color=THEME["safe"]).pack(pady=20)

    # --- QUICK LINKS WINDOW ---
    def open_bookmarks_window(self):
        win = ctk.CTkToplevel(self)
        win.title("Analyst Bookmarks")
        win.geometry("600x450")
        
        win.attributes('-topmost', True)
        win.after(200, lambda: win.attributes('-topmost', False))
        
        win.configure(fg_color=THEME["bg_root"])
        
        ctk.CTkLabel(win, text="External Investigations", font=("Segoe UI", 18, "bold"), text_color="white").pack(pady=20)
        
        grid = ctk.CTkFrame(win, fg_color="transparent")
        grid.pack(fill="both", expand=True, padx=20, pady=10)

        links = [
            ("VirusTotal", "https://www.virustotal.com/gui/home/search", "#3b82f6"),
            ("AbuseIPDB", "https://www.abuseipdb.com/", "#3b82f6"),
            ("Cisco Talos", "https://talosintelligence.com/", "#f59e0b"),
            ("IBM X-Force", "https://exchange.xforce.ibmcloud.com/", "#f59e0b"),
            ("URLScan.io", "https://urlscan.io/", "#10b981"),
            ("Any.Run", "https://any.run/", "#10b981"),
            ("Shodan", "https://www.shodan.io/", "#ef4444"),
            ("HaveIBeenPwned", "https://haveibeenpwned.com/", "#ef4444"), 
            ("AlienVault OTX", "https://otx.alienvault.com/browse", "#8b5cf6"),
            ("CyberChef", "https://gchq.github.io/CyberChef/", "#8b5cf6"),
        ]

        for i, (name, url, color) in enumerate(links):
            btn = ctk.CTkButton(grid, text=name, fg_color=color, hover_color="#334155", 
                                font=("Segoe UI", 12, "bold"), height=40,
                                command=lambda u=url: webbrowser.open(u))
            btn.grid(row=i//2, column=i%2, padx=10, pady=10, sticky="ew")
        
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

    # --- HELPER: RIGHT CLICK MENU ---
    def _add_right_click_menu(self, widget):
        """Adds Right-Click -> Copy functionality to a CTkTextbox"""
        try:
            menu = tk.Menu(widget, tearoff=0, bg="#2d2d2d", fg="white", activebackground="#3b82f6")
            
            def copy_selection():
                try:
                    text_widget = widget._textbox
                    sel = text_widget.get("sel.first", "sel.last")
                    if sel:
                        self.clipboard_clear()
                        self.clipboard_append(sel)
                except tk.TclError:
                    pass 

            menu.add_command(label="Copy Selection", command=copy_selection)

            def show_menu(event):
                menu.post(event.x_root, event.y_root)

            widget._textbox.bind("<Button-3>", show_menu)
            
        except Exception as e:
            print(f"Error binding right click: {e}")

    # --- UI SETUP ---
    def _setup_table_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=THEME["bg_container"], foreground=THEME["text_primary"], fieldbackground=THEME["bg_container"], borderwidth=0, rowheight=38, font=THEME["font_mono"])
        style.configure("Treeview.Heading", background=THEME["bg_table_header"], foreground=THEME["text_primary"], font=("Segoe UI", 11, "bold"), borderwidth=0, relief="flat")
        style.map("Treeview", background=[("selected", THEME["accent_color"])], foreground=[("selected", "white")])

    def _build_interface(self):
        main_pad_frame = ctk.CTkFrame(self, fg_color="transparent")
        main_pad_frame.pack(fill="both", expand=True, padx=35, pady=35)

        header_frame = ctk.CTkFrame(main_pad_frame, fg_color="transparent")
        header_frame.pack(fill="x", pady=(0, 20))
        
        ctk.CTkLabel(header_frame, text="THREAT INTEL HUB", font=("Segoe UI Display", 24, "bold"), text_color="#00f2ff").pack(side="left") 
        
        settings_btn = ctk.CTkButton(header_frame, text="⚙️ SETTINGS", width=100, height=28, fg_color="#334155", hover_color="#475569", font=("Segoe UI", 10, "bold"), command=self.open_settings_window)
        settings_btn.pack(side="right", padx=(5, 0))
        
        links_btn = ctk.CTkButton(header_frame, text="🌐 QUICK LINKS", width=110, height=28, fg_color="#334155", hover_color="#475569", font=("Segoe UI", 10, "bold"), command=self.open_bookmarks_window)
        links_btn.pack(side="right", padx=(10, 5))

        self.status_label = ctk.CTkLabel(header_frame, text="● SYSTEM READY", font=("Segoe UI", 11, "bold"), text_color=THEME["safe"])
        self.status_label.pack(side="right", anchor="s", padx=10)

        self.tabview = ctk.CTkTabview(main_pad_frame, fg_color=THEME["bg_root"])
        self.tabview.pack(fill="both", expand=True)

        self.tab_scanner = self.tabview.add("🔍 SCANNER")
        self.tab_email = self.tabview.add("📧 EMAIL LAB")
        self.tab_sandbox = self.tabview.add("📦 SANDBOX (PRO)")
        self.tab_toolkit = self.tabview.add("🛠️ TOOLKIT")

        self._build_scanner_tab(self.tab_scanner)
        self._build_email_tab(self.tab_email)
        self._build_sandbox_tab_reworked(self.tab_sandbox) 
        self._build_toolkit_tab(self.tab_toolkit)

    # --- TAB 1: SCANNER ---
    def _build_scanner_tab(self, parent_frame):
        input_container = ctk.CTkFrame(parent_frame, fg_color=THEME["bg_container"], corner_radius=15)
        input_container.pack(fill="x", pady=(10, 25))
        
        top_bar_input = ctk.CTkFrame(input_container, fg_color="transparent")
        top_bar_input.pack(fill="x", padx=20, pady=(10,0))
        ctk.CTkLabel(top_bar_input, text=" IOC INPUT STREAM", font=("Segoe UI", 10, "bold"), text_color=THEME["accent_color"]).pack(side="left")
        ctk.CTkButton(top_bar_input, text="📂 LOAD FILE", width=100, height=24, fg_color="#475569", font=("Segoe UI", 10, "bold"), command=self.load_from_file).pack(side="right")

        self.input_textbox = ctk.CTkTextbox(input_container, height=80, font=THEME["font_mono"], fg_color="#2b2b2b", border_width=0, corner_radius=10)
        self.input_textbox.pack(fill="x", padx=20, pady=10)

        btn_bar = ctk.CTkFrame(input_container, fg_color="transparent")
        btn_bar.pack(fill="x", padx=20, pady=(0, 5)) 
        
        ctk.CTkButton(btn_bar, text="▶ ANALYZE", font=("Segoe UI", 10, "bold"), fg_color=THEME["accent_color"], hover_color="#2563eb", height=32, width=100, command=self.start_scan).pack(side="left", padx=(0, 10))
        ctk.CTkButton(btn_bar, text="⇩ CSV", font=("Segoe UI", 10, "bold"), fg_color="#2d3748", hover_color="#4a5568", height=32, width=80, command=self.save_report_csv).pack(side="left")
        ctk.CTkButton(btn_bar, text="📄 PDF", font=("Segoe UI", 10, "bold"), fg_color="#ea580c", hover_color="#c2410c", height=32, width=80, command=self.save_report_pdf).pack(side="left", padx=10)
        ctk.CTkButton(btn_bar, text="📊 DASHBOARD", font=("Segoe UI", 10, "bold"), fg_color="#8b5cf6", hover_color="#7c3aed", height=32, width=110, command=self.open_dashboard_window).pack(side="left", padx=10)
        
        ctk.CTkButton(btn_bar, text="✕ CLEAR", font=("Segoe UI", 10, "bold"), fg_color="#355f72", hover_color="#355f72", height=32, width=80, command=self.clear_all).pack(side="right")

        self.progress_bar = ctk.CTkProgressBar(input_container, height=10, corner_radius=5, progress_color=THEME["safe"])
        self.progress_bar.set(0)
        self.progress_bar.pack(fill="x", padx=20, pady=(5, 15))

        filter_frame = ctk.CTkFrame(parent_frame, fg_color=THEME["bg_container"], corner_radius=10, height=50)
        filter_frame.pack(fill="x", pady=(0, 15))
        
        search_icon = ctk.CTkLabel(filter_frame, text="🔍", font=("Segoe UI", 14))
        search_icon.pack(side="left", padx=(15, 5))
        search_entry = ctk.CTkEntry(filter_frame, placeholder_text="Search IOC...", font=("Segoe UI", 11), width=200, border_width=0, fg_color="#2b2b2b", textvariable=self.search_var)
        search_entry.pack(side="left", padx=5, pady=10)

        def create_filter_switch(parent, text, variable):
            return ctk.CTkSwitch(parent, text=text, variable=variable, command=self.apply_filters,
                                 font=("Segoe UI", 10, "bold"), progress_color=THEME["accent_color"], width=80)

        create_filter_switch(filter_frame, "Show VT", self.filter_vt).pack(side="left", padx=15)
        create_filter_switch(filter_frame, "Show Abuse", self.filter_abuse).pack(side="left", padx=15)
        create_filter_switch(filter_frame, "Show Shodan", self.filter_shodan).pack(side="left", padx=15)
        
        ctk.CTkSwitch(filter_frame, text="CRITICAL ONLY", variable=self.filter_critical_only, command=self.apply_filters, 
                      font=("Segoe UI", 11, "bold"), progress_color=THEME["critical"]).pack(side="right", padx=20)

        table_container_rounded = ctk.CTkFrame(parent_frame, fg_color=THEME["bg_container"], corner_radius=20)
        table_container_rounded.pack(fill="both", expand=True)
        table_inner_pad = ctk.CTkFrame(table_container_rounded, fg_color="transparent")
        table_inner_pad.pack(fill="both", expand=True, padx=15, pady=15)

        self.all_columns = ("time", "ioc", "type", "geo", "network", "verdict", "vendor", "shodan", "vt", "abuse", "age")
        
        self.tree = ttk.Treeview(table_inner_pad, columns=self.all_columns, show="headings", selectmode="browse")
        
        col_setup = [("time", "TIME", 80), ("ioc", "INDICATOR", 220), ("type", "TYPE", 60), ("geo", "GEO", 50),
                     ("network", "NETWORK / DOMAIN", 200), ("verdict", "VERDICT", 100), 
                     ("vendor", "DETAILS", 250),
                     ("shodan", "SHODAN", 150), ("vt", "VT", 50), ("abuse", "ABUSE", 60), ("age", "AGE", 80)]

        for col, text, w in col_setup:
            self.tree.heading(col, text=text, command=lambda c=col: self.sort_column(c, False))
            self.tree.column(col, width=w, anchor="center" if col not in ["ioc", "vendor", "network", "shodan"] else "w")

        sb = ttk.Scrollbar(table_inner_pad, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<Double-1>", self.on_double_click)
        self.tree.bind("<Button-3>", self.show_context_menu)

        for tag, color in [("critical", THEME["critical"]), ("high", THEME["high"]), ("medium", THEME["medium"]), ("safe", THEME["safe"]), ("info", THEME["info"])]:
            self.tree.tag_configure(tag, foreground=color)

    # --- TAB 2: EMAIL INVESTIGATOR (UPDATED LAYOUT) ---
    def _build_email_tab(self, parent_frame):
        # Grid layout: 2 Columns
        parent_frame.columnconfigure(0, weight=1)
        parent_frame.columnconfigure(1, weight=1)
        
        # Configure row weights so textboxes expand evenly
        parent_frame.rowconfigure(0, weight=1) 

        # === Column 0: Input, Buttons & Headers ===
        col0 = ctk.CTkFrame(parent_frame, fg_color="transparent")
        col0.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)

        # 1. OSINT Toolbar
        osint_frame = ctk.CTkFrame(col0, fg_color=THEME["bg_container"], height=50)
        osint_frame.pack(fill="x", pady=(0, 10))
        
        ctk.CTkLabel(osint_frame, text="🌐 External Tools:", font=("Segoe UI", 11, "bold"), text_color="gray").pack(side="left", padx=10)

        email_tools = [
            ("MXToolbox", "https://mxtoolbox.com/"),
            ("Google Header", "https://toolbox.googleapps.com/apps/messageheader/"),
            ("Talos IP", "https://talosintelligence.com/reputation_center"),
            ("Spamhaus", "https://check.spamhaus.org/"),
            ("PhishTank", "https://www.phishtank.com/")
        ]

        for name, url in email_tools:
            ctk.CTkButton(osint_frame, text=name, width=80, height=24, 
                          fg_color="#334155", font=("Segoe UI", 10),
                          command=lambda u=url: webbrowser.open(u)).pack(side="left", padx=2)

        # 2. Input Area
        input_frame = ctk.CTkFrame(col0, fg_color=THEME["bg_container"])
        input_frame.pack(fill="x", pady=(0,10))
        
        ctk.CTkLabel(input_frame, text="Load Email (.eml) or Paste Headers", font=("Segoe UI", 12, "bold"), text_color=THEME["accent_color"]).pack(pady=5)
        ctk.CTkButton(input_frame, text="📂 Load .eml File", command=self.email_load_file, width=200).pack(pady=5)
        
        self.email_input_txt = ctk.CTkTextbox(input_frame, height=100, font=("Consolas", 10), fg_color="#2b2b2b")
        self.email_input_txt.pack(fill="x", padx=10, pady=5)
        self.email_input_txt.insert("1.0", "Paste email headers here if not loading a file...")
        self._add_right_click_menu(self.email_input_txt)
        
        ctk.CTkButton(input_frame, text="Analyze Headers", fg_color=THEME["safe"], command=self.email_analyze_text).pack(pady=5)

        # 3. Header Analysis (Expands)
        header_frame = ctk.CTkFrame(col0, fg_color=THEME["bg_container"])
        header_frame.pack(fill="both", expand=True)
        
        ctk.CTkLabel(header_frame, text="Header Analysis", font=("Segoe UI", 12, "bold"), text_color=THEME["info"]).pack(pady=5)
        
        self.email_headers_table = ctk.CTkTextbox(header_frame, font=("Consolas", 11), wrap="none", fg_color="#121212")
        self.email_headers_table.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        self._add_right_click_menu(self.email_headers_table)
        
        self.email_headers_table._textbox.tag_config("pass", foreground="#10b981")
        self.email_headers_table._textbox.tag_config("fail", foreground="#ef4444")
        self.email_headers_table._textbox.tag_config("key", foreground="#3b82f6", font=("Consolas", 11, "bold"))


        # === Column 1: Body, IOCs & Attachments ===
        col1 = ctk.CTkFrame(parent_frame, fg_color="transparent")
        col1.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)

        # 1. Auth Status (Fixed Top)
        auth_frame = ctk.CTkFrame(col1, fg_color=THEME["bg_container"], height=60)
        auth_frame.pack(fill="x", pady=(0,10))
        
        self.lbl_spf = ctk.CTkLabel(auth_frame, text="SPF: -", font=("Segoe UI", 12, "bold"), text_color="gray")
        self.lbl_spf.pack(side="left", expand=True)
        self.lbl_dkim = ctk.CTkLabel(auth_frame, text="DKIM: -", font=("Segoe UI", 12, "bold"), text_color="gray")
        self.lbl_dkim.pack(side="left", expand=True)
        self.lbl_dmarc = ctk.CTkLabel(auth_frame, text="DMARC: -", font=("Segoe UI", 12, "bold"), text_color="gray")
        self.lbl_dmarc.pack(side="left", expand=True)

        # 2. IOCs Extracted (Expands 50%)
        ioc_frame = ctk.CTkFrame(col1, fg_color=THEME["bg_container"])
        ioc_frame.pack(fill="both", expand=True, pady=(0,10))
        
        ctk.CTkLabel(ioc_frame, text="Extracted IOCs (URLs & IPs)", font=("Segoe UI", 12, "bold"), text_color=THEME["high"]).pack(pady=5)
        
        self.email_ioc_txt = ctk.CTkTextbox(ioc_frame, font=("Consolas", 11), fg_color="#2b2b2b")
        self.email_ioc_txt.pack(fill="both", expand=True, padx=10, pady=5)
        self._add_right_click_menu(self.email_ioc_txt)
        
        # 3. Attachments (Expands 50%)
        att_frame = ctk.CTkFrame(col1, fg_color=THEME["bg_container"])
        att_frame.pack(fill="both", expand=True)
        
        ctk.CTkLabel(att_frame, text="Attachments & VT Check", font=("Segoe UI", 12, "bold"), text_color="#d97706").pack(pady=5)
        self.email_att_txt = ctk.CTkTextbox(att_frame, font=("Consolas", 10), fg_color="#2b2b2b")
        self.email_att_txt.pack(fill="both", expand=True, padx=10, pady=5)
        self._add_right_click_menu(self.email_att_txt)
        
        # Tags for attachment status
        self.email_att_txt._textbox.tag_config("mal", foreground="#ef4444", font=("Consolas", 10, "bold"))
        self.email_att_txt._textbox.tag_config("clean", foreground="#10b981", font=("Consolas", 10, "bold"))

    def email_load_file(self):
        path = filedialog.askopenfilename(filetypes=[("Email Files", "*.eml"), ("All Files", "*.*")])
        if not path: return
        
        try:
            with open(path, 'rb') as f:
                msg = BytesParser(policy=policy.default).parse(f)
            self._process_email_obj(msg)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load email: {e}")

    def email_analyze_text(self):
        raw = self.email_input_txt.get("1.0", "end-1c")
        if not raw.strip(): return
        msg = email.message_from_string(raw)
        self._process_email_obj(msg)

    def _process_email_obj(self, msg):
        # 1. Clear previous
        self.email_headers_table.delete("1.0", "end")
        self.email_ioc_txt.delete("1.0", "end")
        self.email_att_txt.delete("1.0", "end")
        self.lbl_spf.configure(text="SPF: -", text_color="gray")
        self.lbl_dkim.configure(text="DKIM: -", text_color="gray")
        self.lbl_dmarc.configure(text="DMARC: -", text_color="gray")

        # 2. Extract Key Headers
        headers_of_interest = ["From", "To", "Subject", "Date", "Reply-To", "Return-Path", "Message-ID", "X-Originating-IP"]
        
        for h in headers_of_interest:
            val = msg.get(h, "N/A")
            self.email_headers_table.insert("end", f"{h.ljust(20)}: ", "key")
            self.email_headers_table.insert("end", f"{val}\n")
            
            if h == "Reply-To" and val != "N/A":
                frm = msg.get("From", "")
                if val not in frm:
                     self.email_headers_table.insert("end", "   [!] MISMATCH DETECTED: Reply-To is different from Sender!\n", "fail")

        # 3. Analyze Hops
        received = msg.get_all("Received", [])
        if received:
            self.email_headers_table.insert("end", "\n--- HOPS ANALYSIS ---\n", "key")
            src_ip = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', received[-1])
            if src_ip:
                self.email_headers_table.insert("end", f"True Source IP: {src_ip[0]}\n")
            self.email_headers_table.insert("end", f"Total Hops: {len(received)}\n")

        # 4. Auth Results
        auth_res = msg.get("Authentication-Results", "").lower()
        if auth_res:
            self.email_headers_table.insert("end", "\n--- AUTHENTICATION ---\n", "key")
            self.email_headers_table.insert("end", auth_res + "\n")
            
            if "spf=pass" in auth_res: self.lbl_spf.configure(text="SPF: PASS", text_color="#10b981")
            elif "spf=fail" in auth_res: self.lbl_spf.configure(text="SPF: FAIL", text_color="#ef4444")
            
            if "dkim=pass" in auth_res: self.lbl_dkim.configure(text="DKIM: PASS", text_color="#10b981")
            elif "dkim=fail" in auth_res: self.lbl_dkim.configure(text="DKIM: FAIL", text_color="#ef4444")
            
            if "dmarc=pass" in auth_res: self.lbl_dmarc.configure(text="DMARC: PASS", text_color="#10b981")
            elif "dmarc=fail" in auth_res: self.lbl_dmarc.configure(text="DMARC: FAIL", text_color="#ef4444")

        # 5. Extract Body & IOCs
        body_content = ""
        if msg.is_multipart():
            for part in msg.walk():
                ctype = part.get_content_type()
                if ctype == "text/plain":
                    body_content += part.get_payload(decode=True).decode(errors="ignore")
                elif ctype == "text/html":
                    html = part.get_payload(decode=True).decode(errors="ignore")
                    body_content += html
        else:
            body_content = msg.get_payload(decode=True).decode(errors="ignore")

        urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', body_content)
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', body_content)
        
        unique_iocs = set(urls + ips)
        if unique_iocs:
            self.email_ioc_txt.insert("1.0", "\n".join(unique_iocs))
            self.email_ioc_txt.insert("1.0", f"[i] Found {len(unique_iocs)} IOCs:\n")
        else:
             self.email_ioc_txt.insert("1.0", "[i] No URLs or IPs found in body.")

        # 6. Attachments & Auto VT Check
        for part in msg.walk():
            if part.get_content_maintype() == 'multipart': continue
            if part.get('Content-Disposition') is None: continue
            
            fname = part.get_filename()
            if fname:
                data = part.get_payload(decode=True)
                sha256 = hashlib.sha256(data).hexdigest()
                self.email_att_txt.insert("end", f"File: {fname}\nSHA256: {sha256}\n")
                self.email_att_txt.insert("end", "[>] Checking VirusTotal...\n\n")
                
                # Launch background VT Check for this attachment
                threading.Thread(target=self._check_vt_async, args=(sha256, fname)).start()

    def _check_vt_async(self, file_hash, fname):
        """ Checks VT for the file hash and updates the Email Attachment text box safely """
        if not self.winfo_exists(): return

        key = self.api_keys["VT_API_KEY"]
        if not key:
            self._safe_append_email_txt(f"[-] VT Error: No API Key configured for {fname}\n")
            return

        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": key}
            r = requests.get(url, headers=headers)
            
            if r.status_code == 200:
                stats = r.json()['data']['attributes']['last_analysis_stats']
                mal = stats['malicious']
                total = sum(stats.values())
                
                msg = f"    [V] VT Result for {fname}: {mal}/{total}"
                tag = "clean"
                if mal > 0:
                    tag = "mal"
                    msg += " MALICIOUS"
                else:
                    msg += " CLEAN"
                
                self._safe_append_email_txt(msg + "\n", tag)
                
            elif r.status_code == 404:
                self._safe_append_email_txt(f"    [?] VT: Hash unknown for {fname}\n")
            else:
                self._safe_append_email_txt(f"    [!] VT API Error for {fname}: {r.status_code}\n")

        except Exception as e:
            self._safe_append_email_txt(f"    [!] Connection Error: {e}\n")

    def _safe_append_email_txt(self, msg, tag=None):
        """ Safe thread update for GUI """
        if not self.winfo_exists(): return
        self.after(0, lambda: self.email_att_txt.insert("end", msg, tag) if self.winfo_exists() else None)


    # --- TAB 3: SANDBOX (REWORKED & POLISHED) ---
    def _build_sandbox_tab_reworked(self, parent_frame):
        # --- Top Toolbar (One Line) ---
        toolbar = ctk.CTkFrame(parent_frame, fg_color=THEME["bg_container"], height=50, corner_radius=10)
        toolbar.pack(fill="x", padx=15, pady=(10, 5))
        
        ctk.CTkLabel(toolbar, text="SANDBOX TOOLS:", font=("Segoe UI", 11, "bold"), text_color="gray").pack(side="left", padx=10)

        ctk.CTkButton(toolbar, text="📂 Load File", font=("Segoe UI", 11, "bold"), width=100, height=28,
                      fg_color="#475569", command=self.sb_select_file).pack(side="left", padx=5)

        self.sb_file_label = ctk.CTkLabel(toolbar, text="No file selected", font=("Consolas", 11), text_color="#a0a0a0")
        self.sb_file_label.pack(side="left", padx=10)

        # Right side controls
        ctk.CTkButton(toolbar, text="📝 YARA Editor", font=("Segoe UI", 11, "bold"), width=100, height=28,
                      fg_color="#d97706", hover_color="#b45309", command=self.open_yara_editor).pack(side="right", padx=10)

        ctk.CTkButton(toolbar, text="🚀 Analyze", font=("Segoe UI", 11, "bold"), width=90, height=28,
                      fg_color=THEME["critical"], hover_color="#dc2626", command=self.sb_run_investigation).pack(side="right", padx=5)

        self.manual_hash_entry = ctk.CTkEntry(toolbar, placeholder_text="Or enter SHA256 here...", width=220, height=28, font=("Consolas", 11))
        self.manual_hash_entry.pack(side="right", padx=5)

        # --- Main Content Area (Split Left/Right) ---
        main_content = ctk.CTkFrame(parent_frame, fg_color="transparent")
        main_content.pack(fill="both", expand=True, padx=15, pady=5)

        # --- LEFT: LOCAL STATIC ANALYSIS ---
        left_panel = ctk.CTkFrame(main_content, fg_color=THEME["bg_container"], corner_radius=10)
        left_panel.pack(side="left", fill="both", expand=True, padx=(0, 5))

        left_header = ctk.CTkFrame(left_panel, fg_color="#262626") # Slightly lighter header
        left_header.pack(fill="x", padx=2, pady=2)
        ctk.CTkLabel(left_header, text="Local Static Analysis", font=("Segoe UI", 12, "bold"), text_color="#10b981").pack(side="left", padx=10, pady=5)
        
        # New "CLEAR" button
        ctk.CTkButton(left_header, text="CLEAR", width=60, height=24, fg_color=THEME["critical"], 
                      font=("Segoe UI", 10, "bold"),
                      command=lambda: self.sb_local_txt.delete("1.0", "end")).pack(side="right", padx=5, pady=5)
        
        self.sb_local_txt = ctk.CTkTextbox(left_panel, font=("Consolas", 11), fg_color="#0f172a", text_color="#e2e8f0", wrap="none")
        self.sb_local_txt.pack(fill="both", expand=True, padx=10, pady=10)
        self.sb_local_txt.insert("1.0", "[i] Waiting for file or hash...\n")
        
        self.sb_local_txt._textbox.tag_config("ioc", foreground="#3b82f6", font=("Consolas", 11, "bold")) 
        self.sb_local_txt._textbox.tag_config("crit", foreground="#ef4444", font=("Consolas", 11, "bold"))
        self.sb_local_txt._textbox.tag_config("yara_match", foreground="#f59e0b", background="#291e05", font=("Consolas", 11, "bold"))

        # --- RIGHT: CLOUD INTELLIGENCE ---
        right_panel = ctk.CTkFrame(main_content, fg_color=THEME["bg_container"], corner_radius=10)
        right_panel.pack(side="right", fill="both", expand=True, padx=(5, 0))

        right_header = ctk.CTkFrame(right_panel, fg_color="#262626")
        right_header.pack(fill="x", padx=2, pady=2)
        ctk.CTkLabel(right_header, text="Cloud Reputation & Search", font=("Segoe UI", 12, "bold"), text_color="#3b82f6").pack(side="left", padx=10, pady=5)
        
        # New "CLEAR" button
        ctk.CTkButton(right_header, text="CLEAR", width=60, height=24, fg_color=THEME["critical"], 
                      font=("Segoe UI", 10, "bold"),
                      command=lambda: self.sb_cloud_txt.delete("1.0", "end")).pack(side="right", padx=5, pady=5)
        
        search_btn_frame = ctk.CTkFrame(right_panel, fg_color="transparent")
        search_btn_frame.pack(fill="x", padx=10, pady=5)
        
        search_btn_frame.columnconfigure(0, weight=1)
        search_btn_frame.columnconfigure(1, weight=1)

        self.btn_vt_web = ctk.CTkButton(search_btn_frame, text="VirusTotal Web", font=("Segoe UI", 10), height=25, fg_color="#334155", state="disabled", command=lambda: self.sb_open_link("vt"))
        self.btn_vt_web.grid(row=0, column=0, padx=2, pady=2, sticky="ew")

        self.btn_ha_web = ctk.CTkButton(search_btn_frame, text="Hybrid Analysis", font=("Segoe UI", 10), height=25, fg_color="#334155", state="disabled", command=lambda: self.sb_open_link("ha"))
        self.btn_ha_web.grid(row=0, column=1, padx=2, pady=2, sticky="ew")

        self.btn_mb_web = ctk.CTkButton(search_btn_frame, text="MalwareBazaar", font=("Segoe UI", 10), height=25, fg_color="#334155", state="disabled", command=lambda: self.sb_open_link("mb"))
        self.btn_mb_web.grid(row=1, column=0, padx=2, pady=2, sticky="ew")

        self.btn_ar_web = ctk.CTkButton(search_btn_frame, text="Any.Run", font=("Segoe UI", 10), height=25, fg_color="#334155", state="disabled", command=lambda: self.sb_open_link("ar"))
        self.btn_ar_web.grid(row=1, column=1, padx=2, pady=2, sticky="ew")

        self.btn_exploitdb = ctk.CTkButton(search_btn_frame, text="Exploit-DB", font=("Segoe UI", 10), height=25, fg_color="#c0392b", state="disabled", command=lambda: self.sb_open_link("exploitdb"))
        self.btn_exploitdb.grid(row=2, column=0, columnspan=2, padx=2, pady=2, sticky="ew")

        self.sb_cloud_txt = ctk.CTkTextbox(right_panel, font=("Consolas", 11), fg_color="#1e1b4b", text_color="#c7d2fe", wrap="word")
        self.sb_cloud_txt.pack(fill="both", expand=True, padx=10, pady=(5, 10))
        self.sb_cloud_txt.insert("1.0", "[i] Cloud results will appear here...\n")
        
        self.sb_cloud_txt._textbox.tag_config("crit", foreground="#ef4444", font=("Consolas", 12, "bold")) 
        self.sb_cloud_txt._textbox.tag_config("safe", foreground="#10b981", font=("Consolas", 12, "bold"))
        self.sb_cloud_txt._textbox.tag_config("high", foreground="#f59e0b", font=("Consolas", 12, "bold"))

    # --- TAB 4: TOOLKIT ---
    def _build_toolkit_tab(self, parent_frame):
        layout = ctk.CTkFrame(parent_frame, fg_color="transparent")
        layout.pack(fill="both", expand=True, padx=20, pady=20)

        # === 1. Defang/Refang Tool ===
        defang_frame = ctk.CTkFrame(layout, fg_color=THEME["bg_container"], corner_radius=15)
        defang_frame.pack(side="left", fill="both", expand=True, padx=(0, 10))
        
        ctk.CTkLabel(defang_frame, text="🛡️ Defang / Refang", font=("Segoe UI", 16, "bold"), text_color=THEME["accent_color"]).pack(pady=(15, 5))
        
        self.defang_input = ctk.CTkTextbox(defang_frame, height=100, font=("Consolas", 12), fg_color="#2b2b2b")
        self.defang_input.pack(fill="x", padx=15, pady=5)

        # Buttons
        btn_box1 = ctk.CTkFrame(defang_frame, fg_color="transparent")
        btn_box1.pack(fill="x", padx=15, pady=5)
        ctk.CTkButton(btn_box1, text="Defang [.]", command=self.tool_defang, width=120).pack(side="left", padx=5)
        ctk.CTkButton(btn_box1, text="Refang .", command=self.tool_refang, width=120).pack(side="left", padx=5)

        ctk.CTkLabel(defang_frame, text="Result:", font=("Segoe UI", 11)).pack(anchor="w", padx=15)
        self.defang_output = ctk.CTkTextbox(defang_frame, height=100, font=("Consolas", 12), fg_color="#2b2b2b")
        self.defang_output.pack(fill="x", padx=15, pady=5)

        # === 2. Base64 Tool ===
        b64_frame = ctk.CTkFrame(layout, fg_color=THEME["bg_container"], corner_radius=15)
        b64_frame.pack(side="right", fill="both", expand=True, padx=(10, 0))

        ctk.CTkLabel(b64_frame, text="🔐 Base64 Converter", font=("Segoe UI", 16, "bold"), text_color=THEME["safe"]).pack(pady=(15, 5))

        self.b64_input = ctk.CTkTextbox(b64_frame, height=100, font=("Consolas", 12), fg_color="#2b2b2b")
        self.b64_input.pack(fill="x", padx=15, pady=5)

        # Buttons
        btn_box2 = ctk.CTkFrame(b64_frame, fg_color="transparent")
        btn_box2.pack(fill="x", padx=15, pady=5)
        ctk.CTkButton(btn_box2, text="Encode (To B64)", command=lambda: self.tool_b64("encode"), width=130, fg_color=THEME["safe"]).pack(side="left", padx=5)
        ctk.CTkButton(btn_box2, text="Decode (From B64)", command=lambda: self.tool_b64("decode"), width=130, fg_color=THEME["safe"]).pack(side="left", padx=5)

        ctk.CTkLabel(b64_frame, text="Result:", font=("Segoe UI", 11)).pack(anchor="w", padx=15)
        self.b64_output = ctk.CTkTextbox(b64_frame, height=100, font=("Consolas", 12), fg_color="#2b2b2b")
        self.b64_output.pack(fill="x", padx=15, pady=5)

    # --- NEW: YARA EDITOR LOGIC ---
    def open_yara_editor(self):
        editor = ctk.CTkToplevel(self)
        editor.title("YARA Rules Editor")
        editor.geometry("700x600")
        editor.attributes('-topmost', True)
        
        ctk.CTkLabel(editor, text="Edit rules.yar", font=("Segoe UI", 16, "bold")).pack(pady=10)
        
        txt_edit = ctk.CTkTextbox(editor, font=("Consolas", 12), fg_color="#1e1e1e", text_color="#a0a0a0", wrap="none")
        txt_edit.pack(fill="both", expand=True, padx=10, pady=5)
        
        # Load existing rules
        if os.path.exists(YARA_RULES_FILE):
            try:
                with open(YARA_RULES_FILE, "r", encoding='utf-8') as f:
                    txt_edit.insert("1.0", f.read())
            except Exception as e:
                txt_edit.insert("1.0", f"// Error reading file: {e}")
        else:
            txt_edit.insert("1.0", "// No rules found. Write your YARA rules here.\n\nrule ExampleRule {\n    strings:\n        $a = \"malware\"\n    condition:\n        $a\n}")

        def save_rules():
            content = txt_edit.get("1.0", "end-1c")
            # Verify Syntax if YARA is available
            if YARA_AVAILABLE:
                try:
                    yara.compile(source=content)
                except yara.SyntaxError as e:
                    messagebox.showerror("Syntax Error", f"Cannot save! Invalid YARA syntax:\n\n{e}")
                    return
                except Exception as e:
                    messagebox.showerror("Error", f"Error compiling rules: {e}")
                    return
            
            # Save to file
            try:
                with open(YARA_RULES_FILE, "w", encoding='utf-8') as f:
                    f.write(content)
                messagebox.showinfo("Saved", f"Rules saved successfully to:\n{YARA_RULES_FILE}")
                editor.destroy()
            except Exception as e:
                messagebox.showerror("Save Error", f"Could not write to file: {e}")

        btn_frame = ctk.CTkFrame(editor, fg_color="transparent")
        btn_frame.pack(fill="x", pady=10, padx=10)
        
        ctk.CTkButton(btn_frame, text="Check Syntax & Save", fg_color=THEME["safe"], command=save_rules).pack(side="right", padx=5)
        ctk.CTkButton(btn_frame, text="Cancel", fg_color="#ef4444", command=editor.destroy).pack(side="right", padx=5)


    # --- TOOLKIT LOGIC ---
    def tool_defang(self):
        text = self.defang_input.get("1.0", "end-1c")
        res = text.replace(".", "[.]").replace("http", "hxxp")
        self.defang_output.delete("1.0", "end")
        self.defang_output.insert("1.0", res)

    def tool_refang(self):
        text = self.defang_input.get("1.0", "end-1c")
        res = text.replace("[.]", ".").replace("hxxp", "http")
        self.defang_output.delete("1.0", "end")
        self.defang_output.insert("1.0", res)

    def tool_b64(self, mode):
        text = self.b64_input.get("1.0", "end-1c").strip()
        try:
            if mode == "encode":
                res = base64.b64encode(text.encode('utf-8')).decode('utf-8')
            else:
                text += "=" * ((4 - len(text) % 4) % 4)
                res = base64.b64decode(text).decode('utf-8')
            
            self.b64_output.delete("1.0", "end")
            self.b64_output.insert("1.0", res)
        except Exception as e:
            self.b64_output.delete("1.0", "end")
            self.b64_output.insert("1.0", f"Error: {e}")

    # ----------------------------------------------------
    # --- LOGIC SECTIONS ---
    # ----------------------------------------------------

    def _create_context_menu(self):
        self.ctx_menu = tk.Menu(self, tearoff=0, bg="#2d2d2d", fg="white", activebackground=THEME["accent_color"])
        self.ctx_menu.add_command(label="Open VirusTotal Report", command=self.open_vt)
        self.ctx_menu.add_command(label="Open AbuseIPDB Report", command=self.open_abuse)
        self.ctx_menu.add_command(label="Open Shodan Report", command=self.open_shodan)
        self.ctx_menu.add_command(label="Open GreyNoise Report", command=self.open_greynoise)
        self.ctx_menu.add_command(label="Open OTX Report", command=self.open_otx) 
        self.ctx_menu.add_command(label="Open HIBP Report", command=self.open_hibp) 
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="✨ Generate AI Analysis", command=self.run_context_ai)
        self.ctx_menu.add_command(label="🌐 Deep WHOIS & DNS Analysis", command=self.show_whois_dns_window)
        self.ctx_menu.add_command(label="📷 View Screenshot", command=self.view_screenshot)
        self.ctx_menu.add_command(label="🔍 Open URLScan Report", command=self.open_urlscan)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="🆔 Get MD5/SHA256 (VT)", command=self.get_vt_hashes) 
        self.ctx_menu.add_command(label="Copy Indicator", command=self.copy_ioc)

    def show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.ctx_menu.post(event.x_root, event.y_root)

    # --- AI LOGIC ---
    def run_context_ai(self):
        if not AI_AVAILABLE:
            messagebox.showerror("Error", "OpenAI library not installed.\nRun: pip install openai")
            return
        
        key = self.api_keys["OPENAI_API_KEY"]
        if not key:
            messagebox.showinfo("API Key Missing", "Please add OPENAI_API_KEY in Settings.")
            return

        rec = self._get_sel_rec()
        if not rec:
            messagebox.showinfo("Selection", "Please select a row first.")
            return

        self.ai_win = ctk.CTkToplevel(self)
        self.ai_win.title(f"AI Security Analysis: {rec['IOC']}")
        self.ai_win.geometry("750x650")
        self.ai_win.attributes('-topmost', True)
        self.ai_win.configure(fg_color=THEME["bg_root"])
        
        ctk.CTkLabel(self.ai_win, text=f"🔍 Deep Analysis", font=("Segoe UI", 20, "bold"), text_color=THEME["accent_color"]).pack(pady=(20, 10))
        ctk.CTkLabel(self.ai_win, text=f"Target: {rec['IOC']}", font=("Segoe UI", 12, "bold"), text_color="#a0a0a0").pack(pady=(0, 10))
        
        self.ai_txt = ctk.CTkTextbox(self.ai_win, 
                                     font=("Segoe UI", 14), 
                                     fg_color="#2b2b2b", 
                                     text_color="white",
                                     wrap="word", 
                                     border_width=2,
                                     border_color="#334155")
        self.ai_txt.pack(fill="both", expand=True, padx=25, pady=20)
        self.ai_txt.insert("1.0", "🤖 AI Analyst is analyzing threat context and correlating data... Please wait.\n")

        threading.Thread(target=self._ai_thread_single_row, args=(key, rec), daemon=True).start()

    def _ai_thread_single_row(self, key, rec):
        try:
            client = OpenAI(api_key=key)
            
            context_str = f"""
            IOC: {rec['IOC']}
            Type: {rec['Type']}
            Verdict: {rec['Verdict']}
            VirusTotal Score: {rec['VT Score']}
            AbuseIPDB Score: {rec['Abuse Score']}
            Shodan Info: {rec.get('Shodan', 'N/A')}
            GreyNoise Info: {rec.get('Vendor/Details')} (Look for GreyNoise tags here)
            Details: {rec['Vendor/Details']}
            """

            prompt = f"""
            You are a Top-Tier SOC Analyst & Threat Hunter. 
            Investigate this IOC based on the provided intelligence:
            {context_str}

            Structure your response professionally (Use Bullet points):
            1. **Executive Summary**: Is this malicious? Confidence level?
            2. **Technical Analysis**: Break down the findings (VT detection ratio, GreyNoise context if any, Shodan exposure).
            3. **Actionable Recommendations**: Precise steps for the SOC team (e.g., "Block at perimeter", "Reset user credentials", "False Positive - Whitelist").
            
            Keep it concise but deep.
            """

            response = client.chat.completions.create(
                model="gpt-3.5-turbo",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=600
            )
            
            result = response.choices[0].message.content
            if self.winfo_exists():
                self.ai_txt.delete("1.0", "end")
                self.ai_txt.insert("1.0", result)
            
        except Exception as e:
            if self.winfo_exists():
                self.ai_txt.insert("end", f"\n[!] AI Error: {str(e)}")

    # --- FILE LOADER ---
    def load_from_file(self):
        file_path = filedialog.askopenfilename(filetypes=[("All Files", "*.*"), ("Text Files", "*.txt"), ("CSV Files", "*.csv"), ("Logs", "*.log")])
        if not file_path: return

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
            email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' 
            
            found_ips = re.findall(ip_pattern, content)
            found_domains = re.findall(domain_pattern, content)
            found_emails = re.findall(email_pattern, content) 
            
            unique_iocs = set(found_ips + found_domains + found_emails)
            final_iocs = [x for x in unique_iocs if not x.lower().endswith(('.exe', '.dll', '.zip', '.png', '.jpg'))]
            
            if final_iocs:
                self.input_textbox.delete("1.0", "end")
                self.input_textbox.insert("1.0", "\n".join(final_iocs))
                messagebox.showinfo("Import Successful", f"Extracted {len(final_iocs)} unique indicators from file.")
            else:
                messagebox.showinfo("No Data", "No valid IPs or Domains found in file.")
                
        except Exception as e:
            messagebox.showerror("Import Error", f"Failed to read file: {e}")

    # --- PDF REPORT ---
    def save_report_pdf(self):
        if not PDF_AVAILABLE:
            messagebox.showerror("Missing Library", "ReportLab is not installed.\nRun: pip install reportlab")
            return
        
        if not self.scan_results:
            messagebox.showinfo("No Data", "Nothing to export.")
            return

        file_path = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF Documents", "*.pdf")])
        if not file_path: return

        try:
            doc = SimpleDocTemplate(file_path, pagesize=landscape(A4))
            styles = getSampleStyleSheet()
            elements = []

            title = Paragraph(f"Threat Intelligence Report", styles['Title'])
            subtitle = Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Heading2'])
            elements.append(title)
            elements.append(subtitle)
            elements.append(Spacer(1, 20))

            total = len(self.scan_results)
            malicious = sum(1 for r in self.scan_results if r["Verdict"] in ["MALICIOUS", "CRITICAL", "LEAKED"])
            clean = total - malicious
            
            summary_text = f"""
            <b>Executive Summary:</b><br/>
            Total Indicators Scanned: {total}<br/>
            <font color='red'>Malicious / Leaked: {malicious}</font><br/>
            <font color='green'>Clean / Safe: {clean}</font>
            """
            elements.append(Paragraph(summary_text, styles['Normal']))
            elements.append(Spacer(1, 20))

            table_data = [['Time', 'IOC', 'Type', 'Country', 'Verdict', 'VT', 'Abuse', 'Shodan', 'Details']]
            
            for rec in self.scan_results:
                row = [
                    rec["Time"],
                    Paragraph(rec["IOC"], styles["BodyText"]), 
                    rec["Type"],
                    rec["Country"],
                    rec["Verdict"],
                    rec["VT Score"],
                    rec["Abuse Score"],
                    Paragraph(rec.get("Shodan", "-"), styles["BodyText"]), 
                    Paragraph(rec["Vendor/Details"][:100], styles["BodyText"]) 
                ]
                table_data.append(row)

            table = Table(table_data, colWidths=[45, 130, 45, 45, 70, 35, 45, 100, 200])
            
            style_commands = [
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
            ]

            for i, rec in enumerate(self.scan_results):
                row_idx = i + 1 
                if rec["Verdict"] in ["CRITICAL", "MALICIOUS", "RISKY PORTS", "LEAKED"]:
                    style_commands.append(('BACKGROUND', (0, row_idx), (-1, row_idx), colors.Color(1, 0.8, 0.8)))
                elif rec["Verdict"] == "INTERNAL":
                    style_commands.append(('BACKGROUND', (0, row_idx), (-1, row_idx), colors.Color(0.8, 0.9, 1)))

            table.setStyle(TableStyle(style_commands))
            elements.append(table)

            doc.build(elements)
            messagebox.showinfo("Success", f"Report saved successfully:\n{file_path}")
            webbrowser.open(file_path)

        except Exception as e:
            messagebox.showerror("Export Error", f"Failed to generate PDF: {e}")

    # --- WHOIS & DNS LOGIC ---
    def show_whois_dns_window(self):
        if not WHOIS_AVAILABLE:
            messagebox.showerror("Error", "Required libraries not installed.\nRun: pip install python-whois dnspython")
            return

        r = self._get_sel_rec()
        if not r: return
        ioc = r["IOC"]
        ioc_type = r["Type"]

        target = ioc
        if ioc_type == "URL/DOM":
            target = urlparse(ioc).netloc if "://" in ioc else ioc.split("/")[0]
        elif ioc_type == "EMAIL":
            target = ioc.split("@")[1] 
        
        win = ctk.CTkToplevel(self)
        win.title(f"Deep Analysis: {target}")
        win.geometry("600x500")
        win.configure(fg_color=THEME["bg_root"])
        win.attributes('-topmost', True)
        win.after(200, lambda: win.attributes('-topmost', False))
        
        txt = ctk.CTkTextbox(win, font=("Consolas", 12), fg_color="#1e1e1e", text_color="#00ff00")
        txt.pack(fill="both", expand=True, padx=10, pady=10)
        
        txt.insert("end", f"[*] Analyzing: {target}...\n")
        txt.insert("end", "-"*40 + "\n")

        def run_lookup():
            try:
                if not self.winfo_exists(): return
                txt.insert("end", "[+] Fetching WHOIS data...\n")
                try:
                    w = whois.whois(target)
                    txt.insert("end", f"   Registrar: {w.registrar}\n")
                    txt.insert("end", f"   Creation Date: {w.creation_date}\n")
                    txt.insert("end", f"   Expiration Date: {w.expiration_date}\n")
                    txt.insert("end", f"   Emails: {w.emails}\n")
                    if w.org: txt.insert("end", f"   Org: {w.org}\n")
                except Exception as e:
                    txt.insert("end", f"   [!] WHOIS Failed: {str(e)[:50]}...\n")

                txt.insert("end", "\n")

                txt.insert("end", "[+] Fetching DNS Records...\n")
                resolver = dns.resolver.Resolver()
                for rtype in ['A', 'MX', 'TXT', 'NS']:
                    try:
                        answers = resolver.resolve(target, rtype)
                        txt.insert("end", f"   {rtype} Records:\n")
                        for rdata in answers:
                            txt.insert("end", f"     - {rdata.to_text()}\n")
                    except: pass
                
                txt.insert("end", "\n[V] Analysis Complete.")
                
            except Exception as e:
                pass

        threading.Thread(target=run_lookup, daemon=True).start()

    # --- FILTERS LOGIC ---
    def apply_filters(self, *args):
        if not self.winfo_exists(): return
        query = self.search_var.get().lower()
        critical_only = self.filter_critical_only.get()
        f_vt = self.filter_vt.get()
        f_abuse = self.filter_abuse.get()
        f_shodan = self.filter_shodan.get()
        
        any_source_active = f_vt or f_abuse or f_shodan

        self.tree["displaycolumns"] = self.all_columns 

        for item in self.tree.get_children(): self.tree.delete(item)

        for rec in self.scan_results:
            text_match = query in rec["IOC"].lower() or query in rec["Country"].lower() or query in rec["Vendor/Details"].lower() or query in rec["Network"].lower()
            if not text_match: continue

            is_critical = rec["Verdict"] in ["CRITICAL", "MALICIOUS", "RISKY PORTS", "LEAKED"]
            if critical_only and not is_critical: continue

            if any_source_active:
                has_relevant_data = False
                if f_vt and rec["VT Score"] not in ["-", "0"]: has_relevant_data = True
                if f_abuse and rec["Abuse Score"] not in ["-", "0%"]: has_relevant_data = True
                if f_shodan and rec["Shodan"] not in ["-", "Not found", "Shodan Error"]: has_relevant_data = True
                if not has_relevant_data: continue

            val_vt = rec["VT Score"]
            val_abuse = rec["Abuse Score"]
            val_shodan = rec["Shodan"]

            if any_source_active:
                if not f_vt: val_vt = ""        
                if not f_abuse: val_abuse = "" 
                if not f_shodan: val_shodan = "" 

            tag = "safe"
            if rec["Verdict"] in ["CRITICAL", "MALICIOUS", "LEAKED"]: tag = "critical"
            elif rec["Verdict"] == "SUSPICIOUS": tag = "medium"
            elif rec["Verdict"] == "RISKY PORTS": tag = "high"
            elif rec["Verdict"] == "INTERNAL": tag = "info"

            values = (rec["Time"], rec["IOC"], rec["Type"], rec["Country"], rec["Network"], rec["Verdict"], 
                      rec["Vendor/Details"], val_shodan, val_vt, val_abuse, rec["Domain Age"])
            self.tree.insert("", 0, values=values, tags=(tag,))

    # --- DASHBOARD ---
    def open_dashboard_window(self):
        if self.dash_window is not None and self.dash_window.winfo_exists():
            self.dash_window.lift()
            self.dash_window.focus_force()
            return

        if not self.scan_results:
            messagebox.showinfo("No Data", "Please run a scan first.", parent=self)
            return
            
        self.dash_window = ctk.CTkToplevel(self)
        self.dash_window.title("Analytics Dashboard")
        self.dash_window.geometry("1000x600")
        self.dash_window.configure(fg_color=THEME["bg_root"])
        
        self.dash_window.lift() 
        self.dash_window.attributes('-topmost', True) 
        self.dash_window.after(200, lambda: self.dash_window.attributes('-topmost', False))
        self.dash_window.focus_force()

        verdicts = [r["Verdict"] for r in self.scan_results]
        countries = [r["Country"] for r in self.scan_results if r["Country"] != "-"]
        v_counts = Counter(verdicts)
        c_counts = Counter(countries)

        figure, (ax1, ax2) = plt.subplots(1, 2, figsize=(10, 5), facecolor=THEME["bg_container"])
        
        if v_counts:
            labels = list(v_counts.keys())
            sizes = list(v_counts.values())
            colors = []
            for l in labels:
                if l in ["CRITICAL", "LEAKED"]: colors.append("#b91c1c")
                elif l == "MALICIOUS": colors.append("#ef4444")
                elif l in ["SUSPICIOUS", "medium"]: colors.append("#f59e0b")
                elif l in ["CLEAN", "safe"]: colors.append("#10b981")
                else: colors.append("#64748b")

            wedges, texts, autotexts = ax1.pie(sizes, labels=labels, autopct='%1.1f%%', colors=colors, startangle=90)
            for t in texts + autotexts: t.set_color("white")
            ax1.set_title("Verdict Distribution", color="white")
            ax1.set_facecolor(THEME["bg_container"])
        
        if c_counts:
            top_c = c_counts.most_common(5)
            ax2.bar([x[0] for x in top_c], [x[1] for x in top_c], color="#3b82f6")
            ax2.set_title("Top Countries", color="white")
            ax2.tick_params(colors="white")
            ax2.set_facecolor(THEME["bg_container"])
            for spine in ax2.spines.values(): spine.set_color("white")

        canvas = FigureCanvasTkAgg(figure, master=self.dash_window)
        canvas.draw()
        canvas.get_tk_widget().pack(fill="both", expand=True, padx=20, pady=20)

    # --- URLSCAN & SCREENSHOT ---
    def view_screenshot(self):
        r = self._get_sel_rec()
        key = self.api_keys["URLSCAN_API_KEY"]
        
        if not key:
            messagebox.showinfo("API Key Required", "To view screenshots inside the app, please add your URLScan API Key in Settings.\n\nWithout a key, use 'Open URLScan Report'.", parent=self)
            return

        if not r or not r.get("Screenshot_URL"):
            messagebox.showinfo("No Screenshot", "No screenshot found for this item.", parent=self)
            return
        
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0',
                'API-Key': key
            }
            response = requests.get(r["Screenshot_URL"], headers=headers, timeout=10)
            
            if response.status_code == 200:
                img_data = response.content
                img = Image.open(BytesIO(img_data))
                img.thumbnail((800, 600))
                tk_img = ImageTk.PhotoImage(img)
                
                top = ctk.CTkToplevel(self)
                top.title(f"Screenshot: {r['IOC']}")
                top.geometry(f"{img.width+40}x{img.height+40}")
                top.attributes('-topmost', True)
                top.after(200, lambda: top.attributes('-topmost', False))
                top.focus_force()
                lbl = tk.Label(top, image=tk_img, bg="black")
                lbl.image = tk_img 
                lbl.pack(expand=True, fill="both")
            else:
                messagebox.showerror("Error", f"Failed to download image.\nStatus Code: {response.status_code}", parent=self)
        except Exception as e:
            messagebox.showerror("Error", f"Error displaying image: {e}", parent=self)

    def open_urlscan(self):
        r = self._get_sel_rec()
        if r and r.get("Link_URLScan"): webbrowser.open(r["Link_URLScan"])
        else: webbrowser.open(f"https://urlscan.io/search/#{r['IOC']}")

    # --- OPEN GREYNOISE (Action) ---
    def open_greynoise(self):
        r = self._get_sel_rec()
        if r: webbrowser.open(f"https://viz.greynoise.io/ip/{r['IOC']}")
    
    # --- NEW OTX FUNCTION ---
    def open_otx(self):
        r = self._get_sel_rec()
        if r and r.get("Link_OTX"): webbrowser.open(r["Link_OTX"])
        elif r: webbrowser.open(f"https://otx.alienvault.com/browse?q={r['IOC']}")
    
    # --- NEW HIBP FUNCTION ---
    def open_hibp(self):
        r = self._get_sel_rec()
        if r: webbrowser.open(f"https://haveibeenpwned.com/account/{r['IOC']}")

    def copy_ioc(self):
        r = self._get_sel_rec()
        if r:
            self.clipboard_clear()
            self.clipboard_append(r["IOC"])

    def save_report_csv(self):
        if not self.scan_results: return
        fn = f"report_{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
        try:
            headers = ["Time", "IOC", "Type", "Country", "Network/Domain", "Verdict", "Vendor/Details", "Shodan Data", "VT Score", "Abuse Score", "Domain Age", "Link VT", "Link URLScan"]
            with open(fn, 'w', newline='', encoding='utf-8-sig') as f:
                w = csv.DictWriter(f, fieldnames=headers)
                w.writeheader()
                for i in self.scan_results: 
                    row = i.copy()
                    row["Shodan Data"] = i.get("Shodan", "")
                    row["Network/Domain"] = i.get("Network", "-")
                    w.writerow({k: row.get(k,"") for k in headers})
            messagebox.showinfo("Export", f"Saved: {os.path.abspath(fn)}", parent=self)
        except Exception as e: messagebox.showerror("Error", str(e), parent=self)

    def start_scan(self):
        if not any(self.api_keys.values()):
            messagebox.showinfo("Tip", "Consider adding API Keys in Settings for full results.", parent=self)
        txt = self.input_textbox.get("1.0", "end-1c")
        iocs = [x.strip() for x in re.split(r'[,\s\n]+', txt) if x.strip()]
        if not iocs: return
        self.status_label.configure(text="● SCANNING...", text_color=THEME["high"])
        self.progress_bar.set(0) 
        threading.Thread(target=self._run_logic, args=(iocs,), daemon=True).start()

    # --- MULTI-THREADED LOGIC ---
    def _run_logic(self, iocs):
        if not self.winfo_exists(): return
        total = len(iocs)
        completed = 0
        max_workers = 10  # כמות הסריקות במקביל

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_ioc = {executor.submit(self._analyze, ioc): ioc for ioc in iocs}
            
            for ioc in iocs:
                self._log_history(ioc)

            for future in concurrent.futures.as_completed(future_to_ioc):
                if not self.winfo_exists(): return
                ioc = future_to_ioc[future]
                try:
                    future.result()
                except Exception as e:
                    print(f"Error analyzing {ioc}: {e}")
                
                completed += 1
                progress_val = completed / total
                self.after(0, lambda v=progress_val: self.progress_bar.set(v) if self.winfo_exists() else None)

        if self.winfo_exists():
            self.after(0, lambda: self.status_label.configure(text="● ANALYSIS COMPLETE", text_color=THEME["safe"]))

    def _get_reverse_dns(self, ip):
        try: return socket.gethostbyaddr(ip)[0]
        except: return None
    
    # --- CORE ---
    def _log_history(self, ioc):
        try:
            with open(HISTORY_FILE, "a", encoding="utf-8") as f:
                f.write(f"[{datetime.now()}] {ioc}\n")
        except: pass

    def clear_all(self):
        for i in self.tree.get_children(): self.tree.delete(i)
        self.scan_results = []
        self.status_label.configure(text="● WORKSPACE CLEARED", text_color=THEME["text_secondary"])
        self.progress_bar.set(0)

    def sort_column(self, col, reverse):
        l = [(self.tree.set(k, col), k) for k in self.tree.get_children('')]
        l.sort(reverse=reverse)
        for index, (val, k) in enumerate(l): self.tree.move(k, '', index)
        self.tree.heading(col, command=lambda: self.sort_column(col, not reverse))

    def on_double_click(self, event): self.open_vt()

    def _get_sel_rec(self):
        sel = self.tree.selection()
        if not sel: return None
        ioc = self.tree.item(sel[0], 'values')[1]
        return next((r for r in self.scan_results if r["IOC"] == ioc), None)

    def open_vt(self):
        r = self._get_sel_rec()
        if r and r["Link_VT"]: webbrowser.open(r["Link_VT"])
    def open_abuse(self):
        r = self._get_sel_rec()
        if r and r["Link_Abuse"]: webbrowser.open(r["Link_Abuse"])
    def open_shodan(self):
        r = self._get_sel_rec()
        if r and r.get("Link_Shodan"): webbrowser.open(r.get("Link_Shodan"))

    # --- CORE ANALYSIS (CACHE ENABLED) ---
    def _analyze(self, ioc):
        if not self.winfo_exists(): return
        cached_rec = self.cache_manager.get(ioc)
        if cached_rec:
            cached_rec["Time"] = datetime.now().strftime("%H:%M:%S")
            if "(Cached)" not in cached_rec["Vendor/Details"]:
                 cached_rec["Vendor/Details"] += " (Cached)"
            self._add_ui(cached_rec)
            return

        rec = {k: "-" for k in ["Time","IOC","Type","Country","Network","Verdict","Vendor/Details","Shodan","VT Score","Abuse Score","GN","Domain Age","Link_VT","Link_Abuse","Link_Shodan","Link_URLScan","Screenshot_URL", "Link_OTX"]}
        rec["Time"] = datetime.now().strftime("%H:%M:%S")
        rec["IOC"] = ioc
        
        email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        
        if len(ioc) in (32,40,64) and re.fullmatch(r'[0-9a-fA-F]+', ioc): rec["Type"] = "HASH"
        elif re.fullmatch(r'^\d{1,3}(\.\d{1,3}){3}$', ioc): rec["Type"] = "IP"
        elif re.match(email_regex, ioc): rec["Type"] = "EMAIL" 
        else: rec["Type"] = "URL/DOM"

        if rec["Type"] == "IP":
            try:
                if ipaddress.ip_address(ioc).is_private:
                    rec["Verdict"] = "INTERNAL"
                    rec["Vendor/Details"] = "OPSEC: Private IP"
                    self._add_ui(rec)
                    return
            except: pass
        elif rec["Type"] == "URL/DOM":
             try:
                 clean_host = ioc.replace("http://","").replace("https://","").split("/")[0].split(":")[0]
                 if ipaddress.ip_address(clean_host).is_private:
                     rec["Verdict"] = "INTERNAL"
                     rec["Vendor/Details"] = "OPSEC: Private IP Host"
                     self._add_ui(rec)
                     return
             except: pass

        vt_stats, vt_vendors = {"malicious": 0}, []
        
        if rec["Type"] == "HASH":
            endpoint = f"files/{ioc}"
            gui_link = f"file/{ioc}"
        elif rec["Type"] == "IP":
            endpoint = f"ip_addresses/{ioc}"
            gui_link = f"ip-address/{ioc}"
        elif rec["Type"] == "EMAIL":
             domain = ioc.split("@")[1]
             endpoint = f"domains/{domain}"
             gui_link = f"domain/{domain}"
        elif "/" in ioc: 
            url_id = base64.urlsafe_b64encode(ioc.encode()).decode().strip('=')
            endpoint = f"urls/{url_id}"
            gui_link = f"url/{url_id}"
        else: 
            endpoint = f"domains/{ioc}"
            gui_link = f"domain/{ioc}"

        rec["Link_VT"] = f"https://www.virustotal.com/gui/{gui_link}"

        vt_k = self.api_keys["VT_API_KEY"]
        if vt_k and rec["Type"] != "EMAIL": 
            try:
                time.sleep(0.5) 
                r = requests.get(f"https://www.virustotal.com/api/v3/{endpoint}", headers={"x-apikey": vt_k})
                
                if r.status_code == 200:
                    data = r.json().get("data",{}).get("attributes",{})
                    vt_stats = data.get("last_analysis_stats", {})
                    rec["Country"] = data.get("country", "-")
                    if data.get("as_owner"): rec["Network"] = data.get("as_owner")
                    for k,v in data.get("last_analysis_results", {}).items():
                        if v["category"] in ["malicious", "suspicious"]: vt_vendors.append(k)
                else:
                    print(f"[VT Error] {r.status_code}: {r.text}") 
            except Exception as e:
                print(f"[VT Exception] {e}")
        rec["VT Score"] = str(vt_stats.get("malicious", 0))

        abuse_score = 0
        ab_k = self.api_keys["ABUSE_API_KEY"]
        if rec["Type"] == "IP" and ab_k:
            try:
                r = requests.get("https://api.abuseipdb.com/api/v2/check", headers={"Key": ab_k, "Accept": "application/json"}, params={'ipAddress':ioc,'maxAgeInDays':'90'})
                if r.status_code == 200:
                    d = r.json().get("data",{})
                    abuse_score = d.get("abuseConfidenceScore", 0)
                    rec["Abuse Score"] = f"{abuse_score}%"
                    rec["Link_Abuse"] = f"https://www.abuseipdb.com/check/{ioc}"
                    if rec["Country"] == "-": rec["Country"] = d.get("countryCode", "-")
                    if rec["Network"] == "-" and d.get("isp"): rec["Network"] = d.get("isp")
            except: pass
            
            if rec["Network"] == "-":
                ptr = self._get_reverse_dns(ioc)
                if ptr: rec["Network"] = ptr

        sh_k = self.api_keys["SHODAN_API_KEY"]
        if rec["Type"] == "IP" and sh_k:
            try:
                r = requests.get(f"https://api.shodan.io/shodan/host/{ioc}?key={sh_k}", timeout=5)
                if r.status_code == 200:
                    d = r.json()
                    ports = d.get('ports', [])
                    rec["Shodan"] = f"Ports: {', '.join(map(str, ports[:5]))}"
                    rec["Link_Shodan"] = f"https://www.shodan.io/host/{ioc}"
            except: pass

        urlscan_malicious = False
        us_k = self.api_keys["URLSCAN_API_KEY"]
        if rec["Type"] in ["URL/DOM", "IP"]:
            if us_k:
                try:
                    q = f"domain:{ioc}" if rec["Type"] == "URL/DOM" else f"ip:{ioc}"
                    r = requests.get(f"https://urlscan.io/api/v1/search/?q={q}&size=1", headers={"API-Key": us_k, "Content-Type": "application/json"}, timeout=5)
                    if r.status_code == 200:
                        results = r.json().get("results", [])
                        if results:
                            last_scan = results[0]
                            scan_id = last_scan.get("_id")
                            rec["Link_URLScan"] = f"https://urlscan.io/result/{scan_id}/"
                            rec["Screenshot_URL"] = last_scan.get("screenshot", "")
                            verdicts = last_scan.get("verdicts", {})
                            if verdicts.get("overall", {}).get("malicious") or verdicts.get("urlscan", {}).get("malicious"): 
                                urlscan_malicious = True
                except: pass

        gn_k = self.api_keys["GREYNOISE_API_KEY"]
        if rec["Type"] == "IP" and gn_k:
            try:
                r = requests.get(f"https://api.greynoise.io/v3/community/{ioc}", headers={"key": gn_k})
                if r.status_code == 200:
                    data = r.json()
                    rec["GN"] = data.get("classification", "unknown")
            except: pass
        
        otx_k = self.api_keys["OTX_API_KEY"]
        otx_pulses = 0
        if otx_k:
            otx_type = ""
            if rec["Type"] == "IP": otx_type = "IPv4"
            elif rec["Type"] == "HASH": otx_type = "file"
            elif rec["Type"] == "URL/DOM": otx_type = "domain"

            if otx_type:
                try:
                    lookup_val = ioc
                    if otx_type == "domain" and "://" in ioc:
                        lookup_val = urlparse(ioc).netloc
                        
                    url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{lookup_val}/general"
                    r = requests.get(url, headers={"X-OTX-API-KEY": otx_k}, timeout=5)
                    
                    if r.status_code == 200:
                        data = r.json()
                        otx_pulses = data.get("pulse_info", {}).get("count", 0)
                        rec["Link_OTX"] = f"https://otx.alienvault.com/indicator/{otx_type}/{lookup_val}"
                except Exception as e:
                    print(f"OTX Error: {e}")
        
        hibp_k = self.api_keys["HIBP_API_KEY"]
        hibp_leaks = []
        if rec["Type"] == "EMAIL" and hibp_k:
            try:
                time.sleep(1.6) 
                url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{ioc}?truncateResponse=true"
                headers = {
                    "hibp-api-key": hibp_k,
                    "user-agent": "ThreatIntelPlatform-V2"
                }
                r = requests.get(url, headers=headers, timeout=10)
                
                if r.status_code == 200:
                    leaks = r.json()
                    hibp_leaks = [leak["Name"] for leak in leaks]
                elif r.status_code == 404:
                    pass
                elif r.status_code == 401:
                    print("HIBP Error: Bad API Key")
                elif r.status_code == 429:
                    print("HIBP Error: Rate Limit")
            except Exception as e:
                print(f"HIBP Exception: {e}")

        age_days = -1
        if (rec["Type"] == "URL/DOM" or rec["Type"] == "EMAIL") and vt_k:
            dom = ioc
            if rec["Type"] == "EMAIL": dom = ioc.split("@")[1]
            elif "://" in dom: dom = urlparse(dom).netloc
            
            try:
                r = requests.get(f"https://www.virustotal.com/api/v3/domains/{dom}", headers={"x-apikey": vt_k})
                if r.status_code == 200:
                    dt = r.json().get("data",{}).get("attributes",{}).get("creation_date")
                    if dt:
                        age_days = (datetime.now() - datetime.fromtimestamp(dt)).days
                        rec["Domain Age"] = f"{age_days} days"
            except: pass

        final_verdict = "CLEAN"
        details_list = []

        if abuse_score > 70: final_verdict = "CRITICAL"
        elif abuse_score > 40 and final_verdict == "CLEAN": final_verdict = "SUSPICIOUS"
        if abuse_score > 0: details_list.append(f"Abuse: {abuse_score}%")

        vt_count = int(rec["VT Score"])
        if vt_count > 0:
            if final_verdict != "CRITICAL": final_verdict = "MALICIOUS"

        if urlscan_malicious:
            final_verdict = "CRITICAL"
            details_list.append("URLScan: Malicious")

        if age_days != -1 and age_days < 30:
            final_verdict = "NEW DOMAIN"
            details_list.append(f"Age: {age_days} days")

        if rec["Shodan"] and rec["Shodan"] != "-" and "Not found" not in rec["Shodan"]:
            risky = [3389, 445, 23, 21]
            for p in risky:
                if str(p) in rec["Shodan"]:
                    if final_verdict == "CLEAN": final_verdict = "RISKY PORTS"
                    details_list.append("Risky Ports")
                    break
        
        if rec.get("GN") and rec["GN"] not in ["-", "unknown"]:
             details_list.append(f"GreyNoise: {rec['GN']}")
             
        if otx_pulses > 0:
            details_list.append(f"OTX: {otx_pulses} Pulses")

        if hibp_leaks:
            final_verdict = "LEAKED"
            leak_count = len(hibp_leaks)
            display_leaks = ", ".join(hibp_leaks[:3])
            if leak_count > 3: display_leaks += f" +{leak_count-3} more"
            details_list.append(f"Pwned in: {display_leaks}")

        rec["Verdict"] = final_verdict
        rec["Vendor/Details"] = " | ".join(details_list) if details_list else "No significant threats"
        
        self.cache_manager.save(ioc, rec)

        self._add_ui(rec)

    def _add_ui(self, rec):
        if not self.winfo_exists(): return
        self.scan_results.append(rec)
        self.after(0, self.apply_filters)

    def get_vt_hashes(self):
        rec = self._get_sel_rec()
        if not rec:
            messagebox.showinfo("Selection", "Please select a row first.")
            return

        key = self.api_keys["VT_API_KEY"]
        if not key:
            messagebox.showinfo("Error", "VirusTotal API Key missing.")
            return

        threading.Thread(target=self._run_vt_hash_lookup, args=(rec["IOC"], key), daemon=True).start()

    def _run_vt_hash_lookup(self, ioc, key):
        try:
            url = f"https://www.virustotal.com/api/v3/files/{ioc}"
            headers = {"x-apikey": key}
            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json().get("data", {}).get("attributes", {})
                md5 = data.get("md5", "N/A")
                sha1 = data.get("sha1", "N/A")
                sha256 = data.get("sha256", "N/A")

                msg = f"Original IOC: {ioc}\n\nMD5:\n{md5}\n\nSHA1:\n{sha1}\n\nSHA256:\n{sha256}"
                messagebox.showinfo("VirusTotal Hashes", msg)
            elif response.status_code == 404:
                messagebox.showwarning("VT Error", "File/Hash not found in VirusTotal database.")
            else:
                messagebox.showerror("VT Error", f"API Error: {response.status_code}\nMay not be a file hash.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    # ==============================================================================
    # --- PRO SANDBOX TAB LOGIC (Revamped for Professional Use) ---
    # ==============================================================================

    def sb_select_file(self):
        file_path = filedialog.askopenfilename(title="Select Suspicious File")
        if not file_path: return
        self.current_sb_file = file_path
        self.sb_file_label.configure(text=os.path.basename(file_path))
        self.manual_hash_entry.delete(0, "end") 

    def sb_run_investigation(self):
        manual_hash = self.manual_hash_entry.get().strip()
        
        if manual_hash:
            self.current_sha256 = manual_hash
            self.sb_log_local(f"\n🔍 ANALYZING HASH: {manual_hash}")
            self.sb_log_local("-" * 30)
            
            self.sb_enable_buttons(manual_hash)
            threading.Thread(target=self._sb_cloud_check, args=(manual_hash,), daemon=True).start()
            
        elif self.current_sb_file:
            filename = os.path.basename(self.current_sb_file)
            self.sb_log_local(f"\n📁 ANALYZING FILE: {filename}")
            self.sb_log_local("-" * 30)
            
            threading.Thread(target=self._sb_local_analysis, args=(self.current_sb_file,), daemon=True).start()
            
        else:
            messagebox.showwarning("Input Error", "Please select a file OR enter a SHA256 hash.")

    def _analyze_pe_file(self, file_path):
        if not PEFILE_AVAILABLE:
            self.sb_log_local("\n[!] 'pefile' library not found. Skipping PE analysis.\n    Run: pip install pefile")
            return

        try:
            pe = pefile.PE(file_path)
            self.sb_log_local("\n" + "="*30)
            self.sb_log_local("🛡️ PE HEADER ANALYSIS", "ioc")
            self.sb_log_local("="*30)

            ts = pe.FILE_HEADER.TimeDateStamp
            dt = datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M:%S')
            self.sb_log_local(f"Compilation Time: {dt}")

            self.sb_log_local(f"Sections: {len(pe.sections)}")

            suspicious_apis = ["VirtualAlloc", "CreateRemoteThread", "WriteProcessMemory", "ShellExecute", "UrlDownloadToFile", "InternetOpen"]
            found = []
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in entry.imports:
                        if imp.name and imp.name.decode() in suspicious_apis:
                            found.append(imp.name.decode())

            if found:
                self.sb_log_local("\n[!] SUSPICIOUS APIs DETECTED:", "crit")
                for api in set(found):
                    self.sb_log_local(f"    - {api}", "crit")
            else:
                self.sb_log_local("\n[i] No obvious high-risk APIs found.")

        except pefile.PEFormatError:
            pass 
        except Exception as e:
            self.sb_log_local(f"[!] PE Analysis Error: {e}")

    def _run_yara_scan(self, file_path):
        if not YARA_AVAILABLE:
            self.sb_log_local("\n[!] 'yara-python' not installed. Skipping YARA scan.\n    Run: pip install yara-python")
            return

        if not os.path.exists(YARA_RULES_FILE):
            self.sb_log_local(f"\n[!] YARA Rules file not found: {YARA_RULES_FILE}")
            self.sb_log_local("    Please create a 'rules.yar' file in the app folder.")
            return

        self.sb_log_local("\n" + "="*30)
        self.sb_log_local("🦠 YARA SCANNER", "ioc")
        self.sb_log_local("="*30)

        try:
            rules = yara.compile(filepath=YARA_RULES_FILE)
            matches = rules.match(file_path)
            
            if matches:
                self.sb_log_local(f"\n[!!!] MALWARE MATCHES FOUND: {len(matches)}", "crit")
                for match in matches:
                    self.sb_log_local(f"  ► Rule: {match.rule}", "yara_match")
                    if match.tags:
                        self.sb_log_local(f"    Tags: {', '.join(match.tags)}")
            else:
                self.sb_log_local("\n[V] No YARA matches found (Clean based on current rules).", "safe")

        except Exception as e:
            self.sb_log_local(f"\n[!] YARA Error: {e}")

    def _sb_local_analysis(self, file_path):
        try:
            self.sb_log_local("[*] Calculating Crypto Hashes...")
            md5 = hashlib.md5()
            sha1 = hashlib.sha1()
            sha256 = hashlib.sha256()
            
            with open(file_path, "rb") as f:
                data = f.read()
                md5.update(data)
                sha1.update(data)
                sha256.update(data)
            
            f_md5 = md5.hexdigest()
            f_sha1 = sha1.hexdigest()
            f_sha256 = sha256.hexdigest()
            self.current_sha256 = f_sha256

            out =  f"MD5:    {f_md5}\n"
            out += f"SHA1:   {f_sha1}\n"
            out += f"SHA256: {f_sha256}\n"
            out += "-" * 40 + "\n"
            self.sb_log_local(out)
            
            self.after(0, lambda: self.sb_enable_buttons(f_sha256))

            self.sb_log_local("[*] Calculating Entropy...")
            entropy = self._calculate_entropy(data)
            ent_msg = f"Entropy: {entropy:.4f}"
            if entropy > 7.0: ent_msg += " [!] HIGH (Likely Packed/Encrypted)"
            else: ent_msg += " [OK] Normal"
            self.sb_log_local(ent_msg + "\n")

            self._analyze_pe_file(file_path)

            self._run_yara_scan(file_path)

            self.sb_log_local("\n[*] Extracting Strings & IOCs...")
            try:
                chars = r"A-Za-z0-9/\-:.,_$%"
                shortest = 4
                regexp = b'[%s]{%d,}' % (chars.encode(), shortest)
                pattern = re.compile(regexp)
                strings = [s.decode() for s in pattern.findall(data)]
                
                ipv4s = set(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', "\n".join(strings)))
                urls = set(re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', "\n".join(strings)))
                
                self.sb_log_local(f"[i] Total Strings Found: {len(strings)}")
                
                if ipv4s or urls:
                    self.sb_log_local("\n" + "="*30)
                    self.sb_log_local("📍 EXTRACTED ARTIFACTS (IOCs)", "ioc")
                    self.sb_log_local("="*30)
                    
                    if ipv4s:
                        self.sb_log_local("--- IPs ---", "ioc")
                        for ip in list(ipv4s)[:20]: self.sb_log_local(ip)
                    
                    if urls:
                        self.sb_log_local("--- URLs ---", "ioc")
                        for u in list(urls)[:20]: self.sb_log_local(u)
                    
                    self.sb_log_local("\n[Tip] Select text above to copy.")
                
            except Exception as e:
                self.sb_log_local(f"[!] String Error: {e}")

            threading.Thread(target=self._sb_cloud_check, args=(f_sha256,), daemon=True).start()

        except Exception as e:
            self.sb_log_local(f"\n[!] Critical Error: {e}")

    def _calculate_entropy(self, data):
        if not data: return 0
        entropy = 0
        for x in range(256):
            p_x = float(data.count(bytes([x]))) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log(p_x, 2)
        return entropy

    def _sb_cloud_check(self, file_hash):
        if not self.winfo_exists(): return
        self.sb_log_cloud(f"\n☁️ CHECKING HASH: {file_hash}")
        self.sb_log_cloud("[*] Querying VirusTotal API...")
        
        key = self.api_keys["VT_API_KEY"]
        if not key:
            self.sb_log_cloud("[!] No VT API Key configured.")
            return

        try:
            url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            headers = {"x-apikey": key}
            r = requests.get(url, headers=headers)
            
            if r.status_code == 200:
                attr = r.json()['data']['attributes']
                stats = attr['last_analysis_stats']
                
                mal = stats['malicious']
                total = sum(stats.values())
                
                self.sb_log_cloud("\n" + "="*30)
                if mal > 0:
                    self.sb_log_cloud(f"DETECTION: {mal}/{total}", "crit")
                else:
                    self.sb_log_cloud(f"DETECTION: {mal}/{total}", "safe")
                self.sb_log_cloud("="*30)
                
                if 'tags' in attr:
                    self.sb_log_cloud(f"Tags: {', '.join(attr['tags'][:5])}")
                
                if 'names' in attr and attr['names']:
                    self.sb_log_cloud(f"Common Name: {attr['names'][0]}")

                # --- VIRUSTOTAL CROWDSOURCED YARA ---
                vt_yara = attr.get('crowdsourced_yara_results', [])
                if vt_yara:
                    self.sb_log_cloud("\n[!] VT Community YARA Matches:", "crit")
                    for rule in vt_yara:
                        r_name = rule.get('rule_name', 'Unknown')
                        r_source = rule.get('source', 'Unknown source')
                        r_desc = rule.get('description', '')
                        
                        self.sb_log_cloud(f"  ► {r_name}", "high")
                        self.sb_log_cloud(f"    Source: {r_source}")
                        if r_desc:
                            self.sb_log_cloud(f"    Info: {r_desc}")
                else:
                    self.sb_log_cloud("\n[i] No VT YARA matches reported.")

                if mal > 0:
                    self.sb_log_cloud("\n[+] Vendor Hits:")
                    c = 0
                    for k,v in attr['last_analysis_results'].items():
                        if v['category'] == 'malicious':
                            self.sb_log_cloud(f" - {k}: {v['result']}", "crit")
                            c+=1
                            if c>=5: break
            elif r.status_code == 404:
                self.sb_log_cloud("\n[-] Hash unknown to VirusTotal.")
            else:
                self.sb_log_cloud(f"\n[!] VT API Error: {r.status_code}")

        except Exception as e:
            self.sb_log_cloud(f"\n[!] Connection Error: {e}")

    def sb_log_local(self, msg, tag=None):
        if self.winfo_exists():
            self.sb_local_txt.insert("end", msg + "\n", tag)
            self.sb_local_txt.see("end")

    def sb_log_cloud(self, msg, tag=None):
        if self.winfo_exists():
            self.sb_cloud_txt.insert("end", msg + "\n", tag)
            self.sb_cloud_txt.see("end")

    def sb_enable_buttons(self, h):
        if not self.winfo_exists(): return
        self.btn_vt_web.configure(state="normal")
        self.btn_ha_web.configure(state="normal")
        self.btn_mb_web.configure(state="normal")
        self.btn_ar_web.configure(state="normal")
        self.btn_exploitdb.configure(state="normal")

    def sb_open_link(self, service):
        h = self.current_sha256
        if not h: return
        if service == "vt": webbrowser.open(f"https://www.virustotal.com/gui/file/{h}")
        elif service == "ha": webbrowser.open(f"https://www.hybrid-analysis.com/search?query={h}")
        elif service == "mb": webbrowser.open(f"https://bazaar.abuse.ch/sample/{h}/")
        elif service == "ar": webbrowser.open(f"https://app.any.run/submissions/#filehash:{h}")
        elif service == "exploitdb": webbrowser.open(f"https://www.exploit-db.com/search?q={h}")

if __name__ == "__main__":
    logger.info("Threat Intelligence Platform V1.0 started")
    app = ModernFloatSOC()
    app.mainloop()