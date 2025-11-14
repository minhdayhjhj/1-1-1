import os
import sys
import threading
import time
import queue
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
from tkinter import (
    Tk, Frame, Label, Button, Entry, StringVar, IntVar, BooleanVar,
    filedialog, ttk, messagebox
)

APP_TITLE = "KhangDevx Proxy Checker"
APP_VERSION = "v1.0"
DEFAULT_TIMEOUT = 5
DEFAULT_WORKERS = 200
HTTPBIN_URL = "http://httpbin.org/ip"
IP_API_URL = "http://ip-api.com/json/{ip}"
LIVE_STATUS_CODES = {200}  # accept only 200 for true "live" result
USER_AGENT = "KhangDevxProxyChecker/1.0 (+https://github.com/KhangDevx)"

# ---------- Utility ----------
def read_proxies_from_file(path):
    proxies = []
    if not path or not os.path.exists(path):
        return proxies
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            p = line.strip()
            if p and ":" in p:
                proxies.append(p)
    # Deduplicate while preserving order
    seen = set()
    unique = []
    for p in proxies:
        if p not in seen:
            unique.append(p)
            seen.add(p)
    return unique

def write_line(path, line):
    if not path:
        return
    with open(path, "a", encoding="utf-8", errors="ignore") as f:
        f.write(line + "\n")

def extract_ip(proxy):
    # proxy format expected "ip:port"
    return proxy.split(":")[0].strip()

def detect_location(ip, timeout):
    try:
        r = requests.get(IP_API_URL.format(ip=ip), timeout=timeout, headers={"User-Agent": USER_AGENT})
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                return data.get("country", "?"), data.get("city", "?")
    except requests.RequestException:
        pass
    return None, None

def validate_proxy(proxy, timeout, protocols=("http", "https")):
    """
    Validate proxy by making a request to httpbin.
    Returns tuple: (is_live, status_code, country, city, error_message)
    """
    proxies = {proto: f"http://{proxy}" for proto in protocols}
    headers = {"User-Agent": USER_AGENT}

    try:
        r = requests.get(HTTPBIN_URL, proxies=proxies, timeout=timeout, headers=headers)
        status = r.status_code
        if status in LIVE_STATUS_CODES:
            ip = extract_ip(proxy)
            country, city = detect_location(ip, timeout)
            return True, status, country, city, None
        else:
            return False, status, None, None, f"Unexpected status {status}"
    except requests.RequestException as e:
        return False, None, None, None, str(e)

# ---------- GUI App ----------
class ProxyCheckerApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_TITLE} — {APP_VERSION}")
        self.root.geometry("980x640")
        self.root.minsize(900, 600)
        self._apply_dark_theme()

        # State
        self.input_path = StringVar(value="")
        self.output_path = StringVar(value="")
        self.timeout = IntVar(value=DEFAULT_TIMEOUT)
        self.workers = IntVar(value=DEFAULT_WORKERS)
        self.include_https = BooleanVar(value=True)
        self.running = False
        self.cancel_event = threading.Event()
        self.total = 0
        self.checked = 0
        self.live_count = 0
        self.dead_count = 0

        self._build_ui()

    def _apply_dark_theme(self):
        # Style
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except:
            pass

        bg = "#0F1115"
        fg = "#E5E7EB"
        accent = "#3B82F6"
        muted = "#9CA3AF"

        self.root.configure(bg=bg)

        style.configure("TLabel", background=bg, foreground=fg, font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=bg, foreground=fg, font=("Segoe UI Semibold", 16))
        style.configure("Muted.TLabel", background=bg, foreground=muted)
        style.configure("TButton", font=("Segoe UI", 10), padding=6)
        style.configure("Primary.TButton", background=accent, foreground="#ffffff")
        style.map("TButton", background=[("active", "#2563EB")])

        style.configure("TEntry", fieldbackground="#1F2937", foreground=fg)
        style.configure("TCheckbutton", background=bg, foreground=fg)

        # Treeview
        style.configure("Treeview", background="#111827", fieldbackground="#111827", foreground=fg, rowheight=26)
        style.configure("Treeview.Heading", background="#1F2937", foreground=fg, font=("Segoe UI Semibold", 10))
        style.map("Treeview", background=[("selected", "#374151")])

        # Progressbar
        style.configure("Horizontal.TProgressbar", troughcolor="#1F2937", bordercolor="#1F2937", background="#2563EB", lightcolor="#2563EB", darkcolor="#2563EB")

    def _build_ui(self):
        header = Frame(self.root, bg="#0F1115")
        header.pack(fill="x", padx=16, pady=16)

        ttk.Label(header, text="KhangDevx Proxy Checker", style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="Fast. Friendly. Accurate.", style="Muted.TLabel").pack(anchor="w", pady=(4, 0))

        config_frame = Frame(self.root, bg="#0F1115")
        config_frame.pack(fill="x", padx=16, pady=8)

        # Input file
        self._labeled_entry_with_button(
            parent=config_frame,
            label="Input file (one proxy per line):",
            var=self.input_path,
            button_text="Browse",
            button_cmd=self._browse_input
        )

        # Output file
        self._labeled_entry_with_button(
            parent=config_frame,
            label="Output file (save live proxies):",
            var=self.output_path,
            button_text="Browse",
            button_cmd=self._browse_output
        )

        # Options row
        options = Frame(config_frame, bg="#0F1115")
        options.pack(fill="x", pady=8)

        self._labeled_small_entry(options, "Timeout (sec):", self.timeout, width=8)
        self._labeled_small_entry(options, "Workers:", self.workers, width=8)

        ttk.Checkbutton(options, text="Include HTTPS validation", variable=self.include_https).pack(side="left", padx=12)

        # Controls
        controls = Frame(self.root, bg="#0F1115")
        controls.pack(fill="x", padx=16, pady=12)

        self.start_btn = ttk.Button(controls, text="Start", command=self.start, style="Primary.TButton")
        self.start_btn.pack(side="left")

        self.cancel_btn = ttk.Button(controls, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_btn.pack(side="left", padx=8)

        self.reset_btn = ttk.Button(controls, text="Reset", command=self.reset)
        self.reset_btn.pack(side="left", padx=8)

        # Stats
        stats = Frame(self.root, bg="#0F1115")
        stats.pack(fill="x", padx=16, pady=(0, 8))

        self.total_lbl = ttk.Label(stats, text="Total: 0")
        self.total_lbl.pack(side="left", padx=(0, 16))
        self.checked_lbl = ttk.Label(stats, text="Checked: 0")
        self.checked_lbl.pack(side="left", padx=(0, 16))
        self.live_lbl = ttk.Label(stats, text="Live: 0")
        self.live_lbl.pack(side="left", padx=(0, 16))
        self.dead_lbl = ttk.Label(stats, text="Dead: 0")
        self.dead_lbl.pack(side="left", padx=(0, 16))

        # Progress
        progress_frame = Frame(self.root, bg="#0F1115")
        progress_frame.pack(fill="x", padx=16, pady=4)
        self.progress = ttk.Progressbar(progress_frame, orient="horizontal", mode="determinate", maximum=100)
        self.progress.pack(fill="x")

        # Table
        table_frame = Frame(self.root, bg="#0F1115")
        table_frame.pack(fill="both", expand=True, padx=16, pady=16)

        columns = ("proxy", "status", "country", "city", "message")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        self.tree.heading("proxy", text="Proxy")
        self.tree.heading("status", text="Status")
        self.tree.heading("country", text="Country")
        self.tree.heading("city", text="City")
        self.tree.heading("message", text="Message")

        self.tree.column("proxy", width=220, stretch=True)
        self.tree.column("status", width=90, stretch=False)
        self.tree.column("country", width=140, stretch=False)
        self.tree.column("city", width=140, stretch=False)
        self.tree.column("message", width=280, stretch=True)

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        # Footer
        footer = Frame(self.root, bg="#0F1115")
        footer.pack(fill="x", padx=16, pady=8)
        ttk.Label(footer, text=f"{APP_TITLE} — {APP_VERSION} | by KhangDevx", style="Muted.TLabel").pack(anchor="e")

    def _labeled_entry_with_button(self, parent, label, var, button_text, button_cmd):
        row = Frame(parent, bg="#0F1115")
        row.pack(fill="x", pady=6)
        ttk.Label(row, text=label).pack(side="left")
        entry = ttk.Entry(row, textvariable=var)
        entry.pack(side="left", fill="x", expand=True, padx=8)
        ttk.Button(row, text=button_text, command=button_cmd).pack(side="left")

    def _labeled_small_entry(self, parent, label, var, width=8):
        box = Frame(parent, bg="#0F1115")
        box.pack(side="left", padx=8)
        ttk.Label(box, text=label).pack(anchor="w")
        entry = ttk.Entry(box, textvariable=var, width=width)
        entry.pack(anchor="w")

    def _browse_input(self):
        path = filedialog.askopenfilename(title="Select proxy list",
                                          filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            self.input_path.set(path)

    def _browse_output(self):
        path = filedialog.asksaveasfilename(title="Save live proxies to",
                                            defaultextension=".txt",
                                            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            self.output_path.set(path)

    def start(self):
        if self.running:
            return
        input_path = self.input_path.get().strip()
        output_path = self.output_path.get().strip()
        timeout = self.timeout.get()
        workers = self.workers.get()

        if not input_path or not os.path.exists(input_path):
            messagebox.showwarning("Missing input", "Please select a valid input file.")
            return
        if not output_path:
            messagebox.showwarning("Missing output", "Please choose an output file to save live proxies.")
            return
        if timeout <= 0:
            messagebox.showwarning("Invalid timeout", "Timeout must be greater than 0 seconds.")
            return
        if workers <= 0:
            messagebox.showwarning("Invalid workers", "Workers must be greater than 0.")
            return

        proxies = read_proxies_from_file(input_path)
        if not proxies:
            messagebox.showinfo("Empty", "No proxies found in the input file.")
            return

        # Reset state
        self.running = True
        self.cancel_event.clear()
        self.total = len(proxies)
        self.checked = 0
        self.live_count = 0
        self.dead_count = 0
        self._update_stats()
        self.progress["value"] = 0
        self.tree.delete(*self.tree.get_children())

        self.start_btn.configure(state="disabled")
        self.cancel_btn.configure(state="normal")
        self.reset_btn.configure(state="disabled")

        threading.Thread(
            target=self._run_check,
            args=(proxies, timeout, workers, output_path, self.include_https.get()),
            daemon=True
        ).start()

    def cancel(self):
        if self.running:
            self.cancel_event.set()

    def reset(self):
        if self.running:
            return
        self.input_path.set("")
        self.output_path.set("")
        self.timeout.set(DEFAULT_TIMEOUT)
        self.workers.set(DEFAULT_WORKERS)
        self.include_https.set(True)
        self.total = 0
        self.checked = 0
        self.live_count = 0
        self.dead_count = 0
        self.progress["value"] = 0
        self.tree.delete(*self.tree.get_children())
        self._update_stats()

    def _run_check(self, proxies, timeout, workers, output_path, include_https):
        protocols = ("http", "https") if include_https else ("http",)
        tasks = []
        errors = []

        try:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                future_to_proxy = {
                    executor.submit(validate_proxy, proxy, timeout, protocols): proxy
                    for proxy in proxies
                }
                for future in as_completed(future_to_proxy):
                    if self.cancel_event.is_set():
                        break
                    proxy = future_to_proxy[future]
                    try:
                        is_live, status, country, city, err = future.result()
                    except Exception as e:
                        is_live, status, country, city, err = False, None, None, None, str(e)

                    self.checked += 1
                    if is_live:
                        self.live_count += 1
                        write_line(output_path, proxy)
                        status_text = str(status) if status is not None else "OK"
                        country = country or ""
                        city = city or ""
                        self._insert_row(proxy, status_text, country, city, "Live")
                    else:
                        self.dead_count += 1
                        status_text = str(status) if status is not None else "-"
                        self._insert_row(proxy, status_text, "", "", err or "Dead")

                    self._update_stats()
                    self._update_progress()

        finally:
            self.running = False
            self.cancel_btn.configure(state="disabled")
            self.start_btn.configure(state="normal")
            self.reset_btn.configure(state="normal")
            if self.cancel_event.is_set():
                messagebox.showinfo("Cancelled", "Proxy checking was cancelled.")
            else:
                messagebox.showinfo("Completed", f"Done. Live: {self.live_count}, Dead: {self.dead_count}")

    def _insert_row(self, proxy, status, country, city, message):
        self.tree.insert("", "end", values=(proxy, status, country, city, message))

    def _update_stats(self):
        self.total_lbl.configure(text=f"Total: {self.total}")
        self.checked_lbl.configure(text=f"Checked: {self.checked}")
        self.live_lbl.configure(text=f"Live: {self.live_count}")
        self.dead_lbl.configure(text=f"Dead: {self.dead_count}")

    def _update_progress(self):
        if self.total > 0:
            pct = (self.checked / self.total) * 100
            self.progress["value"] = pct

def main():
    # Optional: quick internet check (non-blocking feel)
    try:
        requests.get("https://www.google.com/", timeout=3, headers={"User-Agent": USER_AGENT})
    except requests.RequestException:
        pass  # Allow app to open; users can still run offline but checks may fail

    root = Tk()
    app = ProxyCheckerApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
