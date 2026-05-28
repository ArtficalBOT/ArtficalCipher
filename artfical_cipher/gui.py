import os
import sys
import threading
import queue
import logging
from tkinter import (
    Tk, Frame, Label, Button, Entry, Text, messagebox,
    filedialog, ttk, Scrollbar, END, N, S, E, W, StringVar, BooleanVar
)

from artfical_cipher.constants import MAX_KEY_COUNT, ensure_utf8_io
from artfical_cipher.app import encrypt_file, decrypt_file, generate_keys
from artfical_cipher.utils import log, setup_logging


class QueueHandler(logging.Handler):
    def __init__(self, log_queue: queue.Queue) -> None:
        super().__init__()
        self.log_queue = log_queue

    def emit(self, record: logging.LogRecord) -> None:
        self.log_queue.put(record)


class ArtficalCipherGUI:
    def __init__(self, root: Tk) -> None:
        self.root = root
        self.root.title("ArtficalCipher v5.0")
        self.root.geometry("800x700")
        self.root.resizable(True, True)

        self.log_queue: queue.Queue = queue.Queue()
        self._setup_logging()
        self._build_ui()
        self._poll_log()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        
        self.batch_enc_src = StringVar()
        self.batch_enc_dst = StringVar()
        self.batch_enc_keys = StringVar()
        self.batch_enc_verbose = BooleanVar(value=True)
        self.batch_dec_src = StringVar()
        self.batch_dec_dst = StringVar()
        self.batch_dec_keys = StringVar()
        self.batch_dec_verbose = BooleanVar(value=True)
        self.log_level_var = StringVar(value="DEBUG")
        self.font_size_var = StringVar(value="9")

    def _setup_logging(self) -> None:
        setup_logging(True)
        handler = QueueHandler(self.log_queue)
        handler.setLevel(logging.DEBUG)
        formatter = logging.Formatter("[%(levelname)s] %(message)s")
        handler.setFormatter(formatter)
        log.addHandler(handler)

    def _build_ui(self) -> None:
        main_frame = ttk.Frame(self.root, padding=8)
        main_frame.grid(row=0, column=0, sticky=(N, S, E, W))
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_frame.columnconfigure(0, weight=1)
        main_frame.rowconfigure(1, weight=1)

        self.notebook = ttk.Notebook(main_frame)
        self.notebook.grid(row=0, column=0, sticky=(E, W), pady=(0, 6))

        self.enc_tab = ttk.Frame(self.notebook, padding=10)
        self.dec_tab = ttk.Frame(self.notebook, padding=10)
        self.gen_tab = ttk.Frame(self.notebook, padding=10)
        self.batch_tab = ttk.Frame(self.notebook, padding=10)
        self.settings_tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.enc_tab, text="Encrypt")
        self.notebook.add(self.dec_tab, text="Decrypt")
        self.notebook.add(self.gen_tab, text="Generate Keys")
        self.notebook.add(self.batch_tab, text="Batch")
        self.notebook.add(self.settings_tab, text="Settings")

        self._build_encrypt_tab()
        self._build_decrypt_tab()
        self._build_generate_tab()
        self._build_batch_tab()
        self._build_settings_tab()

        log_frame = ttk.LabelFrame(main_frame, text="Log", padding=4)
        log_frame.grid(row=1, column=0, sticky=(N, S, E, W))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)

        log_controls = ttk.Frame(log_frame)
        log_controls.grid(row=1, column=0, sticky=(E, W), pady=(2, 0))
        ttk.Button(log_controls, text="Clear", command=self._clear_log).pack(side="left", padx=2)
        ttk.Button(log_controls, text="Save Log", command=self._save_log).pack(side="left", padx=2)
        ttk.Label(log_controls, text="Level:").pack(side="left", padx=(10, 2))
        level_combo = ttk.Combobox(log_controls, textvariable=self.log_level_var, values=["DEBUG", "INFO", "WARNING", "ERROR"], width=8, state="readonly")
        level_combo.pack(side="left")
        level_combo.bind("<<ComboboxSelected>>", lambda e: self._on_log_level_change())
        ttk.Label(log_controls, text="Font:").pack(side="left", padx=(10, 2))
        font_entry = ttk.Entry(log_controls, textvariable=self.font_size_var, width=4)
        font_entry.pack(side="left")
        ttk.Button(log_controls, text="Apply", command=self._on_font_size_change).pack(side="left", padx=2)

        self.log_text = Text(log_frame, wrap="word", state="disabled",
                             font=("Consolas", 9), bg="#1e1e1e", fg="#d4d4d4",
                             insertbackground="white")
        self.log_text.grid(row=0, column=0, sticky=(N, S, E, W))

        scrollbar = ttk.Scrollbar(log_frame, orient="vertical",
                                  command=self.log_text.yview)
        scrollbar.grid(row=0, column=1, sticky=(N, S))
        self.log_text.configure(yscrollcommand=scrollbar.set)

        self.status_var = StringVar(value="Ready")
        status_bar = ttk.Label(main_frame, textvariable=self.status_var,
                               relief="sunken", anchor=W)
        status_bar.grid(row=2, column=0, sticky=(E, W), pady=(4, 0))

    def _file_row(self, parent, label: str, row: int, var: StringVar) -> ttk.Frame:
        frame = ttk.Frame(parent)
        frame.grid(row=row, column=0, sticky=(E, W), pady=3)
        frame.columnconfigure(1, weight=1)
        ttk.Label(frame, text=label, width=14).grid(row=0, column=0)
        entry = ttk.Entry(frame, textvariable=var)
        entry.grid(row=0, column=1, sticky=(E, W), padx=(4, 4))
        btn = ttk.Button(frame, text="Browse...",
                         command=lambda: var.set(filedialog.askopenfilename()))
        btn.grid(row=0, column=2)
        return frame

    def _build_encrypt_tab(self) -> None:
        self.enc_plain = StringVar()
        self.enc_keys = StringVar()
        self.enc_out = StringVar()
        self.enc_verbose = BooleanVar(value=True)

        self._file_row(self.enc_tab, "Plain File:", 0, self.enc_plain)
        self._file_row(self.enc_tab, "Keys File:", 1, self.enc_keys)
        out_frame = ttk.Frame(self.enc_tab)
        out_frame.grid(row=2, column=0, sticky=(E, W), pady=3)
        out_frame.columnconfigure(1, weight=1)
        ttk.Label(out_frame, text="Output:", width=14).grid(row=0, column=0)
        entry = ttk.Entry(out_frame, textvariable=self.enc_out)
        entry.grid(row=0, column=1, sticky=(E, W), padx=(4, 4))
        ttk.Button(out_frame, text="Save As...",
                   command=lambda: self.enc_out.set(
                       filedialog.asksaveasfilename())).grid(row=0, column=2)

        btn_frame = ttk.Frame(self.enc_tab)
        btn_frame.grid(row=3, column=0, pady=8)
        ttk.Checkbutton(btn_frame, text="Verbose",
                        variable=self.enc_verbose).grid(row=0, column=0, padx=4)
        ttk.Button(btn_frame, text="Encrypt",
                   command=self._run_encrypt).grid(row=0, column=1, padx=4)

    def _build_decrypt_tab(self) -> None:
        self.dec_keyfile = StringVar()
        self.dec_keys = StringVar()
        self.dec_out = StringVar()
        self.dec_verbose = BooleanVar(value=True)

        self._file_row(self.dec_tab, "Key File:", 0, self.dec_keyfile)
        self._file_row(self.dec_tab, "Keys File:", 1, self.dec_keys)
        out_frame = ttk.Frame(self.dec_tab)
        out_frame.grid(row=2, column=0, sticky=(E, W), pady=3)
        out_frame.columnconfigure(1, weight=1)
        ttk.Label(out_frame, text="Output:", width=14).grid(row=0, column=0)
        entry = ttk.Entry(out_frame, textvariable=self.dec_out)
        entry.grid(row=0, column=1, sticky=(E, W), padx=(4, 4))
        ttk.Button(out_frame, text="Save As...",
                   command=lambda: self.dec_out.set(
                       filedialog.asksaveasfilename())).grid(row=0, column=2)

        btn_frame = ttk.Frame(self.dec_tab)
        btn_frame.grid(row=3, column=0, pady=8)
        ttk.Checkbutton(btn_frame, text="Verbose",
                        variable=self.dec_verbose).grid(row=0, column=0, padx=4)
        ttk.Button(btn_frame, text="Decrypt",
                   command=self._run_decrypt).grid(row=0, column=1, padx=4)

    def _build_generate_tab(self) -> None:
        ttk.Label(self.gen_tab, text="Generate 30 passwords, each 10,000 characters.",
                  wraplength=600).grid(row=0, column=0, pady=(0, 8))
        ttk.Label(self.gen_tab,
                  text="This will create a keys.txt file with 30 randomly generated passwords.",
                  wraplength=600).grid(row=1, column=0, pady=(0, 8))

        btn_frame = ttk.Frame(self.gen_tab)
        btn_frame.grid(row=2, column=0)
        ttk.Button(btn_frame, text="Generate Keys",
                   command=self._run_genkeys).grid(row=0, column=0, padx=4)
        ttk.Button(btn_frame, text="About",
                   command=self._show_about).grid(row=0, column=1, padx=4)
        ttk.Button(btn_frame, text="Shortcuts",
                   command=self._show_shortcuts).grid(row=0, column=2, padx=4)

    def _build_batch_tab(self) -> None:
        enc_frame = ttk.LabelFrame(self.batch_tab, text="Batch Encrypt", padding=8)
        enc_frame.grid(row=0, column=0, sticky=(E, W), pady=4)
        self._batch_file_row(enc_frame, "Source Dir:", 0, self.batch_enc_src, is_dir=True)
        self._batch_file_row(enc_frame, "Output Dir:", 1, self.batch_enc_dst, is_dir=True)
        self._batch_file_row(enc_frame, "Keys File:", 2, self.batch_enc_keys)
        btn_frame1 = ttk.Frame(enc_frame)
        btn_frame1.grid(row=3, column=0, pady=4)
        ttk.Checkbutton(btn_frame1, text="Verbose", variable=self.batch_enc_verbose).pack(side="left", padx=4)
        ttk.Button(btn_frame1, text="Encrypt Directory", command=self._run_batch_encrypt).pack(side="left", padx=4)

        dec_frame = ttk.LabelFrame(self.batch_tab, text="Batch Decrypt", padding=8)
        dec_frame.grid(row=1, column=0, sticky=(E, W), pady=4)
        self._batch_file_row(dec_frame, "Source Dir:", 0, self.batch_dec_src, is_dir=True)
        self._batch_file_row(dec_frame, "Output Dir:", 1, self.batch_dec_dst, is_dir=True)
        self._batch_file_row(dec_frame, "Keys File:", 2, self.batch_dec_keys)
        btn_frame2 = ttk.Frame(dec_frame)
        btn_frame2.grid(row=3, column=0, pady=4)
        ttk.Checkbutton(btn_frame2, text="Verbose", variable=self.batch_dec_verbose).pack(side="left", padx=4)
        ttk.Button(btn_frame2, text="Decrypt Directory", command=self._run_batch_decrypt).pack(side="left", padx=4)

    def _batch_file_row(self, parent, label, row, var, is_dir=False):
        frame = ttk.Frame(parent)
        frame.grid(row=row, column=0, sticky=(E, W), pady=2)
        frame.columnconfigure(1, weight=1)
        ttk.Label(frame, text=label, width=14).grid(row=0, column=0)
        entry = ttk.Entry(frame, textvariable=var)
        entry.grid(row=0, column=1, sticky=(E, W), padx=(4, 4))
        if is_dir:
            cmd = lambda: var.set(filedialog.askdirectory())
        else:
            cmd = lambda: var.set(filedialog.askopenfilename())
        ttk.Button(frame, text="Browse...", command=cmd).grid(row=0, column=2)

    def _build_settings_tab(self) -> None:
        ttk.Label(self.settings_tab, text="Application Settings",
                  font=("TkDefaultFont", 12, "bold")).grid(row=0, column=0, pady=(0, 10))

        ttk.Label(self.settings_tab,
                  text="Log level can be changed from the log panel controls.\n"
                       "Font size can also be adjusted from the log panel.\n\n"
                       "Keyboard shortcuts:\n"
                       "  Ctrl+E: Encrypt tab  Ctrl+D: Decrypt tab\n"
                       "  Ctrl+G: Generate Keys  Ctrl+B: Batch tab\n"
                       "  Ctrl+L: Clear log  Ctrl+S: Save log\n"
                       "  Ctrl+Q: Quit",
                  wraplength=500, justify="left").grid(row=1, column=0, pady=4)

    def _log_message(self, msg: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert(END, msg + "\n")
        self.log_text.see(END)
        self.log_text.configure(state="disabled")

    def _poll_log(self) -> None:
        while True:
            try:
                record = self.log_queue.get_nowait()
                self._log_message(record.getMessage())
            except queue.Empty:
                break
        self.root.after(100, self._poll_log)

    def _run_async(self, target, args) -> None:
        self.status_var.set("Running...")
        t = threading.Thread(target=self._thread_wrapper, args=(target, args),
                             daemon=True)
        t.start()

    def _thread_wrapper(self, target, args) -> None:
        try:
            target(*args)
            self.root.after(0, lambda: self.status_var.set("Complete"))
        except Exception as e:
            self.root.after(0, lambda: self.status_var.set(f"Error: {e}"))
            self.root.after(0, lambda: self._log_message(f"ERROR: {e}"))

    def _run_encrypt(self) -> None:
        plain = self.enc_plain.get()
        keys = self.enc_keys.get()
        out = self.enc_out.get()
        if not plain or not keys or not out:
            messagebox.showerror("Error", "All fields are required.")
            return
        self._run_async(encrypt_file, (plain, keys, out, self.enc_verbose.get()))

    def _run_decrypt(self) -> None:
        keyfile = self.dec_keyfile.get()
        keys = self.dec_keys.get()
        out = self.dec_out.get()
        if not keyfile or not keys or not out:
            messagebox.showerror("Error", "All fields are required.")
            return
        self._run_async(decrypt_file, (keyfile, keys, out, self.dec_verbose.get()))

    def _run_genkeys(self) -> None:
        self._run_async(generate_keys, (MAX_KEY_COUNT,))

    def _run_batch_encrypt(self) -> None:
        src = self.batch_enc_src.get()
        dst = self.batch_enc_dst.get()
        keys = self.batch_enc_keys.get()
        if not src or not dst or not keys:
            messagebox.showerror("Error", "All fields are required.")
            return
        from artfical_cipher.app import encrypt_directory
        self._run_async(encrypt_directory, (src, dst, keys, self.batch_enc_verbose.get()))

    def _run_batch_decrypt(self) -> None:
        src = self.batch_dec_src.get()
        dst = self.batch_dec_dst.get()
        keys = self.batch_dec_keys.get()
        if not src or not dst or not keys:
            messagebox.showerror("Error", "All fields are required.")
            return
        from artfical_cipher.app import decrypt_directory
        self._run_async(decrypt_directory, (src, dst, keys, self.batch_dec_verbose.get()))

    def _on_log_level_change(self) -> None:
        level = self.log_level_var.get()
        logging.getLogger().setLevel(getattr(logging, level))
        self._log_message(f"Log level changed to {level}")

    def _on_font_size_change(self) -> None:
        size = self.font_size_var.get()
        try:
            size = int(size)
            self.log_text.configure(font=("Consolas", size))
        except (ValueError, TypeError):
            pass

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", END)
        self.log_text.configure(state="disabled")
        self._log_message("Log cleared")

    def _save_log(self) -> None:
        path = filedialog.asksaveasfilename(
            defaultextension=".log",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt")]
        )
        if path:
            content = self.log_text.get("1.0", END)
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            self._log_message(f"Log saved to {path}")

    def _show_about(self) -> None:
        messagebox.showinfo(
            "About ArtficalCipher",
            "ArtficalCipher v5.0\n\n"
            "Hardened Multi-key Authenticated Encryption\n\n"
            "8-layer cascade encryption\n"
            "Byte permutation diffusion\n"
            "ARX mixing layer\n"
            "Nonce chaining feedback\n"
            "Argon2id key derivation\n"
            "AEAD authentication"
        )

    def _show_shortcuts(self) -> None:
        messagebox.showinfo(
            "Keyboard Shortcuts",
            "Ctrl+E: Encrypt tab\n"
            "Ctrl+D: Decrypt tab\n"
            "Ctrl+G: Generate Keys tab\n"
            "Ctrl+B: Batch tab\n"
            "Ctrl+L: Clear log\n"
            "Ctrl+S: Save log\n"
            "Ctrl+Q: Quit"
        )

    def _on_key_press(self, event):
        ctrl = (event.state & 0x0004) != 0
        if ctrl:
            key = event.keysym.lower()
            if key == "e":
                self.notebook.select(self.enc_tab)
            elif key == "d":
                self.notebook.select(self.dec_tab)
            elif key == "g":
                self.notebook.select(self.gen_tab)
            elif key == "b":
                self.notebook.select(self.batch_tab)
            elif key == "l":
                self._clear_log()
            elif key == "s":
                self._save_log()
            elif key == "q":
                self._on_close()

    def _on_close(self) -> None:
        self.root.destroy()


def main() -> None:
    ensure_utf8_io()
    root = Tk()
    app = ArtficalCipherGUI(root)
    root.bind("<Key>", app._on_key_press)
    root.mainloop()


if __name__ == "__main__":
    main()
