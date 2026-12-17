"""
vault_manager.py
================
Standalone Password-Protected Vault & Master Log Exporter
for the Static Code Quality Analyzer.

Option 1 Architecture:
  - Zero plain-text files on disk (all logs stored in encrypted `audit_vault.db`).
  - Protected by cryptographic PBKDF2 HMAC-SHA256 admin authentication.
  - One-click feature to EXPORT ALL LOGS into a single readable document (Markdown / JSON).

Modes:
  1. Desktop GUI (Default): python vault_manager.py
  2. Interactive CLI:       python vault_manager.py --cli
"""

import sys
import os
import json
import subprocess
import getpass
from datetime import datetime
from typing import Optional, List, Dict, Any

# Ensure project root is in path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import audit_logger


# ==============================================================================
#  CLI Mode Implementation
# ==============================================================================

def run_cli():
    print("=" * 70)
    print("   ENCRYPTED AUDIT LOGS VAULT & MASTER EXPORTER (STANDALONE)")
    print(f"   Encrypted Container: {audit_logger.VAULT_DB_PATH}")
    print("   (Zero plain-text files stored on disk)")
    print("=" * 70)

    authenticated = False
    attempts = 0

    while not authenticated and attempts < 3:
        attempts += 1
        pw = getpass.getpass("\n[?] Enter Admin Vault Password (default: admin123): ")
        if audit_logger.verify_password(pw):
            authenticated = True
            print("[+] Access Granted! Welcome Admin.")
        else:
            print("[-] Incorrect password. Please try again.")

    if not authenticated:
        print("[!] Too many incorrect attempts. Exiting.")
        sys.exit(1)

    while True:
        logs = audit_logger.list_logs()

        print("\n" + "-" * 55)
        print(f" VAULT DASHBOARD | Total Encrypted Logs: {len(logs)}")
        print("-" * 55)
        print("  [1] List All Audit Logs")
        print("  [2] Inspect a Specific Log (Details & Diff)")
        print("  [3] 📥 Export ALL Logs into a Single Readable Document (.md)")
        print("  [4] 📥 Export ALL Logs into a Single JSON Document (.json)")
        print("  [5] Change Admin Password")
        print("  [6] Exit")
        print("-" * 55)

        choice = input("Enter choice (1-6): ").strip()

        if choice == "1":
            print(f"\n[+] Total Logs Found: {len(logs)}")
            print(f"{'Log ID':<34} {'Timestamp':<20} {'Action':<16} {'Issues':<8} {'Fixes':<6}")
            print("-" * 88)
            for l in logs:
                t_str = l.get('timestamp', '')[:19].replace('T', ' ')
                print(f"{l.get('id', ''):<34} {t_str:<20} {l.get('action', ''):<16} {l.get('total_issues', 0):<8} {l.get('fixes_applied_count', 0):<6}")

        elif choice == "2":
            log_id = input("\nEnter Log ID (or partial name): ").strip()
            if not log_id:
                continue
            entry = audit_logger.get_log(log_id)
            if not entry:
                matched = [l for l in logs if log_id.lower() in l['id'].lower()]
                if matched:
                    entry = audit_logger.get_log(matched[0]['id'])

            if entry:
                print("\n" + "=" * 65)
                print(f" LOG RECORD: {entry.get('id')}")
                print(f" Timestamp:  {entry.get('timestamp')}")
                print(f" Action:     {entry.get('action')}")
                print(f" Language:   {entry.get('language')}")
                print(f" Issues:     {entry.get('total_issues')}")
                print(f" Fixes:      {entry.get('fixes_applied_count')}")
                print("=" * 65)

                if entry.get("unified_diff"):
                    print("\n--- Remediation Diff ---")
                    print(entry.get("unified_diff"))

                issues = entry.get("issues", [])
                if issues:
                    print(f"\n--- Diagnostic Issues ({len(issues)}) ---")
                    for iss in issues[:15]:
                        print(f"  * [L{iss.get('line')}] [{iss.get('severity')}] {iss.get('code')}: {iss.get('title')}")
                    if len(issues) > 15:
                        print(f"  ... and {len(issues) - 15} more issues.")
            else:
                print("[-] Log record not found in encrypted vault.")

        elif choice == "3":
            print("\nGenerating consolidated Markdown Master Report...")
            ok, out_path = audit_logger.export_master_report(export_json=False)
            if ok:
                print(f"[+] SUCCESS! Master Report exported to single readable file:")
                print(f"    {out_path}")
                open_it = input("Open this report now? (y/n): ").strip().lower()
                if open_it == 'y':
                    if hasattr(os, "startfile"):
                        os.startfile(out_path)
                    else:
                        subprocess.Popen(["notepad", out_path])
            else:
                print(f"[-] Export failed: {out_path}")

        elif choice == "4":
            print("\nGenerating consolidated JSON Master Report...")
            ok, out_path = audit_logger.export_master_report(export_json=True)
            if ok:
                print(f"[+] SUCCESS! Master JSON exported to single file:")
                print(f"    {out_path}")
            else:
                print(f"[-] Export failed: {out_path}")

        elif choice == "5":
            old_p = getpass.getpass("Enter current password: ")
            new_p = getpass.getpass("Enter new password (min 4 chars): ")
            conf_p = getpass.getpass("Confirm new password: ")
            if new_p != conf_p:
                print("[-] Error: New passwords do not match.")
            else:
                ok, msg = audit_logger.change_password(old_p, new_p)
                print(f"[{'+' if ok else '-'}] {msg}")

        elif choice == "6":
            print("\nExiting Vault Manager. Goodbye.")
            break
        else:
            print("Invalid choice, please enter 1-6.")


# ==============================================================================
#  Desktop GUI Implementation (Tkinter)
# ==============================================================================

def run_gui():
    try:
        import tkinter as tk
        from tkinter import ttk, messagebox, scrolledtext, filedialog
    except ImportError:
        print("[!] Tkinter not available, falling back to CLI.")
        run_cli()
        return

    root = tk.Tk()
    root.title("Encrypted Audit Vault & Master Exporter")
    root.geometry("1040x700")
    root.minsize(860, 580)

    # Dark Modern Palette
    BG_DARK = "#0f172a"
    BG_CARD = "#1e293b"
    BG_SURFACE = "#334155"
    FG_LIGHT = "#f8fafc"
    FG_MUTED = "#94a3b8"
    ACCENT = "#6366f1"
    ACCENT_HOVER = "#4f46e5"
    SUCCESS = "#10b981"
    SUCCESS_HOVER = "#059669"
    DANGER = "#ef4444"

    root.configure(bg=BG_DARK)

    # Style configuration
    style = ttk.Style()
    style.theme_use("clam")
    style.configure(".", background=BG_DARK, foreground=FG_LIGHT, font=("Segoe UI", 10))
    style.configure("Treeview",
                    background=BG_CARD,
                    foreground=FG_LIGHT,
                    fieldbackground=BG_CARD,
                    rowheight=28,
                    font=("Segoe UI", 9))
    style.configure("Treeview.Heading",
                    background=BG_SURFACE,
                    foreground=FG_LIGHT,
                    font=("Segoe UI", 9, "bold"))
    style.map("Treeview", background=[("selected", ACCENT)])

    # --------------------------------------------------------------------------
    #  Screen 1: Password Login
    # --------------------------------------------------------------------------
    login_frame = tk.Frame(root, bg=BG_DARK)
    login_frame.pack(expand=True, fill="both")

    card = tk.Frame(login_frame, bg=BG_CARD, padx=42, pady=38, relief="flat", highlightbackground=BG_SURFACE, highlightthickness=1)
    card.place(relx=0.5, rely=0.5, anchor="center")

    icon_lbl = tk.Label(card, text="🛡️", font=("Segoe UI Emoji", 42), bg=BG_CARD, fg=ACCENT)
    icon_lbl.pack(pady=(0, 8))

    title_lbl = tk.Label(card, text="Encrypted Audit Vault", font=("Segoe UI", 18, "bold"), bg=BG_CARD, fg=FG_LIGHT)
    title_lbl.pack()

    sub_lbl = tk.Label(card, text="Zero loose files stored on disk.\nAll audit records are encrypted inside audit_vault.db.\nEnter admin password to unlock.",
                       font=("Segoe UI", 9), bg=BG_CARD, fg=FG_MUTED, justify="center")
    sub_lbl.pack(pady=(6, 20))

    err_lbl = tk.Label(card, text="", font=("Segoe UI", 9), bg=BG_CARD, fg=DANGER)
    err_lbl.pack(pady=(0, 8))

    pw_entry = tk.Entry(card, show="●", font=("Segoe UI", 12), width=28, bg=BG_DARK, fg=FG_LIGHT,
                        insertbackground=FG_LIGHT, relief="flat", highlightbackground=BG_SURFACE, highlightthickness=1)
    pw_entry.pack(pady=(0, 16), ipady=4)
    pw_entry.focus()

    def try_login(event=None):
        pw = pw_entry.get()
        if audit_logger.verify_password(pw):
            login_frame.destroy()
            show_main_app()
        else:
            err_lbl.config(text="Incorrect admin password. (Default is admin123)")
            pw_entry.delete(0, tk.END)

    pw_entry.bind("<Return>", try_login)

    login_btn = tk.Button(card, text="Unlock Vault", font=("Segoe UI", 11, "bold"), bg=ACCENT, fg=FG_LIGHT,
                          activebackground=ACCENT_HOVER, activeforeground=FG_LIGHT, relief="flat",
                          cursor="hand2", padx=20, pady=6, command=try_login)
    login_btn.pack(fill="x")

    hint_lbl = tk.Label(card, text="Default initial password: admin123\nYou can change it inside at any time.",
                        font=("Segoe UI", 8), bg=BG_CARD, fg=FG_MUTED)
    hint_lbl.pack(pady=(16, 0))

    # --------------------------------------------------------------------------
    #  Screen 2: Main Dashboard
    # --------------------------------------------------------------------------
    def show_main_app():
        main_frame = tk.Frame(root, bg=BG_DARK)
        main_frame.pack(fill="both", expand=True)

        # Header Bar
        hdr = tk.Frame(main_frame, bg=BG_CARD, padx=20, pady=14, relief="flat", highlightbackground=BG_SURFACE, highlightthickness=1)
        hdr.pack(fill="x", side="top")

        title_left = tk.Frame(hdr, bg=BG_CARD)
        title_left.pack(side="left")

        tk.Label(title_left, text="🛡️ Encrypted Audit Vault (Standalone)", font=("Segoe UI", 15, "bold"), bg=BG_CARD, fg=FG_LIGHT).pack(anchor="w")
        folder_lbl = tk.Label(title_left, text=f"Container: {audit_logger.VAULT_DB_PATH}  (Encrypted at rest)", font=("Consolas", 8), bg=BG_CARD, fg=FG_MUTED)
        folder_lbl.pack(anchor="w")

        title_right = tk.Frame(hdr, bg=BG_CARD)
        title_right.pack(side="right")

        lock_badge = tk.Label(title_right, text="● ENCRYPTED CONTAINER", font=("Segoe UI", 9, "bold"), bg="#064e3b", fg="#6ee7b7", padx=10, pady=3)
        lock_badge.pack(side="left", padx=10)

        # MASTER EXPORT FEATURE
        def on_export_master_report():
            default_fn = f"Audit_Master_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
            save_path = filedialog.asksaveasfilename(
                title="Export Consolidated Master Report",
                initialfile=default_fn,
                defaultextension=".md",
                filetypes=[("Markdown Document (*.md)", "*.md"), ("JSON Full Dump (*.json)", "*.json")]
            )
            if not save_path:
                return

            is_json = save_path.lower().endswith(".json")
            ok, out_path = audit_logger.export_master_report(destination_path=save_path, export_json=is_json)
            if ok:
                msg = f"All audit records successfully exported to a single readable file:\n\n{out_path}\n\nWould you like to open it now?"
                if messagebox.askyesno("Export Complete", msg):
                    if hasattr(os, "startfile"):
                        os.startfile(out_path)
                    else:
                        subprocess.Popen(["notepad", out_path])
            else:
                messagebox.showerror("Export Failed", str(out_path))

        btn_export = tk.Button(title_right, text="📥 Export All Logs (Single Document)", font=("Segoe UI", 10, "bold"), bg=SUCCESS, fg=FG_LIGHT,
                               activebackground=SUCCESS_HOVER, relief="flat", cursor="hand2", padx=12, pady=5, command=on_export_master_report)
        btn_export.pack(side="left", padx=6)

        def open_change_pw_dialog():
            dlg = tk.Toplevel(root)
            dlg.title("Change Admin Password")
            dlg.geometry("420x330")
            dlg.configure(bg=BG_CARD)
            dlg.transient(root)
            dlg.grab_set()

            tk.Label(dlg, text="🔑 Change Vault Password", font=("Segoe UI", 13, "bold"), bg=BG_CARD, fg=FG_LIGHT).pack(pady=(16, 12))

            f = tk.Frame(dlg, bg=BG_CARD, padx=24)
            f.pack(fill="both", expand=True)

            tk.Label(f, text="Current Password:", font=("Segoe UI", 9), bg=BG_CARD, fg=FG_MUTED).pack(anchor="w")
            old_in = tk.Entry(f, show="●", bg=BG_DARK, fg=FG_LIGHT, insertbackground=FG_LIGHT, relief="flat", highlightbackground=BG_SURFACE, highlightthickness=1)
            old_in.pack(fill="x", pady=(2, 10), ipady=3)

            tk.Label(f, text="New Password (min 4 chars):", font=("Segoe UI", 9), bg=BG_CARD, fg=FG_MUTED).pack(anchor="w")
            new_in = tk.Entry(f, show="●", bg=BG_DARK, fg=FG_LIGHT, insertbackground=FG_LIGHT, relief="flat", highlightbackground=BG_SURFACE, highlightthickness=1)
            new_in.pack(fill="x", pady=(2, 10), ipady=3)

            tk.Label(f, text="Confirm New Password:", font=("Segoe UI", 9), bg=BG_CARD, fg=FG_MUTED).pack(anchor="w")
            conf_in = tk.Entry(f, show="●", bg=BG_DARK, fg=FG_LIGHT, insertbackground=FG_LIGHT, relief="flat", highlightbackground=BG_SURFACE, highlightthickness=1)
            conf_in.pack(fill="x", pady=(2, 12), ipady=3)

            err_d = tk.Label(f, text="", font=("Segoe UI", 8), bg=BG_CARD, fg=DANGER)
            err_d.pack()

            def submit_change():
                old_p = old_in.get()
                new_p = new_in.get()
                conf_p = conf_in.get()

                if new_p != conf_p:
                    err_d.config(text="New passwords do not match.")
                    return
                ok, msg = audit_logger.change_password(old_p, new_p)
                if ok:
                    messagebox.showinfo("Success", "Admin password successfully changed! Keep it safe.")
                    dlg.destroy()
                else:
                    err_d.config(text=msg)

            btn_sub = tk.Button(f, text="Save New Password", font=("Segoe UI", 10, "bold"), bg=ACCENT, fg=FG_LIGHT,
                                relief="flat", cursor="hand2", pady=5, command=submit_change)
            btn_sub.pack(fill="x", pady=(8, 0))

        btn_chpw = tk.Button(title_right, text="🔑 Change Password", font=("Segoe UI", 9), bg=BG_SURFACE, fg=FG_LIGHT,
                             relief="flat", cursor="hand2", padx=10, pady=5, command=open_change_pw_dialog)
        btn_chpw.pack(side="left", padx=4)

        # Stats bar
        stats_frame = tk.Frame(main_frame, bg=BG_DARK, padx=20, pady=10)
        stats_frame.pack(fill="x")

        stat_cards = {}
        for key, label in [("total", "Total Encrypted Logs"), ("analyses", "Analyses"), ("fixes", "Auto-Fixes"), ("issues", "Detected Issues")]:
            c = tk.Frame(stats_frame, bg=BG_CARD, padx=16, pady=8, highlightbackground=BG_SURFACE, highlightthickness=1)
            c.pack(side="left", padx=(0, 10), fill="x", expand=True)
            v = tk.Label(c, text="0", font=("Segoe UI", 16, "bold"), bg=BG_CARD, fg=ACCENT)
            v.pack(anchor="w")
            tk.Label(c, text=label, font=("Segoe UI", 8), bg=BG_CARD, fg=FG_MUTED).pack(anchor="w")
            stat_cards[key] = v

        # Main Split: Log List (Left) and Log Detail Inspector (Right)
        body = tk.PanedWindow(main_frame, orient="horizontal", bg=BG_DARK, sashwidth=4, sashrelief="flat")
        body.pack(fill="both", expand=True, padx=20, pady=(0, 16))

        # Left: Logs list
        left_pane = tk.Frame(body, bg=BG_CARD, padx=12, pady=12, highlightbackground=BG_SURFACE, highlightthickness=1)
        body.add(left_pane, minsize=420, width=510)

        list_header = tk.Frame(left_pane, bg=BG_CARD)
        list_header.pack(fill="x", pady=(0, 8))
        tk.Label(list_header, text="Encrypted Vault Records", font=("Segoe UI", 11, "bold"), bg=BG_CARD, fg=FG_LIGHT).pack(side="left")

        def refresh_table():
            for item in tree.get_children():
                tree.delete(item)
            logs = audit_logger.list_logs()
            tot_analyses = 0
            tot_fixes = 0
            tot_issues = 0

            for l in logs:
                action = l.get("action", "")
                if action == "ANALYSIS":
                    tot_analyses += 1
                if action in ("AUTO_FIX", "AUTO_FIX_APPLIED"):
                    tot_fixes += 1
                tot_issues += l.get("total_issues", 0)

                t_str = l.get("timestamp", "")[:19].replace("T", " ")
                tree.insert("", "end", iid=l["id"], values=(
                    l.get("id"),
                    t_str,
                    l.get("action"),
                    l.get("total_issues", 0),
                    l.get("fixes_applied_count", 0)
                ))

            stat_cards["total"].config(text=str(len(logs)))
            stat_cards["analyses"].config(text=str(tot_analyses))
            stat_cards["fixes"].config(text=str(tot_fixes))
            stat_cards["issues"].config(text=str(tot_issues))

        btn_ref = tk.Button(list_header, text="↻ Refresh", font=("Segoe UI", 8), bg=BG_SURFACE, fg=FG_LIGHT,
                            relief="flat", cursor="hand2", padx=8, pady=2, command=refresh_table)
        btn_ref.pack(side="right")

        tree_scroll = ttk.Scrollbar(left_pane)
        tree_scroll.pack(side="right", fill="y")

        columns = ("id", "time", "action", "issues", "fixes")
        tree = ttk.Treeview(left_pane, columns=columns, show="headings", yscrollcommand=tree_scroll.set)
        tree_scroll.config(command=tree.yview)

        tree.heading("id", text="Log ID")
        tree.heading("time", text="Timestamp")
        tree.heading("action", text="Action")
        tree.heading("issues", text="Issues")
        tree.heading("fixes", text="Fixes")

        tree.column("id", width=180)
        tree.column("time", width=125)
        tree.column("action", width=85)
        tree.column("issues", width=50, anchor="center")
        tree.column("fixes", width=50, anchor="center")

        tree.pack(fill="both", expand=True)

        # Right: Detail Inspector
        right_pane = tk.Frame(body, bg=BG_CARD, padx=16, pady=12, highlightbackground=BG_SURFACE, highlightthickness=1)
        body.add(right_pane, minsize=400)

        right_hdr = tk.Frame(right_pane, bg=BG_CARD)
        right_hdr.pack(fill="x", pady=(0, 8))

        detail_title = tk.Label(right_hdr, text="Log Inspector", font=("Segoe UI", 11, "bold"), bg=BG_CARD, fg=FG_LIGHT)
        detail_title.pack(side="left")

        current_entry = [None]

        def export_single_log():
            if not current_entry[0]:
                return
            e = current_entry[0]
            def_fn = f"{e['id']}.md"
            save_path = filedialog.asksaveasfilename(
                title="Export This Log Record",
                initialfile=def_fn,
                defaultextension=".md",
                filetypes=[("Markdown Document (*.md)", "*.md")]
            )
            if save_path:
                md_content = e.get("_markdown") or audit_logger._generate_markdown_report(e)
                with open(save_path, "w", encoding="utf-8") as f:
                    f.write(md_content)
                if messagebox.askyesno("Saved", f"Log saved to:\n{save_path}\n\nOpen it now?"):
                    if hasattr(os, "startfile"):
                        os.startfile(save_path)
                    else:
                        subprocess.Popen(["notepad", save_path])

        btn_save_one = tk.Button(right_hdr, text="Export This Log", font=("Segoe UI", 8), bg=BG_SURFACE, fg=FG_LIGHT,
                                relief="flat", cursor="hand2", padx=8, pady=2, state="disabled", command=export_single_log)
        btn_save_one.pack(side="right")

        detail_text = scrolledtext.ScrolledText(right_pane, bg=BG_DARK, fg=FG_LIGHT, insertbackground=FG_LIGHT,
                                                font=("Consolas", 9), relief="flat", highlightbackground=BG_SURFACE, highlightthickness=1)
        detail_text.pack(fill="both", expand=True)
        detail_text.insert(tk.END, "Select an encrypted audit log record from the table on the left to decrypt and inspect its diagnostic details and code remediation diffs.")
        detail_text.config(state="disabled")

        def on_select_log(event):
            selected = tree.selection()
            if not selected:
                return
            log_id = selected[0]
            entry = audit_logger.get_log(log_id)
            if not entry:
                return

            current_entry[0] = entry
            btn_save_one.config(state="normal")
            detail_title.config(text=f"Decrypted: {log_id}")

            detail_text.config(state="normal")
            detail_text.delete("1.0", tk.END)

            # Build formatted display
            lines = [
                f"AUDIT LOG IDENTIFIER: {entry.get('id')}",
                f"Security Status:      DECRYPTED IN-MEMORY (Source: audit_vault.db)",
                f"Timestamp:            {entry.get('timestamp')}",
                f"Action Type:          {entry.get('action')}",
                f"Language:             {entry.get('language')}",
                f"Total Issues Found:   {entry.get('total_issues')}",
                f"Fixes Applied:        {entry.get('fixes_applied_count')}",
                "=" * 60,
                ""
            ]

            sev = entry.get("severity_summary", {})
            if sev:
                lines.append("SEVERITY BREAKDOWN:")
                for s, cnt in sev.items():
                    lines.append(f"  • {s:<10}: {cnt}")
                lines.append("")

            diff = entry.get("unified_diff")
            if diff:
                lines.extend([
                    "-" * 60,
                    "CODE REMEDIATION DIFF:",
                    "-" * 60,
                    diff,
                    ""
                ])

            fixes = entry.get("fixes", [])
            if fixes:
                lines.extend([
                    "-" * 60,
                    f"APPLIED FIXES LIST ({len(fixes)}):",
                    "-" * 60
                ])
                for f in fixes:
                    lines.append(f"  • [{f.get('code')}] L{f.get('line')}: {f.get('description')}")
                lines.append("")

            issues = entry.get("issues", [])
            if issues:
                lines.extend([
                    "-" * 60,
                    f"DETECTED DIAGNOSTIC ISSUES ({len(issues)}):",
                    "-" * 60
                ])
                for iss in issues:
                    lines.append(f"  [{iss.get('severity')}] {iss.get('code')} (Line {iss.get('line')}): {iss.get('title')}")
                    if iss.get("suggestion"):
                        lines.append(f"    Fix Hint: {iss.get('suggestion')}")
                lines.append("")

            detail_text.insert(tk.END, "\n".join(lines))
            detail_text.config(state="disabled")

        tree.bind("<<TreeviewSelect>>", on_select_log)

        # Initial load
        refresh_table()

        # Real-time auto-polling: checks for new analysis/fix logs every 2 seconds
        last_logged_ids = [set(tree.get_children())]

        def auto_poll_logs():
            try:
                logs = audit_logger.list_logs()
                current_ids = set(l["id"] for l in logs)
                if current_ids != last_logged_ids[0]:
                    last_logged_ids[0] = current_ids
                    refresh_table()
            except Exception:
                pass
            root.after(2000, auto_poll_logs)

        root.after(2000, auto_poll_logs)

    root.mainloop()


if __name__ == "__main__":
    if "--cli" in sys.argv:
        run_cli()
    else:
        run_gui()
