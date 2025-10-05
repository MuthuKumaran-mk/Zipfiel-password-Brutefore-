#!/usr/bin/env python3
"""
aes_bruteforce.py
Try passwords from a wordlist against a pyAesCrypt .aes file (optionally .gz).

Usage:
  ./aes_bruteforce.py -i web_20250806_120723.zip.aes.gz -w wordlist.txt

Notes:
 - Only use against files you own or have permission to test.
 - This script tries each line in the wordlist (stripped). It treats each line as a password.
 - Stops at first successful password and writes it to found_password.txt
"""
import argparse
import getpass
import gzip
import os
import shutil
import sys
import tempfile
import time

try:
    import pyAesCrypt
except Exception as e:
    print("ERROR: pyAesCrypt not installed. Install into a venv: pip install pyAesCrypt", file=sys.stderr)
    sys.exit(2)

BUF_SIZE = 64 * 1024

def decompress_gz_to_temp(gz_path):
    tmp_fd, tmp_path = tempfile.mkstemp(prefix="decompress_", suffix=".aes")
    os.close(tmp_fd)
    with gzip.open(gz_path, "rb") as gz_in, open(tmp_path, "wb") as out_f:
        shutil.copyfileobj(gz_in, out_f)
    return tmp_path

def compute_output_path(aes_path):
    base, ext = os.path.splitext(aes_path)
    if ext.lower() == ".aes":
        return base
    return aes_path + ".decrypted"

def try_decrypt(aes_file, password, out_path):
    # Attempt decryption; pyAesCrypt raises ValueError on bad password/integrity failure
    try:
        pyAesCrypt.decryptFile(aes_file, out_path, password, BUF_SIZE)
        return True
    except ValueError:
        return False
    except Exception as e:
        raise

def main():
    p = argparse.ArgumentParser(description="Try wordlist passwords against pyAesCrypt .aes files")
    p.add_argument("-i", "--input", required=True, help="Input file (.aes or .aes.gz)")
    p.add_argument("-w", "--wordlist", required=True, help="Wordlist (one candidate per line)")
    p.add_argument("-o", "--outfile", default="found_password.txt", help="Write found password here")
    p.add_argument("--throttle", type=float, default=0.0, help="Seconds to sleep between attempts (default 0.0)")
    p.add_argument("--resume", default=None, help="Optional: line number or password to resume from")
    args = p.parse_args()

    if not os.path.isfile(args.input):
        print("ERROR: input file not found", file=sys.stderr); sys.exit(2)
    if not os.path.isfile(args.wordlist):
        print("ERROR: wordlist not found", file=sys.stderr); sys.exit(2)

    created_temp = False
    working_in = args.input
    if args.input.lower().endswith(".gz"):
        print("[*] Detected .gz - decompressing to temp...")
        working_in = decompress_gz_to_temp(args.input)
        created_temp = True
        print(f"[*] Decompressed -> {working_in}")

    out_path = compute_output_path(working_in)  # target decrypted file
    # We'll write to a temporary output and delete if wrong
    tmp_out = out_path + ".try"

    # Optionally allow interactive password prompt to try single password quickly
    # But for wordlist mode we read file
    start_line = 0
    if args.resume:
        # If resume is numeric, treat as line number; else try to find password in wordlist and resume after it
        if args.resume.isdigit():
            start_line = int(args.resume)
        else:
            # find the password line index
            with open(args.wordlist, "rb") as wf:
                for i, raw in enumerate(wf):
                    try_pw = raw.decode(errors="ignore").rstrip("\r\n")
                    if try_pw == args.resume:
                        start_line = i + 1
                        break

    print(f"[*] Starting wordlist attack: {args.wordlist}")
    print(f"[*] Output file if successful: {out_path}")
    tried = 0
    start_time = time.time()

    try:
        with open(args.wordlist, "r", encoding="utf-8", errors="ignore") as wf:
            for i, line in enumerate(wf):
                if i < start_line:
                    continue
                password = line.rstrip("\r\n")
                if password == "":
                    continue
                tried += 1
                try:
                    # attempt
                    if try_decrypt(working_in, password, tmp_out):
                        # success
                        elapsed = time.time() - start_time
                        print(f"[+] Password found: '{password}' (attempts: {tried}, elapsed: {elapsed:.1f}s)")
                        # move tmp_out to final out_path
                        shutil.move(tmp_out, out_path)
                        with open(args.outfile, "w") as f:
                            f.write(password + "\n")
                        # cleanup temp if created
                        if created_temp:
                            os.remove(working_in)
                        print(f"[+] Decrypted file written to: {out_path}")
                        sys.exit(0)
                    else:
                        # bad password -> remove tmp_out if created
                        if os.path.exists(tmp_out):
                            os.remove(tmp_out)
                except Exception as e:
                    print(f"ERROR: unexpected error trying password '{password}': {e}", file=sys.stderr)
                    if os.path.exists(tmp_out):
                        os.remove(tmp_out)
                # progress output every N tries
                if tried % 500 == 0:
                    print(f"[*] tried {tried} passwords, last: '{password}'")
                if args.throttle:
                    time.sleep(args.throttle)
    finally:
        if created_temp and os.path.exists(working_in):
            try: os.remove(working_in)
            except OSError: pass

    print("[-] Password not found in wordlist", file=sys.stderr)
    sys.exit(1)

if __name__ == "__main__":

    main()
