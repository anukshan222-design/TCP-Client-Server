#!/usr/bin/env python3
"""
client_1967.py
IE2102 Network Programming Assignment
Registration: IT24101967
Student: Anukshan
"""

import socket
import sys

HOST = '127.0.0.1'
PORT = 50967

def send_framed(sock, message):
    """Send a message using the LEN:<n> framing protocol."""
    encoded = message.encode('utf-8')
    n = len(encoded)
    header = f"LEN:{n}\n".encode('utf-8')
    sock.sendall(header + encoded)

def recv_response(sock):
    """Receive a response line from the server."""
    response = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
        if b"\n" in response:
            break
    return response.decode('utf-8').strip()

def print_banner():
    print("=" * 50)
    print("  IE2102 TCP Client")
    print("  Registration: IT24101967")
    print("  Server: {}:{}".format(HOST, PORT))
    print("=" * 50)
    print("Commands: REGISTER <user> <pass>")
    print("          LOGIN <user> <pass>")
    print("          LOGOUT")
    print("          WHOAMI")
    print("          ECHO <message>")
    print("          QUIT")
    print("=" * 50)

def main():
    print_banner()

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((HOST, PORT))
        print(f"[+] Connected to server at {HOST}:{PORT}\n")
    except ConnectionRefusedError:
        print(f"[-] Could not connect to {HOST}:{PORT}")
        print("    Make sure the server is running: ./server_1967")
        sys.exit(1)

    try:
        while True:
            try:
                user_input = input("client> ").strip()
            except EOFError:
                break

            if not user_input:
                continue

            # Check payload size before sending
            if len(user_input.encode('utf-8')) > 4096:
                print("[-] Message too long (max 4096 bytes)")
                continue

            send_framed(sock, user_input)
            response = recv_response(sock)
            print(f"server> {response}")

            # Auto-exit if user typed QUIT
            cmd = user_input.strip().upper().split()[0]
            if cmd in ("QUIT", "EXIT"):
                break

    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
    except BrokenPipeError:
        print("[-] Server disconnected")
    finally:
        sock.close()
        print("[+] Connection closed")

if __name__ == "__main__":
    main()
