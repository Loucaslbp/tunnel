#!/usr/bin/env python3
"""Services d'essai au bout d'un tunnel : port 80, il dit son nom, en TCP et en UDP ; port 81, il envoie
3 Mo ; port 82, il parle sans fin ; port 53, il répond aux questions DNS par sa propre adresse.

Usage : faux_serveur.py NOM [ADRESSE] [DÉBUT_DES_ADRESSES_CLIENTS]
Par défaut, l'adresse des serveurs AirVPN et celle de leurs clients.
"""
import contextlib
import socket
import socketserver
import sys
import threading
import time

NOM = sys.argv[1]
ADRESSE = sys.argv[2] if len(sys.argv) > 2 else "10.128.0.1"
CLIENTS = sys.argv[3] if len(sys.argv) > 3 else "10.150."


def par_le_tunnel(client):
    """Ne répond qu'à l'adresse du client dans le tunnel, pas à qui passerait à côté."""
    return client[0].startswith(CLIENTS)


class Nom(socketserver.BaseRequestHandler):
    def handle(self):
        if par_le_tunnel(self.client_address):
            self.request.sendall(NOM.encode())


class NomUdp(socketserver.BaseRequestHandler):
    def handle(self):
        if par_le_tunnel(self.client_address):
            self.request[1].sendto(NOM.encode(), self.client_address)


class Bavard(socketserver.BaseRequestHandler):
    def handle(self):
        with contextlib.suppress(OSError):
            while par_le_tunnel(self.client_address):
                self.request.sendall(b".")
                time.sleep(0.1)


class Gros(socketserver.BaseRequestHandler):
    def handle(self):
        if par_le_tunnel(self.client_address):
            self.request.sendall(bytes(3_000_000))


class Dns(socketserver.BaseRequestHandler):
    """Répond sa propre adresse à toute question de type A, et rien aux autres."""

    def handle(self):
        if not par_le_tunnel(self.client_address):
            return
        question, prise = self.request
        fin = question.index(0, 12) + 5
        type_a = question[fin - 4:fin - 2] == bytes([0, 1])
        entete = question[:2] + bytes([129, 128, 0, 1, 0, type_a, 0, 0, 0, 0])
        reponse = bytes([192, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, *map(int, ADRESSE.split("."))]) \
            if type_a else b""
        prise.sendto(entete + question[12:fin] + reponse, self.client_address)


socketserver.ThreadingTCPServer.allow_reuse_address = True
if ":" in ADRESSE:
    socketserver.TCPServer.address_family = socket.AF_INET6  # vaut aussi pour UDP
for serveur, port, service in ((socketserver.UDPServer, 53, Dns), (socketserver.UDPServer, 80, NomUdp),
                               (socketserver.ThreadingTCPServer, 81, Gros),
                               (socketserver.ThreadingTCPServer, 82, Bavard)):
    threading.Thread(target=serveur((ADRESSE, port), service).serve_forever).start()
socketserver.ThreadingTCPServer((ADRESSE, 80), Nom).serve_forever()
