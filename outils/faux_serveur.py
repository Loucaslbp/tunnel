#!/usr/bin/env python3
"""Services d'essai au bout du tunnel : dit son nom sur le port 80, répond aux questions DNS.

Usage : faux_serveur.py NOM   (écoute sur 10.128.0.1, l'adresse des serveurs AirVPN)
"""
import socketserver
import sys
import threading


def par_le_tunnel(client):
    """Ne répond qu'à l'adresse du client dans le tunnel, pas à qui passerait à côté."""
    return client[0].startswith("10.150.")


class Nom(socketserver.BaseRequestHandler):
    def handle(self):
        if par_le_tunnel(self.client_address):
            self.request.sendall(sys.argv[1].encode())


class Dns(socketserver.BaseRequestHandler):
    """Répond 10.128.0.1 à toute question de type A, et rien aux autres."""

    def handle(self):
        if not par_le_tunnel(self.client_address):
            return
        question, prise = self.request
        fin = question.index(0, 12) + 5
        type_a = question[fin - 4:fin - 2] == bytes([0, 1])
        entete = question[:2] + bytes([129, 128, 0, 1, 0, type_a, 0, 0, 0, 0])
        reponse = bytes([192, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 10, 128, 0, 1]) if type_a else b""
        prise.sendto(entete + question[12:fin] + reponse, self.client_address)


socketserver.ThreadingTCPServer.allow_reuse_address = True
threading.Thread(target=socketserver.UDPServer(("10.128.0.1", 53), Dns).serve_forever).start()
socketserver.ThreadingTCPServer(("10.128.0.1", 80), Nom).serve_forever()
