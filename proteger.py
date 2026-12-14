#!/usr/bin/env python3
"""
Gera o index.html protegido a partir do index.fonte.html.

Uso:   python3 proteger.py
Requer: pip install cryptography

O conteúdo do site (dentro de <template id="tpl-app">) é criptografado com a
sua chave de acesso (AES-256-GCM). A chave NÃO fica gravada em nenhum arquivo.
Publique somente o index.html gerado e o style.css. NUNCA publique o
index.fonte.html, pois ele contém o conteúdo sem proteção.
"""
import base64, getpass, hashlib, json, os, re, secrets, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITERACOES = 600_000
AQUI = os.path.dirname(os.path.abspath(__file__))
FONTE = os.path.join(AQUI, "index.fonte.html")
SAIDA = os.path.join(AQUI, "..", "index.html")

def gerar_chave():
    alfabeto = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    return "TAF." + "".join(secrets.choice(alfabeto) for _ in range(16))

def b64(dados):
    return base64.b64encode(dados).decode("ascii")

chave = getpass.getpass("Digite a chave de acesso (ENTER para gerar uma nova): ").strip()
if not chave:
    chave = gerar_chave()
    print("Chave gerada (guarde em local seguro):", chave)
elif len(chave) < 12:
    sys.exit("Chave muito curta: use pelo menos 12 caracteres.")

html = open(FONTE, encoding="utf-8").read()
m = re.search(r'<template id="tpl-app">(.*?)</template>', html, re.S)
if not m:
    sys.exit("Bloco <template id=\"tpl-app\"> não encontrado.")

salt, iv = os.urandom(16), os.urandom(12)
k = hashlib.pbkdf2_hmac("sha256", chave.encode("utf-8"), salt, ITERACOES, 32)
cifrado = AESGCM(k).encrypt(iv, m.group(1).encode("utf-8"), None)

pacote = json.dumps({"v": 1, "iter": ITERACOES, "salt": b64(salt), "iv": b64(iv), "dados": b64(cifrado)})
bloco = '<script id="conteudo-cifrado" type="application/json">' + pacote + '</script>'
saida = html[:m.start()] + bloco + html[m.end():]
open(SAIDA, "w", encoding="utf-8", newline="\n").write(saida)
print("index.html protegido gerado em:", os.path.normpath(SAIDA))
