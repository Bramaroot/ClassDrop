"""
Partage local v4 : sidebar dédiée + annonce mDNS (partage.local) + Waitress
- Main réservé exclusivement à l'affichage et à la recherche des fichiers
- Sidebar latérale (tiroir mobile) : identité, accès réseau, appareils en ligne,
  envoi drag & drop, presse-papiers partagé
- Annonce mDNS multi-interfaces via zeroconf : http://partage.local:5000
- Serveur WSGI Waitress (fallback Flask si absent)
- Compatible Safari iOS, Android et PC Windows.

Lancement :  python partage_local.py
Port personnalisé :  set PARTAGE_PORT=80 && python partage_local.py
"""
import atexit
import hashlib
import json
import os
import socket
import tempfile
import threading
import time

from flask import Flask, abort, jsonify, request, send_from_directory

try:
    import ifaddr
except ImportError:
    ifaddr = None

try:
    from zeroconf import ServiceInfo, Zeroconf
except ImportError:
    ServiceInfo = None
    Zeroconf = None

try:
    from waitress import serve as waitress_serve
except ImportError:
    waitress_serve = None

BASE = os.path.dirname(os.path.abspath(__file__))
DOSSIER = os.path.join(BASE, "partage")
META = os.path.join(BASE, "meta.json")
TEXTE = os.path.join(BASE, "presse_papiers.txt")
HOSTNAME_LOCAL = os.environ.get("PARTAGE_HOST", "partage").strip().strip(".") or "partage"
PORT = int(os.environ.get("PARTAGE_PORT", "5000"))
SCAN_CACHE_TTL = 2.0

os.makedirs(DOSSIER, exist_ok=True)
DOSSIER_REAL = os.path.realpath(DOSSIER)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024 ** 3  # 4 Go max par envoi

verrou = threading.Lock()
appareils = {}  # nom -> dernier signe de vie
_cache_scan = {"ts": 0.0, "arbre": None}
_mdns_instances = []


def nom_propre(nom):
    nom = (nom or "").replace("\\", "/").strip("/")
    segments = []
    for seg in nom.split("/"):
        seg = seg.strip()
        for c in ':*?"<>|':
            seg = seg.replace(c, "_")
        if seg and seg not in (".", ".."):
            segments.append(seg)
    return "/".join(segments)


def nom_appareil(nom):
    return "".join(c for c in (nom or "") if c.isprintable()).strip()[:30]


def taille_lisible(n):
    for unite in ("o", "Ko", "Mo", "Go"):
        if n < 1024 or unite == "Go":
            return ("%d %s" % (n, unite)) if unite == "o" else ("%.1f %s" % (n, unite))
        n /= 1024.0


def chemin_dans_dossier(chemin_rel):
    """Retourne le chemin absolu résolu s'il reste strictement dans DOSSIER, sinon None."""
    if not chemin_rel:
        return None
    candidat = os.path.realpath(os.path.join(DOSSIER_REAL, chemin_rel))
    try:
        if os.path.commonpath([DOSSIER_REAL, candidat]) != DOSSIER_REAL:
            return None
    except ValueError:
        return None
    if candidat == DOSSIER_REAL:
        return None
    return candidat


def ecrire_atomique(chemin, contenu):
    dossier = os.path.dirname(os.path.abspath(chemin))
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp_", dir=dossier)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(contenu)
        os.replace(tmp_path, chemin)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def charger_meta():
    try:
        with open(META, encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def sauver_meta(meta):
    ecrire_atomique(META, json.dumps(meta, ensure_ascii=False))


def lire_texte():
    if os.path.exists(TEXTE):
        try:
            with open(TEXTE, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""
    return ""


def invalider_cache_scan():
    with verrou:
        _cache_scan["ts"] = 0.0
        _cache_scan["arbre"] = None


def scanner_dossier(chemin_abs, chemin_rel=""):
    """Retourne un arbre : { nom, chemin, dossiers, fichiers }."""
    dossiers = []
    fichiers = []
    try:
        entrees = sorted(os.listdir(chemin_abs))
    except OSError:
        return {
            "nom": os.path.basename(chemin_abs),
            "chemin": chemin_rel,
            "dossiers": [],
            "fichiers": [],
        }

    for entree in entrees:
        chemin_e_abs = os.path.join(chemin_abs, entree)
        chemin_e_rel = (chemin_rel + "/" + entree).lstrip("/")
        try:
            if os.path.isdir(chemin_e_abs):
                dossiers.append(scanner_dossier(chemin_e_abs, chemin_e_rel))
            elif os.path.isfile(chemin_e_abs):
                st = os.stat(chemin_e_abs)
                fichiers.append({
                    "nom": entree,
                    "chemin": chemin_e_rel,
                    "taille": taille_lisible(st.st_size),
                    "mtime": int(st.st_mtime),
                })
        except OSError:
            continue

    return {
        "nom": os.path.basename(chemin_abs) if chemin_rel else "",
        "chemin": chemin_rel,
        "dossiers": dossiers,
        "fichiers": fichiers,
    }


def obtenir_arbre():
    maintenant = time.time()
    with verrou:
        if _cache_scan["arbre"] is not None and (maintenant - _cache_scan["ts"]) < SCAN_CACHE_TTL:
            return _cache_scan["arbre"]
    arbre = scanner_dossier(DOSSIER_REAL)
    with verrou:
        _cache_scan["ts"] = time.time()
        _cache_scan["arbre"] = arbre
    return arbre


def interfaces_locales():
    """Détecte toutes les adresses IPv4 LAN actives (exclut loopback et link-local)."""
    resultats = []
    vues = set()

    if ifaddr is not None:
        try:
            for adapter in ifaddr.get_adapters():
                nom = adapter.nice_name or adapter.name or "LAN"
                for ip_info in adapter.ips:
                    if isinstance(ip_info.ip, str):
                        ip = ip_info.ip
                        if (
                            not ip.startswith("127.")
                            and not ip.startswith("169.254.")
                            and ip != "0.0.0.0"
                            and ip not in vues
                        ):
                            vues.add(ip)
                            resultats.append({"ip": ip, "nom": nom})
        except Exception:
            pass

    if not resultats:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                vues.add(ip)
                resultats.append({"ip": ip, "nom": "LAN"})
        except Exception:
            pass
        finally:
            s.close()

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if (
                not ip.startswith("127.")
                and not ip.startswith("169.254.")
                and ip not in vues
            ):
                vues.add(ip)
                resultats.append({"ip": ip, "nom": "LAN"})
    except Exception:
        pass

    return resultats


def formater_url(hote, port):
    if port == 80:
        return "http://%s" % hote
    return "http://%s:%d" % (hote, port)


def demarrer_mdns(ifaces, port):
    """Annonce partage.local sur chaque interface IPv4 active (bon IP par sous-réseau)."""
    if Zeroconf is None or ServiceInfo is None or not ifaces:
        return []

    server_name = "%s.local." % HOSTNAME_LOCAL
    actives = []
    for item in ifaces:
        ip = item["ip"]
        label_ip = ip.replace(".", "-")
        service_name = "Partage local %s._http._tcp.local." % label_ip
        try:
            zc = Zeroconf(interfaces=[ip])
            info = ServiceInfo(
                type_="_http._tcp.local.",
                name=service_name,
                addresses=[socket.inet_aton(ip)],
                port=port,
                properties={"path": "/", "app": "partage-local"},
                server=server_name,
            )
            zc.register_service(info, allow_name_change=True)
            actives.append((zc, info, ip))
        except Exception as e:
            print("  [mDNS] Impossible d'annoncer sur %s : %s" % (ip, e))
    return actives


def arreter_mdns():
    while _mdns_instances:
        zc, info, _ip = _mdns_instances.pop()
        try:
            zc.unregister_service(info)
        except Exception:
            pass
        try:
            zc.close()
        except Exception:
            pass


atexit.register(arreter_mdns)


def urls_acces():
    ifaces = interfaces_locales()
    url_mdns = formater_url("%s.local" % HOSTNAME_LOCAL, PORT)
    liste = []
    for item in ifaces:
        liste.append({
            "ip": item["ip"],
            "nom": item["nom"],
            "url": formater_url(item["ip"], PORT),
        })
    return url_mdns, liste


PAGE = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Partage local</title>
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="Partage">
<meta name="theme-color" content="#0F0F10">
<style>
  :root {
    --bg: #0F0F10;
    --sidebar-bg: #141416;
    --surface: #1B1B1E;
    --surface-hover: #232327;
    --border: #26262A;
    --border-strong: #35353B;
    --text: #F5F5F5;
    --muted: #9A9AA3;
    --accent: #E79A29;
    --accent-hover: #F2A83B;
    --accent-soft: rgba(231, 154, 41, 0.14);
    --ok: #3DDC84;
    --danger: #E05D5D;
    --sidebar-w: 320px;
    --radius: 12px;
  }

  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }

  html, body {
    margin: 0;
    padding: 0;
    height: 100%;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    -webkit-font-smoothing: antialiased;
  }

  .app-shell {
    display: flex;
    min-height: 100vh;
    width: 100%;
  }

  /* ---------- Sidebar ---------- */
  .sidebar {
    width: var(--sidebar-w);
    flex: 0 0 var(--sidebar-w);
    background: var(--sidebar-bg);
    border-right: 1px solid var(--border);
    padding: 20px 16px 28px;
    display: flex;
    flex-direction: column;
    gap: 16px;
    position: sticky;
    top: 0;
    height: 100vh;
    overflow-y: auto;
    z-index: 40;
  }

  .sidebar-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }

  .brand h1 {
    font-size: 21px;
    line-height: 1.2;
    margin: 0;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .brand h1 span { color: var(--accent); }

  .moi {
    color: var(--muted);
    font-size: 13px;
    margin-top: 6px;
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }
  .moi b { color: var(--text); font-weight: 600; }

  .lien-accent {
    background: none;
    border: 0;
    padding: 0;
    color: var(--accent);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    font-family: inherit;
    text-decoration: none;
  }
  .lien-accent:hover { color: var(--accent-hover); text-decoration: underline; }

  .btn-fermer-sidebar {
    display: none;
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 10px;
    font-size: 13px;
    cursor: pointer;
  }

  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 14px;
  }

  .panel h2 {
    font-size: 11px;
    font-weight: 700;
    margin: 0 0 10px;
    color: var(--accent);
    text-transform: uppercase;
    letter-spacing: 0.08em;
  }

  /* Accès réseau */
  .url-box {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 9px;
    padding: 8px 10px;
    margin-bottom: 6px;
  }
  .url-box:last-child { margin-bottom: 0; }
  .url-box.principale { border-color: rgba(231, 154, 41, 0.45); }
  .url-info { min-width: 0; flex: 1; }
  .url-texte {
    display: block;
    color: var(--text);
    font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    text-decoration: none;
  }
  .url-texte:hover { color: var(--accent); }
  .url-label {
    display: block;
    font-size: 11px;
    color: var(--muted);
    margin-top: 2px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .btn-mini {
    flex: none;
    background: var(--surface-hover);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 7px;
    padding: 5px 8px;
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    font-family: inherit;
    transition: background .15s, border-color .15s, color .15s;
  }
  .btn-mini:hover { border-color: var(--accent); color: var(--accent); }

  /* En ligne */
  .en-ligne {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .pastille {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 4px 10px;
    font-size: 12px;
    color: var(--text);
  }
  .pastille::before {
    content: "";
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--ok);
    flex: none;
  }

  /* Formulaire envoi */
  .champ-label {
    display: block;
    font-size: 12px;
    color: var(--muted);
    margin: 10px 0 4px;
  }
  input[type=file] { display: none; }

  .bouton, button.bouton {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    background: var(--accent);
    color: #0F0F10;
    border: 0;
    border-radius: 10px;
    padding: 10px 14px;
    font-size: 14px;
    font-weight: 700;
    cursor: pointer;
    font-family: inherit;
    min-height: 40px;
    transition: background .15s, transform .1s;
  }
  .bouton:hover { background: var(--accent-hover); }
  .bouton:active { transform: translateY(1px); }
  .bouton.pleine { width: 100%; }
  .bouton.sec {
    background: var(--surface-hover);
    color: var(--text);
    border: 1px solid var(--border-strong);
    font-weight: 600;
  }
  .bouton.sec:hover { border-color: var(--accent); color: var(--accent); }

  select {
    width: 100%;
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 9px;
    padding: 9px 10px;
    font-size: 14px;
    font-family: inherit;
  }
  select:focus, textarea:focus, .barre-recherche:focus {
    outline: none;
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-soft);
  }

  .depot {
    border: 1.5px dashed var(--border-strong);
    border-radius: 10px;
    padding: 12px 10px;
    text-align: center;
    color: var(--muted);
    font-size: 12px;
    margin-top: 10px;
    transition: border-color .15s, color .15s, background .15s;
  }
  .depot.survol {
    border-color: var(--accent);
    color: var(--accent);
    background: var(--accent-soft);
  }

  #progression {
    display: none;
    height: 6px;
    background: var(--bg);
    border-radius: 999px;
    margin-top: 10px;
    overflow: hidden;
  }
  #progression div {
    height: 100%;
    width: 0;
    background: var(--accent);
    transition: width .12s linear;
  }
  #etat-envoi {
    color: var(--muted);
    font-size: 12px;
    margin-top: 6px;
    display: none;
  }

  /* Presse-papiers */
  textarea {
    width: 100%;
    height: 96px;
    resize: vertical;
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 9px;
    padding: 10px;
    font-size: 14px;
    line-height: 1.45;
    font-family: inherit;
  }
  .btn-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 10px;
  }
  .btn-row .bouton { flex: 1; min-width: 72px; font-size: 13px; padding: 8px 10px; min-height: 36px; }

  /* ---------- Main (fichiers uniquement) ---------- */
  .main {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    position: relative;
  }

  .main-header {
    position: sticky;
    top: 0;
    z-index: 20;
    background: rgba(15, 15, 16, 0.92);
    -webkit-backdrop-filter: blur(10px);
    backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
    padding: 16px 24px;
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
  }

  .btn-menu {
    display: none;
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 9px;
    padding: 8px 12px;
    font-size: 14px;
    font-weight: 600;
    cursor: pointer;
    font-family: inherit;
    min-height: 40px;
  }

  .main-titre {
    display: flex;
    align-items: baseline;
    gap: 8px;
    margin-right: auto;
  }
  .main-titre h2 {
    margin: 0;
    font-size: 20px;
    font-weight: 700;
    letter-spacing: -0.015em;
  }
  #compteur {
    color: var(--muted);
    font-size: 13px;
    font-weight: 500;
  }

  .barre-recherche {
    width: 280px;
    max-width: 100%;
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 10px;
    padding: 9px 12px;
    font-size: 14px;
    font-family: inherit;
    -webkit-appearance: none;
    min-height: 40px;
  }

  .main-content {
    flex: 1;
    padding: 20px 24px 40px;
    max-width: 1200px;
    width: 100%;
  }

  .files-container {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 6px 18px;
  }

  /* Arborescence */
  .dossier-ligne {
    display: flex;
    align-items: center;
    padding: 13px 6px;
    border-top: 1px solid var(--border);
    cursor: pointer;
    user-select: none;
    border-radius: 6px;
    transition: background .12s;
  }
  .dossier-ligne:first-child { border-top: 0; }
  .dossier-ligne:hover { background: var(--surface-hover); }

  .dossier-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 38px;
    height: 26px;
    padding: 0 6px;
    margin-right: 12px;
    border-radius: 7px;
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
    flex: none;
  }
  .dossier-nom {
    font-size: 15px;
    font-weight: 600;
    color: var(--text);
    flex: 1;
    min-width: 0;
    word-break: break-word;
  }
  .dossier-nb {
    font-size: 12px;
    color: var(--muted);
    margin: 0 10px;
    white-space: nowrap;
  }
  .chevron {
    width: 14px;
    text-align: center;
    font-size: 11px;
    color: var(--muted);
    transition: transform .18s ease;
    flex: none;
  }
  .chevron.ouvert { transform: rotate(90deg); color: var(--accent); }

  .sous-arbre {
    padding-left: 18px;
    border-left: 1px solid var(--border-strong);
    margin-left: 22px;
    display: none;
  }
  .sous-arbre.ouvert { display: block; }

  /* Fichiers */
  .fichier-ligne {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 6px;
    border-top: 1px solid var(--border);
    transition: background .12s;
  }
  .fichier-ligne:first-child { border-top: 0; }
  .fichier-ligne:hover { background: rgba(255, 255, 255, 0.02); }

  .fichier-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 44px;
    height: 28px;
    padding: 0 6px;
    border-radius: 7px;
    background: var(--bg);
    border: 1px solid var(--border-strong);
    color: var(--muted);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.04em;
    flex: none;
    text-transform: uppercase;
  }

  .fichier-infos {
    flex: 1;
    min-width: 0;
  }
  .fichier-nom {
    font-size: 14px;
    font-weight: 500;
    color: var(--text);
    word-break: break-word;
  }
  .fichier-meta {
    color: var(--muted);
    font-size: 12px;
    margin-top: 3px;
  }

  .actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    flex: none;
  }
  .actions a {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 12px;
    font-weight: 600;
    text-decoration: none;
    padding: 7px 12px;
    border-radius: 8px;
    background: var(--surface-hover);
    border: 1px solid var(--border-strong);
    color: var(--text);
    min-height: 34px;
    transition: border-color .15s, background .15s, color .15s;
  }
  .actions a:hover { border-color: var(--accent); color: var(--accent); }
  .actions a.dl {
    background: var(--accent);
    border-color: var(--accent);
    color: #0F0F10;
    font-weight: 700;
  }
  .actions a.dl:hover { background: var(--accent-hover); color: #0F0F10; }
  .actions a.sup {
    background: transparent;
    color: var(--muted);
    border-color: var(--border);
  }
  .actions a.sup:hover {
    color: var(--danger);
    border-color: var(--danger);
  }

  .vide {
    color: var(--muted);
    font-size: 14px;
    padding: 22px 6px;
    text-align: center;
  }

  /* Overlay drag & drop global sur main */
  .drop-overlay {
    display: none;
    position: fixed;
    inset: 14px;
    z-index: 60;
    border: 2px dashed var(--accent);
    border-radius: 16px;
    background: rgba(15, 15, 16, 0.86);
    color: var(--accent);
    align-items: center;
    justify-content: center;
    font-size: 18px;
    font-weight: 700;
    pointer-events: none;
  }
  .drop-overlay.actif { display: flex; }

  .backdrop {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.62);
    z-index: 35;
  }
  .backdrop.actif { display: block; }

  #toast {
    position: fixed;
    left: 16px;
    right: 16px;
    bottom: 24px;
    max-width: 420px;
    margin: 0 auto;
    background: var(--accent);
    color: #0F0F10;
    padding: 12px 16px;
    border-radius: 12px;
    font-size: 14px;
    font-weight: 700;
    text-align: center;
    opacity: 0;
    pointer-events: none;
    transform: translateY(8px);
    transition: opacity .22s ease, transform .22s ease;
    z-index: 80;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45);
  }
  #toast.visible { opacity: 1; transform: translateY(0); }
  #toast.erreur { background: var(--danger); color: #fff; }

  /* Responsive mobile / tablette */
  @media (max-width: 860px) {
    .sidebar {
      position: fixed;
      left: 0;
      top: 0;
      bottom: 0;
      width: min(320px, 88vw);
      transform: translateX(-102%);
      transition: transform .22s ease;
      box-shadow: 12px 0 36px rgba(0, 0, 0, 0.55);
    }
    .sidebar.ouverte { transform: translateX(0); }
    .btn-fermer-sidebar { display: inline-flex; }
    .btn-menu { display: inline-flex; align-items: center; }

    .main-header { padding: 12px 14px; gap: 10px; }
    .barre-recherche { width: 100%; order: 3; }
    .main-content { padding: 14px 12px 32px; }
    .files-container { padding: 4px 12px; }

    .fichier-ligne {
      flex-direction: column;
      align-items: stretch;
      gap: 8px;
    }
    .fichier-ligne-top {
      display: flex;
      align-items: flex-start;
      gap: 10px;
    }
    .actions { width: 100%; }
    .actions a { flex: 1; min-height: 38px; }
  }
  @media (min-width: 861px) {
    .fichier-ligne-top {
      display: flex;
      align-items: center;
      gap: 12px;
      flex: 1;
      min-width: 0;
    }
  }
</style>
</head>
<body>
<div class="app-shell">
  <aside class="sidebar" id="sidebar" aria-label="Outils de partage">
    <div class="sidebar-header">
      <div class="brand">
        <h1>Partage <span>local</span></h1>
        <div class="moi">
          <span>Appareil : <b id="moi"></b></span>
          <button type="button" class="lien-accent" id="renommer">renommer</button>
        </div>
      </div>
      <button type="button" class="btn-fermer-sidebar" id="fermer-sidebar" aria-label="Fermer le panneau">Fermer</button>
    </div>

    <section class="panel">
      <h2>Acces reseau</h2>
      <div id="urls-reseau"></div>
    </section>

    <section class="panel">
      <h2>En ligne</h2>
      <div class="en-ligne" id="en-ligne"></div>
    </section>

    <section class="panel">
      <h2>Envoyer</h2>
      <label class="bouton pleine" for="champ-fichiers">Choisir des fichiers</label>
      <input type="file" id="champ-fichiers" multiple>
      <label class="champ-label" for="destinataire">Destinataire</label>
      <select id="destinataire"></select>
      <div class="depot" id="depot">ou deposez les fichiers ici</div>
      <div id="progression"><div></div></div>
      <div id="etat-envoi"></div>
    </section>

    <section class="panel">
      <h2>Presse-papiers partage</h2>
      <textarea id="texte" placeholder="Ecris ou colle un texte ici..."></textarea>
      <div class="btn-row">
        <button type="button" class="bouton" id="sauver-texte">Enregistrer</button>
        <button type="button" class="bouton sec" id="copier-texte">Copier</button>
        <button type="button" class="bouton sec" id="vider-texte">Vider</button>
      </div>
    </section>
  </aside>

  <main class="main" id="main">
    <header class="main-header">
      <button type="button" class="btn-menu" id="ouvrir-sidebar" aria-controls="sidebar" aria-expanded="false">Outils</button>
      <div class="main-titre">
        <h2>Fichiers</h2>
        <span id="compteur"></span>
      </div>
      <input class="barre-recherche" type="search" id="recherche" placeholder="Rechercher un fichier..." aria-label="Rechercher un fichier">
    </header>
    <div class="main-content">
      <div class="files-container" id="liste"></div>
    </div>
  </main>
</div>

<div class="backdrop" id="backdrop"></div>
<div class="drop-overlay" id="drop-overlay">Relachez pour envoyer les fichiers</div>
<div id="toast" role="status" aria-live="polite"></div>

<script>
(function () {
  var etat = null;
  var recherche = "";
  var minuteurToast = null;
  var ouvertures = {};
  var dragCompteur = 0;

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function lire(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function ecrire(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }

  function deviner() {
    var ua = navigator.userAgent;
    if (/iPad/.test(ua)) return "iPad";
    if (/iPhone/.test(ua)) return "iPhone";
    if (/Android/.test(ua)) return "Android";
    return "PC";
  }
  function demanderNom(defaut) {
    var n = prompt("Nom de cet appareil :", defaut);
    n = (n || "").replace(/^\s+|\s+$/g, "").substring(0, 30);
    return n || defaut;
  }

  var moi = lire("appareil");
  if (!moi) { moi = demanderNom(deviner()); ecrire("appareil", moi); }
  $("moi").textContent = moi;

  $("renommer").onclick = function () {
    moi = demanderNom(moi);
    ecrire("appareil", moi);
    $("moi").textContent = moi;
    rafraichir();
  };

  /* ---- Tiroir sidebar mobile ---- */
  function basculerSidebar(ouvrir) {
    var sb = $("sidebar");
    var bd = $("backdrop");
    var btn = $("ouvrir-sidebar");
    if (ouvrir) {
      sb.classList.add("ouverte");
      bd.classList.add("actif");
      btn.setAttribute("aria-expanded", "true");
    } else {
      sb.classList.remove("ouverte");
      bd.classList.remove("actif");
      btn.setAttribute("aria-expanded", "false");
    }
  }
  $("ouvrir-sidebar").onclick = function () { basculerSidebar(true); };
  $("fermer-sidebar").onclick = function () { basculerSidebar(false); };
  $("backdrop").onclick = function () { basculerSidebar(false); };
  document.onkeydown = function (e) {
    if (e.key === "Escape") basculerSidebar(false);
  };

  function copierTexte(valeur, msgOk) {
    if (!valeur) { toast("Rien a copier"); return; }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(valeur).then(function () {
        toast(msgOk || "Copie");
      }, function () { fallbackCopier(valeur, msgOk); });
    } else {
      fallbackCopier(valeur, msgOk);
    }
  }
  function fallbackCopier(valeur, msgOk) {
    var ta = document.createElement("textarea");
    ta.value = valeur;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    try {
      document.execCommand("copy");
      toast(msgOk || "Copie");
    } catch (e) {
      toast("Impossible de copier", true);
    }
    document.body.removeChild(ta);
  }

  function requete(methode, url, donnees, cb, prog) {
    var x = new XMLHttpRequest();
    x.open(methode, url, true);
    x.onreadystatechange = function () {
      if (x.readyState === 4) {
        var r = null;
        try { r = JSON.parse(x.responseText); } catch (e) {}
        if (cb) cb(x.status, r);
      }
    };
    if (prog && x.upload) {
      x.upload.onprogress = function (e) { if (e.lengthComputable) prog(e.loaded / e.total); };
    }
    x.send(donnees || null);
  }

  function toast(msg, estErreur) {
    var t = $("toast");
    t.textContent = msg;
    t.className = "visible" + (estErreur ? " erreur" : "");
    clearTimeout(minuteurToast);
    minuteurToast = setTimeout(function () { t.className = ""; }, 3600);
  }

  function formatDate(ts) {
    var d = new Date(ts * 1000);
    function z(n) { return n < 10 ? "0" + n : n; }
    return z(d.getDate()) + "/" + z(d.getMonth() + 1) + " " + z(d.getHours()) + ":" + z(d.getMinutes());
  }

  function badgeExtension(nom) {
    var i = nom.lastIndexOf(".");
    if (i <= 0 || i === nom.length - 1) return "FILE";
    return nom.slice(i + 1).substring(0, 5).toUpperCase();
  }

  function filtrerArbre(noeud, q) {
    if (!q) return noeud;
    var fichiers = noeud.fichiers.filter(function (f) {
      return f.nom.toLowerCase().indexOf(q) >= 0;
    });
    var dossiers = [];
    for (var i = 0; i < noeud.dossiers.length; i++) {
      var sous = filtrerArbre(noeud.dossiers[i], q);
      if (sous.dossiers.length || sous.fichiers.length) dossiers.push(sous);
    }
    return { nom: noeud.nom, chemin: noeud.chemin, dossiers: dossiers, fichiers: fichiers };
  }

  function compterFichiers(noeud) {
    var n = noeud.fichiers.length;
    for (var i = 0; i < noeud.dossiers.length; i++) n += compterFichiers(noeud.dossiers[i]);
    return n;
  }

  function htmlFichier(f) {
    var u = encodeURIComponent(f.chemin).replace(/%2F/g, "/");
    return '<div class="fichier-ligne">' +
      '<div class="fichier-ligne-top">' +
        '<div class="fichier-badge">' + esc(badgeExtension(f.nom)) + '</div>' +
        '<div class="fichier-infos">' +
          '<div class="fichier-nom">' + esc(f.nom) + '</div>' +
          '<div class="fichier-meta">' + esc(f.taille) + ' &middot; ' + formatDate(f.mtime) + '</div>' +
        '</div>' +
      '</div>' +
      '<div class="actions">' +
        '<a class="dl" href="/telecharger/' + u + '">Telecharger</a>' +
        '<a href="/fichier/' + u + '" target="_blank" rel="noopener">Ouvrir</a>' +
        '<a href="#" class="sup" data-sup="' + esc(f.chemin) + '">Supprimer</a>' +
      '</div>' +
    '</div>';
  }

  function htmlDossier(noeud, profondeur) {
    var chemin = noeud.chemin;
    var nb = compterFichiers(noeud);
    var nbLabel = nb === 0 ? "vide" : nb === 1 ? "1 fichier" : nb + " fichiers";
    var ouvert = ouvertures[chemin] !== false;
    if (profondeur > 1) ouvert = ouvertures[chemin] || false;

    var h = '<div class="dossier-ligne" data-dossier="' + esc(chemin) + '">' +
      '<div class="dossier-badge">DIR</div>' +
      '<div class="dossier-nom">' + esc(noeud.nom) + '</div>' +
      '<div class="dossier-nb">' + nbLabel + '</div>' +
      '<span class="chevron' + (ouvert ? ' ouvert' : '') + '">&#9658;</span>' +
    '</div>' +
    '<div class="sous-arbre' + (ouvert ? ' ouvert' : '') + '" data-sous="' + esc(chemin) + '">';

    for (var i = 0; i < noeud.dossiers.length; i++) {
      h += htmlDossier(noeud.dossiers[i], profondeur + 1);
    }
    for (var j = 0; j < noeud.fichiers.length; j++) {
      h += htmlFichier(noeud.fichiers[j]);
    }
    if (!noeud.dossiers.length && !noeud.fichiers.length) {
      h += '<div class="vide">Dossier vide</div>';
    }
    h += '</div>';
    return h;
  }

  function htmlDossierPlat(noeud) {
    var h = "";
    for (var i = 0; i < noeud.dossiers.length; i++) h += htmlDossierPlat(noeud.dossiers[i]);
    for (var j = 0; j < noeud.fichiers.length; j++) h += htmlFichier(noeud.fichiers[j]);
    return h;
  }

  function rendreUrls(urlLocale, urls) {
    var h = '';
    if (urlLocale) {
      h += '<div class="url-box principale">' +
        '<div class="url-info">' +
          '<a class="url-texte" href="' + esc(urlLocale) + '">' + esc(urlLocale) + '</a>' +
          '<span class="url-label">Nom commun (mDNS)</span>' +
        '</div>' +
        '<button type="button" class="btn-mini" data-copier="' + esc(urlLocale) + '">Copier</button>' +
      '</div>';
    }
    if (urls && urls.length) {
      for (var i = 0; i < urls.length; i++) {
        var u = urls[i];
        h += '<div class="url-box">' +
          '<div class="url-info">' +
            '<a class="url-texte" href="' + esc(u.url) + '">' + esc(u.url) + '</a>' +
            '<span class="url-label">' + esc(u.nom) + '</span>' +
          '</div>' +
          '<button type="button" class="btn-mini" data-copier="' + esc(u.url) + '">Copier</button>' +
        '</div>';
      }
    }
    $("urls-reseau").innerHTML = h || '<div class="url-label">Aucune interface LAN detectee</div>';
  }

  function rendre() {
    if (!etat) return;

    rendreUrls(etat.url_locale, etat.urls);

    var h = "";
    for (var i = 0; i < etat.en_ligne.length; i++) {
      h += '<span class="pastille">' + esc(etat.en_ligne[i]) + "</span>";
    }
    $("en-ligne").innerHTML = h || '<span class="url-label">Aucun appareil detecte</span>';

    var sel = $("destinataire");
    var courant = sel.value || "Tous";
    var o = '<option value="Tous">Tous les appareils</option>';
    for (var j = 0; j < etat.connus.length; j++) {
      if (etat.connus[j] === moi) continue;
      o += '<option value="' + esc(etat.connus[j]) + '">' + esc(etat.connus[j]) + "</option>";
    }
    if (sel.getAttribute("data-sig") !== o) {
      sel.innerHTML = o;
      sel.setAttribute("data-sig", o);
      sel.value = courant;
      if (sel.value !== courant) sel.value = "Tous";
    }

    var zone = $("texte");
    if (document.activeElement !== zone && zone.value !== etat.texte) zone.value = etat.texte;

    var arbre = etat.arbre;
    var q = recherche.trim().toLowerCase();
    if (q) arbre = filtrerArbre(arbre, q);

    var total = compterFichiers(arbre);
    var totalBrut = compterFichiers(etat.arbre);
    $("compteur").textContent = "(" + total + (total !== totalBrut ? " / " + totalBrut : "") + ")";

    var liste = $("liste");
    if (total === 0) {
      liste.innerHTML = '<div class="vide">Aucun fichier trouve.</div>';
      return;
    }

    var html = "";
    if (q) {
      html = htmlDossierPlat(arbre);
    } else {
      for (var d = 0; d < arbre.dossiers.length; d++) {
        html += htmlDossier(arbre.dossiers[d], 1);
      }
      for (var f = 0; f < arbre.fichiers.length; f++) {
        html += htmlFichier(arbre.fichiers[f]);
      }
    }
    liste.innerHTML = html || '<div class="vide">Aucun fichier trouve.</div>';
  }

  function collecterChemins(noeud, acc) {
    for (var i = 0; i < noeud.fichiers.length; i++) acc[noeud.fichiers[i].chemin] = true;
    for (var j = 0; j < noeud.dossiers.length; j++) collecterChemins(noeud.dossiers[j], acc);
  }

  function appliquer(nouveau) {
    var premier = (etat === null);
    if (!premier) {
      var anciensFichiers = {};
      var anciensAppareils = {};
      collecterChemins(etat.arbre, anciensFichiers);
      for (var j = 0; j < etat.en_ligne.length; j++) anciensAppareils[etat.en_ligne[j]] = true;

      for (var a = 0; a < nouveau.en_ligne.length; a++) {
        var n = nouveau.en_ligne[a];
        if (n !== moi && !anciensAppareils[n]) toast(n + " vient de se connecter");
      }
      var nouveauxFichiers = {};
      collecterChemins(nouveau.arbre, nouveauxFichiers);
      var recus = [];
      for (var c in nouveauxFichiers) {
        if (!anciensFichiers[c]) recus.push(c);
      }
      if (recus.length === 1) toast("Nouveau fichier : " + recus[0].split("/").pop());
      else if (recus.length > 1) toast(recus.length + " nouveaux fichiers recus");
    }
    etat = nouveau;
    rendre();
  }

  function rafraichir() {
    requete("GET", "/api/etat?me=" + encodeURIComponent(moi) + "&t=" + new Date().getTime(), null, function (code, r) {
      if (code === 200 && r && (!etat || etat.version !== r.version)) appliquer(r);
    });
  }

  function trouverSousArbre(chemin) {
    var tous = document.querySelectorAll("[data-sous]");
    for (var i = 0; i < tous.length; i++) {
      if (tous[i].getAttribute("data-sous") === chemin) return tous[i];
    }
    return null;
  }

  document.onclick = function (e) {
    var el = e.target || e.srcElement;

    var btnCopier = el;
    while (btnCopier && btnCopier !== document.body) {
      if (btnCopier.getAttribute && btnCopier.getAttribute("data-copier")) break;
      btnCopier = btnCopier.parentNode;
    }
    if (btnCopier && btnCopier.getAttribute && btnCopier.getAttribute("data-copier")) {
      copierTexte(btnCopier.getAttribute("data-copier"), "URL copiee");
      return;
    }

    var dl = el;
    while (dl && dl !== document.body) {
      if (dl.getAttribute && dl.getAttribute("data-dossier") !== null) break;
      dl = dl.parentNode;
    }
    if (dl && dl.getAttribute && dl.getAttribute("data-dossier") !== null) {
      var ch = dl.getAttribute("data-dossier");
      var sous = trouverSousArbre(ch);
      var chev = dl.querySelector(".chevron");
      if (sous) {
        var estOuvert = sous.classList.contains("ouvert");
        if (estOuvert) {
          sous.classList.remove("ouvert");
          if (chev) chev.classList.remove("ouvert");
          ouvertures[ch] = false;
        } else {
          sous.classList.add("ouvert");
          if (chev) chev.classList.add("ouvert");
          ouvertures[ch] = true;
        }
      }
      return;
    }

    var sup = el.getAttribute && el.getAttribute("data-sup");
    if (sup) {
      e.preventDefault();
      if (confirm("Supprimer " + sup.split("/").pop() + " ?")) {
        var fd = new FormData();
        fd.append("chemin", sup);
        requete("POST", "/api/supprimer", fd, function (code, r) {
          if (code === 200 && r && r.ok) {
            toast("Fichier supprime");
            rafraichir();
          } else {
            toast((r && r.erreur) ? r.erreur : "Echec de la suppression", true);
          }
        });
      }
    }
  };

  $("recherche").oninput = function () { recherche = this.value; rendre(); };

  $("sauver-texte").onclick = function () {
    var fd = new FormData();
    fd.append("texte", $("texte").value);
    requete("POST", "/api/texte", fd, function (code) {
      if (code === 200) { toast("Texte enregistre"); rafraichir(); }
      else toast("Echec de l'enregistrement", true);
    });
  };
  $("copier-texte").onclick = function () {
    copierTexte($("texte").value, "Presse-papiers copie");
  };
  $("vider-texte").onclick = function () {
    $("texte").value = "";
    var fd = new FormData();
    fd.append("texte", "");
    requete("POST", "/api/texte", fd, function (code) {
      if (code === 200) { toast("Presse-papiers vide"); rafraichir(); }
    });
  };

  function envoyer(fichiers) {
    if (!fichiers || !fichiers.length) return;
    var fd = new FormData();
    for (var i = 0; i < fichiers.length; i++) fd.append("fichiers", fichiers[i]);
    fd.append("de", moi);
    fd.append("pour", $("destinataire").value || "Tous");
    var barre = $("progression"), dedans = barre.getElementsByTagName("div")[0], texte = $("etat-envoi");
    barre.style.display = "block";
    texte.style.display = "block";
    texte.textContent = "Envoi de " + fichiers.length + " fichier(s)...";
    dedans.style.width = "0";
    requete("POST", "/api/envoyer", fd, function (code, r) {
      barre.style.display = "none";
      texte.style.display = "none";
      $("champ-fichiers").value = "";
      if (code === 200 && r && r.ok) {
        toast("Envoi termine");
        rafraichir();
      } else {
        toast((r && r.erreur) ? r.erreur : "Echec de l'envoi", true);
      }
    }, function (p) {
      dedans.style.width = Math.round(p * 100) + "%";
      texte.textContent = "Envoi... " + Math.round(p * 100) + "%";
    });
  }
  $("champ-fichiers").onchange = function () { envoyer(this.files); };

  var depot = $("depot");
  depot.ondragover = function (e) { e.preventDefault(); depot.className = "depot survol"; };
  depot.ondragleave = function () { depot.className = "depot"; };
  depot.ondrop = function (e) {
    e.preventDefault();
    e.stopPropagation();
    depot.className = "depot";
    dragCompteur = 0;
    $("drop-overlay").classList.remove("actif");
    if (e.dataTransfer && e.dataTransfer.files) envoyer(e.dataTransfer.files);
  };

  /* Glisser-déposer global sur la zone principale */
  function aDesFichiers(e) {
    if (!e.dataTransfer || !e.dataTransfer.types) return false;
    for (var i = 0; i < e.dataTransfer.types.length; i++) {
      if (e.dataTransfer.types[i] === "Files") return true;
    }
    return false;
  }
  document.addEventListener("dragenter", function (e) {
    if (!aDesFichiers(e)) return;
    dragCompteur++;
    $("drop-overlay").classList.add("actif");
  });
  document.addEventListener("dragover", function (e) {
    if (aDesFichiers(e)) e.preventDefault();
  });
  document.addEventListener("dragleave", function (e) {
    if (!aDesFichiers(e)) return;
    dragCompteur = Math.max(0, dragCompteur - 1);
    if (dragCompteur === 0) $("drop-overlay").classList.remove("actif");
  });
  document.addEventListener("drop", function (e) {
    if (!aDesFichiers(e)) return;
    e.preventDefault();
    dragCompteur = 0;
    $("drop-overlay").classList.remove("actif");
    if (e.dataTransfer && e.dataTransfer.files) envoyer(e.dataTransfer.files);
  });

  rafraichir();
  setInterval(rafraichir, 3000);
})();
</script>
</body>
</html>
"""


@app.route("/")
def accueil():
    return PAGE


@app.route("/api/etat")
def etat():
    moi = nom_appareil(request.args.get("me", ""))
    maintenant = time.time()
    with verrou:
        if moi:
            appareils[moi] = maintenant
        en_ligne = sorted(n for n, t in appareils.items() if maintenant - t < 10)
        connus = sorted(set(appareils) | {"PC"})

    arbre = obtenir_arbre()
    texte_partage = lire_texte()
    url_locale, urls = urls_acces()

    version = hashlib.md5(
        json.dumps([arbre, en_ligne, connus, texte_partage, url_locale, urls], sort_keys=True).encode("utf-8")
    ).hexdigest()
    return jsonify(
        version=version,
        arbre=arbre,
        en_ligne=en_ligne,
        connus=connus,
        texte=texte_partage,
        url_locale=url_locale,
        urls=urls,
        maintenant=int(maintenant),
    )


@app.route("/api/envoyer", methods=["POST"])
def envoyer():
    de = nom_appareil(request.form.get("de", "")) or "PC"
    pour = nom_appareil(request.form.get("pour", "")) or "Tous"
    fichiers = request.files.getlist("fichiers")
    if not fichiers:
        return jsonify(ok=False, erreur="Aucun fichier recu"), 400

    with verrou:
        meta = charger_meta()
        ajoutes = 0
        for f in fichiers:
            nom = nom_propre(f.filename)
            if not nom:
                continue
            chemin_dest = chemin_dans_dossier(nom)
            if not chemin_dest:
                continue
            os.makedirs(os.path.dirname(chemin_dest), exist_ok=True)
            if os.path.exists(chemin_dest):
                base, ext = os.path.splitext(nom)
                nom = "%s_%d%s" % (base, int(time.time()), ext)
                chemin_dest = chemin_dans_dossier(nom)
                if not chemin_dest:
                    continue
            f.save(chemin_dest)
            meta[nom] = {"de": de, "pour": pour}
            ajoutes += 1
        if ajoutes:
            sauver_meta(meta)

    invalider_cache_scan()
    return jsonify(ok=True, ajoutes=ajoutes)


@app.route("/api/supprimer", methods=["POST"])
def supprimer():
    chemin = nom_propre(request.form.get("chemin", ""))
    if not chemin:
        return jsonify(ok=False, erreur="Chemin invalide"), 400

    chemin_abs = chemin_dans_dossier(chemin)
    if not chemin_abs or not os.path.isfile(chemin_abs):
        return jsonify(ok=False, erreur="Fichier introuvable"), 404

    try:
        os.remove(chemin_abs)
    except PermissionError:
        return jsonify(ok=False, erreur="Fichier actuellement utilise par un autre appareil"), 409
    except OSError:
        return jsonify(ok=False, erreur="Impossible de supprimer le fichier"), 500
    with verrou:
        meta = charger_meta()
        modifie = False
        if meta.pop(chemin, None) is not None:
            modifie = True
        if meta.pop(os.path.basename(chemin), None) is not None:
            modifie = True
        if modifie:
            sauver_meta(meta)

    invalider_cache_scan()
    return jsonify(ok=True)


@app.route("/api/texte", methods=["POST"])
def texte():
    contenu = request.form.get("texte", "")
    with verrou:
        ecrire_atomique(TEXTE, contenu)
    return jsonify(ok=True)


@app.route("/fichier/<path:chemin>")
def fichier(chemin):
    chemin = nom_propre(chemin)
    chemin_abs = chemin_dans_dossier(chemin)
    if not chemin_abs or not os.path.isfile(chemin_abs):
        abort(404)
    return send_from_directory(os.path.dirname(chemin_abs), os.path.basename(chemin_abs))


@app.route("/telecharger/<path:chemin>")
def telecharger(chemin):
    chemin = nom_propre(chemin)
    chemin_abs = chemin_dans_dossier(chemin)
    if not chemin_abs or not os.path.isfile(chemin_abs):
        abort(404)
    return send_from_directory(
        os.path.dirname(chemin_abs),
        os.path.basename(chemin_abs),
        as_attachment=True,
        download_name=os.path.basename(chemin_abs),
        mimetype="application/octet-stream",
    )


if __name__ == "__main__":
    ifaces = interfaces_locales()
    url_mdns = formater_url("%s.local" % HOSTNAME_LOCAL, PORT)
    _mdns_instances.extend(demarrer_mdns(ifaces, PORT))

    print("\n" + "=" * 62)
    print("  Partage local - v4 (Sidebar + mDNS + Waitress)")
    print("=" * 62)
    if _mdns_instances:
        print("  URL commune (mDNS) :  %s  [actif sur %d interface(s)]" % (url_mdns, len(_mdns_instances)))
    else:
        print("  URL commune (mDNS) :  %s  [zeroconf non actif]" % url_mdns)
    for item in ifaces:
        print("  Interface %-16s :  %s" % (item["nom"][:16], formater_url(item["ip"], PORT)))
    print("  Loopback           :  %s" % formater_url("127.0.0.1", PORT))
    print("  Serveur HTTP       :  %s" % ("Waitress (WSGI)" if waitress_serve else "Flask (dev)"))
    print("=" * 62)
    print("  En cas d'echec d'acces depuis un autre appareil, lancez")
    print("  configurer_reseau.bat en tant qu'Administrateur.\n")

    try:
        if waitress_serve is not None:
            waitress_serve(
                app,
                host="0.0.0.0",
                port=PORT,
                threads=8,
                max_request_body_size=4 * 1024 ** 3,
            )
        else:
            app.run(host="0.0.0.0", port=PORT, threaded=True)
    finally:
        arreter_mdns()
