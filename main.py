#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IP Info Bot — Discord — 100 % INTERFACE (boutons + modale)
- Résultats PRIVÉS (ephemeral) : seul celui qui clique voit la réponse.
- Auto-suppression du résultat après 90 secondes.
- Export automatique : fichier .json détaillé envoyé en MP.
- Résultats enrichis : géoloc détaillée, FAI/ASN, plage CIDR + enregistrement RDAP,
  contact abus, indicateurs proxy/VPN/Tor, grande carte cliquable → Google Maps.
"""

import io
import os
import re
import socket
import json
import ipaddress
import urllib.request
from datetime import datetime

import discord
from discord.ext import commands
from discord.ui import Modal, TextInput, View, button

# ================================================================
# 1. CONFIGURATION
# ================================================================
DISCORD_TOKEN = os.getenv("DISCORD_TOKEN", "MTUzMzI0OTAxODUxNDExNjY4MA.GVVgkS.5dM6HhQRkrk_4pBBf7Ko4h8f4ERvGhNPn2i0Fo")  # ← préfère une variable d'environnement !
CANAL_INTERFACE = 1533259132038021261           # ← ID du salon (sans guillemets)
IPINFO_TOKEN = os.getenv("IPINFO_TOKEN", "")    # optionnel — champs renforcés ipinfo

USER_AGENT = "IPInfoBot/3.3"
DUREE_VIE = 90  # secondes avant suppression automatique du résultat


# ================================================================
# 2. OUTILS — drapeau, validation, DNS, dates, UTC
# ================================================================

def drapeau_emoji(code: str) -> str:
    """Convertit un code pays ISO 3166-1 alpha-2 en emoji drapeau."""
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐"
    return (chr(0x1F1E6 + ord(code[0]) - ord("A"))
            + chr(0x1F1E6 + ord(code[1]) - ord("A")))


def valider_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def resoudre_domaine(domaine: str) -> str:
    return socket.gethostbyname(domaine.strip())


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "-"


def formater_date(iso: str) -> str:
    """Formate une date ISO (RDAP) en JJ/MM/AAAA."""
    if not iso:
        return "-"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.strftime("%d/%m/%Y")
    except Exception:
        return iso


def formater_offset(secondes) -> str:
    """Transforme le décalage UTC (en secondes) en 'UTC+02:00'."""
    if secondes is None:
        return ""
    try:
        sec = int(secondes)
    except (TypeError, ValueError):
        return ""
    signe = "+" if sec >= 0 else "-"
    h = abs(sec) // 3600
    m = (abs(sec) % 3600) // 60
    return f"UTC{signe}{h:02d}:{m:02d}"


def classer_ip(ip) -> tuple:
    """Retourne (badge, description) pour qualifier une adresse."""
    v4 = ip.version == 4
    if ip.is_loopback:
        return "🔁", "Boucle locale (loopback)"
    if ip.is_unspecified:
        return "⚫", "Adresse non spécifiée"
    if ip.is_multicast:
        return "📢", "Adresse de multidiffusion"
    if ip.is_link_local:
        return "🔗", "Lien local (routage direct)"
    if ip.is_reserved:
        return "🚧", "Plage d'adresses réservée"
    if v4:
        if ip in ipaddress.ip_network("10.0.0.0/8"):
            return "🏠", "Réseau privé (10.0.0.0/8)"
        if ip in ipaddress.ip_network("172.16.0.0/12"):
            return "🏠", "Réseau privé (172.16.0.0/12)"
        if ip in ipaddress.ip_network("192.168.0.0/16"):
            return "🏠", "Réseau privé (192.168.0.0/16)"
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return "📡", "CGNAT — espace d'adressage partagé (100.64.0.0/10)"
    else:
        if ip in ipaddress.ip_network("fc00::/7"):
            return "🏠", "ULA — réseau privé IPv6 (fc00::/7)"
    if ip.is_private:
        return "🏠", "Réseau privé / réservé"
    return "🌍", "Adresse publique"


# ================================================================
# 3. MOTEUR DE RECHERCHE (ip-api.com + ipinfo.io + RDAP, gratuits)
# ================================================================

def api_ip_api(ip: str) -> dict:
    url = (f"http://ip-api.com/json/{ip}?fields=status,message,continent,continentCode,"
           "country,countryCode,region,regionName,city,district,zip,lat,lon,timezone,"
           "offset,isp,org,as,asname,reverse,mobile,proxy,hosting,query")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if data.get("status") != "success":
        raise RuntimeError(data.get("message", "Réponse invalide de ip-api.com"))
    return data


def api_ipinfo(ip: str, token: str = "") -> dict:
    url = f"https://ipinfo.io/{ip}/json"
    if token:
        url += f"?token={token}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "error" in data:
        raise RuntimeError(data["error"].get("title", "Erreur ipinfo.io"))
    return data


def api_rdap(ip: str) -> dict:
    """Enregistrement officiel de l'adresse auprès du RIR (gratuit, sans clé)."""
    url = f"https://rdap.org/ip/{ip}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"},
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if "errorCode" in data:
        raise RuntimeError(data.get("title", "Erreur RDAP"))
    return data


def extraire_vcard(vcard) -> dict:
    champs = {}
    try:
        for item in vcard[1]:
            if len(item) >= 4 and item[0] in ("fn", "email", "tel", "org", "title"):
                champs[item[0]] = item[3]
    except Exception:
        pass
    return champs


def trouver_abuse(data: dict) -> dict:
    """Cherche l'entité 'abuse' dans les entités RDAP (nom, email, téléphone)."""
    for ent in data.get("entities", []):
        roles = ent.get("roles", [])
        if "abuse" in roles:
            vc = ent.get("vcardArray")
            if vc:
                ch = extraire_vcard(vc)
                return {
                    "nom": ch.get("fn", "-"),
                    "email": ch.get("email", "-"),
                    "tel": ch.get("tel", "-"),
                }
    return {"nom": "-", "email": "-", "tel": "-"}


def analyser(cible: str) -> dict:
    """Analyse une cible (IP ou domaine) et retourne un dict structuré détaillé."""
    cible = cible.strip()
    if not cible:
        raise ValueError("Veuillez saisir une adresse IP ou un domaine.")

    r = {
        "cible": cible,
        "ip": "",
        "sources": [],
        "donnees": {},
        "horodatage": datetime.now().astimezone().strftime("%d/%m/%Y à %H:%M:%S"),
    }

    # --- Identification de la cible ---
    if valider_ip(cible):
        r["ip"] = cible
    else:
        if not re.match(
            r"^(?=.{1,253}\.?$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$",
            cible,
        ):
            raise ValueError("Cible invalide : ce n'est ni une IP ni un domaine valide.")
        try:
            r["ip"] = resoudre_domaine(cible)
            r["donnees"]["dns"] = f"{cible} → {r['ip']}"
        except socket.gaierror:
            raise ValueError(f"Impossible de résoudre le domaine « {cible} ».")

    ip_obj = ipaddress.ip_address(r["ip"])
    badge, description = classer_ip(ip_obj)
    r["donnees"]["version_ip"] = f"IPv{ip_obj.version}"
    r["donnees"]["categorie_ip"] = badge
    r["donnees"]["description_ip"] = description

    # --- Cas particulier : adresse non publique (pas de géoloc possible) ---
    if not ip_obj.is_global:
        r["sources"].append("classification locale")
        r["donnees"]["reverse"] = reverse_dns(r["ip"])
        return r

    # --- Source 1 — ip-api.com ---
    try:
        d = api_ip_api(r["ip"])
        r["sources"].append("ip-api.com")
        r["donnees"].update({
            "continent": d.get("continent", "-"),
            "code_pays": d.get("countryCode", ""),
            "pays": d.get("country", "-"),
            "region": d.get("regionName", "-"),
            "ville": d.get("city", "-"),
            "district": d.get("district", "-") or "-",
            "cp": d.get("zip", "-") or "-",
            "lat": d.get("lat"),
            "lon": d.get("lon"),
            "timezone": d.get("timezone", "-"),
            "offset_utc": formater_offset(d.get("offset")),
            "isp": d.get("isp", "-") or "-",
            "org": d.get("org", "-") or "-",
            "as": d.get("as", "-") or "-",
            "asname": d.get("asname", "-") or "-",
            "reverse": d.get("reverse", "-") or "-",
            "mobile": bool(d.get("mobile")),
            "proxy": bool(d.get("proxy")),
            "hosting": bool(d.get("hosting")),
        })
    except Exception:
        pass  # → fallback ipinfo.io

    # --- Source 2 — ipinfo.io (complément / secours) ---
    try:
        d = api_ipinfo(r["ip"], IPINFO_TOKEN)
        r["sources"].append("ipinfo.io")
        r["donnees"].setdefault("continent", "-")
        r["donnees"].setdefault("code_pays", d.get("country", ""))
        r["donnees"].setdefault("pays", d.get("country", "-"))
        r["donnees"].setdefault("region", d.get("region", "-"))
        r["donnees"].setdefault("ville", d.get("city", "-"))
        r["donnees"].setdefault("cp", d.get("postal", "-"))
        if "loc" in d and r["donnees"].get("lat") is None:
            lat, lon = d["loc"].split(",")
            r["donnees"]["lat"], r["donnees"]["lon"] = float(lat), float(lon)
        r["donnees"].setdefault("timezone", d.get("timezone", "-"))
        r["donnees"].setdefault("org", d.get("org", "-"))
        r["donnees"].setdefault("as", d.get("asn", "-"))
        r["donnees"].setdefault("reverse", d.get("hostname", "-") or "-")
        r["donnees"]["anycast"] = bool(d.get("anycast"))
        if IPINFO_TOKEN and isinstance(d.get("privacy"), dict):
            p = d["privacy"]
            r["donnees"].setdefault("vpn", p.get("vpn"))
            r["donnees"].setdefault("proxy", p.get("proxy"))
            r["donnees"].setdefault("tor", p.get("tor"))
            r["donnees"].setdefault("hosting", p.get("hosting"))
        if IPINFO_TOKEN and isinstance(d.get("company"), dict):
            r["donnees"]["entreprise"] = d["company"].get("name", "-")
    except Exception:
        pass

    if not any(s in ("ip-api.com", "ipinfo.io") for s in r["sources"]):
        raise RuntimeError("Aucune API n'a répondu. Vérifie la connexion internet du serveur qui héberge le bot, puis réessaie.")

    # --- Source 3 — RDAP (enregistrement officiel du bloc IP) ---
    try:
        d = api_rdap(r["ip"])
        r["sources"].append("RDAP")
        entite = trouver_abuse(d)
        cidr = []
        for bloc in d.get("cidr", []):
            prefixe = bloc.get("v4prefix") or bloc.get("v6prefix")
            if prefixe:
                cidr.append(f"{prefixe}/{bloc.get('length')}")
        port43 = (d.get("port43") or "").lower()
        registre = "-"
        for name in ("arin", "ripe", "apnic", "lacnic", "afrinic"):
            if name in port43:
                registre = name.upper()
        evenements = {}
        for ev in d.get("events", []):
            evenements[ev.get("eventAction")] = ev.get("eventDate")
        r["donnees"]["rdap"] = {
            "registre": registre,
            "nom_reseau": d.get("name", "-"),
            "handle": d.get("handle", "-"),
            "type": (d.get("type") or "-").capitalize(),
            "statut": ", ".join(d.get("status", [])) or "-",
            "cidr": ", ".join(cidr) or "-",
            "debut": d.get("startAddress", "-"),
            "fin": d.get("endAddress", "-"),
            "pays": drapeau_emoji(d.get("country", "")) + " " + (d.get("country", "-") or "-"),
            "enregistre": formater_date(evenements.get("registration")),
            "maj": formater_date(evenements.get("last changed")),
            "abuse": entite,
        }
    except Exception:
        pass

    return r


# ================================================================
# 4. EXPORT JSON — fichier créé en mémoire puis envoyé en MP
# ================================================================

def generer_json_bytes(r: dict) -> tuple:
    """Construit le fichier .json en mémoire. Retourne (octets, nom_fichier)."""
    d = r["donnees"]
    ip_safe = re.sub(r"[^A-Za-z0-9._-]", "_", r["ip"] or "inconnu")
    nom = f"resultat_{ip_safe}.json"

    contenu = {
        "outil": "IP Info Bot — SearchX",
        "cible_saisie": r["cible"],
        "ip": r["ip"],
        "horodatage": r["horodatage"],
        "sources": r["sources"],
        "version_ip": d.get("version_ip", "-"),
        "type_adresse": d.get("description_ip", "-"),
        "resolution_dns": d.get("dns", None),
        "geolocalisation": {
            "continent": d.get("continent", "-"),
            "pays": d.get("pays", "-"),
            "code_pays": d.get("code_pays", ""),
            "region": d.get("region", "-"),
            "ville": d.get("ville", "-"),
            "district": d.get("district", "-"),
            "code_postal": d.get("cp", "-"),
            "latitude": d.get("lat"),
            "longitude": d.get("lon"),
            "fuseau_horaire": d.get("timezone", "-"),
            "decalage_utc": d.get("offset_utc", ""),
            "precision": "Géolocalisation approximative (niveau ville)",
        },
        "reseau": {
            "fai_isp": d.get("isp", "-"),
            "organisation": d.get("org", "-"),
            "asn": d.get("as", "-"),
            "nom_as": d.get("asname", "-"),
            "reverse_dns": d.get("reverse", "-"),
            "entreprise_ipinfo": d.get("entreprise"),
        },
        "securite": {
            "connexion_mobile": bool(d.get("mobile")),
            "proxy_vpn": bool(d.get("proxy")),
            "hebergement_cloud": bool(d.get("hosting")),
            "anycast": bool(d.get("anycast")),
            "vpn_ipinfo": d.get("vpn"),
            "tor_ipinfo": d.get("tor"),
        },
        "rdap": d.get("rdap"),
        "carte": {},
    }

    if d.get("lat") is not None and d.get("lon") is not None:
        contenu["carte"] = {
            "google_maps": url_google_maps(d["lat"], d["lon"]),
            "image_statique": url_carte_statique(d["lat"], d["lon"]),
        }

    donnees = json.dumps(contenu, ensure_ascii=False, indent=2).encode("utf-8")
    return donnees, nom


async def envoyer_json_mp(interaction: discord.Interaction, cible: str, r: dict):
    """
    Envoie le .json en MP ; si le MP est fermé, le joint au message privé de résultats.
    Ne retourne jamais d'erreur (tout est capturé).
    """
    try:
        donnees, nom = generer_json_bytes(r)
    except Exception as e:
        print(f"⚠️  Impossible de générer le JSON : {e}")
        return

    fichier = discord.File(io.BytesIO(donnees), filename=nom)
    envoye_mp = False

    # --- 1) Envoi en message privé (MP) ---
    try:
        await interaction.user.send(
            content=(
                f"📄 **IP Info Bot — Export JSON**\n"
                f"🎯 Cible : `{cible}`\n"
                f"🌍 IP : `{r['ip']}`\n"
                f"🗓️ {r['horodatage']}"
            ),
            file=fichier,
        )
        envoye_mp = True
        print(f"✅ JSON envoyé en MP à {interaction.user} ({interaction.user.id})")
    except discord.Forbidden:
        print("⚠️  MP fermé pour cet utilisateur → fallback en pièce jointe privée")
    except Exception as e:
        print(f"⚠️  Envoi MP impossible : {e}")

    # --- 2) Fallback : joindre le fichier au message de résultats (privé) ---
    if not envoye_mp:
        try:
            m = await interaction.followup.send(
                content="📎 Impossible de t'envoyer le fichier en MP (messages privés fermés) — le voici directement :",
                file=fichier,
                ephemeral=True,
            )
            await m.delete(delay=DUREE_VIE)
        except Exception as e:
            print(f"⚠️  Fallback JSON impossible : {e}")


# ================================================================
# 5. AFFICHAGE — embeds détaillés + grande carte
# ================================================================

def url_google_maps(lat, lon) -> str:
    return f"https://www.google.com/maps?q={lat},{lon}"


def url_carte_statique(lat, lon) -> str:
    return f"https://maps.wikimedia.org/img/osm-intl,15,{lat:.5f},{lon:.5f},1200x675.png"


def construire_embeds(r: dict):
    d = r["donnees"]
    embeds = []
    flag = drapeau_emoji(d.get("code_pays", ""))
    pied = f"Sources : {', '.join(r['sources'])} • Analyse : {r['horodatage']}"

    # ── Carte 1 : SYNTHÈSE ────────────────────────────────────────
    syn = discord.Embed(
        title=f"{flag} {r['ip']}",
        color=discord.Color.blue(),
    )
    syn.add_field(name="🎯 Cible saisie", value=f"`{r['cible']}`", inline=True)
    syn.add_field(name="🌍 Adresse IP", value=f"`{r['ip']}` ({d.get('version_ip', '-')})", inline=True)
    if "dns" in d:
        syn.add_field(name="🔁 Résolution DNS", value=d["dns"], inline=False)
    syn.add_field(name=f"{d.get('categorie_ip', '🧭')} Type d'adresse", value=d.get("description_ip", "-"), inline=True)
    syn.add_field(name="🕐 Date de l'analyse", value=r["horodatage"], inline=True)
    syn.set_footer(text=pied)
    embeds.append(syn)

    # ── Cas particulier : adresse non publique ────────────────────
    if not d.get("pays") and d.get("description_ip") != "Adresse publique":
        info = discord.Embed(
            title="ℹ️ Adresse non publique",
            color=discord.Color.orange(),
            description=(
                f"Cette adresse appartient à la catégorie **{d.get('description_ip', 'privée')}**. "
                "Aucune géolocalisation publique n'est possible : ces plages ne sont pas routées "
                "sur Internet."
            ),
        )
        info.add_field(name="🔁 Reverse DNS", value=d.get("reverse", "-"), inline=False)
        info.add_field(
            name="💡 Bon à savoir",
            value=(
                "Pour analyser une **adresse publique**, utilise l'IP vue depuis Internet "
                "(ex. : celle affichée par ip.me, ifconfig.me ou whatsmyip.org)."
            ),
            inline=False,
        )
        info.set_footer(text=pied)
        embeds.append(info)
        return embeds

    # ── Carte 2 : GÉOLOCALISATION DÉTAILLÉE ──────────────────────
    geo = discord.Embed(title="📍 Géolocalisation détaillée", color=discord.Color.teal())
    geo.add_field(name="🌍 Continent", value=d.get("continent", "-"), inline=True)
    geo.add_field(name=f"{flag} Pays", value=d.get("pays", "-"), inline=True)
    geo.add_field(name="🗺️ Région", value=d.get("region", "-"), inline=True)
    geo.add_field(name="🏙️ Ville", value=d.get("ville", "-"), inline=True)
    geo.add_field(name="🗂️ District", value=d.get("district", "-"), inline=True)
    geo.add_field(name="✉️ Code postal", value=d.get("cp", "-"), inline=True)
    geo.add_field(name="🧭 Lat / Long", value=f"{d.get('lat', '-')} / {d.get('lon', '-')}", inline=True)
    fuseau = d.get("timezone", "-") + (f"  ({d.get('offset_utc')})" if d.get("offset_utc") else "")
    geo.add_field(name="🕐 Fuseau horaire", value=fuseau, inline=True)
    geo.add_field(name="⚠️ Précision", value="Géolocalisation approximative (niveau ville), selon les données du FAI.", inline=False)
    geo.set_footer(text=pied)
    embeds.append(geo)

    # ── Carte 3 : RÉSEAU & FAI ────────────────────────────────────
    reseau = discord.Embed(title="🛰️ Réseau & FAI", color=discord.Color.dark_blue())
    reseau.add_field(name="🏢 FAI (ISP)", value=d.get("isp", "-"), inline=True)
    reseau.add_field(name="🏬 Organisation", value=d.get("org", "-"), inline=True)
    reseau.add_field(name="🔗 ASN", value=d.get("as", "-"), inline=True)
    reseau.add_field(name="📛 Nom de l'AS", value=d.get("asname", "-"), inline=True)
    if d.get("entreprise"):
        reseau.add_field(name="🏭 Entreprise (ipinfo)", value=d["entreprise"], inline=True)
    reseau.add_field(name="🔁 Reverse DNS", value=d.get("reverse", "-"), inline=False)
    reseau.set_footer(text=pied)
    embeds.append(reseau)

    # ── Carte 4 : ENREGISTREMENT RDAP ─────────────────────────────
    if d.get("rdap"):
        rd = d["rdap"]
        rdap_e = discord.Embed(title="📜 Enregistrement du bloc IP (RDAP)", color=discord.Color.dark_purple())
        rdap_e.add_field(name="🏛️ Registre RIR", value=rd["registre"], inline=True)
        rdap_e.add_field(name="📛 Nom du réseau", value=rd["nom_reseau"], inline=True)
        rdap_e.add_field(name="🔖 Handle", value=f"`{rd['handle']}`", inline=True)
        rdap_e.add_field(name="🏷️ Type", value=rd["type"], inline=True)
        rdap_e.add_field(name="📶 Statut", value=rd["statut"], inline=True)
        rdap_e.add_field(name="🌐 Pays d'enregistrement", value=rd["pays"], inline=True)
        rdap_e.add_field(name="📦 Plage CIDR", value=f"`{rd['cidr']}`", inline=False)
        rdap_e.add_field(name="⬇️ Début de plage", value=f"`{rd['debut']}`", inline=True)
        rdap_e.add_field(name="⬆️ Fin de plage", value=f"`{rd['fin']}`", inline=True)
        rdap_e.add_field(name="🗓️ Enregistrée le", value=rd["enregistre"], inline=True)
        rdap_e.add_field(name="🔄 Dernière mise à jour", value=rd["maj"], inline=True)
        rdap_e.add_field(
            name="🚨 Contact abus",
            value=f"**{rd['abuse']['nom']}**\n📧 {rd['abuse']['email']}\n📞 {rd['abuse']['tel']}",
            inline=False,
        )
        rdap_e.set_footer(text=f"{pied} • RDAP : données officielles du RIR")
        embeds.append(rdap_e)

    # ── Carte 5 : SÉCURITÉ & INDICATEURS ─────────────────────────
    securite = discord.Embed(title="🛡️ Sécurité & indicateurs", color=discord.Color.orange())
    lignes = []
    lignes.append("📱 Connexion mobile : **Oui**" if d.get("mobile") else "📱 Connexion mobile : ~~Oui~~")
    lignes.append("🕶️ Proxy / VPN : **Oui**" if d.get("proxy") else "🕶️ Proxy / VPN : ~~Oui~~")
    lignes.append("☁️ Hébergement cloud : **Oui**" if d.get("hosting") else "☁️ Hébergement cloud : ~~Oui~~")
    if d.get("anycast") is not None:
        lignes.append("🌐 Anycast : **Oui**" if d["anycast"] else "🌐 Anycast : ~~Oui~~")
    if d.get("vpn") is not None:
        lignes.append("🔐 VPN (ipinfo) : **Oui**" if d["vpn"] else "🔐 VPN (ipinfo) : ~~Oui~~")
    if d.get("tor") is not None:
        lignes.append("🧅 Sortie Tor : **Oui**" if d["tor"] else "🧅 Sortie Tor : ~~Oui~~")
    securite.add_field(name="🚦 Détections", value="\n".join(lignes), inline=False)
    securite.add_field(
        name="📄 Export JSON",
        value=(
            "Un fichier **.json** détaillé de cette analyse est envoyé en **message privé**. "
            "Si le MP est fermé, il est joint directement au résultat (toujours privé)."
        ),
        inline=False,
    )
    securite.add_field(
        name="⚠️ Remarques importantes",
        value=(
            "• La géolocalisation est **approximative** (souvent au niveau d'une ville ou d'une "
            "agglomération) et ne permet pas d'identifier précisément une personne.\n"
            "• Un VPN/proxy/Tor **modifie** les informations affichées.\n"
            "• Ces données proviennent des bases des FAI et des registres RIR ; elles servent pour "
            "du diagnostic réseau, de la traque d'abus ou de la géolocalisation de services."
        ),
        inline=False,
    )
    securite.set_footer(text=pied)
    embeds.append(securite)

    # ── Carte 6 : GRANDE CARTE CLIQUABLE ─────────────────────────
    lat, lon = d.get("lat"), d.get("lon")
    if lat is not None and lon is not None:
        try:
            lat, lon = round(float(lat), 5), round(float(lon), 5)
        except (TypeError, ValueError):
            lat = lon = None
        if lat is not None and lon is not None:
            carte = discord.Embed(
                title="🗺️ Localisation sur la carte",
                url=url_google_maps(lat, lon),
                color=discord.Color.green(),
            )
            carte.set_image(url=url_carte_statique(lat, lon))
            carte.set_footer(text="👆 Clique sur la photo pour l'ouvrir dans Google Maps et naviguer • Carte : © OpenStreetMap")
            embeds.append(carte)

    return embeds


# ================================================================
# 6. L'INTERFACE — panneau de boutons
# ================================================================

def panneau_embed() -> discord.Embed:
    embed = discord.Embed(
        title="🔍 SearchX IP Localisation",
        description=(
            "Bienvenue ! Clique sur un bouton pour utiliser le bot.\n\n"
            "**🔍 Rechercher une IP** — une fenêtre de saisie s'ouvre : tape une adresse "
            "IP (IPv4/IPv6) ou un domaine. Tu obtiens :\n"
            "• 🌍 Géolocalisation détaillée (continent, pays, région, ville, fuseau…)\n"
            "• 🛰️ FAI, ASN, reverse DNS\n"
            "• 📜 Enregistrement officiel du bloc IP (plage CIDR, dates, contact abus)\n"
            "• 🛡️ Indicateurs proxy/VPN/Tor/hébergement\n"
            "• 🗺️ **Grande carte cliquable** → Google Maps\n"
            "• 📄 **Export .json** envoyé en message privé\n\n"
            "🔒 **Résultats privés** : seul toi vois ta recherche, et le message "
            f"disparaît automatiquement après {DUREE_VIE} secondes."
        ),
        color=discord.Color.blue(),
    )
    return embed


class PanneauView(View):
    """Le panneau de boutons affiché dans le salon = l'interface."""

    def __init__(self):
        super().__init__(timeout=None)

    @button(label="🔍 Rechercher une IP", style=discord.ButtonStyle.primary, custom_id="panel_rechercher")
    async def rechercher(self, interaction: discord.Interaction, bouton: discord.ui.Button):
        await interaction.response.send_modal(ModalIp())

    @button(label="📖 Index", style=discord.ButtonStyle.secondary, custom_id="panel_index")
    async def index(self, interaction: discord.Interaction, bouton: discord.ui.Button):
        embed = discord.Embed(title="📖 IP Info Bot — Fiche technique", color=discord.Color.blurple())
        embed.add_field(name="🔍 Rechercher une IP", value="Clique sur le bouton, tape l'IP ou le domaine : le bot affiche toutes les infos en privé.", inline=False)
        embed.add_field(name="🗺️ Grande carte cliquable", value="Une photo de la zone s'affiche dans les résultats. Clique dessus (ou sur le bouton) pour l'ouvrir dans Google Maps et naviguer.", inline=False)
        embed.add_field(name="📜 Données RDAP", value="Le bot interroge le registre officiel (ARIN, RIPE, APNIC…) pour afficher la plage CIDR, les dates d'enregistrement et le contact abus.", inline=False)
        embed.add_field(name="📄 Export JSON en MP", value="À chaque recherche, un fichier .json détaillé est généré et envoyé dans tes messages privés.", inline=False)
        embed.add_field(name="🔒 Confidentialité", value=f"Chaque résultat n'est visible que par la personne qui a cliqué, et se supprime tout seul après {DUREE_VIE} secondes.", inline=False)
        embed.set_footer(text="Sources : ip-api.com + ipinfo.io + RDAP • Carte : © OpenStreetMap • Géolocalisation approximative")
        await interaction.response.send_message(embed=embed, ephemeral=True)


class ModalIp(Modal):
    """Fenêtre de saisie qui s'ouvre en cliquant sur « Rechercher »."""

    def __init__(self):
        super().__init__(title="🔍 Recherche d'adresse IP")
        self.champ = TextInput(
            label="Adresse IP ou domaine",
            placeholder="ex : 8.8.8.8  ou  example.com",
            min_length=3,
            max_length=253,
            required=True,
        )
        self.add_item(self.champ)

    async def on_submit(self, interaction: discord.Interaction):
        cible = self.champ.value.strip()
        await interaction.response.defer(ephemeral=True)  # 🔒 réponse privée
        try:
            r = analyser(cible)
        except Exception as e:
            embed = discord.Embed(title="❌ Échec de la recherche", description=str(e), color=discord.Color.red())
            await interaction.followup.send(embed=embed, ephemeral=True)
            return
        msg = await interaction.followup.send(
            embeds=construire_embeds(r),
            view=ResultatView(cible, r),
            ephemeral=True,  # 🔒 seul le demandeur voit le résultat
        )
        await msg.delete(delay=DUREE_VIE)  # ⏳ auto-suppression

        # 📄 Export JSON → envoi en MP (avec fallback privé)
        try:
            await envoyer_json_mp(interaction, cible, r)
        except Exception as e:
            print(f"⚠️  Erreur inattendue export JSON : {e}")


class ResultatView(View):
    """Boutons sous les résultats."""

    def __init__(self, cible: str, r: dict):
        super().__init__(timeout=DUREE_VIE)  # boutons valides tant que le message existe
        self.cible = cible
        lat, lon = r["donnees"].get("lat"), r["donnees"].get("lon")
        if lat is not None and lon is not None:
            self.add_item(discord.ui.Button(
                label="🗺️ Ouvrir dans Google Maps",
                style=discord.ButtonStyle.link,
                url=url_google_maps(lat, lon),
            ))

    @button(label="🔄 Actualiser", style=discord.ButtonStyle.primary)
    async def actualiser(self, interaction: discord.Interaction, bouton: discord.ui.Button):
        await interaction.response.defer(ephemeral=True)
        try:
            r = analyser(self.cible)
        except Exception as e:
            embed = discord.Embed(title="❌ Erreur", description=str(e), color=discord.Color.red())
            try:
                await interaction.edit_original_response(embed=embed, view=None)
            except discord.NotFound:
                await interaction.followup.send(embed=embed, ephemeral=True)
            return
        try:
            await interaction.edit_original_response(
                embeds=construire_embeds(r),
                view=ResultatView(self.cible, r),
            )
        except discord.NotFound:
            # message d'origine déjà supprimé → on renvoie un nouveau résultat privé
            msg = await interaction.followup.send(
                embeds=construire_embeds(r),
                view=ResultatView(self.cible, r),
                ephemeral=True,
            )
            await msg.delete(delay=DUREE_VIE)

    @button(label="🔍 Nouvelle recherche", style=discord.ButtonStyle.secondary)
    async def nouvelle_recherche(self, interaction: discord.Interaction, bouton: discord.ui.Button):
        await interaction.response.send_modal(ModalIp())


# ================================================================
# 7. BOT — démarrage et affichage du panneau
# ================================================================

intents = discord.Intents.default()
bot = commands.Bot(command_prefix="!", intents=intents, help_command=None)


@bot.event
async def on_ready():
    print(f"✅ Connecté : {bot.user} (ID {bot.user.id})")

    canal = None
    if CANAL_INTERFACE:
        try:
            canal = bot.get_channel(CANAL_INTERFACE) or await bot.fetch_channel(CANAL_INTERFACE)
        except Exception as e:
            print(f"⚠️  Salon configuré introuvable : {e}")
    else:
        print("ℹ️  CANAL_INTERFACE non configuré — recherche automatique d'un salon…")
        for guild in bot.guilds:
            for ch in guild.text_channels:
                perms = ch.permissions_for(guild.me)
                if perms.send_messages and perms.read_message_history:
                    canal = ch
                    break
            if canal:
                break

    if canal is None:
        print("❌ Aucun salon disponible. Invite le bot avec les permissions 'Envoyer des messages' et 'Lire l'historique'.")
        return

    try:
        ancien = None
        async for msg in canal.history(limit=100):
            if msg.author == bot.user and msg.embeds and msg.embeds[0].title == "🔍 SearchX IP Localisation":
                ancien = msg
                break

        if ancien:
            await ancien.edit(embed=panneau_embed(), view=PanneauView())
            print(f"🟢 Panneau actualisé dans #{canal.name}")
        else:
            await canal.send(embed=panneau_embed(), view=PanneauView())
            print(f"🟢 Panneau d'interface posté dans #{canal.name}")
    except Exception as e:
        print(f"⚠️  Impossible de poster le panneau : {e}")


@bot.command(name="interface")
async def cmd_interface(ctx):
    """OPTIONNEL — ré-affiche le panneau si tu l'as supprimé."""
    if ctx.guild is not None:
        await ctx.send(embed=panneau_embed(), view=PanneauView())


# ================================================================
# 8. LANCEMENT
# ================================================================

if __name__ == "__main__":
    if not DISCORD_TOKEN:
        print("❌ Token Discord absent !")
        print("   → Définis la variable d'environnement DISCORD_TOKEN (recommandé) ou colle ton token dans la section 1.")
        raise SystemExit(1)
    bot.run(DISCORD_TOKEN)