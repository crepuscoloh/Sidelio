<div align="center">
  <img src="assets/sidelio_icon.png" width="128" height="128" alt="Sidelio Logo"/>
  <h1>Sidelio</h1>
  <p><strong>Next-Generation Native C++20 iOS Sideloading Suite — Windows • Linux • macOS • iOS On-Device</strong></p>
  <p>Created by <strong>crepuscolo</strong></p>
</div>

---

## ✨ Panoramica / Overview

**Sidelio** è una suite rivoluzionaria per il sideloading di applicazioni iOS scritta interamente in **C++20 nativo** ad altissime prestazioni. Progettata per offrire tutte le potenzialità di Sideloadly — e superarle — con un'interfaccia **Stealth Carbon (Clean Nero & Grigio)** fluida a 60fps e un motore unificato `sidelio_core` condiviso tra **Windows, Linux, macOS, iOS On-Device (`Sidelio-iOS.ipa`)** e **Sidelio Relay Server**.

### 🚀 Funzionalità Principali

- **Motore Mach-O & Firma C++20 Nativa (`MachoSigner`)**
  - Firma binari Thin 32/64-bit e Fat/Universal (`arm64`/`arm64e`), librerie `.dylib`, `.framework` e App Extensions `.appex` ricorsivamente senza dipendenze esterne.
  - Genera `_CodeSignature/CodeResources` (SHA-1 & SHA-256), `CodeDirectory` v20400, DER Entitlements (`0xfade7172`) e firma PKCS#7/CMS OpenSSL 3 con attributi Apple `CDHashes` (`1.2.840.113635.100.9.1` & `.2`).
- **Apple ID Gratuito (7 Giorni) — Stile Sideloadly**
  - Autenticazione **Apple GrandSlam SRP-6a (2048-bit RFC 5054)** + **2FA (Trusted Device / SMS)** + **Anisette v3** multi-server con failover automatico, tester di latenza live e protezione **Client-Info 2026** contro l'errore GSA `-80045`.
  - Gestione automatica Developer Portal (`QH65B2`): Team, Registrazione UDID, Certificato Dev CSR, App ID e Download Provisioning Profile.
- **Certificati a Pagamento (KravaSign, MapleSign, Apple Developer, Enterprise)**
  - Importazione nativa di **`.p12` + `.mobileprovision` / `.mobilecert`** oppure **Auto-Import 1-click di pacchetti `.zip` (KravaSign / MapleSign)** con auto-rilevamento intelligente della password.
  - **Verifica Revoca OCSP Live** direttamente verso i server OCSP Apple (`VALIDO` / `REVOCATO`), **Certificate Inspector** completo (CN, Org, Team ID, Serial, SHA-1, UDID, Entitlements XML) e selezione persistente del certificato attivo.
- **Opzioni Avanzate Sideloadly++ & Tweak Injection**
  - Personalizzazione Nome App, Bundle ID (con remapping automatico delle `.appex`), Versione e iOS Minimo.
  - **Clona App (2x)**, **Abbassa iOS Minimo (14.0)**, **Rimuovi URL Schemes**, **Supporto Universale iPad / Multitasking**, **Compressione Ultra-Fast Store (livello 0)** per repack 3–5× più rapido.
  - **Iniezione Tweak (`.dylib`, `.framework`, `.deb`)**: inietta `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` direttamente nell'header Mach-O e riscrive riferimenti `CydiaSubstrate`.
  - **Download Diretto IPA da URL**, **Deep IPA Inspector** (Frameworks, PlugIns, dispositivi supportati), `UIFileSharingEnabled`, rimozione `UISupportedDevices`, rimozione `PlugIns` & `Watch`, abilitazione **JIT (`get-task-allow`)**, icona custom e decodifica nativa **Apple CgBI PNG**.
- **Stack Dispositivi Apple Puro C++20**
  - `usbmuxd` + `lockdownd` (TLS OpenSSL) + `AFC` (`CFA6LPAA`) + `installation_proxy` + `misagent` per installazione diretta USB e Wi-Fi senza dipendenze fragili.
- **Store & Repository JSON (Compatibile AltStore / SideStore / Feather)**
  - Aggiungi fonti JSON, cerca live tra le app e scaricale direttamente nello Studio con 1 tap/click.

---

## 📱 Rivoluzionaria Versione iOS On-Device (`Tri-Core On-Device Engine`)

L'app nativa **`Sidelio-iOS.ipa`** integra l'intero motore `sidelio_core` C++20 compilato nativamente per `arm64-apple-ios`, con **tema Clean Nero & Grigio**, **File Picker nativo `asCopy:YES`**, **Libreria IPA Locale**, **Download da URL**, **Export/Share IPA firmata** e supporto completo sia per **certificati gratuiti (Apple ID)** sia per **certificati a pagamento come KravaSign (`.p12` + `.mobileprovision`/`.mobilecert`)** con **3 motori di installazione on-device**:

1. **Engine 1 — KSign Zero-Pair On-Device (Consigliato — Nessun Pairing File, Nessuna VPN!)**
   - Ispirato alla tecnologia di **KSign / Feather / ESign**: Sidelio iOS firma l'IPA localmente sul processore dell'iPhone in C++20 (la tua chiave `.p12` e la tua `.ipa` **non lasciano MAI il dispositivo!**), avvia un server HTTP locale (`127.0.0.1:8088` con pieno supporto `HEAD` / `Range 206` e opzione IP Wi-Fi `en0`), mantiene attivo il processo in background con audio silenzioso (`MixWithOthers`) e avvia l'installazione nativa `itms-services://` via manifest HTTPS (`api.palera.in/genPlist`) + fallback `SFSafariViewController` — **zero pairing file, zero VPN, zero profili CA!**
2. **Engine 2 — Loopback Lockdown VPN (Opzionale — Apple ID 7g con StosVPN)**
   - Necessario solo per Apple ID gratuiti 7 giorni on-device: importa il file `.mobiledevicepairing` (supporta plist XML/Binario, `<string>` PEM e JSON JitterbugPair / SideStore / StikDebug / pymobiledevice3) e connettiti a `lockdownd` (`10.7.0.1:62078`) via StosVPN / WireGuard.
3. **Engine 3 — Sidelio Zero-Trust Relay Server (`sidelio-server`)**
   - Connettiti a un'istanza `sidelio-server` (avviabile direttamente da Sidelio Desktop o su qualsiasi VPS/Cloudflare Tunnel): l'iPhone firma l'IPA localmente e carica solo il pacchetto già firmato per ottenere un link HTTPS effimero `itms-services://` (auto-eliminato dopo l'installazione).

---

## 📸 Screenshots (Stealth Carbon — Clean Black & Grey)

| Sideload Studio | Certificate Vault (KravaSign + Anisette v3) |
|---|---|
| ![Sideload Studio](docs/studio.png) | ![Cert Vault](docs/vault.png) |

| On-Device & Relay Bridge | Credits — crepuscolo |
|---|---|
| ![On-Device & Relay](docs/ondevice.png) | ![Credits](docs/credits.png) |

---

## 📦 Download (GitHub Releases)

Scarica i binari precompilati dalla sezione **[Releases](https://github.com/crepuscoloh/Sidelio/releases)**:

- **Windows (x64)**: `Sidelio-v1.1.3-Windows-x64.zip` (`Sidelio.exe`, `sidelio-cli.exe`, `sidelio-server.exe`)
- **Linux (x86_64)**: `Sidelio-v1.1.3-Linux-x86_64.tar.gz` & `Sidelio-v1.1.3-Linux-x86_64.deb`
- **macOS (arm64 / Apple Silicon)**: `Sidelio-v1.1.3-macOS-arm64.dmg` (`Sidelio.app`, `sidelio-cli`, `sidelio-server`)
- **iOS On-Device (arm64)**: `Sidelio-v1.1.3-iOS-OnDevice.ipa` (installabile via Sidelio Desktop, Sideloadly, TrollStore o KravaSign!)

---

## 🛠 Compilazione da Sorgente

### Linux / macOS / Windows
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### iOS On-Device (`.ipa`, richiede macOS + Xcode)
```bash
./ios/build_ios.sh
```

---

## 👤 Crediti

Sviluppato con passione da **crepuscolo**.
Licenza [MIT](LICENSE).
