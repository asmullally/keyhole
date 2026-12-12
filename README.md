# Keyhole

![Keyhole preview](preview.png)

An [Omarchy](https://omarchy.org/) shell plugin that turns a timed in-game sequence into a **cryptographic memory palace** (`Argon2id(canonical_game_sequence || passphrase)` + `ChaCha20-Poly1305`) to unlock **encrypted folders** (`gocryptfs`, zero root required) and an optional **superuser shell**.

For example, load an isolated copy of a *Morrowind* save file and have 30 seconds to cast Recall → arrive at a guild or shop → buy a specific item for an exact gold amount → enter your passphrase to decrypt your folder or open a root terminal.

## Demos

### 1. Recording a Root Keyhole
Start **Record Root Keyhole** from the bar widget, play your secret sequence in *Morrowind* (here: equip an item, cast Recall, enter the Mages Guild, and purchase a specific item for exact gold), finish recording, uncheck any accidental steps, set your passphrase, and authorize the generated Ed25519 public keys via Omarchy's Polkit agent.

![Recording a root keyhole](assets/demo-set-root.gif)

### 2. Unlocking a Superuser Shell
Press `SUPER + SHIFT + K` (or right-click the bar icon) to launch an ephemeral copy of your save under a 30-second countdown. The instant you complete the final in-game action, the **Keyhole Found** overlay pops up over *Morrowind*; entering your passphrase decrypts the Ed25519 key in memory, closes the game, verifies a one-time nonce with `keyhole-elevate`, and drops you into a root shell.

![Unlocking a superuser shell](assets/demo-unlock-root.gif)

### 3. Locking a Folder (Zero Root Required)
Pick any folder (`+ Lock Folder`), record a unique in-game sequence for it (e.g. a different route in Balmora ending with a specific purchase), and set a passphrase. Keyhole encrypts any existing files inside the folder with `gocryptfs`, wraps the 256-bit folder key under `(sequence || passphrase)` plus an Offline Base32 Recovery Key, and seals the folder empty on disk.

![Locking an encrypted folder](assets/demo-lock-folder.gif)

### 4. Unlocking an Encrypted Folder
Click **Unlock** next to the folder in the Keyhole bar popup, replay that folder's timed in-game route, and enter its passphrase. Keyhole decrypts the folder key in memory, mounts the folder live via FUSE, and opens your files in Folio (click **Lock** to re-seal or **Unencrypt** to permanently restore to plaintext).

![Unlocking an encrypted folder](assets/demo-unlock-folder.gif)

## Features

- **Encrypted Folder Vaults (100% Userspace, No Root Needed):** Lock any folder via `gocryptfs`. Existing files are safely migrated into ciphertext, sealed behind their own unique game route + passphrase + Offline Base32 Recovery Key, and unlocked/re-locked right from the bar popup.
- **Superuser Shell Gate (Optional):** Decrypts an Ed25519 private key in memory to sign a one-time 32-byte nonce from `/usr/local/bin/keyhole-elevate` over a `SO_PEERCRED`-verified Unix socket (key never touches disk), plus an opt-in **Strict Sudo Mode** with raw-TTY emergency recovery (`keyhole recover`).
- **Pluggable Game Adapters:**
  - **Morrowind (OpenMW) (built-in):** Lua milestone watcher (`spell_cast`, `interior_enter`, `region_enter`, `barter_buy`/`barter_bundle` with exact gold, `barter_sell`, `item_consume`, `item_equip`, `activate`) running against RAM (`tmpfs`) ephemeral save snapshots so your real saves are never mutated.
  - **Drop-In Community Adapters:** Drop any custom game engine into `~/.config/keyhole/adapters/<game>/adapter.json` — zero code changes or restarts required.
- **Paranoid Mode:** Optional manual-trigger mode that omits the auto-trigger HMAC from disk completely (zero offline oracle).

## Dependencies

- **Core (preinstalled on Omarchy):** `python`, `python-cryptography`, `jq`, `wl-clipboard`
- **Encrypted Folders (recommended):** `gocryptfs`, `fuse3` (`omarchy pkg add gocryptfs`)
- **Morrowind Adapter (built-in):** `openmw` (`omarchy pkg add openmw`) + your copy of *Morrowind* (`Morrowind.esm`), or any custom drop-in game adapter

## Installation

### From Omarchy Plugin Marketplace / Git

```bash
omarchy plugin add https://github.com/asmullally/keyhole.git --enable
```

### Optional Hyprland Keybinding & Floating Window Rule

In `~/.config/hypr/bindings.lua`:
```lua
o.bind("SUPER + SHIFT + K", "Keyhole", "omarchy-shell asmullally.keyhole start")
```

In `~/.config/hypr/hyprland.lua`:
```lua
o.window("^openmw$", { float = true })
o.window("^openmw$", { center = true })
o.window("^openmw$", { size = { 1280, 800 } })
o.window("^openmw$", { tag = "+game" })
```

Validate with `hyprctl reload && hyprctl configerrors`.

### Setting Up Morrowind (OpenMW)

Keyhole does not ship any copyrighted game assets — you bring your own legally owned copy of *The Elder Scrolls III: Morrowind* (Steam, GOG, or CD).

1. **Install OpenMW (and `gocryptfs` for encrypted folders):**
   ```bash
   omarchy pkg add openmw gocryptfs
   ```
2. **Place your Morrowind game files (`Morrowind.esm`):**
   Keyhole automatically checks:
   - `~/Games/Morrowind/Data Files` (or `~/Games/Morrowind/Data_Files`)
   - `~/.local/share/Steam/steamapps/common/Morrowind/Data Files`

   If your `Data Files` folder lives somewhere else, point Keyhole to it:
   ```bash
   ~/.config/omarchy/plugins/asmullally.keyhole/backend/keyhole set-config --openmw-data-dir "/path/to/Morrowind/Data Files"
   ```
3. **Run OpenMW's one-time setup:**
   Launch `openmw-launcher` and follow the Installation Wizard to point OpenMW at your `Morrowind.esm` (or import `Morrowind.ini` from the terminal):
   ```bash
   mkdir -p ~/.config/openmw
   openmw-iniimporter -g -i ~/Games/Morrowind/Morrowind.ini -c ~/.config/openmw/openmw.cfg
   printf '\ndata="%s"\n' "$HOME/Games/Morrowind/Data Files" >> ~/.config/openmw/openmw.cfg
   ```
   *(If your old `Morrowind.ini` referenced mod `.bsa` files you didn't copy over, remove those missing `fallback-archive=` lines from `~/.config/openmw/openmw.cfg`.)*
4. **Create a starting save file:**
   - Launch `openmw`, set up your character at the starting point you want every challenge to begin from, and save normally (stored in `~/.local/share/openmw/saves/<Character>/`).
   - Classic Steam `.ess` saves in `~/Games/Morrowind/Saves/` are also auto-detected and converted on the fly into an ephemeral RAM snapshot via `openmw-essimporter` (your original saves are never modified).
   - **Tip for reliable runs:** When recording a purchase step, buy a **fixed (non-leveled)** merchant item, or enter the shop once *before* saving your starting `.omwsave` so leveled-list stock stays identical on every reload.
5. **Pick your save in the bar widget:**
   Click the **Keyhole** icon on your Omarchy bar, click **Save File** to select your save, and you're ready to record a folder or root keyhole.

## Usage

### Locking & Unlocking Folders (No Root Required)
1. Click the **Keyhole** icon on your Omarchy bar → **`+ Lock Folder`**.
2. Enter the folder path (e.g. `~/Documents/Private`) and optional display name → **Start Recording Keyhole**.
3. Play your sequence in-game → click the red recording indicator in the bar → uncheck any accidental steps → set your passphrase → save your one-time **Offline Recovery Key**.
4. Click **Unlock** beside any folder in the bar popup to run its timed challenge and mount it, click **Lock** (or **Lock All Open Folders**) to unmount and re-seal it, or click **Unencrypt** while unlocked (or run `keyhole unencrypt-folder <slug>`) to permanently restore its files to plaintext and delete the encrypted vault.

### Superuser Shell (Opt-In Privileged Helper)
1. Click the **Keyhole** bar icon → **Record Root Keyhole** → play your sequence → set passphrase → save your **Offline Recovery Key**.
2. Click **Authorize Keys for Root** (runs `setup-privilege.sh` via Omarchy's Polkit agent) to install `/usr/local/bin/keyhole-elevate`, `/etc/keyhole/authorized.pub`, and `/etc/sudoers.d/50-keyhole`.
3. Press **`SUPER + SHIFT + K`** (or right-click the bar icon) to start a timed unlock challenge.

## Security & Privilege Disclosure

- **Userspace by default:** Installing the plugin and using **Encrypted Folders** never requests root privileges and never modifies `/etc/`.
- **Optional root elevation (`setup-privilege.sh`):** Only when you explicitly click **Authorize Keys for Root** or toggle **Strict Sudo Mode** does `pkexec` install:
  - `/usr/local/bin/keyhole-elevate` (auditable `python3 -I` Ed25519 challenge-response verifier, root-owned `0755`)
  - `/usr/local/bin/keyhole` + `/usr/local/lib/keyhole/` (root-owned `python3 -I` recovery CLI & library, independent of user checkouts)
  - `/etc/keyhole/authorized.pub` (your primary + recovery Ed25519 public keys, root-owned `0644`)
  - `/etc/sudoers.d/50-keyhole` (`visudo`-validated rule permitting `NOPASSWD` only for `/usr/local/bin/keyhole-elevate`)
  - `/etc/sudoers.d/99-keyhole-strict` (only if you opt into **Strict Sudo Mode**, after verifying the root-owned recovery CLI, keys, and base sudoers rule are intact; always test `/usr/local/bin/keyhole recover` first!)
- **Drop-in adapter trust:** Discovered drop-in adapters under `~/.config/keyhole/adapters/` are never executed (neither `probe_cmd` nor `launch_cmd`) until you explicitly trust their SHA-256 fingerprint via `keyhole trust-adapter <id>` or the Keyhole popup confirmation modal. Modifying an adapter on disk automatically revokes trust until re-approved.
- **Emergency Recovery:**
  - Root shell (works even in a raw TTY): `keyhole recover`
  - Encrypted folder: `keyhole recover-folder <slug>`

## Adding Custom Game Engine Adapters (Drop-In)

Place any custom engine adapter in `~/.config/keyhole/adapters/<game>/` (see [examples/dropin-template/](examples/dropin-template/)), then explicitly trust it via `keyhole trust-adapter <id>` (or select it in the Keyhole popup and click **Trust Drop-In Adapter**):

```json
{
  "schemaVersion": 1,
  "id": "factorio",
  "name": "Factorio",
  "description": "Factorio Lua control-script keyhole adapter",
  "requires_save": true,
  "window_class": "factorio",
  "check_binary": "factorio",
  "save_dirs": ["~/.factorio/saves"],
  "save_extensions": [".zip"],
  "launch_cmd": ["./launch.sh", "--mode", "{mode}", "--save", "{save_path}"]
}
```

Emit NDJSON events on stdout:
```json
{"type": "game_ready", "adapter": "factorio", "detail": "Save loaded"}
{"type": "milestone", "kind": "custom_action", "key": "craft_rocket", "meta": {"count": 1}, "label": "Craft Rocket"}
{"type": "exit", "reason": "recording_complete"}
```

## Removal / Uninstall

1. **Unlock and click Unencrypt** on any encrypted folders you want to keep in plaintext (or run `keyhole unencrypt-folder <slug>`).
2. If you installed the optional root helper:
   ```bash
   sudo ~/.config/omarchy/plugins/asmullally.keyhole/setup-privilege.sh uninstall
   ```
3. Remove the Omarchy plugin:
   ```bash
   omarchy plugin remove asmullally.keyhole
   ```

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
omarchy plugin validate .
```

## License

[MIT](LICENSE)
