#!/bin/sh

ensure_home() {
  if [ -n "${HOME:-}" ] && [ -d "${HOME}" ]; then
    return
  fi

  local user
  user="$(id -un)"

  if command -v getent >/dev/null 2>&1; then
    HOME="$(getent passwd "${user}" | cut -d: -f6)"
    if [ -n "${HOME}" ] && [ -d "${HOME}" ]; then
      return
    fi
  fi

  HOME="$(eval echo "~${user}")"
  if [ -n "${HOME}" ] && [ -d "${HOME}" ]; then
    return
  fi

  HOME="/root"
}

# The account's home, as the helper passes it; HOME otherwise.
user_home="${EDAMAME_USER_HOME:-}"
if [ -z "$user_home" ]; then
  ensure_home
  user_home="$HOME"
fi

found_pm=0

# --- Native CLIs ---
# Looked for as files in the account's own directories and the system
# directories, not through the PATH of the process running the check.
# Nothing found is run, and nothing the account controls is followed: no
# directory on the way down from its home may be a link, and an entry that
# is a link (npm and Flatpak install links) counts by its name. Flatpak
# exports an application under its ID.
pm_bins="1password op keepassxc keepassxc-cli bitwarden bw enpass pass gopass lpass proton-pass protonpass keeper com.bitwarden.desktop org.keepassxc.KeePassXC me.proton.Pass"

has_pm_bin() {
  for bin in $pm_bins; do
    if [ -L "$1/$bin" ] || { [ -f "$1/$bin" ] && [ -x "$1/$bin" ]; }; then
      return 0
    fi
  done
  return 1
}

no_link_below_home() {
  _rest="${1#"$user_home"/}"
  _dir="$user_home"
  _ifs=$IFS
  IFS=/
  set -f
  for _part in $_rest; do
    _dir="$_dir/$_part"
    if [ -L "$_dir" ] || [ ! -d "$_dir" ]; then
      set +f
      IFS=$_ifs
      return 1
    fi
  done
  set +f
  IFS=$_ifs
  return 0
}

has_account_pm_bin() {
  no_link_below_home "$1" && has_pm_bin "$1"
}

# The account's npm global prefix, read from its ~/.npmrc (npm is not run)
# when that is a regular file of the account's, counts only below its home.
npm_bin=""
npmrc="$user_home/.npmrc"
if [ -f "$npmrc" ] && [ ! -L "$npmrc" ] && [ "$(stat -c %u "$npmrc" 2>/dev/null)" = "$(stat -c %u "$user_home" 2>/dev/null)" ]; then
  npm_prefix=$(sed -n 's/^[[:space:]]*prefix[[:space:]]*=[[:space:]]*//p' "$npmrc" | tail -n 1 | tr -d "\"'\r")
  # The prefix is cut by length, not with a quoted pattern inside ${var#...}:
  # older dash (Ubuntu 18.04, 20.04) and busybox sh misparse that form.
  case "$npm_prefix" in
    '~/'*) npm_prefix="$user_home/$(printf '%s' "$npm_prefix" | cut -c3-)" ;;
    '${HOME}/'*) npm_prefix="$user_home/$(printf '%s' "$npm_prefix" | cut -c9-)" ;;
    '$HOME/'*) npm_prefix="$user_home/$(printf '%s' "$npm_prefix" | cut -c7-)" ;;
  esac
  case "$npm_prefix" in
    *..*) ;;
    "$user_home"/?*) npm_bin="$npm_prefix/bin" ;;
  esac
fi

if has_account_pm_bin "$user_home/.local/bin" || has_account_pm_bin "$user_home/bin" || has_account_pm_bin "$user_home/.cargo/bin" || has_account_pm_bin "$user_home/.local/share/flatpak/exports/bin" || { [ -n "$npm_bin" ] && has_account_pm_bin "$npm_bin"; }; then
  found_pm=1
else
  for dir in /usr/local/bin /usr/local/sbin /usr/bin /usr/sbin /bin /sbin /snap/bin /var/lib/flatpak/exports/bin; do
    if has_pm_bin "$dir"; then
      found_pm=1
      break
    fi
  done
fi

if [ "$found_pm" -eq 1 ]; then
    exit 0
fi

# --- Chrome Extensions ---
ext_ids="aeblfdkhhhdcdjpifhhbdiojplfjncoa nngceckbapebfimnlniiiahkandclblb hdokiejnpimakedhajhdlcegeplioahd fdjamakpfbbddfjaooikfcpapjohcfmg bfogiafebfohielmmehodmfbbebbbpei oboonakemofpalcgghocfoadofidjkkk kmcfomidfpdkfieipokbalgegidffkal"

chromium_bases="$user_home/.config/google-chrome $user_home/.config/chromium $user_home/.config/microsoft-edge $user_home/.config/BraveSoftware/Brave-Browser $user_home/.config/vivaldi $user_home/.var/app/com.google.Chrome/config/google-chrome $user_home/.var/app/org.chromium.Chromium/config/chromium $user_home/.var/app/com.microsoft.Edge/config/microsoft-edge $user_home/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser $user_home/.var/app/com.vivaldi.Vivaldi/config/vivaldi"

for base in $chromium_bases; do
  if [ -d "$base" ]; then
      # Iterate over profiles (subdirectories)
      for profile in "$base"/*; do
        if [ -d "$profile" ] && [ -d "$profile/Extensions" ]; then
            for id in $ext_ids; do
                if [ -d "$profile/Extensions/$id" ]; then
                    found_pm=1
                    exit 0
                fi
            done
        fi
      done
  fi
  done

# --- Firefox ---
  ff_root="$user_home/.mozilla/firefox"
if [ -d "$ff_root" ]; then
    # Search for extensions.json containing known names
    if find "$ff_root" -type f -name 'extensions.json' -exec grep -Eiq '"name".*"(1Password|Bitwarden|LastPass|Dashlane|Keeper|KeePassXC|Enpass)"' {} +; then
        found_pm=1
        exit 0
  fi
fi

if [ "$found_pm" -eq 0 ]; then
  echo "No password manager installed"
fi
