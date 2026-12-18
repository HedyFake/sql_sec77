#!/usr/bin/env bash
# ============================================================================
#  Security77-Injection  --  launcher bash (menu + blitz pure-curl)
#  Cepat seperti psqli-pro, lengkap seperti sqlmap (engine: security77.py)
#
#  LEGAL: Hanya untuk aset milik sendiri / target dengan IZIN TERTULIS.
#         (pentest, bug-bounty, lab, CTF). Penyalahgunaan = tanggung jawab Anda.
# ============================================================================
export LANG=en_US.UTF-8
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE="$HERE/security77.py"
PY="$(command -v python3 || command -v python)"
OUT="$HERE/output"; mkdir -p "$OUT"

N='\033[0m'; B='\033[1m'; D='\033[2m'
R='\033[91m'; G='\033[92m'; Y='\033[93m'; BL='\033[94m'; M='\033[95m'; CY='\033[96m'; W='\033[97m'

banner() {
  printf "${CY}"
  cat <<'EOF'
 ____                       _ _         _____ _____
/ ___|  ___  ___ _   _ _ __(_) |_ _   _|___  |___  |
\___ \ / _ \/ __| | | | '__| | __| | | |  / /   / /
 ___) |  __/ (__| |_| | |  | | |_| |_| | / /   / /
|____/ \___|\___|\__,_|_|  |_|\__|\__, |/_/   /_/   INJECTION
                                  |___/
EOF
  printf "${N}${D}      fast + thorough SQLi scanner${N}\n"
  printf "${Y}      ! Hanya untuk target milik sendiri / berizin tertulis.${N}\n\n"
}

need_py() {
  if [ -z "$PY" ]; then
    printf "${R}[!] python3 tidak ditemukan. Install dulu: pkg/apt install python3 python3-pip && pip install requests${N}\n"
    exit 1
  fi
  if ! "$PY" -c "import requests" 2>/dev/null; then
    printf "${Y}[!] modul 'requests' belum ada. Jalankan: pip install requests${N}\n"
  fi
}

# --- blitz pure-bash (curl): super cepat, deteksi error/blank saja ---
ERR_RE='SQL syntax|mysql_fetch|mysqli?_|valid MySQL result|You have an error in your SQL|Warning.*pg_|PostgreSQL.*ERROR|psql|SQLServer|ODBC .*SQL|Microsoft OLE DB|Unclosed quotation|ORA-[0-9]|Oracle error|SQLite|sqlite3|syntax error|Incorrect syntax near|supplied argument is not a valid'
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36'

blitz_one() {
  local url="$1"
  local base inj1 inj2 lbase l1
  base=$(curl -s -A "$UA" --max-time 15 "$url" 2>/dev/null)
  lbase=${#base}
  for q in "%27" "%27--+-" "%22" "%27)"; do
    inj1=$(curl -s -A "$UA" --max-time 15 "${url}${q}" 2>/dev/null)
    if printf '%s' "$inj1" | grep -Eiq "$ERR_RE"; then
      printf "${G}[VULN]${N} %s ${D}(kutip %s, error SQL)${N}\n" "$url" "$q"
      echo "$url" >> "$OUT/vuln.txt"; return 0
    fi
    l1=${#inj1}
    if [ "$lbase" -gt 200 ] && [ "$l1" -lt $((lbase/3)) ]; then
      printf "${Y}[CAND]${N} %s ${D}(blank/berubah drastis, kutip %s)${N}\n" "$url" "$q"
      echo "$url" >> "$OUT/vuln.txt"; return 0
    fi
  done
  return 1
}

blitz_bash() {
  local list="$1" n=0 hit=0
  [ -f "$list" ] || { printf "${R}file tidak ada: %s${N}\n" "$list"; return; }
  printf "${CY}[*] Blitz pure-curl: %s${N}\n" "$list"
  while IFS= read -r url; do
    [ -z "$url" ] && continue; case "$url" in \#*) continue;; esac
    n=$((n+1)); blitz_one "$url" && hit=$((hit+1))
  done < "$list"
  printf "${G}[OK] selesai: %d/%d kandidat (tersimpan di %s/vuln.txt)${N}\n" "$hit" "$n" "$OUT"
}

pause(){ printf "\n${D}tekan ENTER...${N}"; read -r _; }

menu() {
  banner
  printf "${B}  MENU UTAMA${N}\n"
  printf "  ${G}1${N}) Scan 1 URL  ${D}(auto semua teknik, cepat)${N}\n"
  printf "  ${G}2${N}) Scan 1 URL + enumerasi ${D}(banner/dbs/tables/dump)${N}\n"
  printf "  ${G}3${N}) Deep scan dari file list ${D}(-m)${N}\n"
  printf "  ${G}4${N}) Blitz mass-scan ${D}(engine python, cepat)${N}\n"
  printf "  ${G}5${N}) Blitz pure-curl ${D}(tanpa python, ultra cepat)${N}\n"
  printf "  ${G}6${N}) Crawl 1 situs lalu scan\n"
  printf "  ${G}7${N}) Scan POST / cookie / header\n"
  printf "  ${G}8${N}) Opsi WAF bypass (tamper) + custom\n"
  printf "  ${G}9${N}) Daftar tamper tersedia\n"
  printf "  ${G}0${N}) Keluar\n\n"
  printf "  pilih > "; read -r ch
  case "$ch" in
    1) printf "URL (mis http://site/x.php?id=1): "; read -r u
       "$PY" "$ENGINE" -u "$u" --level 2 --thorough -v; pause ;;
    2) printf "URL: "; read -r u
       printf "enumerasi [a]=banner+user+db, [d]=list db, [t]=tables(-D), [x]=dump(-D -T -C): "; read -r e
       args="-u $u --level 2"
       case "$e" in
         a) args="$args --banner --current-user --current-db --hostname" ;;
         d) args="$args --dbs" ;;
         t) printf "nama DB: "; read -r db; args="$args -D $db --tables" ;;
         x) printf "DB: "; read -r db; printf "tabel: "; read -r tb; printf "kolom(koma): "; read -r co
            args="$args -D $db -T $tb -C $co --dump" ;;
       esac
       "$PY" "$ENGINE" $args -v; pause ;;
    3) printf "file list URL: "; read -r f
       "$PY" "$ENGINE" -m "$f" --level 2; pause ;;
    4) printf "file list URL: "; read -r f
       printf "threads [20]: "; read -r t; t=${t:-20}
       "$PY" "$ENGINE" -m "$f" --blitz --threads "$t"; pause ;;
    5) printf "file list URL: "; read -r f; blitz_bash "$f"; pause ;;
    6) printf "URL situs: "; read -r u
       "$PY" "$ENGINE" -u "$u" --crawl --level 1; pause ;;
    7) printf "URL: "; read -r u
       printf "data POST (kosong=GET): "; read -r d
       printf "cookie (kosong=none): "; read -r c
       args="-u $u --level 2 -v"
       [ -n "$d" ] && args="$args --data $d"
       [ -n "$c" ] && args="$args --cookie $c"
       "$PY" "$ENGINE" $args; pause ;;
    8) printf "URL: "; read -r u
       printf "tamper (mis space2comment,randomcase,versionedcomment): "; read -r tm
       printf "random-agent? [y/N]: "; read -r ra
       args="-u $u --level 3 --thorough -v --tamper $tm"
       [ "$ra" = "y" ] && args="$args --random-agent"
       "$PY" "$ENGINE" $args; pause ;;
    9) "$PY" "$ENGINE" --list-tamper; pause ;;
    0) exit 0 ;;
    *) ;;
  esac
}

# --- entry point ---
# Jika ada argumen -> teruskan langsung ke engine python (mode CLI).
if [ "$#" -gt 0 ]; then
  need_py
  case "$1" in
    blitz-bash) shift; blitz_bash "$1"; exit 0 ;;
    -h|--help|*) exec "$PY" "$ENGINE" "$@" ;;
  esac
fi

need_py
while true; do clear 2>/dev/null; menu; done
