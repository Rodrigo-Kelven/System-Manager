#!/usr/bin/env bash

# ============================================================
# security_audit.sh — Módulo de Auditoria de Segurança v2.0
# Parte do Linux System Manager
#
# Melhorias implementadas:
#   1. EOL dinâmico via endoflife.date API
#   2. Ubuntu USN + Debian Security Tracker (além do OSV.dev)
#   3. Pinning de versão segura (apt install pkg=versão)
#   4. Simulação de upgrade antes de aplicar (apt -s install)
#
# Uso standalone: sudo ./security_audit.sh [--dry-run] [--apply-fixes]
# Uso como módulo: source security_audit.sh  (expõe sa_* functions)
# ============================================================

# Não redefinir set se já foi definido pelo script pai
[[ "${_SA_LOADED:-}" == "1" ]] && return 0
_SA_LOADED=1

# ================================================================
# CONFIGURAÇÃO DO MÓDULO
# ================================================================

SA_AUDIT_DIR="/var/log/security_audit"
SA_REPORT_DATE=$(date '+%Y%m%d_%H%M%S')
SA_REPORT_FILE="${SA_AUDIT_DIR}/security_report_${SA_REPORT_DATE}.md"
SA_TMP_DIR=$(mktemp -d /tmp/sec_audit_XXXXXX)
SA_LOG_FILE="${SA_AUDIT_DIR}/audit.log"

SA_RECURSIVE_MAX=3
SA_STABILITY_THRESHOLD=5

# Contadores (prefixo SA_ para não colidir com o script pai)
SA_TOTAL=0
SA_OUTDATED=0
SA_VULNERABLE=0
SA_CVES=0
SA_CRITICAL=0
SA_HIGH=0
SA_DEPRECATED=0
SA_UPDATED=0
SA_SKIPPED=0
SA_RECURSIVE_CYCLE=0

# SA_PKG é resolvido em sa_run_audit (após detect_package_manager do pai já ter rodado)
SA_PKG="unknown"
SA_DRY_RUN="${DRY_RUN:-false}"

# Cores (herda do pai ou redefine)
_R='\033[0;31m'; _G='\033[0;32m'; _Y='\033[1;33m'
_B='\033[0;34m'; _C='\033[0;36m'; _M='\033[0;35m'
_BOLD='\033[1m'; _NC='\033[0m'

# ================================================================
# UTILITÁRIOS DO MÓDULO
# ================================================================

_sa_log() {
    local level="$1" msg="$2" color="$_NC"
    case "$level" in
        INFO)  color="$_C"  ;; OK)    color="$_G"  ;;
        WARN)  color="$_Y"  ;; ERROR) color="$_R"  ;;
        AUDIT) color="$_M"  ;; STEP)  color="$_B"  ;;
    esac
    echo -e "${color}[${level}]${_NC} $msg"
    # Diretório 700 e log 600 preparados uma única vez (antes: 4-5 forks por linha)
    if [ "${_SA_LOG_READY:-0}" != 1 ]; then
        mkdir -p "$SA_AUDIT_DIR"
        chmod 700 "$SA_AUDIT_DIR" 2>/dev/null || true
        [ -f "$SA_LOG_FILE" ] || : > "$SA_LOG_FILE"
        chmod 600 "$SA_LOG_FILE" 2>/dev/null || true
        _SA_LOG_READY=1
    fi
    # Remove códigos ANSI só com builtins (sem fork de sed)
    local plain="$msg"
    while [[ "$plain" =~ $'\033'\[[0-9\;]*m ]]; do plain="${plain/"${BASH_REMATCH[0]}"/}"; done
    printf '%(%Y-%m-%d %H:%M:%S)T [%s] %s\n' -1 "$level" "$plain" >> "$SA_LOG_FILE"
}

_sa_progress() {
    local current="$1" total="$2" label="${3:-Processando}"
    local width=40
    local pct=$(( current * 100 / (total > 0 ? total : 1) ))
    local filled=$(( width * current / (total > 0 ? total : 1) ))
    local bar="" i
    for (( i=0; i<filled; i++ ));       do bar+="█"; done
    for (( i=filled; i<width; i++ ));   do bar+="░"; done
    printf "\r${_C}%s${_NC} [${_G}%s${_NC}] %3d%%" "$label" "$bar" "$pct"
    if [ "$current" -eq "$total" ]; then echo ""; fi
    return 0
}

# curl seguro: só HTTPS/TLS>=1.2, falha em HTTP >=400 (-f) e devolve fallback
_sa_curl() {
    local fallback="${1}"; shift
    curl -fsS --proto '=https' --tlsv1.2 --connect-timeout 4 --max-time 10 "$@" 2>/dev/null \
        || echo "$fallback"
}

# Verificação rápida de conectividade (substitui o download de all.json)
_sa_online() {
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' --proto '=https' --tlsv1.2 \
        --connect-timeout 4 --max-time 6 "$1" 2>/dev/null) || code=000
    [ "$code" != "000" ]
}

# GET com cache em disco (TTL 24h) — evita refazer consultas idênticas
SA_CACHE_DIR="/var/cache/security_audit"
SA_CACHE_TTL_MIN=1440
_sa_cached_get() {
    local fallback="$1" url="$2" key f
    key=$(printf '%s' "$url" | cksum | awk '{print $1}')
    f="${SA_CACHE_DIR}/${key}.json"
    if [ -s "$f" ] && [ -z "$(find "$f" -mmin +"$SA_CACHE_TTL_MIN" 2>/dev/null)" ]; then
        cat "$f"; return 0
    fi
    local data
    data=$(_sa_curl "" "$url")
    if [ -n "$data" ]; then
        mkdir -p "$SA_CACHE_DIR" && chmod 700 "$SA_CACHE_DIR" 2>/dev/null
        printf '%s' "$data" > "$f" 2>/dev/null && chmod 600 "$f" 2>/dev/null
        printf '%s' "$data"
    else
        echo "$fallback"
    fi
}

# CVSS v3.x: vetor -> nota base (awk). Aceita também nota numérica pura.
_sa_cvss_score() {
    local v="$1"
    if [[ "$v" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then echo "$v"; return; fi
    [[ "$v" == CVSS:3* ]] || { echo "0"; return; }
    LC_ALL=C awk -v vec="$v" 'BEGIN{
        n=split(vec,p,"/"); for(i=2;i<=n;i++){split(p[i],kv,":"); m[kv[1]]=kv[2]}
        av=(m["AV"]=="N")?.85:(m["AV"]=="A")?.62:(m["AV"]=="L")?.55:.2
        ac=(m["AC"]=="L")?.77:.44
        sc=(m["S"]=="C")
        pr=(m["PR"]=="N")?.85:(m["PR"]=="L")?(sc?.68:.62):(sc?.5:.27)
        ui=(m["UI"]=="N")?.85:.62
        c=(m["C"]=="H")?.56:(m["C"]=="L")?.22:0
        i=(m["I"]=="H")?.56:(m["I"]=="L")?.22:0
        a=(m["A"]=="H")?.56:(m["A"]=="L")?.22:0
        iss=1-(1-c)*(1-i)*(1-a)
        imp=sc?7.52*(iss-.029)-3.25*((iss-.02)^15):6.42*iss
        ex=8.22*av*ac*pr*ui
        if(imp<=0){print "0.0"; exit}
        s=sc?1.08*(imp+ex):imp+ex; if(s>10)s=10
        r=int(s*10); if(r<s*10-1e-9)r++; printf "%.1f\n", r/10
    }'
}

_sa_sev_label() {
    LC_ALL=C awk -v s="${1:-0}" 'BEGIN{ print (s>=9)?"CRITICAL":(s>=7)?"HIGH":(s>=4)?"MEDIUM":(s>0)?"LOW":"MEDIUM" }'
}

# Limpeza do diretório temporário
_sa_cleanup() { rm -rf "$SA_TMP_DIR"; }
trap _sa_cleanup EXIT

# ------------------------------------------------------------------
# MELHORIA: comparação exata de nome de pacote (não regex)
# grep "^${pkg}\t" trata '.', '+', '*' etc. como metacaracteres — nomes
# reais como "python3.11", "libssl1.1" ou "g++" podiam gerar falsos
# positivos/negativos. awk com comparação de string ($1==p) é exato e
# também evita o pipe extra grep|awk que existia em vários pontos.
# ------------------------------------------------------------------
# Inventário carregado uma vez num array associativo (antes: awk sobre
# ~2300 linhas a cada consulta). Chave exata, sem regex.
declare -gA SA_INSTALLED=()

_sa_load_installed() {
    SA_INSTALLED=()
    local n v
    while IFS=$'\t' read -r n v; do
        [ -n "$n" ] && SA_INSTALLED["$n"]="$v"
    done < "${SA_TMP_DIR}/installed.txt"
}

_sa_installed_version() { printf '%s' "${SA_INSTALLED[$1]-}"; }
_sa_is_installed()      { [[ -n "${SA_INSTALLED[$1]+x}" ]]; }
_sa_installed_line()    { _sa_is_installed "$1" && printf '%s\t%s\n' "$1" "${SA_INSTALLED[$1]}"; return 0; }

# ================================================================
# VERIFICAÇÃO DE DEPENDÊNCIAS
# ================================================================

sa_check_deps() {
    _sa_log "STEP" "Verificando dependências..."
    local missing=() optional=()

    for cmd in awk sed grep wc sort dpkg-query apt-get; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    command -v curl >/dev/null 2>&1 || optional+=("curl  → CVE lookup e EOL dinâmico desabilitados")
    command -v jq   >/dev/null 2>&1 || optional+=("jq    → parsing JSON limitado a grep")
    command -v bc   >/dev/null 2>&1 || optional+=("bc    → comparação de CVSS score desabilitada")

    if [ "${#missing[@]}" -gt 0 ]; then
        _sa_log "ERROR" "Ferramentas essenciais ausentes: ${missing[*]}"
        return 1
    fi
    if [ "${#optional[@]}" -gt 0 ]; then
        _sa_log "WARN" "Ferramentas opcionais ausentes:"
        for o in "${optional[@]}"; do _sa_log "WARN" "  - $o"; done
    fi
    _sa_log "OK" "Dependências verificadas."
}

# ================================================================
# FASE 1 — COLETA DE DADOS
# ================================================================

sa_collect_installed() {
    local outfile="${SA_TMP_DIR}/installed.txt"
    _sa_log "STEP" "Coletando pacotes instalados via ${SA_PKG}..."

    case "$SA_PKG" in
        apt)
            dpkg-query -W -f='${Package}\t${Version}\t${Status}\n' 2>/dev/null \
                | awk '/install ok installed/{print $1"\t"$2}' > "$outfile"
            ;;
        dnf|yum)
            rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null \
                | sort > "$outfile"
            ;;
        zypper)
            zypper se --installed-only -s 2>/dev/null \
                | awk '/^\|/ && !/^| S/{print $3"\t"$7}' > "$outfile"
            ;;
        *)
            _sa_log "ERROR" "Gerenciador não suportado: $SA_PKG"; return 1 ;;
    esac

    SA_TOTAL=$(wc -l < "$outfile")
    _sa_load_installed
    _sa_log "OK" "Pacotes instalados: ${_BOLD}${SA_TOTAL}${_NC}"
}

sa_collect_outdated() {
    local outfile="${SA_TMP_DIR}/outdated.txt"
    > "$outfile"
    _sa_log "STEP" "Verificando pacotes desatualizados..."

    case "$SA_PKG" in
        apt)
            apt list --upgradable 2>/dev/null \
                | grep -v "^Listing" \
                | awk -F'[/ ]' '{print $1"\t"$3"\t"$5}' >> "$outfile" || true
            ;;
        dnf)
            dnf check-update --quiet 2>/dev/null \
                | grep -v "^$\|^Last\|^Loaded" \
                | awk '{print $1"\t"$2"\t(atual)"}' >> "$outfile" || true
            ;;
        yum)
            yum check-update --quiet 2>/dev/null \
                | grep -v "^$\|^Loaded\|^Last" \
                | awk '{print $1"\t"$2"\t(atual)"}' >> "$outfile" || true
            ;;
    esac

    SA_OUTDATED=$(wc -l < "$outfile")
    _sa_log "OK" "Pacotes desatualizados: ${_BOLD}${SA_OUTDATED}${_NC}"
}

# ================================================================
# FASE 2A — EOL DINÂMICO via endoflife.date API
# Melhoria 1: substitui lista estática por consulta em tempo real
# ================================================================

sa_fetch_eol_data() {
    local outfile="${SA_TMP_DIR}/eol_results.txt"
    > "$outfile"

    if ! command -v curl >/dev/null 2>&1; then
        _sa_log "WARN" "curl ausente — verificação dinâmica de EOL desabilitada."
        return 0
    fi

    # Testa conectividade
    if ! _sa_online "https://endoflife.date"; then
        _sa_log "WARN" "Sem acesso a endoflife.date — verificação dinâmica de EOL desabilitada."
        return 0
    fi

    _sa_log "STEP" "Consultando datas de EOL via endoflife.date..."

    # Produtos para verificar e o pacote Debian/RPM associado
    # formato: "produto_endoflife:pacote_sistema:nome_amigável"
    local products=(
        "python:python3:Python"
        "python:python2:Python 2"
        "php:php:PHP"
        "nodejs:nodejs:Node.js"
        "mysql:mysql-server:MySQL"
        "mariadb:mariadb-server:MariaDB"
        "nginx:nginx:Nginx"
        "apache:apache2:Apache HTTP"
        "debian:base-files:Debian"
        "ubuntu:base-files:Ubuntu"
        "openssh:openssh-server:OpenSSH"
        "openssl:openssl:OpenSSL"
        "redis:redis-server:Redis"
        "postgresql:postgresql:PostgreSQL"
    )

    local today
    today=$(date '+%Y-%m-%d')
    local checked=0 total=${#products[@]}

    for entry in "${products[@]}"; do
        local product pkg_name friendly_name
        product=$(echo "$entry" | cut -d: -f1)
        pkg_name=$(echo "$entry" | cut -d: -f2)
        friendly_name=$(echo "$entry" | cut -d: -f3)

        checked=$(( checked + 1 ))
        _sa_progress "$checked" "$total" "Verificando EOL"

        # Verifica se o pacote está instalado (comparação exata, não regex)
        _sa_is_installed "$pkg_name" || continue

        local installed_version
        installed_version=$(_sa_installed_version "$pkg_name")

        # Busca dados de EOL para o produto
        local eol_data
        eol_data=$(_sa_cached_get "[]" "https://endoflife.date/api/${product}.json")

        if ! echo "$eol_data" | grep -q '"eol"'; then
            continue
        fi

        # Extrai o ciclo mais relevante para a versão instalada
        local major_version eol_date is_eol latest_version
        major_version=$(echo "$installed_version" | grep -o '^[0-9]*\.[0-9]*' | head -1)

        if command -v jq >/dev/null 2>&1; then
            # Tenta encontrar o ciclo exato; cai no mais recente se não achar
            local cycle_data
            cycle_data=$(echo "$eol_data" | jq -r \
                --arg cycle "$major_version" \
                '.[] | select(.cycle == $cycle or (.cycle | startswith($cycle)))' 2>/dev/null \
                | head -1)

            if [ -z "$cycle_data" ]; then
                cycle_data=$(echo "$eol_data" | jq -r '.[0]' 2>/dev/null)
            fi

            eol_date=$(echo "$cycle_data" | jq -r '.eol // "unknown"' 2>/dev/null || echo "unknown")
            latest_version=$(echo "$cycle_data" | jq -r '.latest // "unknown"' 2>/dev/null || echo "unknown")
            is_eol=$(echo "$cycle_data" | jq -r '.eol' 2>/dev/null || echo "unknown")

            # eol pode ser boolean true/false ou uma data string
            if [[ "$is_eol" == "true" ]] || \
               ([[ "$is_eol" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [[ "$is_eol" < "$today" ]]); then
                echo "${pkg_name}|${friendly_name}|${installed_version}|${eol_date}|${latest_version}|EOL_CONFIRMED" >> "$outfile"
                SA_DEPRECATED=$(( SA_DEPRECATED + 1 ))
            elif [[ "$eol_date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
                # Calcula dias até EOL
                local eol_epoch today_epoch days_left
                eol_epoch=$(date -d "$eol_date" '+%s' 2>/dev/null || echo 0)
                today_epoch=$(date '+%s')
                days_left=$(( (eol_epoch - today_epoch) / 86400 ))
                if [ "$days_left" -le 180 ]; then
                    echo "${pkg_name}|${friendly_name}|${installed_version}|${eol_date}|${latest_version}|EOL_SOON_${days_left}d" >> "$outfile"
                fi
            fi
        else
            # Fallback sem jq: grep básico
            eol_date=$(echo "$eol_data" | grep -o '"eol":"[^"]*"' | head -1 | cut -d'"' -f4)
            if [[ "$eol_date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] && [[ "$eol_date" < "$today" ]]; then
                echo "${pkg_name}|${friendly_name}|${installed_version}|${eol_date}|unknown|EOL_CONFIRMED" >> "$outfile"
                SA_DEPRECATED=$(( SA_DEPRECATED + 1 ))
            fi
        fi
    done
    echo ""

    # Complementa com lista estática para pacotes sem entrada no endoflife.date
    _sa_static_deprecated_fallback "$outfile"

    local count
    count=$(wc -l < "$outfile")
    _sa_log "OK" "Pacotes EOL/depreciados detectados: ${_BOLD}${count}${_NC}"
}

# Fallback estático para protocolos inseguros que endoflife.date não cobre
_sa_static_deprecated_fallback() {
    local outfile="$1"
    local static_list=(
        "telnet|Telnet|any|N/A|openssh-client|INSECURE_PROTOCOL"
        "telnetd|Telnet Daemon|any|N/A|openssh-server|INSECURE_PROTOCOL"
        "rsh-client|RSH Client|any|N/A|openssh-client|INSECURE_PROTOCOL"
        "rsh-server|RSH Server|any|N/A|openssh-server|INSECURE_PROTOCOL"
        "rlogin|RLogin|any|N/A|openssh-client|INSECURE_PROTOCOL"
        "ftp|FTP Client|any|N/A|sftp|INSECURE_PROTOCOL"
        "ftpd|FTP Server|any|N/A|vsftpd|INSECURE_PROTOCOL"
        "ntp|NTP (legado)|any|N/A|chrony|DEPRECATED_REPLACED"
    )

    for entry in "${static_list[@]}"; do
        local pkg_name
        pkg_name=$(echo "$entry" | cut -d'|' -f1)
        if _sa_is_installed "$pkg_name"; then
            # Não duplica se já entrou pelo endoflife.date (comparação exata do 1º campo)
            if ! awk -F'|' -v p="$pkg_name" '$1==p{found=1} END{exit !found}' "$outfile" 2>/dev/null; then
                local installed_version
                installed_version=$(_sa_installed_version "$pkg_name")
                local friendly eol_date latest status
                friendly=$(echo "$entry"   | cut -d'|' -f2)
                eol_date=$(echo "$entry"   | cut -d'|' -f4)
                latest=$(echo "$entry"     | cut -d'|' -f5)
                status=$(echo "$entry"     | cut -d'|' -f6)
                echo "${pkg_name}|${friendly}|${installed_version}|${eol_date}|${latest}|${status}" >> "$outfile"
                SA_DEPRECATED=$(( SA_DEPRECATED + 1 ))
            fi
        fi
    done
}

# ================================================================
# FASE 2B — Vulnerabilidades: advisories nativos + OSV.dev (querybatch)
#
# Formato unificado (8 campos, separador '|'):
#   pacote|id|fonte|severidade|cvss|versão_instalada|versão_corrigida|origem
#
# As fontes "Ubuntu USN" e "Debian Security Tracker" por pacote foram
# removidas: listavam CVEs sem considerar versão instalada nem se já estavam
# corrigidos (falsos positivos em massa, severidade fixa e mapeamento
# invertido). A cobertura de distro vem do OSV (ecossistema Debian/Ubuntu
# com a versão do pacote-fonte) e dos advisories nativos do gerenciador.
# ================================================================

sa_fetch_vulnerabilities() {
    local outfile="${SA_TMP_DIR}/vulns.txt"
    : > "$outfile"

    # Índice atualizado só se estiver velho (>6h): evita rede/lock do dpkg a
    # cada auditoria. Somente metadados — seguro mesmo em --dry-run.
    _sa_log "STEP" "Verificando índice de pacotes (metadados apenas)..."
    case "$SA_PKG" in
        apt)
            local stamp=/var/lib/apt/periodic/update-success-stamp
            if [ -n "$(find "$stamp" -mmin -360 2>/dev/null)" ]; then
                _sa_log "INFO" "  Índice apt recente (<6h) — não atualizado."
            else
                apt-get update -qq >> "$SA_LOG_FILE" 2>&1 || _sa_log "WARN" "  Falha ao atualizar índice apt — resultados podem refletir cache desatualizado."
            fi ;;
        dnf)    dnf makecache -q >> "$SA_LOG_FILE" 2>&1 || true ;;
        yum)    yum makecache -q >> "$SA_LOG_FILE" 2>&1 || true ;;
        zypper) zypper --non-interactive refresh >> "$SA_LOG_FILE" 2>&1 || true ;;
    esac

    # Fonte A: nativo (não depende de rede externa nem de curl)
    _sa_fetch_native_advisories "$outfile"

    # Fonte B: OSV.dev (precisa de curl e jq)
    if command -v curl >/dev/null 2>&1 && command -v jq >/dev/null 2>&1; then
        _sa_fetch_osv "$outfile"
    else
        _sa_log "WARN" "curl/jq ausentes — consulta OSV.dev desabilitada (apenas advisories nativos)."
    fi

    # Deduplica por pacote+id mantendo a maior severidade (antes: 1 CVE por pacote)
    sort -t'|' -k1,1 -k2,2 -k5,5rn "$outfile" 2>/dev/null \
        | awk -F'|' '!seen[$1"|"$2]++' > "${SA_TMP_DIR}/vulns_dedup.txt" || true
    mv "${SA_TMP_DIR}/vulns_dedup.txt" "$outfile"

    SA_VULNERABLE=$(cut -d'|' -f1 "$outfile" | sort -u | wc -l)
    SA_CVES=$(wc -l < "$outfile")
    _sa_log "OK" "Pacotes vulneráveis: ${_BOLD}${SA_VULNERABLE}${_NC} (${SA_CVES} advisory/CVE no total)"
}

_sa_fetch_native_advisories() {
    local outfile="$1"
    _sa_log "STEP" "Fonte A: Security advisories do gerenciador nativo..."

    case "$SA_PKG" in
        apt)
            apt-get -s dist-upgrade 2>/dev/null | grep -i "^Inst.*security" \
                | awk '{ if ($3 ~ /^\[/) { o=$3; n=$4 } else { o=""; n=$3 }
                         gsub(/[\[\]]/,"",o); sub(/^\(/,"",n)
                         print $2"|native|SECURITY_UPDATE|HIGH|7.0|"o"|"n"|apt" }' >> "$outfile" || true
            ;;
        dnf|yum)
            "$SA_PKG" updateinfo list security 2>/dev/null \
                | awk -v mgr="$SA_PKG" 'NF>=3 && $1 ~ /^[A-Z]+-[0-9]/ {
                    s=toupper(substr($2,1,1))
                    sev=(s=="C")?"CRITICAL":(s=="I")?"HIGH":(s=="M")?"MEDIUM":"LOW"
                    print $3"|"$1"|ADVISORY|"sev"|0||latest|"mgr }' >> "$outfile" || true
            ;;
    esac
    _sa_log "OK" "  Fonte A (nativo): $(wc -l < "$outfile") advisory(s)"
}

# Ecossistema OSV a partir do /etc/os-release (vazio se não suportado)
_sa_osv_ecosystem() {
    local id ver
    id=$(. /etc/os-release 2>/dev/null; echo "${ID:-}")
    ver=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID:-}")
    case "$id" in
        debian) [ -n "$ver" ] && echo "Debian:${ver}" ;;
        ubuntu) if [[ "$ver" =~ ^[0-9]+\.04$ ]] && (( ${ver%%.*} % 2 == 0 )); then
                    echo "Ubuntu:${ver}:LTS"
                else echo "Ubuntu:${ver}"; fi ;;
    esac
}

_sa_fetch_osv() {
    local outfile="$1" before
    before=$(wc -l < "$outfile")
    _sa_log "STEP" "Fonte B: OSV.dev (querybatch)..."

    if [ "$SA_PKG" != "apt" ]; then
        _sa_log "INFO" "  OSV só é consultado em Debian/Ubuntu (ecossistema com nome do pacote-fonte)."
        return 0
    fi
    local eco; eco=$(_sa_osv_ecosystem)
    if [ -z "$eco" ]; then
        _sa_log "INFO" "  Distro sem ecossistema OSV mapeado — pulando."; return 0
    fi
    if ! _sa_online "https://api.osv.dev"; then
        _sa_log "WARN" "  Sem acesso a api.osv.dev — pulando."; return 0
    fi

    local critical_pkgs=(
        openssl libssl3 libssl1.1 libssl-dev openssh-server openssh-client
        bash sudo libc6 libc-bin linux-libc-dev curl libcurl4 libcurl3 wget
        nginx apache2 lighttpd mysql-server mysql-client postgresql mariadb-server
        php-common python3 python3-minimal nodejs git systemd systemd-sysv dbus
        libnss3 libgnutls30 libgcrypt20 zip unzip tar gzip bzip2 xz-utils
        vim vim-common nano less rsync samba nfs-kernel-server docker.io
        docker-ce containerd
    )

    # bin \t src \t srcver  (OSV usa o pacote-fonte e a versão do fonte)
    local present=() p
    for p in "${critical_pkgs[@]}"; do _sa_is_installed "$p" && present+=("$p"); done
    [ "${#present[@]}" -eq 0 ] && { _sa_log "OK" "  Fonte B (OSV.dev): 0 pacotes críticos instalados"; return 0; }

    local qfile="${SA_TMP_DIR}/osv_queries.tsv"
    dpkg-query -W -f='${Package}\t${source:Package}\t${source:Version}\n' "${present[@]}" 2>/dev/null \
        | awk -F'\t' '!s[$2]++' > "$qfile"

    local resp
    resp=$(jq -Rn --arg eco "$eco" \
        '[inputs|split("\t")|{package:{name:.[1],ecosystem:$eco},version:.[2]}]|{queries:.}' < "$qfile" \
        | _sa_curl '{"results":[]}' -H "Content-Type: application/json" \
            --data-binary @- "https://api.osv.dev/v1/querybatch")

    # índice_da_query \t id  (máx. 5 por pacote)
    local hits="${SA_TMP_DIR}/osv_hits.tsv"
    printf '%s' "$resp" | jq -r '.results|to_entries[]|.key as $k|(.value.vulns//[])[:5][]|"\($k)\t\(.id)"' \
        > "$hits" 2>/dev/null || : > "$hits"

    local idx id bin src detail score fixed sev inst osv_count=0
    local total; total=$(wc -l < "$hits"); local n=0
    while IFS=$'\t' read -r idx id; do
        n=$((n+1)); _sa_progress "$n" "$total" "OSV detalhes"
        bin=$(sed -n "$((idx+1))p" "$qfile" | cut -f1)
        src=$(sed -n "$((idx+1))p" "$qfile" | cut -f2)
        detail=$(_sa_cached_get '{}' "https://api.osv.dev/v1/vulns/${id}")
        IFS=$'\t' read -r _ score fixed < <(printf '%s' "$detail" | jq -r --arg src "$src" '
            [.id,
             ((.severity//[])|map(select(.type|startswith("CVSS_V3")))|.[0].score // ""),
             ((.affected//[])|map(select(.package.name==$src))|.[0].ranges // []
                |map(.events//[]|map(.fixed//empty))|flatten|.[0] // "latest")]|@tsv' 2>/dev/null) || true
        score=$(_sa_cvss_score "${score:-}")
        sev=$(_sa_sev_label "$score")
        [ "$score" = "0" ] && score="N/A"
        inst=$(_sa_installed_version "$bin")
        echo "${bin}|${id}|OSV|${sev}|${score}|${inst}|${fixed:-latest}|osv" >> "$outfile"
        osv_count=$((osv_count+1))
    done < "$hits"
    [ "$total" -gt 0 ] && echo ""
    _sa_log "OK" "  Fonte B (OSV.dev): ${osv_count} CVE(s) em $(wc -l < "$qfile") pacote(s)-fonte consultado(s)"
}

# ================================================================
# FASE 3 — ANÁLISE DE ESTABILIDADE
# Melhoria 4: simulação real com apt -s antes de qualquer mudança
# ================================================================

sa_analyze_stability() {
    local pkg_name="$1"
    local new_version="${2:-}"
    local dependents_count=0 risk_level="LOW"
    local sim_conflicts="" sim_removals=0

    case "$SA_PKG" in
        apt)
            # --installed: só dependentes realmente instalados; -F evita regex
            dependents_count=$(apt-cache rdepends --installed "$pkg_name" 2>/dev/null \
                | awk 'NR>2 && /^ /' | wc -l) || dependents_count=0
            ;;
        dnf|yum)
            dependents_count=$(rpm -q --whatrequires "$pkg_name" 2>/dev/null \
                | grep -v "no package" | wc -l) || dependents_count=0
            ;;
    esac

    # Simulação real. A saída é SEMPRE preservada: antes, `|| sim_output=""`
    # descartava justamente as mensagens de erro (held broken packages etc.).
    if [ "$SA_PKG" = "apt" ]; then
        local sim_output sim_rc target="$pkg_name"
        [ -n "$new_version" ] && [ "$new_version" != "latest" ] && target="${pkg_name}=${new_version}"
        sim_output=$(apt-get -s install "$target" 2>&1) && sim_rc=0 || sim_rc=$?

        sim_conflicts=$(printf '%s\n' "$sim_output" | grep -iE "^E:|conflict|broken|held back|not installable" | head -3 | tr '\n|' '; ' || true)
        sim_removals=$(printf '%s\n' "$sim_output" | grep -c "^Remv " || true)

        if [ "$sim_rc" -ne 0 ] || [ -n "$sim_conflicts" ]; then
            echo "${dependents_count}|CRITICAL|CONFLICT_DETECTED|${sim_conflicts:-apt-get -s retornou ${sim_rc}}"
            return 0
        fi
        if [ "${sim_removals:-0}" -gt 3 ]; then
            echo "${dependents_count}|HIGH|${sim_removals}_REMOVALS|"
            return 0
        fi
    fi

    echo "$(_sa_risk_from_deps "$dependents_count")"
    return 0
}

_sa_risk_from_deps() {
    local n="$1" r="LOW"
    if   [ "$n" -gt $(( SA_STABILITY_THRESHOLD * 4 )) ]; then r="CRITICAL"
    elif [ "$n" -gt $(( SA_STABILITY_THRESHOLD * 2 )) ]; then r="HIGH"
    elif [ "$n" -gt "$SA_STABILITY_THRESHOLD" ];          then r="MEDIUM"
    fi
    echo "${n}|${r}||"
}

# --- Versão rápida para o relatório (apt) ---------------------------
# Em vez de `rdepends` + `apt-get -s install` POR pacote (~1,2s cada),
# faz 1 simulação de dist-upgrade e 1 chamada de rdepends para todos.
declare -gA SA_RDEPS=() SA_HELD=()
SA_BULK_REMOVALS=0

sa_prepare_bulk_stability() {
    SA_RDEPS=(); SA_HELD=(); SA_BULK_REMOVALS=0
    [ "$SA_PKG" = "apt" ] || return 0
    [ -s "${SA_TMP_DIR}/outdated.txt" ] || return 0

    local sim; sim=$(apt-get -s dist-upgrade 2>&1) || true
    SA_BULK_REMOVALS=$(printf '%s\n' "$sim" | grep -c "^Remv " || true)
    local p
    while read -r p; do [ -n "$p" ] && SA_HELD["$p"]=1; done < <(
        printf '%s\n' "$sim" | awk '/kept back:/{f=1;next} f&&/^ /{for(i=1;i<=NF;i++)print $i;next} {f=0}')

    local n c
    while IFS=$'\t' read -r n c; do SA_RDEPS["$n"]="$c"; done < <(
        # shellcheck disable=SC2046
        apt-cache rdepends --installed $(cut -f1 "${SA_TMP_DIR}/outdated.txt" | tr '\n' ' ') 2>/dev/null \
        | awk '/^Reverse Depends:/{next} /^[^ ]/{cur=$1; cnt[cur]+=0; next} /^ /{cnt[cur]++}
               END{for(p in cnt) print p"\t"cnt[p]}')
}

sa_analyze_stability_bulk() {
    local pkg_name="$1"
    if [ "${SA_HELD[$pkg_name]+x}" ]; then
        echo "${SA_RDEPS[$pkg_name]:-0}|CRITICAL|CONFLICT_DETECTED|kept back"
        return 0
    fi
    _sa_risk_from_deps "${SA_RDEPS[$pkg_name]:-0}"
}

# ================================================================
# FASE 4 — PINNING DE VERSÃO SEGURA
# Melhoria 3: instala a versão mínima segura, não só "a mais nova"
# ================================================================

sa_resolve_safe_version() {
    local pkg_name="$1"
    local cve_fixed_version="${2:-}"    # versão onde o CVE foi corrigido (do OSV)
    local safe_version="" method=""

    case "$SA_PKG" in
        apt)
            # Lista todas as versões disponíveis no repositório
            local available_versions
            available_versions=$(apt-cache madison "$pkg_name" 2>/dev/null \
                | awk '{print $3}' | sort -V) || available_versions=""

            if [ -z "$available_versions" ]; then
                echo "latest||not_found"
                return 0
            fi

            if [ -n "$cve_fixed_version" ] && [ "$cve_fixed_version" != "latest" ]; then
                # Encontra a menor versão >= cve_fixed_version disponível no repositório
                while IFS= read -r ver; do
                    if dpkg --compare-versions "$ver" ge "$cve_fixed_version" 2>/dev/null; then
                        safe_version="$ver"
                        method="pinned_to_fix"
                        break
                    fi
                done <<< "$available_versions"
            fi

            # Fallback: versão mais recente do repositório de segurança
            if [ -z "$safe_version" ]; then
                safe_version=$(apt-cache madison "$pkg_name" 2>/dev/null \
                    | grep "security" \
                    | awk '{print $3}' | sort -V | tail -1) || safe_version=""
                [ -n "$safe_version" ] && method="latest_security_repo"
            fi

            # Último fallback: versão mais recente disponível
            if [ -z "$safe_version" ]; then
                safe_version=$(echo "$available_versions" | tail -1)
                method="latest_available"
            fi
            ;;

        dnf|yum)
            safe_version=$(dnf info "$pkg_name" 2>/dev/null \
                | grep "^Version" | awk '{print $3}' | head -1) || safe_version="latest"
            method="latest_available"
            ;;

        *)
            safe_version="latest"
            method="unknown"
            ;;
    esac

    echo "${safe_version}|${method}"
}

# Cache em memória (resolver versão segura custa 2-3 `apt-cache madison`).
# Chamar SEM $(...) — usa globais para não perder o cache em subshell.
declare -gA SA_SAFE_CACHE=()
SA_SAFE_VER=""; SA_SAFE_METHOD=""
_sa_resolve_cached() {
    local key="$1|${2:-}"
    if [ -z "${SA_SAFE_CACHE[$key]+x}" ]; then
        SA_SAFE_CACHE["$key"]=$(sa_resolve_safe_version "$1" "${2:-}")
    fi
    SA_SAFE_VER="${SA_SAFE_CACHE[$key]%%|*}"
    SA_SAFE_METHOD="${SA_SAFE_CACHE[$key]#*|}"
}

# Lista "pacote|maior_versão_corrigida" (1 linha por pacote)
_sa_vuln_packages() {
    local pkg fx
    while read -r pkg; do
        fx=$(awk -F'|' -v p="$pkg" '$1==p && $7!="latest" && $7!=""{print $7}' "${SA_TMP_DIR}/vulns.txt" \
             | sort -V | tail -1)
        echo "${pkg}|${fx:-latest}"
    done < <(cut -d'|' -f1 "${SA_TMP_DIR}/vulns.txt" | sort -u)
}

# ================================================================
# FASE 5 — APLICAÇÃO DE CORREÇÕES COM PINNING
# Melhoria 3+4: aplica versão específica após simulação bem-sucedida
# ================================================================

sa_apply_fixes() {
    local dry_run="${1:-false}"
    local fixes_file="${SA_TMP_DIR}/fixes_to_apply.txt"
    : > "$fixes_file"

    _sa_log "STEP" "Preparando lista de correções com versão segura..."

    if [ -s "${SA_TMP_DIR}/vulns.txt" ]; then
        local pkg_name fixed_version
        while IFS='|' read -r pkg_name fixed_version; do
            [ -z "$pkg_name" ] && continue
            _sa_resolve_cached "$pkg_name" "$fixed_version"
            local safe_ver="$SA_SAFE_VER" safe_method="$SA_SAFE_METHOD"

            local stability_info stability_risk sim_issue
            stability_info=$(sa_analyze_stability "$pkg_name" "$safe_ver")
            stability_risk=$(echo "$stability_info" | cut -d'|' -f2)
            sim_issue=$(echo "$stability_info"      | cut -d'|' -f3)

            if [ "$stability_risk" = "CRITICAL" ] || [ "$sim_issue" = "CONFLICT_DETECTED" ]; then
                _sa_log "WARN" "  PULANDO ${pkg_name}: simulação detectou conflito — $(echo "$stability_info" | cut -d'|' -f4)"
                SA_SKIPPED=$(( SA_SKIPPED + 1 ))
                echo "${pkg_name}|${safe_ver}|SKIPPED|${sim_issue}" >> "$fixes_file"
                continue
            fi
            echo "${pkg_name}|${safe_ver}|${safe_method}|${stability_risk}" >> "$fixes_file"
        done < <(_sa_vuln_packages)
    fi

    if [ ! -s "$fixes_file" ]; then
        _sa_log "OK" "Nenhuma correção a aplicar."
        return 0
    fi

    _sa_log "STEP" "Aplicando correções..."

    while IFS='|' read -r pkg_name safe_ver method risk; do
        [ "$method" = "SKIPPED" ] && continue

        if [ "$dry_run" = true ]; then
            _sa_log "INFO" "  [DRY-RUN] ${pkg_name} → ${safe_ver} (método: ${method}, risco: ${risk})"
            continue
        fi

        case "$SA_PKG" in
            apt)
                local install_target
                if [ "$safe_ver" = "latest" ] || [ "$method" = "latest_available" ] || [ -z "$safe_ver" ]; then
                    install_target="$pkg_name"
                else
                    install_target="${pkg_name}=${safe_ver}"
                fi

                _sa_log "INFO" "  Instalando: ${install_target} (${method})..."
                if DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y \
                    -o Dpkg::Options::="--force-confdef" \
                    -o Dpkg::Options::="--force-confold" \
                    "$install_target" >> "$SA_LOG_FILE" 2>&1; then
                    _sa_log "OK"   "  ✅ ${pkg_name} atualizado para ${safe_ver}"
                    SA_UPDATED=$(( SA_UPDATED + 1 ))
                else
                    _sa_log "WARN" "  ⚠️  Falha ao instalar ${install_target} — tentando versão mais recente..."
                    if DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y \
                        -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
                        "$pkg_name" >> "$SA_LOG_FILE" 2>&1; then
                        _sa_log "OK"   "  ✅ ${pkg_name} atualizado (versão mais recente)"
                        SA_UPDATED=$(( SA_UPDATED + 1 ))
                    else
                        _sa_log "ERROR" "  ❌ Falha ao atualizar ${pkg_name}"
                        SA_SKIPPED=$(( SA_SKIPPED + 1 ))
                    fi
                fi
                ;;
            dnf|yum)
                local mgr_cmd=(dnf upgrade -y); [ "$SA_PKG" = yum ] && mgr_cmd=(yum update -y)
                if "${mgr_cmd[@]}" "$pkg_name" >> "$SA_LOG_FILE" 2>&1; then
                    _sa_log "OK" "  ✅ ${pkg_name} atualizado"
                    SA_UPDATED=$(( SA_UPDATED + 1 ))
                else
                    SA_SKIPPED=$(( SA_SKIPPED + 1 ))
                fi
                ;;
        esac
    done < "$fixes_file"

    # `apt-get autoremove -y` removido daqui: remover pacotes durante uma
    # correção de segurança automática pode tirar kernels/dependências em uso.
    # A limpeza continua disponível no system_manager (opção explícita).
}

# ================================================================
# FASE 6 — CICLO DE VERIFICAÇÃO (iterativo, respeita dry-run)
# ================================================================

sa_recursive_cycle() {
    local dry_run="${1:-false}"
    local prev="" remaining_list remaining
    echo "not_run" > "${SA_TMP_DIR}/recursive_status.txt"

    if [ "$dry_run" = true ]; then
        _sa_log "INFO" "[DRY-RUN] Ciclo de verificação ignorado (nada foi instalado)."
        echo "dry_run" > "${SA_TMP_DIR}/recursive_status.txt"
        return 0
    fi

    while [ "$SA_RECURSIVE_CYCLE" -lt "$SA_RECURSIVE_MAX" ]; do
        SA_RECURSIVE_CYCLE=$(( SA_RECURSIVE_CYCLE + 1 ))
        _sa_log "AUDIT" "=== Ciclo #${SA_RECURSIVE_CYCLE}/${SA_RECURSIVE_MAX} ==="

        case "$SA_PKG" in
            apt) remaining_list=$(apt-get -s dist-upgrade 2>/dev/null \
                    | grep -i "^Inst.*security" | awk '{print $2}' | sort -u || true) ;;
            dnf) remaining_list=$(dnf check-update --security --quiet 2>/dev/null \
                    | awk 'NF>=3 && $1 ~ /\./{print $1}' | sort -u || true) ;;
            *)   remaining_list="" ;;
        esac
        remaining=$(printf '%s' "$remaining_list" | grep -c . || true)

        if [ "$remaining" -eq 0 ]; then
            _sa_log "OK" "Ciclo #${SA_RECURSIVE_CYCLE}: sem atualizações de segurança pendentes."
            echo "converged" > "${SA_TMP_DIR}/recursive_status.txt"
            return 0
        fi
        # Sem progresso (mesma lista do ciclo anterior): pare, não repita.
        if [ "$remaining_list" = "$prev" ]; then
            _sa_log "WARN" "Ciclo #${SA_RECURSIVE_CYCLE}: sem progresso — ${remaining} pacote(s) não puderam ser atualizados (held back/conflito)."
            echo "stalled:${remaining}" > "${SA_TMP_DIR}/recursive_status.txt"
            return 0
        fi
        prev="$remaining_list"

        _sa_log "WARN" "Ciclo #${SA_RECURSIVE_CYCLE}: ${remaining} pacote(s) pendente(s) — reaplicando."
        echo "pending:${remaining}" > "${SA_TMP_DIR}/recursive_status.txt"

        local pkg_name
        while IFS= read -r pkg_name; do
            [ -z "$pkg_name" ] && continue
            [ "$SA_PKG" = "apt" ] || continue
            if DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get install -y \
                -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
                "$pkg_name" >> "$SA_LOG_FILE" 2>&1; then
                _sa_log "OK" "  ✅ ${pkg_name} corrigido no ciclo #${SA_RECURSIVE_CYCLE}"
            fi
        done <<< "$remaining_list"
    done
    _sa_log "WARN" "Máximo de ${SA_RECURSIVE_MAX} ciclos atingido sem convergência total."
    echo "max_cycles_reached" > "${SA_TMP_DIR}/recursive_status.txt"
}

# ================================================================
# GERAÇÃO DO RELATÓRIO MARKDOWN
# ================================================================

sa_generate_report() {
    local pkg_mgr="$1"
    _sa_log "STEP" "Gerando relatório Markdown em ${SA_REPORT_FILE}..."

    # MELHORIA: cria o relatório já com 600 antes do 1º >>, evitando uma
    # janela (ainda que curta) em que o arquivo herdaria umask padrão (644)
    : > "$SA_REPORT_FILE"
    chmod 600 "$SA_REPORT_FILE" 2>/dev/null || true

    local hostname os_info kernel report_ts
    hostname=$(hostname 2>/dev/null || echo "unknown")
    os_info=$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo "Linux")
    kernel=$(uname -r)
    report_ts=$(date '+%d/%m/%Y às %H:%M:%S')

    # Recalcula contadores finais a partir dos arquivos
    # Contagens por PACOTE (maior severidade do pacote), não por linha de CVE
    SA_VULNERABLE=$(cut -d'|' -f1 "${SA_TMP_DIR}/vulns.txt" 2>/dev/null | sort -u | wc -l)
    read -r SA_CRITICAL SA_HIGH < <(awk -F'|' '
        function r(x){return x=="CRITICAL"?4:x=="HIGH"?3:x=="MEDIUM"?2:1}
        {if(r($4)>m[$1])m[$1]=r($4)}
        END{for(k in m){if(m[k]==4)c++; else if(m[k]==3)h++} print c+0, h+0}' \
        "${SA_TMP_DIR}/vulns.txt" 2>/dev/null) || true
    SA_CRITICAL=${SA_CRITICAL:-0}; SA_HIGH=${SA_HIGH:-0}

    # Score de risco: peso por severidade; "apenas desatualizado" pesa pouco e
    # tem teto (antes 25 pacotes desatualizados já davam risco MÉDIO).
    local score=0 outdated_pts=$(( SA_OUTDATED / 5 ))
    [ "$outdated_pts" -gt 10 ] && outdated_pts=10
    score=$(( score + SA_CRITICAL * 25 ))
    score=$(( score + SA_HIGH     * 10 ))
    score=$(( score + (SA_VULNERABLE - SA_CRITICAL - SA_HIGH) * 3 ))
    score=$(( score + SA_DEPRECATED * 3 ))
    score=$(( score + outdated_pts ))
    [ "$score" -gt 100 ] && score=100
    [ "$score" -lt 0 ] && score=0

    local risk_level risk_desc
    if   [ "$score" -ge 75 ]; then risk_level="🔴 CRÍTICO"; risk_desc="Vulnerabilidades críticas — ação imediata necessária."
    elif [ "$score" -ge 50 ]; then risk_level="🟠 ALTO";    risk_desc="Vulnerabilidades significativas — ação urgente recomendada."
    elif [ "$score" -ge 25 ]; then risk_level="🟡 MÉDIO";   risk_desc="Vulnerabilidades moderadas — planejamento de correção recomendado."
    else                            risk_level="🟢 BAIXO";   risk_desc="Boa postura de segurança."
    fi

    local recursive_status="N/A"
    [ -f "${SA_TMP_DIR}/recursive_status.txt" ] && \
        recursive_status=$(cat "${SA_TMP_DIR}/recursive_status.txt")

    # ---------- CABEÇALHO ----------
    cat > "$SA_REPORT_FILE" << EOF
# 🔐 Relatório de Auditoria de Segurança de Pacotes

> **Gerado em:** ${report_ts}
> **Host:** \`${hostname}\`
> **Sistema:** ${os_info}
> **Kernel:** \`${kernel}\`
> **Gerenciador:** \`${pkg_mgr}\`
> **Fontes CVE:** Gerenciador nativo · OSV.dev
> **Ciclos recursivos:** ${SA_RECURSIVE_CYCLE} de ${SA_RECURSIVE_MAX}

---

## 📊 Sumário Executivo

| Métrica | Valor |
|---------|-------|
| Total de pacotes analisados | **${SA_TOTAL}** |
| Pacotes desatualizados | **${SA_OUTDATED}** |
| Pacotes vulneráveis | **${SA_VULNERABLE}** (${SA_CVES:-0} advisory/CVE no total) |
| Pacotes com severidade crítica (CVSS ≥ 9.0) | **${SA_CRITICAL}** |
| Pacotes com severidade alta (CVSS ≥ 7.0) | **${SA_HIGH}** |
| Pacotes EOL / depreciados | **${SA_DEPRECATED}** |
| Correções aplicadas | **${SA_UPDATED}** |
| Pacotes ignorados (risco de conflito) | **${SA_SKIPPED}** |

### 🎯 Score de Risco Global: ${score}/100 — ${risk_level}

> ${risk_desc}

---

## 🚨 Vulnerabilidades Detectadas

EOF

    # ---------- TABELA DE CVEs ----------
    if [ ! -s "${SA_TMP_DIR}/vulns.txt" ]; then
        echo "_Nenhuma vulnerabilidade detectada._" >> "$SA_REPORT_FILE"
    else
        cat >> "$SA_REPORT_FILE" << 'EOF'
| Pacote | CVE / Advisory | Fonte | Severidade | CVSS | Versão Instalada | Versão Segura |
|--------|---------------|-------|-----------|------|-----------------|--------------|
EOF
        while IFS='|' read -r pkg_name cve_id source severity cvss installed_version fixed_version origin; do
            local sev_icon="⚪"
            case "$severity" in
                CRITICAL) sev_icon="🔴" ;;
                HIGH)     sev_icon="🟠" ;;
                MEDIUM)   sev_icon="🟡" ;;
                LOW)      sev_icon="🟢" ;;
            esac

            # Resolve versão segura para o relatório
            _sa_resolve_cached "$pkg_name" "$fixed_version"
            local safe_ver="$SA_SAFE_VER" safe_method="$SA_SAFE_METHOD"

            local safe_display="${safe_ver}"
            [ "$safe_method" = "pinned_to_fix" ] && safe_display="\`${safe_ver}\` _(fix exato)_"
            [ "$safe_method" = "latest_security_repo" ] && safe_display="\`${safe_ver}\` _(repo security)_"
            [ "$safe_method" = "latest_available" ] && safe_display="\`${safe_ver}\` _(mais recente)_"

            printf '| `%s` | `%s` | %s | %s %s | %s | `%s` | %s |\n' \
                "$pkg_name" "$cve_id" "$source" "$sev_icon" "$severity" \
                "${cvss:-N/A}" "${installed_version}" "$safe_display" \
                >> "$SA_REPORT_FILE"
        done < "${SA_TMP_DIR}/vulns.txt"
    fi

    printf '\n---\n\n' >> "$SA_REPORT_FILE"

    # ---------- SEÇÃO EOL / DEPRECIADOS ----------
    cat >> "$SA_REPORT_FILE" << 'EOF'
## ⚠️ Pacotes EOL e Depreciados

> Dados de EOL obtidos dinamicamente via [endoflife.date](https://endoflife.date)

| Pacote | Nome | Versão Instalada | Data EOL | Substituto / Versão Segura | Status |
|--------|------|-----------------|----------|--------------------------|--------|
EOF

    if [ ! -s "${SA_TMP_DIR}/eol_results.txt" ]; then
        echo "| — | — | — | — | — | ✅ Nenhum pacote EOL detectado |" >> "$SA_REPORT_FILE"
    else
        while IFS='|' read -r pkg_name friendly installed_version eol_date latest status; do
            local status_icon action
            case "$status" in
                EOL_CONFIRMED)     status_icon="🔴"; action="Substituição urgente" ;;
                EOL_SOON_*)
                    local days="${status#EOL_SOON_}"; days="${days%d}"
                    status_icon="🟠"; action="EOL em ${days} dias" ;;
                INSECURE_PROTOCOL) status_icon="🔴"; action="Remover imediatamente" ;;
                DEPRECATED_REPLACED) status_icon="🟡"; action="Migrar para substituto" ;;
                *)                 status_icon="🟡"; action="Revisar" ;;
            esac
            printf '| `%s` | %s | `%s` | `%s` | `%s` | %s %s |\n' \
                "$pkg_name" "$friendly" "$installed_version" \
                "$eol_date" "$latest" "$status_icon" "$action" \
                >> "$SA_REPORT_FILE"
        done < "${SA_TMP_DIR}/eol_results.txt"
    fi

    printf '\n---\n\n' >> "$SA_REPORT_FILE"

    # ---------- SEÇÃO PACOTES DESATUALIZADOS COM ANÁLISE DE ESTABILIDADE ----------
    cat >> "$SA_REPORT_FILE" << 'EOF'
## 📦 Pacotes Desatualizados

> Estabilidade: dependentes instalados + simulação única de `apt-get -s dist-upgrade` (pacotes _kept back_ = conflito).

| Pacote | Nova Versão | Dependentes | Risco | Simulação | Recomendação |
|--------|------------|------------|-------|-----------|-------------|
EOF

    if [ ! -s "${SA_TMP_DIR}/outdated.txt" ]; then
        echo "| — | — | — | — | — | ✅ Todos os pacotes estão na última versão |" >> "$SA_REPORT_FILE"
    else
        local count=0 total
        total=$(wc -l < "${SA_TMP_DIR}/outdated.txt")
        sa_prepare_bulk_stability
        while IFS=$'\t' read -r pkg_name new_version _; do
            count=$(( count + 1 ))
            _sa_progress "$count" "$total" "Analisando estabilidade"

            local stab_info n_dep risk sim_issue
            if [ "$SA_PKG" = "apt" ]; then
                stab_info=$(sa_analyze_stability_bulk "$pkg_name")
            else
                stab_info=$(sa_analyze_stability "$pkg_name" "$new_version")
            fi
            n_dep=$(echo "$stab_info"    | cut -d'|' -f1)
            risk=$(echo "$stab_info"     | cut -d'|' -f2)
            sim_issue=$(echo "$stab_info"| cut -d'|' -f3)

            local risk_icon="🟢" sim_status="✅ OK" recommendation="Atualizar"
            case "$risk" in
                CRITICAL) risk_icon="🔴"; recommendation="⚠️ Testar em staging" ;;
                HIGH)     risk_icon="🟠"; recommendation="🔍 Revisar changelog" ;;
                MEDIUM)   risk_icon="🟡"; recommendation="📋 Atualizar com monitoramento" ;;
            esac
            if [ "$sim_issue" = "CONFLICT_DETECTED" ]; then
                sim_status="❌ Conflito"
                recommendation="🛑 Não atualizar sem revisão manual"
            elif echo "$sim_issue" | grep -q "_REMOVALS"; then
                local n="${sim_issue%%_*}"
                sim_status="⚠️ ${n} remoções"
            fi

            printf '| `%s` | `%s` | %s | %s %s | %s | %s |\n' \
                "$pkg_name" "$new_version" "$n_dep" \
                "$risk_icon" "$risk" "$sim_status" "$recommendation" \
                >> "$SA_REPORT_FILE"
        done < "${SA_TMP_DIR}/outdated.txt"
        echo ""
    fi

    printf '\n---\n\n' >> "$SA_REPORT_FILE"

    # ---------- CORREÇÕES APLICADAS ----------
    cat >> "$SA_REPORT_FILE" << 'EOF'
## 🔧 Correções Aplicadas

| Pacote | Versão Segura | Método de Seleção | Resultado |
|--------|--------------|------------------|----------|
EOF

    if [ ! -s "${SA_TMP_DIR}/fixes_to_apply.txt" ]; then
        echo "| — | — | — | Nenhuma correção foi solicitada |" >> "$SA_REPORT_FILE"
    else
        while IFS='|' read -r pkg_name safe_ver method result; do
            local result_icon="✅"
            [ "$method" = "SKIPPED" ] && result_icon="⏭️"
            printf '| `%s` | `%s` | %s | %s %s |\n' \
                "$pkg_name" "$safe_ver" "$method" "$result_icon" "${result:-aplicado}" \
                >> "$SA_REPORT_FILE"
        done < "${SA_TMP_DIR}/fixes_to_apply.txt"
    fi

    printf '\n---\n\n' >> "$SA_REPORT_FILE"

    # ---------- HARDENING CHECKLIST ----------
    local ssh_root="⚠️ Não verificado" ssh_passwd="⚠️ Não verificado" fw_status="⚠️ Não verificado"
    local nopasswd="✅ Nenhum" ports="⚠️ ss indisponível" reboot_st="✅ Não requerido" nr_st="⚠️ needrestart ausente"
    local unattended="⚠️ Não verificado"

    # Configuração EFETIVA do sshd (-T) — considera Include, sshd_config.d e Match
    if command -v sshd >/dev/null 2>&1 && sshd -T >/dev/null 2>&1; then
        local sshcfg; sshcfg=$(sshd -T 2>/dev/null)
        local v
        v=$(awk '$1=="permitrootlogin"{print $2}' <<< "$sshcfg")
        case "$v" in
            no) ssh_root="✅ Desabilitado" ;;
            prohibit-password|without-password) ssh_root="🟡 Apenas chave (prohibit-password)" ;;
            *)  ssh_root="🔴 Habilitado (${v})" ;;
        esac
        v=$(awk '$1=="passwordauthentication"{print $2}' <<< "$sshcfg")
        [ "$v" = "no" ] && ssh_passwd="✅ Apenas chaves SSH" || ssh_passwd="🔴 Senha habilitada"
    elif [ -f /etc/ssh/sshd_config ]; then
        ssh_root="⚠️ sshd -T indisponível — verificar manualmente"
        ssh_passwd="$ssh_root"
    fi

    if   command -v ufw >/dev/null 2>&1; then
        # '^Status: active' — o antigo grep "active" também casava "inactive"
        ufw status 2>/dev/null | grep -q '^Status: active' && fw_status="✅ UFW ativo" || fw_status="🔴 UFW inativo"
    elif command -v firewall-cmd >/dev/null 2>&1; then
        firewall-cmd --state 2>/dev/null | grep -qx "running" && fw_status="✅ firewalld ativo" || fw_status="🔴 firewalld inativo"
    elif command -v nft >/dev/null 2>&1; then
        [ "$(nft list ruleset 2>/dev/null | wc -l)" -gt 0 ] && fw_status="🟡 nftables com regras" || fw_status="🔴 nftables sem regras"
    fi

    local nc
    nc=$(grep -rhE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | wc -l)
    [ "$nc" -gt 0 ] && nopasswd="⚠️ ${nc} regra(s) NOPASSWD"

    if command -v ss >/dev/null 2>&1; then
        local np; np=$(ss -H -tuln 2>/dev/null | awk '$5 ~ /^(0\.0\.0\.0|\[::\]|\*):/' | wc -l)
        ports="${np} porta(s) escutando em todas as interfaces"
    fi

    [ -f /var/run/reboot-required ] && reboot_st="🟠 Reinício necessário (kernel/libs atualizados)"
    if command -v needrestart >/dev/null 2>&1; then
        local nr; nr=$(needrestart -b 2>/dev/null | grep -c '^NEEDRESTART-SVC' || true)
        [ "${nr:-0}" -gt 0 ] && nr_st="🟠 ${nr} serviço(s) usando libs antigas" || nr_st="✅ Nenhum"
    fi

    if [ "$SA_PKG" = "apt" ]; then
        if [ -f /etc/apt/apt.conf.d/20auto-upgrades ] && grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades; then
            unattended="✅ Habilitado"
        else unattended="⚠️ Desabilitado"; fi
    fi

    cat >> "$SA_REPORT_FILE" << EOF
## 🔒 Checklist de Hardening

| Item | Status | Detalhe |
|------|--------|---------|
| SSH Root Login | ${ssh_root} | \`sshd -T\` → permitrootlogin |
| SSH Autenticação | ${ssh_passwd} | Preferir chave pública sobre senha |
| Firewall | ${fw_status} | UFW / firewalld / nftables |
| sudo NOPASSWD | ${nopasswd} | \`grep -r NOPASSWD /etc/sudoers*\` |
| Portas expostas | ${ports} | \`ss -tulnp\` |
| Reinício pendente | ${reboot_st} | /var/run/reboot-required |
| Serviços com libs antigas | ${nr_st} | \`needrestart -b\` |
| Atualizações automáticas | ${unattended} | unattended-upgrades |
| Política de senha | ⚠️ Revisar | /etc/pam.d/common-password |

---

## 📋 Metadados

| Item | Detalhe |
|------|---------|
| Módulo | security_audit.sh v2.0 |
| Ciclos recursivos | ${SA_RECURSIVE_CYCLE} de ${SA_RECURSIVE_MAX} |
| Status convergência | \`${recursive_status}\` |
| Log da auditoria | \`${SA_LOG_FILE}\` |
| Próxima auditoria | $(date -d "+30 days" '+%d/%m/%Y' 2>/dev/null || date -v+30d '+%d/%m/%Y' 2>/dev/null || echo "Em 30 dias") |

---
*Gerado pelo Linux System Manager — security_audit.sh v2.0*
*CVE data: advisories nativos · OSV.dev · EOL: endoflife.date*
EOF

    _sa_log "OK" "Relatório salvo: ${_BOLD}${SA_REPORT_FILE}${_NC}"
}

# ================================================================
# FUNÇÕES DE RELATÓRIO PARA O MENU DO SISTEMA
# ================================================================

sa_view_last_report() {
    local last
    last=$(ls -t "${SA_AUDIT_DIR}"/security_report_*.md 2>/dev/null | head -1) || true
    if [ -z "${last:-}" ]; then
        echo -e "${_Y}Nenhum relatório encontrado. Execute uma auditoria primeiro.${_NC}"
        return 0
    fi
    echo -e "\n${_BOLD}${_M}📄 Último relatório:${_NC} ${last}\n"
    command -v less >/dev/null 2>&1 && less "$last" || cat "$last"
}

sa_list_reports() {
    echo -e "\n${_BOLD}${_M}📁 Relatórios disponíveis:${_NC}\n"
    local reports
    reports=$(ls -t "${SA_AUDIT_DIR}"/security_report_*.md 2>/dev/null) || true
    if [ -z "${reports:-}" ]; then
        echo -e "${_Y}Nenhum relatório encontrado.${_NC}"
        return 0
    fi
    printf '%-55s %-8s %s\n' "Arquivo" "Tamanho" "Data"
    printf '%.0s─' {1..75}; echo
    ls -lht "${SA_AUDIT_DIR}"/security_report_*.md 2>/dev/null \
        | awk '{printf "%-55s %-8s %s %s\n", $9, $5, $6" "$7, $8}'
    echo ""
}

# ================================================================
# ORQUESTRADOR PRINCIPAL — exposto ao sistema_manager como sa_run_audit
# ================================================================

SA_LOCK_FILE="/var/lock/security_audit.lock"
SA_LOCK_FD=200

# MELHORIA: evita que uma execução via cron (--security-fix semanal) e uma
# execução manual simultânea (ex.: alguém no menu interativo) disputem o
# gerenciador de pacotes ao mesmo tempo — apt/dpkg não tolera duas instâncias
# concorrentes e o resultado pode ser um dpkg lock travado ou pior, um
# pacote instalado pela metade.
_sa_acquire_lock() {
    mkdir -p "$(dirname "$SA_LOCK_FILE")" 2>/dev/null || true
    eval "exec ${SA_LOCK_FD}>\"$SA_LOCK_FILE\"" 2>/dev/null || return 0
    if ! flock -n "$SA_LOCK_FD"; then
        _sa_log "ERROR" "Já existe uma auditoria de segurança em execução (lock: ${SA_LOCK_FILE}). Abortando para evitar concorrência no gerenciador de pacotes."
        return 1
    fi
    return 0
}

_sa_release_lock() {
    flock -u "$SA_LOCK_FD" 2>/dev/null || true
    eval "exec ${SA_LOCK_FD}>&-" 2>/dev/null || true
}

sa_run_audit() {
    local dry_run="${1:-false}"
    local apply_fixes="${2:-false}"

    if command -v flock >/dev/null 2>&1; then
        _sa_acquire_lock || return 1
        trap '_sa_release_lock; _sa_cleanup' EXIT
    fi

    # Sincroniza SA_PKG do pai (PKG já foi definido por detect_package_manager)
    SA_PKG="${PKG:-unknown}"
    SA_DRY_RUN="$dry_run"

    # Reinicia contadores para permitir múltiplas execuções na mesma sessão
    SA_TOTAL=0; SA_OUTDATED=0; SA_VULNERABLE=0; SA_CRITICAL=0
    SA_HIGH=0;  SA_DEPRECATED=0; SA_UPDATED=0;  SA_SKIPPED=0; SA_CVES=0
    SA_SAFE_CACHE=()
    SA_RECURSIVE_CYCLE=0
    SA_REPORT_DATE=$(date '+%Y%m%d_%H%M%S')
    SA_REPORT_FILE="${SA_AUDIT_DIR}/security_report_${SA_REPORT_DATE}.md"

    mkdir -p "$SA_AUDIT_DIR"

    _sa_log "AUDIT" "════════════════════════════════════════════"
    _sa_log "AUDIT" "   AUDITORIA DE SEGURANÇA v2.0 INICIADA"
    _sa_log "AUDIT" "   Gerenciador: ${SA_PKG} | DRY-RUN: ${dry_run}"
    _sa_log "AUDIT" "════════════════════════════════════════════"
    echo ""

    sa_check_deps || return 1

    # --- FASE 1: Coleta ---
    _sa_log "STEP" "━━━ FASE 1: Coleta de Dados ━━━"
    sa_collect_installed
    sa_collect_outdated

    # --- FASE 2: Análise de Vulnerabilidades (3 fontes) ---
    echo ""
    _sa_log "STEP" "━━━ FASE 2: Análise de Vulnerabilidades ━━━"
    sa_fetch_vulnerabilities

    # --- FASE 3: EOL dinâmico ---
    echo ""
    _sa_log "STEP" "━━━ FASE 3: Verificação de EOL (endoflife.date) ━━━"
    sa_fetch_eol_data

    # --- FASE 4+5: Correções com pinning e simulação ---
    if [ "$apply_fixes" = true ]; then
        echo ""
        _sa_log "STEP" "━━━ FASE 4: Aplicação de Correções (com pinning e simulação) ━━━"
        sa_apply_fixes "$dry_run"

        echo ""
        _sa_log "STEP" "━━━ FASE 5: Ciclo Recursivo de Verificação ━━━"
        sa_recursive_cycle "$dry_run"
    fi

    # --- FASE 6: Relatório ---
    echo ""
    _sa_log "STEP" "━━━ FASE 6: Geração do Relatório Markdown ━━━"
    sa_generate_report "$SA_PKG"

    # --- Resumo final ---
    echo ""
    _sa_log "OK" "════════════════════════════════════════════"
    _sa_log "OK" "   AUDITORIA CONCLUÍDA"
    _sa_log "OK" "════════════════════════════════════════════"
    echo ""
    _sa_log "INFO" "📄 Relatório: ${_BOLD}${SA_REPORT_FILE}${_NC}"
    echo ""

    # _sa_summary_line: alinhamento manual por espaços (evita bug de printf com chars multibyte)
    # printf %-Ns conta bytes, não caracteres visuais — chars UTF-8 como ≥ deslocam o padding
    _sa_summary_line() {
        local label="$1" value="$2" color="${3:-$_NC}"
        local pad=38
        local label_len=${#label}
        local spaces=$(( pad - label_len ))
        [ "$spaces" -lt 1 ] && spaces=1
        printf "   %s%*s${color}%s${_NC}\n" "$label" "$spaces" "" "$value"
    }

    _sa_summary_line "Pacotes totais:"         "$SA_TOTAL"      "$_BOLD"
    _sa_summary_line "Desatualizados:"         "$SA_OUTDATED"   "$_Y"
    _sa_summary_line "Vulneraveis (CVE):"      "$SA_VULNERABLE" "$_R"
    _sa_summary_line "Criticos (CVSS >= 9.0):" "$SA_CRITICAL"   "$_R"
    _sa_summary_line "EOL / Depreciados:"      "$SA_DEPRECATED" "$_Y"
    if [ "$apply_fixes" = true ]; then
        _sa_summary_line "Correcoes aplicadas:"  "$SA_UPDATED" "$_G"
        _sa_summary_line "Ignorados (conflito):" "$SA_SKIPPED" "$_Y"
    fi
    echo ""
}

# ================================================================
# ENTRY POINT — quando executado diretamente (não como módulo)
# ================================================================

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    set -euo pipefail

    if [ "$EUID" -ne 0 ]; then
        echo -e "${_R}[ERRO]${_NC} Execute como root ou com sudo."
        exit 1
    fi

    # Detecta gerenciador de pacotes se não herdado
    if [ "${SA_PKG}" = "unknown" ]; then
        if   command -v apt    >/dev/null 2>&1; then SA_PKG="apt"
        elif command -v dnf    >/dev/null 2>&1; then SA_PKG="dnf"
        elif command -v yum    >/dev/null 2>&1; then SA_PKG="yum"
        elif command -v zypper >/dev/null 2>&1; then SA_PKG="zypper"
        else echo "Gerenciador de pacotes não encontrado."; exit 1
        fi
        PKG="$SA_PKG"
    fi

    _ARG_DRY=false
    _ARG_FIX=false

    for arg in "$@"; do
        case "$arg" in
            --dry-run)     _ARG_DRY=true ;;
            --apply-fixes) _ARG_FIX=true ;;
            --help|-h)
                cat <<EOF
Uso: $0 [--dry-run] [--apply-fixes]

  --dry-run      Simula sem executar alterações
  --apply-fixes  Aplica correções com pinning de versão segura

Sem argumentos: somente auditoria + relatório
EOF
                exit 0 ;;
        esac
    done

    sa_run_audit "$_ARG_DRY" "$_ARG_FIX"
fi
